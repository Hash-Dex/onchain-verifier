# =============================================================================
# Sequora Onchain Verifier — Multi-stage Dockerfile
# =============================================================================
#
# This service wraps STARK proofs in SP1 SNARK proofs and submits them on-chain.
#
# BUILD CONTEXT: Must be the mono-repo root (../) because the workspace
# references ../../sequora-prover/verifier-no-std via path dependencies.
#
# Stages:
#   1. elf-builder  — Installs SP1 CLI and compiles the RISC-V guest ELF
#   2. rust-builder — Compiles the server binary (includes the ELF via include_bytes!)
#   3. runtime      — Minimal Debian image with just the server binary
#
# Environment variables:
#   SP1_PROVER             — "cpu" | "network" | "mock"
#   NETWORK_PRIVATE_KEY    — Succinct network key (if SP1_PROVER=network)
#   STRATOS_RPC_URL        — EVM JSON-RPC endpoint
#   SEQUENCER_PRIVATE_KEY  — Sequencer wallet private key
#   STRATOS_STATE_CONTRACT — Deployed SequoraState contract address
#   SUBMIT_BATCH_ENABLED   — "true" to auto-submit batches on-chain
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1 — ELF Builder (compiles the SP1 guest program to RISC-V ELF)
# ---------------------------------------------------------------------------
FROM rust:1.85-slim AS elf-builder

RUN apt-get update && apt-get install -y \
    git \
    curl \
    pkg-config \
    libssl-dev \
    build-essential \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install the nightly toolchain needed by the workspace
RUN rustup toolchain install nightly-2024-12-17 \
    && rustup default nightly-2024-12-17

# Install SP1 CLI for `cargo prove build`
RUN curl -L https://sp1up.succinct.xyz | bash \
    && /root/.sp1/bin/sp1up

ENV PATH="/root/.sp1/bin:${PATH}"

WORKDIR /build

# Copy only what's needed for the ELF compilation
# (program depends on onchain-verifier/lib and sequora-prover/verifier-no-std)
COPY onchain-verifier/ onchain-verifier/
COPY sequora-prover/verifier-no-std/ sequora-prover/verifier-no-std/
COPY sequora-prover/stwo-verifier-no-std/ sequora-prover/stwo-verifier-no-std/
COPY sequora-prover/prover/ sequora-prover/prover/
COPY sequora-prover/Cargo.toml sequora-prover/Cargo.toml
COPY sequora-prover/Cargo.lock sequora-prover/Cargo.lock

# Build the SP1 guest ELF
WORKDIR /build/onchain-verifier/program
RUN cargo prove build

# ---------------------------------------------------------------------------
# Stage 2 — Rust Builder (compiles the server binary with embedded ELF)
# ---------------------------------------------------------------------------
FROM rust:1.85-slim AS rust-builder

RUN apt-get update && apt-get install -y \
    git \
    protobuf-compiler \
    pkg-config \
    libssl-dev \
    build-essential \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN rustup toolchain install nightly-2024-12-17 \
    && rustup default nightly-2024-12-17

WORKDIR /build

# Copy full source (needed for path dependencies)
COPY onchain-verifier/ onchain-verifier/
COPY sequora-prover/verifier-no-std/ sequora-prover/verifier-no-std/
COPY sequora-prover/stwo-verifier-no-std/ sequora-prover/stwo-verifier-no-std/
COPY sequora-prover/prover/ sequora-prover/prover/
COPY sequora-prover/Cargo.toml sequora-prover/Cargo.toml
COPY sequora-prover/Cargo.lock sequora-prover/Cargo.lock

# Copy the pre-built ELF from stage 1
COPY --from=elf-builder /build/onchain-verifier/target/elf-compilation/ \
    /build/onchain-verifier/target/elf-compilation/

# Build the server binary
WORKDIR /build/onchain-verifier
RUN cargo build --release --bin server

# ---------------------------------------------------------------------------
# Stage 3 — Runtime
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y \
    libssl3 \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --system --no-create-home --shell /sbin/nologin sequora

WORKDIR /app

COPY --from=rust-builder /build/onchain-verifier/target/release/server \
    /usr/local/bin/onchain-verifier

RUN chmod +x /usr/local/bin/onchain-verifier

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -sf http://localhost:3001/health || exit 1

EXPOSE 3001

ENV RUST_LOG=info
ENV SP1_PROVER=network

USER sequora

ENTRYPOINT ["/usr/local/bin/onchain-verifier"]
