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
    && /root/.sp1/bin/sp1up -v 5.2.4

ENV PATH="/root/.sp1/bin:${PATH}"

WORKDIR /build

# Copy only what's needed for the ELF compilation
# (avoid copying heavy build artifacts like `target/` to reduce disk usage)
COPY onchain-verifier/Cargo.toml onchain-verifier/Cargo.toml
COPY onchain-verifier/Cargo.lock onchain-verifier/Cargo.lock
COPY onchain-verifier/rust-toolchain.toml onchain-verifier/rust-toolchain.toml
COPY onchain-verifier/lib onchain-verifier/lib
COPY onchain-verifier/program onchain-verifier/program
COPY onchain-verifier/script onchain-verifier/script

COPY sequora-prover/Cargo.toml sequora-prover/Cargo.toml
COPY sequora-prover/Cargo.lock sequora-prover/Cargo.lock
COPY sequora-prover/verifier-no-std sequora-prover/verifier-no-std
COPY sequora-prover/stwo-verifier-no-std sequora-prover/stwo-verifier-no-std
COPY sequora-prover/prover sequora-prover/prover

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
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN rustup toolchain install nightly-2024-12-17 \
    && rustup default nightly-2024-12-17

# Install SP1 CLI and toolchain for the succinct override used by sp1-build
RUN curl -L https://sp1up.succinct.xyz | bash \
    && /root/.sp1/bin/sp1up -v 5.2.4

ENV PATH="/root/.sp1/bin:${PATH}"

WORKDIR /build

# Copy source and manifests (avoid `target/` to keep image layers small)
COPY onchain-verifier/Cargo.toml onchain-verifier/Cargo.toml
COPY onchain-verifier/Cargo.lock onchain-verifier/Cargo.lock
COPY onchain-verifier/rust-toolchain.toml onchain-verifier/rust-toolchain.toml
COPY onchain-verifier/lib onchain-verifier/lib
COPY onchain-verifier/program onchain-verifier/program
COPY onchain-verifier/script onchain-verifier/script

COPY sequora-prover/Cargo.toml sequora-prover/Cargo.toml
COPY sequora-prover/Cargo.lock sequora-prover/Cargo.lock
COPY sequora-prover/verifier-no-std sequora-prover/verifier-no-std
COPY sequora-prover/stwo-verifier-no-std sequora-prover/stwo-verifier-no-std
COPY sequora-prover/prover sequora-prover/prover

# Copy the pre-built ELF from stage 1
COPY --from=elf-builder /build/onchain-verifier/target/elf-compilation/ \
    /build/onchain-verifier/target/elf-compilation/

# Build both the server and sequora binaries
WORKDIR /build/onchain-verifier
RUN cargo build --release --bin server --bin sequora

# ---------------------------------------------------------------------------
# Stage 3 — Runtime
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y \
    libssl3 \
    ca-certificates \
    curl \
    gosu \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --system --create-home --home-dir /home/sequora --shell /sbin/nologin sequora

# Pre-create standard directories
RUN mkdir -p /app/contracts/src/fixtures && \
    mkdir -p /home/sequora/.sp1

WORKDIR /app

# Copy binaries
COPY --from=rust-builder /build/onchain-verifier/target/release/server \
    /usr/local/bin/onchain-verifier

COPY --from=rust-builder /build/onchain-verifier/target/release/sequora \
    /usr/local/bin/onchain-verifier-main

RUN chmod +x /usr/local/bin/onchain-verifier /usr/local/bin/onchain-verifier-main

# Copy and setup entrypoint
COPY onchain-verifier/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -sf http://localhost:3001/health || exit 1

EXPOSE 3001

ENV RUST_LOG=info
ENV SP1_PROVER=network
ENV HOME=/home/sequora

# Run as root initially so entrypoint can fix volume permissions, 
# then it will drop to 'sequora' user.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["/usr/local/bin/onchain-verifier"]
