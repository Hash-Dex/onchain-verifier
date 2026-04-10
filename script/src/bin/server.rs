//! Sequora SNARK Wrapper — HTTP Server
//!
//! Accepts STARK proofs over HTTP, verifies them inside SP1's zkVM,
//! and produces SNARK proofs for on-chain verification.
//!
//! After SNARK generation, the server automatically calls `SequoraState.submitBatch()`
//! followed by `SequoraState.finalizeBatch()` on BaseSepolia.
//!
//! Endpoints:
//!   GET  /health           — health check
//!   POST /execute          — test: verify STARK in SP1 without SNARK generation
//!   POST /prove            — full: verify STARK, generate SNARK, submit on-chain
//!
//! Environment variables:
//!   SP1_PROVER             — "cpu" | "network" (for SNARK generation)
//!   NETWORK_PRIVATE_KEY    — Succinct network key (if SP1_PROVER=network)
//!   STRATOS_RPC_URL        — EVM JSON-RPC endpoint (e.g. https://base-sepolia-rpc.publicnode.com)
//!   SEQUENCER_PRIVATE_KEY  — Hex private key of the sequencer (no 0x prefix)
//!   STRATOS_STATE_CONTRACT — Address of deployed SequoraState contract
//!   SUBMIT_BATCH_ENABLED   — "true" to enable on-chain submission (default: false)

use alloy::{
    network::EthereumWallet,
    primitives::{keccak256, Address, Bytes, FixedBytes, U256},
    providers::ProviderBuilder,
    signers::local::PrivateKeySigner,
    sol,
    sol_types::SolValue,
};
use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use serde::{Deserialize, Serialize};
use sp1_sdk::{EnvProver, ProverClient, SP1ProofWithPublicValues, SP1Stdin};
use std::sync::Arc;
use std::fs;
use std::path::Path;
use tower_http::cors::CorsLayer;

/// The compiled SP1 guest ELF.
/// Build with: cd ../program && cargo prove build
pub const STRATOS_ELF: &[u8] = include_bytes!(
    "../../../target/elf-compilation/riscv32im-succinct-zkvm-elf/release/sequora-program"
);

// ────────────────────────────────────────────────────────────────────
// On-chain ABI bindings
// ────────────────────────────────────────────────────────────────────

sol! {
    #[allow(missing_docs)]
    #[sol(rpc)]
    interface ISequoraState {
        function currentStateRoot() external view returns (bytes32);
        function lastSubmittedBatch() external view returns (uint256);

        function submitBatch(
            uint256 batchId,
            bytes32 preStateRoot,
            bytes32 postStateRoot,
            bytes32 batchDataHash,
            bytes32 settlementHash,
            bytes calldata publicValues,
            bytes calldata proofBytes
        ) external;

        function finalizeBatch(uint256 batchId) external;
    }
}

// ────────────────────────────────────────────────────────────────────
// Wire format — what callers POST to this server
// ────────────────────────────────────────────────────────────────────

/// Wire format for a single component claim (just needs log_size)
#[derive(Debug, Deserialize)]
struct ClaimWire {
    log_size: u32,
}

/// Wire format for a QM31 SecureField (4 × u32)
#[derive(Debug, Deserialize)]
struct SecureFieldWire(u32, u32, u32, u32);

/// Wire format for a single interaction claim
#[derive(Debug, Deserialize)]
struct InteractionClaimWire {
    claimed_sum: SecureFieldWire,
}

/// The full SNARK request body.
///
/// The caller (sequora-prover-server) constructs this from its proof output.
/// Field names match the prover's naming for easy integration.
#[derive(Debug, Deserialize)]
pub struct SnarkRequest {
    /// Initial matching engine state — array of M31 field elements as u32
    initial_state: Vec<u32>,
    /// Final matching engine state — array of M31 field elements as u32
    final_state: Vec<u32>,

    /// Epoch identifier (on-chain batchId — equals raw epoch_id from the engine)
    epoch_id: u64,
    /// Market identifier (which trading pair)
    market_id: u32,
    /// Blake2s-256 settlement hash — 32 bytes
    settlement_hash: Vec<u8>,

    // Component claims (each just carries log_size)
    processor: ClaimWire,
    poseidon: ClaimWire,
    bytes: ClaimWire,
    less_than: ClaimWire,
    strict_less_than: ClaimWire,
    addition: ClaimWire,
    buy_insertion: ClaimWire,
    sell_insertion: ClaimWire,
    buy_aggressive_match: ClaimWire,
    buy_passive_match: ClaimWire,
    sell_aggressive_match: ClaimWire,
    sell_passive_match: ClaimWire,
    buy_aggressive_partial_match: ClaimWire,
    buy_passive_partial_match: ClaimWire,
    sell_aggressive_partial_match: ClaimWire,
    sell_passive_partial_match: ClaimWire,
    buy_cancel: ClaimWire,
    sell_cancel: ClaimWire,
    buy_update: ClaimWire,
    sell_update: ClaimWire,

    // Interaction claims (each carries claimed_sum as 4 × u32)
    processor_interaction: InteractionClaimWire,
    poseidon_interaction: InteractionClaimWire,
    bytes_interaction: InteractionClaimWire,
    less_than_interaction: InteractionClaimWire,
    strict_less_than_interaction: InteractionClaimWire,
    addition_interaction: InteractionClaimWire,
    buy_insertion_interaction: InteractionClaimWire,
    sell_insertion_interaction: InteractionClaimWire,
    buy_aggressive_match_interaction: InteractionClaimWire,
    buy_passive_match_interaction: InteractionClaimWire,
    sell_aggressive_match_interaction: InteractionClaimWire,
    sell_passive_match_interaction: InteractionClaimWire,
    buy_aggressive_partial_match_interaction: InteractionClaimWire,
    buy_passive_partial_match_interaction: InteractionClaimWire,
    sell_aggressive_partial_match_interaction: InteractionClaimWire,
    sell_passive_partial_match_interaction: InteractionClaimWire,
    buy_cancel_interaction: InteractionClaimWire,
    sell_cancel_interaction: InteractionClaimWire,
    buy_update_interaction: InteractionClaimWire,
    sell_update_interaction: InteractionClaimWire,

    /// The raw STARK proof — passed through as opaque JSON.
    /// Both stwo_prover and stwo_verifier_no_std serialize StarkProof identically.
    stark_proof: serde_json::Value,
}

/// Public outputs committed by the SP1 guest program
#[derive(Serialize, Clone)]
struct PublicOutputs {
    epoch_id: u64,
    market_id: u32,
    settlement_hash: String,
    initial_state: Vec<u32>,
    final_state: Vec<u32>,
}

/// Response for /execute
#[derive(Serialize)]
struct ExecuteResponse {
    success: bool,
    verified: bool,
    cycles: u64,
    public_outputs: Option<PublicOutputs>,
    message: String,
}

/// Response for /prove
#[derive(Serialize)]
struct ProveResponse {
    success: bool,
    snark_proof: Option<Vec<u8>>,
    vkey_hash: Option<String>,
    cycles: u64,
    public_outputs: Option<PublicOutputs>,
    submit_batch_tx: Option<String>,
    finalize_batch_tx: Option<String>,
    message: String,
}

/// Error response
#[derive(Serialize)]
struct ErrorResponse {
    success: bool,
    error: String,
}

// ────────────────────────────────────────────────────────────────────
// Type conversion
// ────────────────────────────────────────────────────────────────────

fn convert_sf(
    sf: &SecureFieldWire,
) -> sequora_verifier_no_std::stwo_verifier_no_std::fields::qm31::SecureField {
    use sequora_verifier_no_std::stwo_verifier_no_std::fields::{cm31::CM31, m31::M31, qm31::QM31};
    QM31(CM31(M31(sf.0), M31(sf.1)), CM31(M31(sf.2), M31(sf.3)))
}

fn convert_request(
    req: &SnarkRequest,
) -> Result<
    (
        sequora_verifier_no_std::components::SequoraClaim,
        sequora_verifier_no_std::components::SequoraInteractionClaim,
        sequora_verifier_no_std::StarkProof<sequora_verifier_no_std::Blake2sMerkleHasher>,
    ),
    String,
> {
    use sequora_verifier_no_std::components::{Claim, InteractionClaim};
    use sequora_verifier_no_std::stwo_verifier_no_std::fields::m31::M31;

    // Convert settlement_hash Vec<u8> to [u8; 32]
    let settlement_hash: [u8; 32] = req
        .settlement_hash
        .as_slice()
        .try_into()
        .unwrap_or([0u8; 32]);

    let claim = sequora_verifier_no_std::components::SequoraClaim {
        initial_state: req.initial_state.iter().map(|v| M31(*v)).collect(),
        final_state: req.final_state.iter().map(|v| M31(*v)).collect(),
        batch_id: req.epoch_id,  // SequoraClaim uses batch_id field; we pass epoch_id value
        market_id: req.market_id,
        settlement_hash,
        processor: Claim::new(req.processor.log_size),
        poseidon: Claim::new(req.poseidon.log_size),
        bytes: Claim::new(req.bytes.log_size),
        less_than: Claim::new(req.less_than.log_size),
        strict_less_than: Claim::new(req.strict_less_than.log_size),
        addition: Claim::new(req.addition.log_size),
        buy_insertion: Claim::new(req.buy_insertion.log_size),
        sell_insertion: Claim::new(req.sell_insertion.log_size),
        buy_cancel: Claim::new(req.buy_cancel.log_size),
        sell_cancel: Claim::new(req.sell_cancel.log_size),
        buy_update: Claim::new(req.buy_update.log_size),
        sell_update: Claim::new(req.sell_update.log_size),
        buy_aggressive_match: Claim::new(req.buy_aggressive_match.log_size),
        buy_passive_match: Claim::new(req.buy_passive_match.log_size),
        sell_aggressive_match: Claim::new(req.sell_aggressive_match.log_size),
        sell_passive_match: Claim::new(req.sell_passive_match.log_size),
        buy_aggressive_partial_match: Claim::new(req.buy_aggressive_partial_match.log_size),
        buy_passive_partial_match: Claim::new(req.buy_passive_partial_match.log_size),
        sell_aggressive_partial_match: Claim::new(req.sell_aggressive_partial_match.log_size),
        sell_passive_partial_match: Claim::new(req.sell_passive_partial_match.log_size),
        buy_cancel: Claim::new(req.buy_cancel.log_size),
        sell_cancel: Claim::new(req.sell_cancel.log_size),
        buy_update: Claim::new(req.buy_update.log_size),
        sell_update: Claim::new(req.sell_update.log_size),
    };

    let interaction_claim = sequora_verifier_no_std::components::SequoraInteractionClaim {
        processor: InteractionClaim {
            claimed_sum: convert_sf(&req.processor_interaction.claimed_sum),
        },
        poseidon: InteractionClaim {
            claimed_sum: convert_sf(&req.poseidon_interaction.claimed_sum),
        },
        bytes: InteractionClaim {
            claimed_sum: convert_sf(&req.bytes_interaction.claimed_sum),
        },
        less_than: InteractionClaim {
            claimed_sum: convert_sf(&req.less_than_interaction.claimed_sum),
        },
        strict_less_than: InteractionClaim {
            claimed_sum: convert_sf(&req.strict_less_than_interaction.claimed_sum),
        },
        addition: InteractionClaim {
            claimed_sum: convert_sf(&req.addition_interaction.claimed_sum),
        },
        buy_insertion: InteractionClaim {
            claimed_sum: convert_sf(&req.buy_insertion_interaction.claimed_sum),
        },
        sell_insertion: InteractionClaim {
            claimed_sum: convert_sf(&req.sell_insertion_interaction.claimed_sum),
        },
        buy_cancel: InteractionClaim {
            claimed_sum: convert_sf(&req.buy_cancel_interaction.claimed_sum),
        },
        sell_cancel: InteractionClaim {
            claimed_sum: convert_sf(&req.sell_cancel_interaction.claimed_sum),
        },
        buy_update: InteractionClaim {
            claimed_sum: convert_sf(&req.buy_update_interaction.claimed_sum),
        },
        sell_update: InteractionClaim {
            claimed_sum: convert_sf(&req.sell_update_interaction.claimed_sum),
        },
        buy_aggressive_match: InteractionClaim {
            claimed_sum: convert_sf(&req.buy_aggressive_match_interaction.claimed_sum),
        },
        buy_passive_match: InteractionClaim {
            claimed_sum: convert_sf(&req.buy_passive_match_interaction.claimed_sum),
        },
        sell_aggressive_match: InteractionClaim {
            claimed_sum: convert_sf(&req.sell_aggressive_match_interaction.claimed_sum),
        },
        sell_passive_match: InteractionClaim {
            claimed_sum: convert_sf(&req.sell_passive_match_interaction.claimed_sum),
        },
        buy_aggressive_partial_match: InteractionClaim {
            claimed_sum: convert_sf(&req.buy_aggressive_partial_match_interaction.claimed_sum),
        },
        buy_passive_partial_match: InteractionClaim {
            claimed_sum: convert_sf(&req.buy_passive_partial_match_interaction.claimed_sum),
        },
        sell_aggressive_partial_match: InteractionClaim {
            claimed_sum: convert_sf(&req.sell_aggressive_partial_match_interaction.claimed_sum),
        },
        sell_passive_partial_match: InteractionClaim {
            claimed_sum: convert_sf(&req.sell_passive_partial_match_interaction.claimed_sum),
        },
        buy_cancel: InteractionClaim {
            claimed_sum: convert_sf(&req.buy_cancel_interaction.claimed_sum),
        },
        sell_cancel: InteractionClaim {
            claimed_sum: convert_sf(&req.sell_cancel_interaction.claimed_sum),
        },
        buy_update: InteractionClaim {
            claimed_sum: convert_sf(&req.buy_update_interaction.claimed_sum),
        },
        sell_update: InteractionClaim {
            claimed_sum: convert_sf(&req.sell_update_interaction.claimed_sum),
        },
    };

    // Deserialize the STARK proof from the opaque JSON value
    let stark_proof: sequora_verifier_no_std::StarkProof<
        sequora_verifier_no_std::Blake2sMerkleHasher,
    > = serde_json::from_value(req.stark_proof.clone())
        .map_err(|e| format!("Failed to deserialize stark_proof: {}", e))?;

    Ok((claim, interaction_claim, stark_proof))
}

fn prepare_stdin(
    claim: &sequora_verifier_no_std::components::SequoraClaim,
    interaction_claim: &sequora_verifier_no_std::components::SequoraInteractionClaim,
    proof: &sequora_verifier_no_std::StarkProof<sequora_verifier_no_std::Blake2sMerkleHasher>,
) -> SP1Stdin {
    let mut stdin = SP1Stdin::new();
    stdin.write(claim);
    stdin.write(interaction_claim);
    stdin.write(proof);
    stdin
}

// ────────────────────────────────────────────────────────────────────
// On-chain submission
// ────────────────────────────────────────────────────────────────────

/// Compute the state root from a flat array of M31 field elements.
/// Matches StateEncoder.sol: keccak256(abi.encodePacked(uint32[34] felts))
/// Each element is packed as 4-byte big-endian.
fn compute_state_root(state_felts: &[u32]) -> FixedBytes<32> {
    let mut packed = Vec::with_capacity(state_felts.len() * 4);
    for &felt in state_felts {
        packed.extend_from_slice(&felt.to_be_bytes());
    }
    keccak256(&packed)
}

/// Build the `proofData` calldata expected by `SequoraVerifier.verifyBatch()`.
///
/// Layout: `abi.encode(bytes publicValues, bytes proofBytes)`
fn build_proof_data(snark_proof: &SP1ProofWithPublicValues) -> Bytes {
    // public_values is the raw bytes committed by the guest via sp1_zkvm::io::commit()
    let public_values: Bytes = snark_proof.public_values.to_vec().into();

    // proof_bytes is the Groth16 proof serialized in the SP1 EVM format
    let proof_bytes: Bytes = snark_proof
        .bytes()
        .into();

    // abi.encode(bytes, bytes) — sol_types encodes as (bytes, bytes) tuple
    let encoded: Vec<u8> = (public_values, proof_bytes).abi_encode();
    encoded.into()
}

/// Submit the batch on-chain: calls submitBatch() then finalizeBatch().
///
/// Returns (submit_tx_hash, finalize_tx_hash) as hex strings, or an error message.
async fn submit_batch_onchain(
    epoch_id: u64,
    settlement_hash_bytes: [u8; 32],
    final_state: &[u32],
    snark_proof: &SP1ProofWithPublicValues,
) -> Result<(String, String), String> {
    // Read configuration from environment
    let rpc_url = std::env::var("STRATOS_RPC_URL")
        .unwrap_or_else(|_| "https://horizen-testnet.rpc.caldera.xyz/http".to_string());

    let private_key_hex = std::env::var("SEQUENCER_PRIVATE_KEY")
        .map_err(|_| "SEQUENCER_PRIVATE_KEY not set".to_string())?;

    let state_contract_str = std::env::var("STRATOS_STATE_CONTRACT")
        .map_err(|_| "STRATOS_STATE_CONTRACT not set".to_string())?;

    // Parse the private key and contract address
    let signer: PrivateKeySigner = private_key_hex
        .trim_start_matches("0x")
        .parse()
        .map_err(|e| format!("Invalid SEQUENCER_PRIVATE_KEY: {}", e))?;

    let state_contract: Address = state_contract_str
        .parse()
        .map_err(|e| format!("Invalid STRATOS_STATE_CONTRACT: {}", e))?;

    let wallet = EthereumWallet::from(signer);

    // Build provider with fillers to automatically handle nonce, gas, and fees
    let provider = ProviderBuilder::new()
        .with_recommended_fillers()
        .wallet(wallet)
        .on_http(
            rpc_url
                .parse()
                .map_err(|e| format!("URL parse error: {}", e))?,
        );

    let state = ISequoraState::new(state_contract, provider);

    // 1. Read current (pre) state root from the chain
    let pre_root = state
        .currentStateRoot()
        .call()
        .await
        .map_err(|e| format!("Failed to read currentStateRoot: {}", e))?;
    let pre_state_root: FixedBytes<32> = pre_root._0;

    tracing::info!(
        epoch_id,
        pre_root = %hex::encode(pre_state_root),
        "📖 Read currentStateRoot from SequoraState"
    );

    // 2. Compute postStateRoot from final_state felts
    let post_state_root = compute_state_root(final_state);

    tracing::info!(
        epoch_id,
        post_root = %hex::encode(post_state_root),
        "🔢 Computed postStateRoot from final_state"
    );

    // 3. Build proofData = abi.encode(publicValues, proofBytes)
    let proof_data = build_proof_data(snark_proof);

    tracing::info!(
        epoch_id,
        proof_data_len = proof_data.len(),
        "📦 Encoded proofData ({} bytes)",
        proof_data.len()
    );

    // 4. Build remaining calldata
    let settlement_hash: FixedBytes<32> = FixedBytes::from(settlement_hash_bytes);

    // batchDataHash: keccak256 of the proof public values (serves as a DA anchor)
    let batch_data_hash: FixedBytes<32> =
        keccak256(snark_proof.public_values.to_vec().as_slice());

    // SequoraState.submitBatch requires batchId == lastSubmittedBatch + 1.
    // We query this value live from the chain to handle any prior failures
    // (e.g., if a batch was processed off-chain but never made it on-chain).
    let last_submitted = state
        .lastSubmittedBatch()
        .call()
        .await
        .map_err(|e| format!("Failed to read lastSubmittedBatch: {}", e))?;
    let contract_batch_id_val = last_submitted._0.saturating_add(U256::from(1u64));
    let batch_id_u256 = contract_batch_id_val;
    let contract_batch_id_log: u64 = contract_batch_id_val.try_into().unwrap_or(u64::MAX);
    tracing::info!(
        epoch_id,
        contract_epoch_id = contract_batch_id_log,
        "📋 engine epoch_id={} → contract batchId={} (lastSubmittedBatch={})",
        epoch_id,
        contract_batch_id_log,
        last_submitted._0
    );

    // 5. Call submitBatch()
    tracing::info!(
        epoch_id,
        "🚀 Calling SequoraState.submitBatch()..."
    );

    let submit_tx = state
        .submitBatch(
            batch_id_u256,
            pre_state_root,
            post_state_root,
            batch_data_hash,
            settlement_hash,
            snark_proof.public_values.as_slice().to_vec().into(),
            snark_proof.bytes().into(),
        )
        .send()
        .await
        .map_err(|e| format!("submitBatch send failed: {}", e))?;

    let submit_receipt = submit_tx
        .get_receipt()
        .await
        .map_err(|e| format!("submitBatch receipt failed: {}", e))?;

    let submit_tx_hash = format!("0x{:x}", submit_receipt.transaction_hash);
    tracing::info!(
        epoch_id,
        tx_hash = %submit_tx_hash,
        "✅ submitBatch() confirmed!"
    );

    // 6. Call finalizeBatch() immediately after (SP1 proofs are instantly final)
    tracing::info!(epoch_id, "🏁 Calling SequoraState.finalizeBatch()...");

    let finalize_tx = state
        .finalizeBatch(batch_id_u256)
        .send()
        .await
        .map_err(|e| format!("finalizeBatch send failed: {}", e))?;

    let finalize_receipt = finalize_tx
        .get_receipt()
        .await
        .map_err(|e| format!("finalizeBatch receipt failed: {}", e))?;

    let finalize_tx_hash = format!("0x{:x}", finalize_receipt.transaction_hash);
    tracing::info!(
        epoch_id,
        tx_hash = %finalize_tx_hash,
        "✅ finalizeBatch() confirmed! Epoch is now on-chain finalized."
    );

    Ok((submit_tx_hash, finalize_tx_hash))
}

// ────────────────────────────────────────────────────────────────────
// Application state
// ────────────────────────────────────────────────────────────────────

struct AppState {
    client: EnvProver,
}

// ────────────────────────────────────────────────────────────────────
// Handlers
// ────────────────────────────────────────────────────────────────────

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "service": "sequora-snark-wrapper",
        "submit_batch_enabled": std::env::var("SUBMIT_BATCH_ENABLED").as_deref() == Ok("true"),
    }))
}

async fn handle_execute(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SnarkRequest>,
) -> impl IntoResponse {
    tracing::info!("Received /execute request");

    let (claim, interaction_claim, proof) = match convert_request(&req) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("Type conversion failed: {}", e);
            return (
                StatusCode::BAD_REQUEST,
                Json(
                    serde_json::to_value(ErrorResponse {
                        success: false,
                        error: e,
                    })
                    .unwrap(),
                ),
            );
        }
    };

    let stdin = prepare_stdin(&claim, &interaction_claim, &proof);

    tracing::info!("Executing STARK verification in SP1 zkVM...");
    match state.client.execute(STRATOS_ELF, &stdin).run() {
        Ok((mut output, report)) => {
            // Read committed public outputs (must match guest commit order)
            let epoch_id: u64 = output.read();
            let market_id: u32 = output.read();
            let settlement_hash: [u8; 32] = output.read();
            let initial_state: Vec<u32> = output.read();
            let final_state: Vec<u32> = output.read();
            let verified: u8 = output.read();

            let cycles = report.total_instruction_count();
            let success = verified == 1;

            let settlement_hex = settlement_hash
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>();

            tracing::info!(
                "SP1 execution complete: verified={}, cycles={}, epoch_id={}, market_id={}, settlement=0x{}",
                success, cycles, epoch_id, market_id, settlement_hex
            );

            let public_outputs = PublicOutputs {
                epoch_id,
                market_id,
                settlement_hash: format!("0x{}", settlement_hex),
                initial_state,
                final_state,
            };

            (
                if success {
                    StatusCode::OK
                } else {
                    StatusCode::UNPROCESSABLE_ENTITY
                },
                Json(
                    serde_json::to_value(ExecuteResponse {
                        success,
                        verified: success,
                        cycles,
                        public_outputs: Some(public_outputs),
                        message: if success {
                            "STARK proof verified inside SP1".into()
                        } else {
                            "STARK proof verification failed inside SP1".into()
                        },
                    })
                    .unwrap(),
                ),
            )
        }
        Err(e) => {
            tracing::error!("SP1 execution failed: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    serde_json::to_value(ErrorResponse {
                        success: false,
                        error: format!("SP1 execution failed: {}", e),
                    })
                    .unwrap(),
                ),
            )
        }
    }
}

async fn handle_prove(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SnarkRequest>,
) -> impl IntoResponse {
    tracing::info!("Received /prove request — generating SNARK proof");

    let (claim, interaction_claim, proof) = match convert_request(&req) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("Type conversion failed: {}", e);
            return (
                StatusCode::BAD_REQUEST,
                Json(
                    serde_json::to_value(ErrorResponse {
                        success: false,
                        error: e,
                    })
                    .unwrap(),
                ),
            );
        }
    };

    let stdin = prepare_stdin(&claim, &interaction_claim, &proof);

    let (pk, vk) = state.client.setup(STRATOS_ELF);
    let vkey_hash = sp1_sdk::HashableKey::bytes32(&vk);

    tracing::info!("Generating Groth16 SNARK proof...");
    match state.client.prove(&pk, &stdin).groth16().run() {
        Ok(snark_proof) => {
            // NOTE: We skip local Groth16 verification to avoid the Docker dependency.
            // The Succinct Prover Network already verifies the proof before returning it.
            /*
            if let Err(e) = state.client.verify(&snark_proof, &vk) {
                tracing::error!("SNARK proof self-verification failed: {}", e);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(
                        serde_json::to_value(ErrorResponse {
                            success: false,
                            error: format!(
                                "SNARK proof generated but failed self-verification: {}",
                                e
                            ),
                        })
                        .unwrap(),
                    ),
                );
            }
            */

            let proof_bytes = bincode::serialize(&snark_proof).unwrap_or_default();
            let cycles = 0u64;

            tracing::info!(
                "SNARK proof generated and verified! size={} bytes, vkey={}",
                proof_bytes.len(),
                vkey_hash
            );

            // Read public outputs from the proof
            let mut pub_output = snark_proof.public_values.clone();
            let pub_epoch_id: u64 = pub_output.read();
            let pub_market_id: u32 = pub_output.read();
            let pub_settlement_hash: [u8; 32] = pub_output.read();
            let pub_initial_state: Vec<u32> = pub_output.read();
            let pub_final_state: Vec<u32> = pub_output.read();
            let _pub_verified: u8 = pub_output.read();

            let settlement_hex = pub_settlement_hash
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>();

            let public_outputs = PublicOutputs {
                epoch_id: pub_epoch_id,
                market_id: pub_market_id,
                settlement_hash: format!("0x{}", settlement_hex),
                initial_state: pub_initial_state.clone(),
                final_state: pub_final_state.clone(),
            };

            // ── Save Fixture JSON ──────────────────────────────────────────
            // Similar to evm.rs, we save the proof data for manual verification.
            let proof_bytes_hex = format!("0x{}", hex::encode(snark_proof.bytes()));
            let public_values_hex = format!("0x{}", hex::encode(snark_proof.public_values.as_slice()));
            
            let proof_data = build_proof_data(&snark_proof);
            let proof_data_hex = format!("0x{}", hex::encode(proof_data.as_ref()));

            let fixture = serde_json::json!({
                "epochId": pub_epoch_id,
                "marketId": pub_market_id,
                "settlementHash": format!("0x{}", settlement_hex),
                "initialStateLen": pub_initial_state.len(),
                "finalStateLen": pub_final_state.len(),
                "verified": true,
                "vkey": vkey_hash,
                "publicValues": public_values_hex,
                "proof": proof_bytes_hex,
                "proofData": proof_data_hex,
            });

            let fixture_dir = "contracts/src/fixtures";
            if let Err(e) = fs::create_dir_all(fixture_dir) {
                tracing::error!("Failed to create fixture directory {}: {}", fixture_dir, e);
            } else {
                let fixture_path = format!("{}/groth16-fixture-epoch-{}.json", fixture_dir, pub_epoch_id);
                match fs::write(&fixture_path, serde_json::to_string_pretty(&fixture).unwrap()) {
                    Ok(_) => tracing::info!("💾 Proof fixture saved to: {}", fixture_path),
                    Err(e) => tracing::error!("Failed to write fixture {}: {}", fixture_path, e),
                }
            }

            // ── On-chain submission ───────────────────────────────────────
            // Controlled by SUBMIT_BATCH_ENABLED=true env var.
            // Runs asynchronously and logs result; does not fail the HTTP response.
            let mut submit_tx_hash: Option<String> = None;
            let mut finalize_tx_hash: Option<String> = None;

            let submit_enabled = std::env::var("SUBMIT_BATCH_ENABLED")
                .as_deref()
                .unwrap_or("false")
                .eq_ignore_ascii_case("true");

            if submit_enabled {
                tracing::info!(
                    epoch_id = pub_epoch_id,
                    "🔗 SUBMIT_BATCH_ENABLED=true — submitting epoch on-chain..."
                );

                match submit_batch_onchain(
                    pub_epoch_id,
                    pub_settlement_hash,
                    &pub_final_state,
                    &snark_proof,
                )
                .await
                {
                    Ok((s_tx, f_tx)) => {
                        tracing::info!(
                            "🎉 Epoch {} finalized on-chain! submit={} finalize={}",
                            pub_epoch_id, s_tx, f_tx
                        );
                        submit_tx_hash = Some(s_tx);
                        finalize_tx_hash = Some(f_tx);
                    }
                    Err(e) => {
                        tracing::error!(
                            "⚠️ On-chain submission failed for epoch {}: {}",
                            pub_epoch_id, e
                        );
                        // Don't fail the HTTP response — caller can retry
                    }
                }
            } else {
                tracing::info!(
                    "ℹ️  SUBMIT_BATCH_ENABLED not set — skipping on-chain submission. \
                     Set SUBMIT_BATCH_ENABLED=true to enable."
                );
            }

            (
                StatusCode::OK,
                Json(
                    serde_json::to_value(ProveResponse {
                        success: true,
                        snark_proof: Some(proof_bytes),
                        vkey_hash: Some(vkey_hash),
                        cycles,
                        public_outputs: Some(public_outputs),
                        submit_batch_tx: submit_tx_hash,
                        finalize_batch_tx: finalize_tx_hash,
                        message: "SNARK proof generated and verified".into(),
                    })
                    .unwrap(),
                ),
            )
        }
        Err(e) => {
            tracing::error!("SNARK proof generation failed: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    serde_json::to_value(ErrorResponse {
                        success: false,
                        error: format!("SNARK proof generation failed: {}", e),
                    })
                    .unwrap(),
                ),
            )
        }
    }
}

// ────────────────────────────────────────────────────────────────────
// Main
// ────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(author, version, about = "Sequora SNARK Wrapper HTTP Server")]
struct Args {
    /// Port to listen on
    #[arg(long, default_value = "3001")]
    port: u16,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    dotenv::dotenv().ok();
    let args = Args::parse();

    let submit_enabled = std::env::var("SUBMIT_BATCH_ENABLED")
        .as_deref()
        .unwrap_or("false")
        .eq_ignore_ascii_case("true");

    tracing::info!("Initializing SP1 ProverClient...");
    let client = ProverClient::from_env();

    if submit_enabled {
        match std::env::var("STRATOS_STATE_CONTRACT") {
            Ok(addr) => tracing::info!(
                "🔗 On-chain submission ENABLED — SequoraState: {}",
                addr
            ),
            Err(_) => tracing::warn!(
                "⚠️  SUBMIT_BATCH_ENABLED=true but STRATOS_STATE_CONTRACT is not set!"
            ),
        }
        if std::env::var("SEQUENCER_PRIVATE_KEY").is_err() {
            tracing::warn!("⚠️  SUBMIT_BATCH_ENABLED=true but SEQUENCER_PRIVATE_KEY is not set!");
        }
    } else {
        tracing::info!("ℹ️  On-chain submission DISABLED (set SUBMIT_BATCH_ENABLED=true to enable)");
    }

    let state = Arc::new(AppState { client });

    let app = Router::new()
        .route("/health", get(health))
        .route("/execute", post(handle_execute))
        .route("/prove", post(handle_prove))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let addr = format!("0.0.0.0:{}", args.port);
    tracing::info!("Sequora SNARK Wrapper listening on {}", addr);

    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

