//! Sequora STARK Verifier SP1 Guest Program
//!
//! This program runs inside the SP1 zkVM. It reads a Sequora STARK proof,
//! claim, and interaction claim from stdin, verifies the proof using
//! sequora-verifier-no-std, and commits the result.
//!
//! The verification inside SP1 produces a SNARK proof that the STARK
//! verification succeeded, enabling efficient on-chain verification.
//!
//! Public outputs (committed via sp1_zkvm::io::commit):
//!   1. batch_id:        u64      — batch sequence number
//!   2. market_id:       u32      — trading pair identifier
//!   3. settlement_hash: [u8; 32] — Blake2s hash of per-user balance deltas
//!   4. initial_state:   Vec<u32> — orderbook state before batch (M31 felts)
//!   5. final_state:     Vec<u32> — orderbook state after batch (M31 felts)
//!   6. verified:        u8       — 1 if STARK proof verified, 0 otherwise

#![no_main]

sp1_zkvm::entrypoint!(main);

use sequora_verifier_no_std::{
    components::{SequoraClaim, SequoraInteractionClaim},
    Blake2sMerkleHasher, StarkProof,
};

pub fn main() {
    // Read inputs from the host
    let claim: SequoraClaim = sp1_zkvm::io::read();
    let interaction_claim: SequoraInteractionClaim = sp1_zkvm::io::read();
    let proof: StarkProof<Blake2sMerkleHasher> = sp1_zkvm::io::read();

    // Verify the STARK proof
    let result = sequora_verifier_no_std::verify_sequora(proof, claim.clone(), interaction_claim);
    let verified: u8 = if result.is_ok() { 1 } else { 0 };

    // ── Public outputs ──────────────────────────────────────────────────
    // These values become the SNARK proof's public outputs, readable by
    // the on-chain verifier contract. Order must match the host's read().

    // 1. Batch metadata
    sp1_zkvm::io::commit(&claim.batch_id);
    sp1_zkvm::io::commit(&claim.market_id);
    sp1_zkvm::io::commit(&claim.settlement_hash);

    // 2. Orderbook state roots (as u32 felts for EVM compatibility)
    let initial_state_u32: Vec<u32> = claim.initial_state.iter().map(|f| f.0).collect();
    let final_state_u32: Vec<u32> = claim.final_state.iter().map(|f| f.0).collect();
    sp1_zkvm::io::commit(&initial_state_u32);
    sp1_zkvm::io::commit(&final_state_u32);

    // 3. Verification result
    sp1_zkvm::io::commit(&verified);
}
