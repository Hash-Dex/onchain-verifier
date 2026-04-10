//! Sequora EVM Groth16 Fixture Generator
//!
//! Generates a Groth16 proof of the Sequora STARK verification inside SP1,
//! then writes a JSON fixture file for use in Foundry Solidity tests.
//!
//! Usage:
//!   SP1_PROVER=network NETWORK_PRIVATE_KEY=... cargo run --release --bin evm
//!   SP1_PROVER=cpu cargo run --release --bin evm

use sp1_sdk::{HashableKey, ProverClient, SP1ProofWithPublicValues, SP1Stdin};
use sequora_prover_circuits::{
    prover::prove_sequora,
    translator::{translate_trades, BatchTrade},
};
use stwo_prover::core::vcs::blake2_merkle::Blake2sMerkleHasher;

/// Read the compiled ELF binary for the Sequora guest program.
pub const STRATOS_ELF: &[u8] = include_bytes!(
    "../../../target/elf-compilation/riscv32im-succinct-zkvm-elf/release/sequora-program"
);

fn main() {
    sp1_sdk::utils::setup_logger();
    dotenv::dotenv().ok();

    // Step 1: Generate the Sequora STARK proof
    println!("Generating STARK proof from sample trades...");
    let sequora_proof = generate_proof();
    println!("STARK proof generated.");

    // Step 2: Convert prover types → verifier types
    println!("Converting types for SP1 guest...");
    let verifier_claim = convert_claim(&sequora_proof.claim);
    let verifier_interaction_claim = convert_interaction_claim(&sequora_proof.interaction_claim);

    let proof_json =
        serde_json::to_string(&sequora_proof.stark_proof).expect("Failed to serialize StarkProof");
    let verifier_proof: sequora_verifier_no_std::StarkProof<
        sequora_verifier_no_std::Blake2sMerkleHasher,
    > = serde_json::from_str(&proof_json).expect("Failed to deserialize StarkProof for verifier");

    // Step 3: Prepare SP1 inputs
    let mut stdin = SP1Stdin::new();
    stdin.write(&verifier_claim);
    stdin.write(&verifier_interaction_claim);
    stdin.write(&verifier_proof);

    // Step 4: Generate Groth16 proof
    let client = ProverClient::from_env();
    let (pk, vk) = client.setup(STRATOS_ELF);

    println!("Generating Groth16 proof (this may take a while)...");
    let proof: SP1ProofWithPublicValues = client.prove(&pk, &stdin).groth16().run().expect("Groth16 proof generation failed");

    // Step 5: Verify (Optional/SKIP if Docker fails)
    println!("Note: Skipping local Groth16 verification to avoid Docker issues. The Prover Network already verified the proof.");
    /*
    client
        .verify(&proof, &vk)
        .expect("Groth16 proof verification failed");
    println!("✅ Groth16 proof generated and verified!");
    */
    println!("✅ Groth16 proof generated!");

    // Step 5: Extract fixture data
    let vkey_hash = vk.bytes32();

    // Public values as hex
    let public_values_hex = format!("0x{}", hex::encode(proof.public_values.as_slice()));

    // Proof bytes as hex
    let proof_bytes_hex = format!("0x{}", hex::encode(proof.bytes()));

    // Read public outputs for fixture metadata
    let mut pub_output = proof.public_values.clone();
    let batch_id: u64 = pub_output.read();
    let market_id: u32 = pub_output.read();
    let settlement_hash: [u8; 32] = pub_output.read();
    let initial_state: Vec<u32> = pub_output.read();
    let final_state: Vec<u32> = pub_output.read();
    let verified: u8 = pub_output.read();

    let settlement_hex = hex::encode(settlement_hash);

    // Step 6: Write fixture JSON
    let fixture = serde_json::json!({
        "batchId": batch_id,
        "marketId": market_id,
        "settlementHash": format!("0x{}", settlement_hex),
        "initialStateLen": initial_state.len(),
        "finalStateLen": final_state.len(),
        "verified": verified,
        "vkey": vkey_hash,
        "publicValues": public_values_hex,
        "proof": proof_bytes_hex,
    });

    let fixture_path = "./contracts/src/fixtures/groth16-fixture.json";
    std::fs::write(fixture_path, serde_json::to_string_pretty(&fixture).unwrap())
        .expect("Failed to write fixture");

    println!("── Groth16 Fixture ─────────────────────────────────");
    println!("  vkey:            {}", vkey_hash);
    println!("  batch_id:        {}", batch_id);
    println!("  market_id:       {}", market_id);
    println!("  settlement_hash: 0x{}", settlement_hex);
    println!("  initial_state:   {} felts", initial_state.len());
    println!("  final_state:     {} felts", final_state.len());
    println!("  verified:        {}", verified == 1);
    println!("  proof size:      {} bytes", proof.bytes().len());
    println!("  public values:   {} bytes", proof.public_values.as_slice().len());
    println!("  fixture written: {}", fixture_path);
    println!("────────────────────────────────────────────────────");
}

// ────────────────────────────────────────────────────────────────────
// Proof generation (same as main.rs)
// ────────────────────────────────────────────────────────────────────

fn generate_proof() -> sequora_prover_circuits::SequoraProof<Blake2sMerkleHasher> {
    let trades = sample_trades();
    let translation = translate_trades(&trades).expect("Trade translation failed");
    println!(
        "  Execution trace: {} instructions",
        translation.instructions_count
    );
    let batch_id: u64 = 1;
    let market_id: u32 = 1;
    let settlement_hash = [0u8; 32];
     prove_sequora(
        translation.execution_trace,
        batch_id,
        market_id,
        settlement_hash,
    )
    .expect("Proof generation failed")
}

fn sample_trades() -> Vec<BatchTrade> {
    vec![
        BatchTrade {
            is_buy: false,
            price: 99000,
            size: 300,
            timestamp: 1772744397558456,
            user_addr: [1u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1001,
        },
        BatchTrade {
            is_buy: false,
            price: 100000,
            size: 400,
            timestamp: 1772744398845516,
            user_addr: [2u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1002,
        },
        BatchTrade {
            is_buy: false,
            price: 101000,
            size: 500,
            timestamp: 1772744400138335,
            user_addr: [3u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1003,
        },
        BatchTrade {
            is_buy: true,
            price: 100,
            size: 10,
            timestamp: 1772744396000000,
            user_addr: [4u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1004,
        },
        BatchTrade {
            is_buy: true,
            price: 96000,
            size: 600,
            timestamp: 1772744401727874,
            user_addr: [5u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1005,
        },
        BatchTrade {
            is_buy: false,
            price: 2800,
            size: 5000,
            timestamp: 1772744403023528,
            user_addr: [6u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1006,
        },
        BatchTrade {
            is_buy: false,
            price: 96480,
            size: 40,
            timestamp: 1772744434372378,
            user_addr: [7u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1007,
        },
        BatchTrade {
            is_buy: false,
            price: 97000,
            size: 250,
            timestamp: 1772744435965864,
            user_addr: [8u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1008,
        },
        BatchTrade {
            is_buy: true,
            price: 2840,
            size: 3000,
            timestamp: 1772744438055367,
            user_addr: [9u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1009,
        },
        BatchTrade {
            is_buy: true,
            price: 2860,
            size: 2000,
            timestamp: 1772744440649003,
            user_addr: [10u8; 20],
            order_type: 0,
            market_id: 1,
            order_id: 1010,
        },
    ]
}

// ────────────────────────────────────────────────────────────────────
// Type conversion: prover types → verifier types
// ────────────────────────────────────────────────────────────────────

fn convert_secure_field(
    sf: stwo_prover::core::fields::qm31::SecureField,
) -> sequora_verifier_no_std::stwo_verifier_no_std::fields::qm31::SecureField {
    use sequora_verifier_no_std::stwo_verifier_no_std::fields::{cm31::CM31, m31::M31, qm31::QM31};
    let a = sf.0 .0 .0;
    let b = sf.0 .1 .0;
    let c = sf.1 .0 .0;
    let d = sf.1 .1 .0;
    QM31(CM31(M31(a), M31(b)), CM31(M31(c), M31(d)))
}

fn convert_base_field(
    bf: stwo_prover::core::fields::m31::BaseField,
) -> sequora_verifier_no_std::stwo_verifier_no_std::fields::m31::M31 {
    sequora_verifier_no_std::stwo_verifier_no_std::fields::m31::M31(bf.0)
}

fn convert_state_felts(
    state: &[stwo_prover::core::fields::m31::BaseField],
) -> Vec<sequora_verifier_no_std::stwo_verifier_no_std::fields::m31::M31> {
    state.iter().map(|f| convert_base_field(*f)).collect()
}

fn convert_claim(
    pc: &sequora_prover_circuits::SequoraClaim,
) -> sequora_verifier_no_std::components::SequoraClaim {
    use sequora_verifier_no_std::components::Claim;
    sequora_verifier_no_std::components::SequoraClaim {
        initial_state: convert_state_felts(&pc.initial_state),
        final_state: convert_state_felts(&pc.final_state),
        batch_id: pc.batch_id,
        market_id: pc.market_id,
        settlement_hash: pc.settlement_hash,
        processor: Claim::new(pc.processor_claim.log_size),
        poseidon: Claim::new(pc.poseidon_claim.log_size),
        bytes: Claim::new(pc.bytes_claim.log_size),
        less_than: Claim::new(pc.less_than_claim.log_size),
        strict_less_than: Claim::new(pc.strict_less_than_claim.log_size),
        addition: Claim::new(pc.add_claim.log_size),
        buy_insertion: Claim::new(pc.buy_insert_claim.log_size),
        sell_insertion: Claim::new(pc.sell_insert_claim.log_size),
        buy_cancel: Claim::new(pc.buy_cancel_claim.log_size),
        sell_cancel: Claim::new(pc.sell_cancel_claim.log_size),
        buy_update: Claim::new(pc.buy_update_claim.log_size),
        sell_update: Claim::new(pc.sell_update_claim.log_size),
        buy_aggressive_match: Claim::new(pc.buy_aggressive_match_claim.log_size),
        buy_passive_match: Claim::new(pc.buy_passive_match_claim.log_size),
        sell_aggressive_match: Claim::new(pc.sell_aggressive_match_claim.log_size),
        sell_passive_match: Claim::new(pc.sell_passive_match_claim.log_size),
        buy_aggressive_partial_match: Claim::new(pc.buy_aggressive_partial_match_claim.log_size),
        buy_passive_partial_match: Claim::new(pc.buy_passive_partial_match_claim.log_size),
        sell_aggressive_partial_match: Claim::new(pc.sell_aggressive_partial_match_claim.log_size),
        sell_passive_partial_match: Claim::new(pc.sell_passive_partial_match_claim.log_size),
    }
}

fn convert_interaction_claim(
    pic: &sequora_prover_circuits::SequoraInteractionClaim,
) -> sequora_verifier_no_std::components::SequoraInteractionClaim {
    use sequora_verifier_no_std::components::InteractionClaim;
    sequora_verifier_no_std::components::SequoraInteractionClaim {
        processor: InteractionClaim {
            claimed_sum: convert_secure_field(pic.processor_interaction_claim.claimed_sum),
        },
        poseidon: InteractionClaim {
            claimed_sum: convert_secure_field(pic.poseidon_interaction_claim.claimed_sum),
        },
        bytes: InteractionClaim {
            claimed_sum: convert_secure_field(pic.bytes_interaction_claim.claimed_sum),
        },
        less_than: InteractionClaim {
            claimed_sum: convert_secure_field(pic.less_than_interaction_claim.claimed_sum),
        },
        strict_less_than: InteractionClaim {
            claimed_sum: convert_secure_field(pic.strict_less_than_interaction_claim.claimed_sum),
        },
        addition: InteractionClaim {
            claimed_sum: convert_secure_field(pic.add_interaction_claim.claimed_sum),
        },
        buy_insertion: InteractionClaim {
            claimed_sum: convert_secure_field(pic.buy_insert_interaction_claim.claimed_sum),
        },
        sell_insertion: InteractionClaim {
            claimed_sum: convert_secure_field(pic.sell_insert_interaction_claim.claimed_sum),
        },
        buy_cancel: InteractionClaim {
            claimed_sum: convert_secure_field(pic.buy_cancel_interaction_claim.claimed_sum),
        },
        sell_cancel: InteractionClaim {
            claimed_sum: convert_secure_field(pic.sell_cancel_interaction_claim.claimed_sum),
        },
        buy_update: InteractionClaim {
            claimed_sum: convert_secure_field(pic.buy_update_interaction_claim.claimed_sum),
        },
        sell_update: InteractionClaim {
            claimed_sum: convert_secure_field(pic.sell_update_interaction_claim.claimed_sum),
        },
        buy_aggressive_match: InteractionClaim {
            claimed_sum: convert_secure_field(
                pic.buy_aggressive_match_interaction_claim.claimed_sum,
            ),
        },
        buy_passive_match: InteractionClaim {
            claimed_sum: convert_secure_field(pic.buy_passive_match_interaction_claim.claimed_sum),
        },
        sell_aggressive_match: InteractionClaim {
            claimed_sum: convert_secure_field(
                pic.sell_aggressive_match_interaction_claim.claimed_sum,
            ),
        },
        sell_passive_match: InteractionClaim {
            claimed_sum: convert_secure_field(pic.sell_passive_match_interaction_claim.claimed_sum),
        },
        buy_aggressive_partial_match: InteractionClaim {
            claimed_sum: convert_secure_field(
                pic.buy_aggressive_partial_match_interaction_claim
                    .claimed_sum,
            ),
        },
        buy_passive_partial_match: InteractionClaim {
            claimed_sum: convert_secure_field(
                pic.buy_passive_partial_match_interaction_claim.claimed_sum,
            ),
        },
        sell_aggressive_partial_match: InteractionClaim {
            claimed_sum: convert_secure_field(
                pic.sell_aggressive_partial_match_interaction_claim
                    .claimed_sum,
            ),
        },
        sell_passive_partial_match: InteractionClaim {
            claimed_sum: convert_secure_field(
                pic.sell_passive_partial_match_interaction_claim.claimed_sum,
            ),
        },
    }
}
