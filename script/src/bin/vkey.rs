use sp1_sdk::{HashableKey, ProverClient};

/// The ELF binary for the Sequora guest program.
/// Build with: cd ../program && cargo prove build
pub const STRATOS_ELF: &[u8] = include_bytes!(
    "../../../target/elf-compilation/riscv32im-succinct-zkvm-elf/release/sequora-program"
);

fn main() {
    let client = ProverClient::from_env();
    let (_, vk) = client.setup(STRATOS_ELF);
    println!("{}", vk.bytes32());
}
