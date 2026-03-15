use alloy_sol_types::sol;

sol! {
    /// ABI-encodable public values committed by the Sequora SP1 guest program.
    /// Field order MUST match the sp1_zkvm::io::commit() calls in program/src/main.rs.
    struct SequoraPublicValues {
        uint64 batchId;
        uint32 marketId;
        bytes32 settlementHash;
        uint32[] initialState;
        uint32[] finalState;
        uint8 verified;
    }
}
