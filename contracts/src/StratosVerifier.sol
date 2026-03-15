// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ISP1Verifier} from "./lib/sp1-contracts/contracts/src/ISP1Verifier.sol";

/// @title SequoraVerifier
/// @notice On-chain verifier for Sequora batch settlement proofs.
///         Wraps the SP1 Groth16 verifier to validate that a STARK proof
///         of the matching engine execution was correctly verified inside SP1.
///
/// @dev The SP1 guest program commits public values in bincode format via
///      sp1_zkvm::io::commit(). The layout of the public values buffer is:
///
///      | Offset | Size     | Field           | Encoding             |
///      |--------|----------|-----------------|----------------------|
///      | 0      | 8 bytes  | batchId         | u64 little-endian    |
///      | 8      | 4 bytes  | marketId        | u32 little-endian    |
///      | 12     | 32 bytes | settlementHash  | [u8; 32] raw bytes   |
///      | 44     | 8 bytes  | initialStateLen | u64 little-endian    |
///      | 52     | N*4      | initialState[]  | u32[] little-endian  |
///      | 52+N*4 | 8 bytes  | finalStateLen   | u64 little-endian    |
///      | ...    | M*4      | finalState[]    | u32[] little-endian  |
///      | ...    | 1 byte   | verified        | u8                   |
contract SequoraVerifier {
    /// @notice The SP1 verifier contract address (SP1VerifierGateway or specific version).
    address public verifier;

    /// @notice The SP1 program verification key for the Sequora guest program.
    bytes32 public sequoraProgramVkey;

    /// @notice Emitted when a batch proof is successfully verified.
    event BatchVerified(
        uint64 indexed batchId,
        uint32 indexed marketId,
        bytes32 settlementHash
    );

    error VerificationFailed();

    constructor(address _verifier, bytes32 _sequoraProgramVkey) {
        verifier = _verifier;
        sequoraProgramVkey = _sequoraProgramVkey;
    }

    /// @notice Verify a Sequora batch settlement proof on-chain.
    /// @param _publicValues The raw SP1 public values bytes (bincode-encoded).
    /// @param _proofBytes   The Groth16 proof bytes.
    /// @return batchId        The batch sequence number.
    /// @return marketId       The trading pair identifier.
    /// @return settlementHash The Blake2s hash of per-user balance deltas.
    function verifyBatch(
        bytes calldata _publicValues,
        bytes calldata _proofBytes
    )
        external
        view
        returns (
            uint64 batchId,
            uint32 marketId,
            bytes32 settlementHash
        )
    {
        // 1. Verify the SP1 Groth16 proof against the program vkey
        ISP1Verifier(verifier).verifyProof(
            sequoraProgramVkey,
            _publicValues,
            _proofBytes
        );

        // 2. Decode the raw SP1 public values
        (batchId, marketId, settlementHash,) = _decodePublicValues(_publicValues);

        return (batchId, marketId, settlementHash);
    }

    /// @notice Verify a batch proof and emit an event (non-view, for state tracking).
    /// @param _publicValues The raw SP1 public values bytes.
    /// @param _proofBytes   The Groth16 proof bytes.
    function verifyAndRecordBatch(
        bytes calldata _publicValues,
        bytes calldata _proofBytes
    ) external {
        // Verify the SP1 Groth16 proof
        ISP1Verifier(verifier).verifyProof(
            sequoraProgramVkey,
            _publicValues,
            _proofBytes
        );

        // Decode public values
        (uint64 batchId, uint32 marketId, bytes32 settlementHash,) = _decodePublicValues(_publicValues);

        emit BatchVerified(batchId, marketId, settlementHash);
    }

    /// @dev Decode the raw bincode-encoded public values from the SP1 proof.
    ///      Reads little-endian encoded fields as committed by the guest program.
    function _decodePublicValues(bytes calldata data)
        internal
        pure
        returns (
            uint64 batchId,
            uint32 marketId,
            bytes32 settlementHash,
            uint8 verified
        )
    {
        uint256 offset = 0;

        // batchId: u64 LE (8 bytes)
        batchId = _readU64LE(data, offset);
        offset += 8;

        // marketId: u32 LE (4 bytes)
        marketId = _readU32LE(data, offset);
        offset += 4;

        // settlementHash: [u8; 32] (32 bytes, raw)
        settlementHash = bytes32(data[offset:offset + 32]);
        offset += 32;

        // initialState: Vec<u32> — skip (8 byte len + N*4 bytes)
        uint64 initialStateLen = _readU64LE(data, offset);
        offset += 8;
        offset += uint256(initialStateLen) * 4;

        // finalState: Vec<u32> — skip (8 byte len + M*4 bytes)
        uint64 finalStateLen = _readU64LE(data, offset);
        offset += 8;
        offset += uint256(finalStateLen) * 4;

        // verified: u8 (1 byte)
        verified = uint8(data[offset]);

        if (verified != 1) {
            revert VerificationFailed();
        }
    }

    /// @dev Read a little-endian uint64 from calldata bytes at the given offset.
    function _readU64LE(bytes calldata data, uint256 offset) internal pure returns (uint64 result) {
        for (uint256 i = 0; i < 8; i++) {
            result |= uint64(uint8(data[offset + i])) << uint64(i * 8);
        }
    }

    /// @dev Read a little-endian uint32 from calldata bytes at the given offset.
    function _readU32LE(bytes calldata data, uint256 offset) internal pure returns (uint32 result) {
        for (uint256 i = 0; i < 4; i++) {
            result |= uint32(uint8(data[offset + i])) << uint32(i * 8);
        }
    }
}
