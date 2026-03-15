// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {SequoraVerifier} from "../src/SequoraVerifier.sol";
import {SP1VerifierGateway} from "@sp1-contracts/SP1VerifierGateway.sol";

struct SP1ProofFixtureJson {
    uint64 batchId;
    uint32 marketId;
    bytes32 settlementHash;
    bytes proof;
    bytes publicValues;
    bytes32 vkey;
}

contract SequoraVerifierGroth16Test is Test {
    using stdJson for string;

    address verifierGateway;
    SequoraVerifier public sequoraVerifier;

    /// @dev Build a raw SP1 public values buffer matching bincode encoding:
    ///  batchId(u64 LE) | marketId(u32 LE) | settlementHash(32) |
    ///  initialStateLen(u64 LE) | initialState(u32[] LE) |
    ///  finalStateLen(u64 LE)   | finalState(u32[] LE) |
    ///  verified(u8)
    function _buildPublicValues(
        uint64 batchId,
        uint32 marketId,
        bytes32 settlementHash,
        uint32[] memory initialState,
        uint32[] memory finalState,
        uint8 verified
    ) internal pure returns (bytes memory) {
        bytes memory buf = new bytes(
            8 + 4 + 32 + 8 + initialState.length * 4 + 8 + finalState.length * 4 + 1
        );
        uint256 offset = 0;

        // batchId: u64 LE
        for (uint256 i = 0; i < 8; i++) {
            buf[offset + i] = bytes1(uint8(uint64(batchId >> (i * 8))));
        }
        offset += 8;

        // marketId: u32 LE
        for (uint256 i = 0; i < 4; i++) {
            buf[offset + i] = bytes1(uint8(uint32(marketId >> (i * 8))));
        }
        offset += 4;

        // settlementHash: 32 bytes raw
        for (uint256 i = 0; i < 32; i++) {
            buf[offset + i] = settlementHash[i];
        }
        offset += 32;

        // initialState: Vec<u32> — 8-byte len + elements
        uint64 iLen = uint64(initialState.length);
        for (uint256 i = 0; i < 8; i++) {
            buf[offset + i] = bytes1(uint8(uint64(iLen >> (i * 8))));
        }
        offset += 8;
        for (uint256 j = 0; j < initialState.length; j++) {
            for (uint256 i = 0; i < 4; i++) {
                buf[offset + i] = bytes1(uint8(uint32(initialState[j] >> (i * 8))));
            }
            offset += 4;
        }

        // finalState: Vec<u32> — 8-byte len + elements
        uint64 fLen = uint64(finalState.length);
        for (uint256 i = 0; i < 8; i++) {
            buf[offset + i] = bytes1(uint8(uint64(fLen >> (i * 8))));
        }
        offset += 8;
        for (uint256 j = 0; j < finalState.length; j++) {
            for (uint256 i = 0; i < 4; i++) {
                buf[offset + i] = bytes1(uint8(uint32(finalState[j] >> (i * 8))));
            }
            offset += 4;
        }

        // verified: u8
        buf[offset] = bytes1(verified);

        return buf;
    }

    function setUp() public {
        verifierGateway = address(new SP1VerifierGateway(address(1)));
        bytes32 vkey = bytes32(uint256(0x1234));
        sequoraVerifier = new SequoraVerifier(verifierGateway, vkey);
    }

    function test_ValidBatchProof() public {
        // Build test data
        uint32[] memory initialState = new uint32[](3);
        initialState[0] = 100;
        initialState[1] = 200;
        initialState[2] = 300;

        uint32[] memory finalState = new uint32[](3);
        finalState[0] = 150;
        finalState[1] = 250;
        finalState[2] = 350;

        bytes memory publicValues = _buildPublicValues(
            42,     // batchId
            1,      // marketId
            bytes32(uint256(0xdeadbeef)),
            initialState,
            finalState,
            1       // verified
        );

        bytes memory proofBytes = hex"aabbccdd";

        // Mock the SP1 verifier to accept the proof
        vm.mockCall(
            verifierGateway,
            abi.encodeWithSelector(SP1VerifierGateway.verifyProof.selector),
            abi.encode(true)
        );

        (
            uint64 batchId,
            uint32 marketId,
            bytes32 settlementHash
        ) = sequoraVerifier.verifyBatch(publicValues, proofBytes);

        assertEq(batchId, 42);
        assertEq(marketId, 1);
        assertEq(settlementHash, bytes32(uint256(0xdeadbeef)));
    }

    function test_VerifyAndRecordBatch() public {
        uint32[] memory initialState = new uint32[](2);
        initialState[0] = 10;
        initialState[1] = 20;

        uint32[] memory finalState = new uint32[](2);
        finalState[0] = 30;
        finalState[1] = 40;

        bytes32 expectedHash = bytes32(uint256(0xcafe));
        bytes memory publicValues = _buildPublicValues(
            7, 2, expectedHash, initialState, finalState, 1
        );
        bytes memory proofBytes = hex"1122";

        vm.mockCall(
            verifierGateway,
            abi.encodeWithSelector(SP1VerifierGateway.verifyProof.selector),
            abi.encode(true)
        );

        // Expect the BatchVerified event
        vm.expectEmit(true, true, false, true);
        emit SequoraVerifier.BatchVerified(7, 2, expectedHash);

        sequoraVerifier.verifyAndRecordBatch(publicValues, proofBytes);
    }

    function testRevert_InvalidProof() public {
        uint32[] memory s = new uint32[](1);
        s[0] = 1;

        bytes memory publicValues = _buildPublicValues(
            1, 1, bytes32(uint256(1)), s, s, 1
        );

        // Don't mock — the verifier will revert on an invalid proof
        vm.expectRevert();
        sequoraVerifier.verifyBatch(publicValues, hex"0000");
    }

    function testRevert_VerificationFailed() public {
        uint32[] memory s = new uint32[](1);
        s[0] = 1;

        // verified = 0 (STARK verification failed inside SP1)
        bytes memory publicValues = _buildPublicValues(
            1, 1, bytes32(uint256(1)), s, s, 0
        );

        vm.mockCall(
            verifierGateway,
            abi.encodeWithSelector(SP1VerifierGateway.verifyProof.selector),
            abi.encode(true)
        );

        vm.expectRevert(SequoraVerifier.VerificationFailed.selector);
        sequoraVerifier.verifyBatch(publicValues, hex"aabb");
    }
}
