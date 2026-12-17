// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {LeanSphincs} from "leansphincs/LeanSphincs.sol";
import {QuantumVault, IERC165, IERC721Receiver, IERC1155Receiver} from "../src/QuantumVault.sol";
import {VerifierPin} from "../src/VerifierPin.sol";
import {Fixtures as F} from "./Fixtures.sol";
import {MockERC721, MockERC1155} from "./MockTokens.sol";
import {VaultBase} from "./Base.sol";

/// Replays the signatures of test/Fixtures.sol (python3 make_fixtures.py) against QuantumVault.
contract QuantumVaultTest is VaultBase {
    event log_named_uint(string key, uint256 val);

    QuantumVault vault;
    bytes4 constant INVALID = QuantumVault.InvalidSignature.selector;

    receive() external payable {}

    function setUp() public {
        deployVerifier();
        vault = deployAt(F.VAULT, verifier, 5);
    }

    function exec(QuantumVault v, address to, uint256 value, bytes memory sig) internal returns (bytes4) {
        return attempt(address(v), execCall(to, value, "", sig));
    }

    // ------------------------------------------------------------------ the verifier and the signed message

    /// The pin is the verifier this project compiles from evm/src. (forge coverage recompiles with other settings, so
    /// its coverage run skips this test: see SECURITY.md.)
    function test_pinned_verifier_is_this_build() public pure {
        require(keccak256(type(LeanSphincs).runtimeCode) == VerifierPin.CODEHASH, "the verifier build changed: run make_fixtures.py");
        require(keccak256(F.VERIFIER_RUNTIME) == VerifierPin.CODEHASH);
    }

    function test_digests_match_the_signer() public view {
        require(vault.executeDigest(F.BOB, 1 ether, "", 0, F.DEADLINE) == F.EXEC0_M0, "execute digest differs from custody.py");
        require(vault.cancelDigest(0) == F.CANCEL0_M0, "cancel digest differs from custody.py");
        require(vault.rotateDigest(F.KEY_B_P, F.KEY_B_ROOT, 1) == F.ROTATE1_M0, "rotate digest differs from custody.py");
    }

    // ------------------------------------------------------------------ a withdrawal

    function test_execute() public {
        uint256 before = F.BOB.balance;
        bytes memory data = execCall(F.BOB, 1 ether, "", F.EXEC0);
        address target = address(vault);
        bool ok;
        uint256 g = gasleft();
        assembly {
            ok := call(gas(), target, 0, add(data, 32), mload(data), 0, 0)
        }
        g -= gasleft();
        require(ok, "a valid withdrawal is refused");
        emit log_named_uint("execute: execution gas of the vault call (warm, new recipient)", g);
        emit log_named_uint("execute: signature bytes", F.EXEC0.length);
        require(F.BOB.balance == before + 1 ether);
        require(vault.nonce() == 1 && vault.keyUses() == 1);
    }

    // ------------------------------------------------------------------ attacks

    function test_replay_is_refused() public {
        require(exec(vault, F.BOB, 1 ether, F.EXEC0) == 0);
        require(exec(vault, F.BOB, 1 ether, F.EXEC0) == INVALID, "a replay is accepted");
    }

    function test_tampered_amount_is_refused() public {
        require(exec(vault, F.BOB, 5 ether, F.EXEC0) == INVALID);
    }

    function test_tampered_recipient_is_refused() public {
        require(exec(vault, address(uint160(0xBAD)), 1 ether, F.EXEC0) == INVALID);
    }

    function test_tampered_data_is_refused() public {
        require(attempt(address(vault), execCall(F.BOB, 1 ether, hex"00", F.EXEC0)) == INVALID);
    }

    function test_tampered_deadline_is_refused() public {
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.DEADLINE + 1, F.EXEC0)) == INVALID);
    }

    function test_flipped_signature_bits_are_refused() public {
        bytes memory sig = F.EXEC0;
        for (uint256 i = 0; i < sig.length; i += 677) {
            sig[i] ^= 0x01;
            require(exec(vault, F.BOB, 1 ether, sig) == INVALID, "a flipped bit is accepted");
            sig[i] ^= 0x01;
        }
        bytes memory short = new bytes(sig.length - 1);
        require(exec(vault, F.BOB, 1 ether, short) == INVALID, "a short signature is accepted");
    }

    function test_other_vault_with_the_same_key_refuses() public {
        QuantumVault other = deployAt(address(uint160(0xc0ffee02)), verifier, 5);
        require(exec(other, F.BOB, 1 ether, F.EXEC0) == INVALID);
    }

    function test_other_chain_refuses() public {
        vm.chainId(1);
        require(exec(vault, F.BOB, 1 ether, F.EXEC0) == INVALID);
    }

    // ------------------------------------------------------------------ retiring a signature (F-2)

    function test_transfer_is_valid_until_its_deadline() public {
        vm.warp(F.DEADLINE + 1);
        require(exec(vault, F.BOB, 1 ether, F.EXEC0) == QuantumVault.Expired.selector, "an expired signature is accepted");
        vm.warp(F.DEADLINE);
        require(exec(vault, F.BOB, 1 ether, F.EXEC0) == 0, "a signature is refused at its deadline");
    }

    function test_cancel_retires_an_outstanding_signature() public {
        require(attempt(address(vault), cancelCall(F.CANCEL0)) == 0, "a valid cancel is refused");
        require(vault.nonce() == 1 && vault.keyUses() == 1 && address(vault).balance == 10 ether);
        require(exec(vault, F.BOB, 1 ether, F.EXEC0) == INVALID, "a cancelled signature is accepted");
        require(attempt(address(vault), cancelCall(F.CANCEL0)) == INVALID, "a cancel is replayed");
        require(attempt(address(vault), rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.ROTATE1)) == 0, "the next nonce is refused");
    }

    // ------------------------------------------------------------------ key lifecycle

    function test_rotation() public {
        require(exec(vault, F.BOB, 1 ether, F.EXEC0) == 0);
        require(attempt(address(vault), rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.ROTATE1)) == 0, "a valid rotation is refused");
        require(vault.keyEpoch() == 1 && vault.keyUses() == 0 && vault.pkP() == F.KEY_B_P);
        require(vault.keyUsed(vault.keyId(F.KEY_A_P, F.KEY_A_ROOT)) && vault.keyUsed(vault.keyId(F.KEY_B_P, F.KEY_B_ROOT)));
        require(exec(vault, F.BOB, 2 ether, F.EXEC2_A) == INVALID, "the retired key is accepted");
        require(exec(vault, F.BOB, 2 ether, F.EXEC2_B) == 0, "the new key is refused");
    }

    function test_rotation_replay_is_refused() public {
        require(exec(vault, F.BOB, 1 ether, F.EXEC0) == 0);
        bytes memory call = rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.ROTATE1);
        require(attempt(address(vault), call) == 0);
        require(attempt(address(vault), call) == QuantumVault.KeyReused.selector);
    }

    function test_last_use_is_kept_for_rotation() public {
        vault = deployAt(F.VAULT, verifier, 2);          // one action, then only a rotation
        require(exec(vault, F.BOB, 1 ether, F.EXEC0) == 0);
        require(exec(vault, F.BOB, 2 ether, F.EXEC2_A) == QuantumVault.KeyExhausted.selector, "the limit is not enforced");
        require(attempt(address(vault), cancelCall(F.CANCEL0)) == QuantumVault.KeyExhausted.selector, "a cancel took the last use");
        require(attempt(address(vault), rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.ROTATE1)) == 0, "rotation at the limit is refused");
        require(exec(vault, F.BOB, 2 ether, F.EXEC2_B) == 0);
    }

    // ------------------------------------------------------------------ other assets: ERC-721 and ERC-1155

    function test_supports_receiver_interfaces() public view {
        require(vault.supportsInterface(type(IERC165).interfaceId), "ERC-165");
        require(vault.supportsInterface(type(IERC721Receiver).interfaceId), "ERC-721 receiver");
        require(vault.supportsInterface(0x4e2312e0), "ERC-1155 receiver (the id of EIP-1155)");
        require(type(IERC1155Receiver).interfaceId == 0x4e2312e0);
        require(!vault.supportsInterface(0xffffffff), "ERC-165 requires false for 0xffffffff");
    }

    function test_receives_erc721_by_safe_transfer() public {
        (MockERC721 nft,) = placeTokens();
        nft.mint(address(this), 7);
        nft.safeTransferFrom(address(this), address(vault), 7);
        nft.mint(address(this), 8);
        nft.safeTransferFrom(address(this), address(vault), 8, hex"c0de");
        require(nft.ownerOf(7) == address(vault) && nft.ownerOf(8) == address(vault));
    }

    function test_receives_erc1155_single_and_batch() public {
        (, MockERC1155 multi) = placeTokens();
        multi.mint(address(this), 1, 10);
        multi.mint(address(this), 2, 3);
        multi.safeTransferFrom(address(this), address(vault), 1, 6, "");
        uint256[] memory ids = new uint256[](2);
        uint256[] memory amounts = new uint256[](2);
        (ids[0], ids[1], amounts[0], amounts[1]) = (1, 2, 4, 3);
        multi.safeBatchTransferFrom(address(this), address(vault), ids, amounts, "");
        require(multi.balanceOf(address(vault), 1) == 10 && multi.balanceOf(address(vault), 2) == 3);
    }

    function test_withdraws_erc721() public {
        (MockERC721 nft,) = placeTokens();
        nft.mint(address(this), 7);
        nft.safeTransferFrom(address(this), address(vault), 7);
        require(vault.executeDigest(F.NFT, 0, F.NFT_DATA, 0, F.DEADLINE) == F.EXEC0_NFT_M0, "digest differs from custody.py");
        require(keccak256(F.NFT_DATA) == keccak256(abi.encodeWithSignature(
            "safeTransferFrom(address,address,uint256)", F.VAULT, F.BOB, 7)));
        // the signature covers the token id: another id is refused
        bytes memory other = abi.encodeWithSignature("safeTransferFrom(address,address,uint256)", F.VAULT, F.BOB, 8);
        require(attempt(address(vault), execCall(F.NFT, 0, other, F.EXEC0_NFT)) == INVALID, "a tampered token id is accepted");
        require(attempt(address(vault), execCall(F.NFT, 0, F.NFT_DATA, F.EXEC0_NFT)) == 0, "a signed NFT withdrawal is refused");
        require(nft.ownerOf(7) == F.BOB);
    }

    function test_withdraws_erc1155() public {
        (, MockERC1155 multi) = placeTokens();
        multi.mint(address(this), 1, 10);
        multi.safeTransferFrom(address(this), address(vault), 1, 10, "");
        require(keccak256(F.MULTI_DATA) == keccak256(abi.encodeWithSignature(
            "safeTransferFrom(address,address,uint256,uint256,bytes)", F.VAULT, F.BOB, 1, 5, "")));
        // the signature covers the amount: more is refused
        bytes memory more = abi.encodeWithSignature(
            "safeTransferFrom(address,address,uint256,uint256,bytes)", F.VAULT, F.BOB, 1, 10, "");
        require(attempt(address(vault), execCall(F.MULTI, 0, more, F.EXEC0_MULTI)) == INVALID, "a tampered amount is accepted");
        require(attempt(address(vault), execCall(F.MULTI, 0, F.MULTI_DATA, F.EXEC0_MULTI)) == 0, "a signed ERC-1155 withdrawal is refused");
        require(multi.balanceOf(F.BOB, 1) == 5 && multi.balanceOf(address(vault), 1) == 5);
    }
}
