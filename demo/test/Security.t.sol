// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {QuantumVault, ILeanSphincs, IERC165, IERC721Receiver, IERC1155Receiver} from "../src/QuantumVault.sol";
import {IVaultRecovery} from "../src/IVaultRecovery.sol";
import {Fixtures as F} from "./Fixtures.sol";
import {MockERC721} from "./MockTokens.sol";
import {VaultBase, Slots} from "./Base.sol";
import {ReentrantPayee, AcceptAllVerifier, MalformedVerifier, ForwardingVerifier, ReturnBomb} from "./Attackers.sol";

/// Security properties of QuantumVault, as fuzz tests, and the fixes of the weaknesses SECURITY.md reports.
///
/// Naming: `testFuzz_*` are properties that must hold for every input; `test_*` are targeted attacks that must fail.
/// Tests named after a finding (F-n) were its proof of concept, and now check the fix. The one `test_poc_*` left
/// demonstrates behavior that is by design (I-1).
contract SecurityTest is VaultBase {
    QuantumVault vault;
    bytes4 constant INVALID = QuantumVault.InvalidSignature.selector;
    bytes4 constant UNTRUSTED = QuantumVault.UntrustedVerifier.selector;
    address constant SPARE = address(uint160(0xc0ffee03));      // where extra vaults are deployed

    function setUp() public {
        deployVerifier();
        vault = deployAt(F.VAULT, verifier, 5);
    }

    receive() external payable {}

    function refused(bytes memory call, bytes4 expected, string memory what) internal {
        bytes32 before = snapshot(vault);
        require(attempt(address(vault), call) == expected, what);
        require(snapshot(vault) == before, "a refused call changed the vault");
    }

    function refused(bytes memory call, string memory what) internal {
        refused(call, INVALID, what);
    }

    // ================================================================== 1. only the key's signature authorizes

    /// The fixtures' genuine signatures valid at nonce 0. Forge's fuzzer seeds its dictionary with constants from the
    /// test's bytecode, so it can draw these: the deep campaign drew CANCEL0, a valid cancel, not a forgery.
    function isGenuine(bytes calldata sig) internal pure returns (bool) {
        bytes32 h = keccak256(sig);
        return h == keccak256(F.EXEC0) || h == keccak256(F.CANCEL0) || h == keccak256(F.EXEC0_NFT)
            || h == keccak256(F.EXEC0_MULTI) || h == keccak256(F.EXEC0_ATTACKER);
    }

    /// Any signature bytes, for any action: refused with InvalidSignature, never a panic or another error.
    function testFuzz_random_signature_never_authorizes(address to, uint256 value, bytes calldata data, bytes calldata sig) public {
        vm.assume(!isGenuine(sig));
        refused(execCall(to, value, data, sig), "a random signature authorized an action");
        refused(cancelCall(sig), "a random signature authorized a cancel");
    }

    /// Signatures of the right length (6,772 bytes), pseudo-random: refused.
    function testFuzz_random_full_length_signature_never_authorizes(uint256 seed, address to, uint96 value) public {
        bytes memory sig = new bytes(6772);
        for (uint256 i = 0; i < 6772; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, i));
            assembly {
                mstore(add(add(sig, 32), i), w)
            }
        }
        assembly {
            mstore(sig, 6772)
        }
        refused(execCall(to, value, "", sig), "a random full-length signature authorized an action");
    }

    /// Any one flipped bit of a valid signature: refused (strong unforgeability, as the verifier's own tests check).
    function testFuzz_flipped_bit_never_authorizes(uint256 pos, uint8 bit) public {
        bytes memory sig = F.EXEC0;
        sig[pos % sig.length] ^= bytes1(uint8(1) << (bit % 8));
        refused(execCall(F.BOB, 1 ether, "", sig), "a signature with a flipped bit authorized an action");
    }

    /// A valid signature for any other recipient, amount, calldata or deadline: refused.
    function testFuzz_tampered_action_never_authorizes(address to, uint256 value, bytes calldata data, uint256 deadline) public {
        vm.assume(to != F.BOB || value != 1 ether || data.length != 0 || deadline != F.DEADLINE);
        vm.assume(deadline >= block.timestamp);
        refused(execCall(to, value, data, deadline, F.EXEC0), "a signature authorized an action it does not sign");
    }

    /// A valid signature at any other nonce: refused.
    function testFuzz_wrong_nonce_never_authorizes(uint256 n) public {
        vm.assume(n != 0);
        vm.store(address(vault), Slots.NONCE, bytes32(n));
        refused(execCall(F.BOB, 1 ether, "", F.EXEC0), "a signature authorized an action at another nonce");
        refused(cancelCall(F.CANCEL0), "a cancel authorized another nonce");
    }

    /// A valid signature at any other key epoch: refused (m1 binds the epoch).
    function testFuzz_wrong_epoch_never_authorizes(uint64 epoch) public {
        vm.assume(epoch != 0);
        bytes32 slot0 = vm.load(address(vault), Slots.KEY_P_AND_EPOCH);
        slot0 = (slot0 & ~bytes32(uint256(type(uint64).max) << 160)) | bytes32(uint256(epoch) << 160);
        vm.store(address(vault), Slots.KEY_P_AND_EPOCH, slot0);
        require(vault.keyEpoch() == epoch && vault.pkP() == F.KEY_A_P);
        refused(execCall(F.BOB, 1 ether, "", F.EXEC0), "a signature authorized an action at another epoch");
    }

    /// A valid signature on any other chain: refused (a fork or another network).
    function testFuzz_other_chain_never_authorizes(uint64 id) public {
        vm.assume(id != F.CHAIN_ID && id != 0);
        vm.chainId(id);
        refused(execCall(F.BOB, 1 ether, "", F.EXEC0), "a signature authorized an action on another chain");
    }

    /// A valid rotation signature for any other new key: refused.
    function testFuzz_tampered_rotation_never_authorizes(bytes20 p, bytes20 root) public {
        vm.assume(p != F.KEY_B_P || root != F.KEY_B_ROOT);
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.EXEC0)) == 0);
        bytes4 err = attempt(address(vault), rotateCall(p, root, F.ROTATE1));
        require(err == INVALID || err == QuantumVault.InvalidKey.selector || err == QuantumVault.KeyReused.selector,
            "a rotation to an unsigned key went through");
        require(vault.pkP() == F.KEY_A_P && vault.keyEpoch() == 0);
    }

    /// A signature of one kind of action authorizes no other kind (distinct EIP-712 type hashes).
    function test_signatures_do_not_cross_action_types() public {
        refused(cancelCall(F.EXEC0), "an execute signature authorized a cancel");
        refused(rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.EXEC0), "an execute signature authorized a rotation");
        refused(execCall(F.BOB, 1 ether, "", F.CANCEL0), "a cancel signature authorized an execute");
        refused(rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.CANCEL0), "a cancel signature authorized a rotation");
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.EXEC0)) == 0);
        refused(execCall(F.BOB, 1 ether, "", F.ROTATE1), "a rotation signature authorized an execute");
        refused(cancelCall(F.ROTATE1), "a rotation signature authorized a cancel");
    }

    function testFuzz_digests_of_the_three_actions_never_collide(
        address to, uint256 value, bytes calldata data, uint256 deadline, bytes20 p, bytes20 r, uint256 n
    ) public view {
        bytes32 e = vault.executeDigest(to, value, data, n, deadline);
        bytes32 c = vault.cancelDigest(n);
        bytes32 k = vault.rotateDigest(p, r, n);
        require(e != c && e != k && c != k);
    }

    // ================================================================== 2. the verifier is the trust anchor (F-1)

    /// F-1, fixed: the constructor refuses every verifier but the pinned build. A wrong address (no code), a verifier
    /// that accepts everything, one that answers malformed, and a wrapper around the genuine verifier, which passes
    /// the known-answer test but could be repointed: the code-hash pin refuses it.
    function test_constructor_refuses_untrusted_verifiers() public {
        address[4] memory candidates = [
            address(uint160(0x7419f)),
            address(new AcceptAllVerifier()),
            address(new MalformedVerifier()),
            address(new ForwardingVerifier(VERIFIER))
        ];
        for (uint256 i = 0; i < candidates.length; i++) {
            bytes4 err = tryDeployAt(SPARE, ILeanSphincs(candidates[i]), F.KEY_A_P, F.KEY_A_ROOT, 5);
            require(err == UNTRUSTED, "a vault was deployed with an untrusted verifier");
        }
        require(tryDeployAt(SPARE, verifier, F.KEY_A_P, F.KEY_A_ROOT, 5) == 0, "the pinned verifier is refused");
    }

    /// No other address is accepted as the verifier, precompiles included.
    function testFuzz_constructor_refuses_any_other_verifier(address v) public {
        vm.assume(v != VERIFIER);
        require(tryDeployAt(SPARE, ILeanSphincs(v), F.KEY_A_P, F.KEY_A_ROOT, 5) == UNTRUSTED);
    }

    /// Defense in depth: if the verifier's code were ever gone or wrong after deployment (it cannot change on chain:
    /// it has no selfdestruct and no proxy), every action would be refused.
    function test_verifier_broken_after_deployment_fails_closed() public {
        vm.etch(VERIFIER, "");
        refused(execCall(F.BOB, 1 ether, "", F.EXEC0), "a verifier without code authorized an action");
        vm.etch(VERIFIER, address(new MalformedVerifier()).code);
        refused(execCall(F.BOB, 1 ether, "", F.EXEC0), "a malformed verifier answer authorized an action");
    }

    // ================================================================== 3. reentrancy, atomicity, stale signatures

    /// A payee re-entering the vault while being paid cannot replay the signature that paid it.
    function test_reentrant_payee_cannot_replay() public {
        vm.etch(F.ATTACKER, address(new ReentrantPayee()).code);
        ReentrantPayee payee = ReentrantPayee(payable(F.ATTACKER));
        payee.arm(F.EXEC0_ATTACKER, F.DEADLINE, "", 0, 0);
        require(attempt(address(vault), execCall(F.ATTACKER, 1 ether, "", F.EXEC0_ATTACKER)) == 0);
        require(!payee.replaySucceeded(), "a re-entrant replay succeeded");
        require(F.ATTACKER.balance == 1 ether && vault.nonce() == 1 && vault.keyUses() == 1);
    }

    /// INFORMATIONAL I-1: a signed action is a bearer instrument. Whoever holds it can submit it, at any time, even
    /// from inside another action's call: here the payee submits a rotation the custodian signed but had not sent.
    function test_poc_presigned_action_can_be_submitted_by_anyone_even_reentrantly() public {
        vm.etch(F.ATTACKER, address(new ReentrantPayee()).code);
        ReentrantPayee payee = ReentrantPayee(payable(F.ATTACKER));
        payee.arm(F.EXEC0_ATTACKER, F.DEADLINE, F.ROTATE1, F.KEY_B_P, F.KEY_B_ROOT);
        require(attempt(address(vault), execCall(F.ATTACKER, 1 ether, "", F.EXEC0_ATTACKER)) == 0);
        require(payee.rotateSucceeded() && vault.keyEpoch() == 1, "PoC: the leaked rotation was not submitted");
    }

    /// A withdrawal is all or nothing, whatever gas the relayer gives it: it never consumes the nonce without
    /// moving the asset (no gas griefing that burns a signed action).
    function testFuzz_withdrawal_is_atomic_under_any_gas(uint256 gasLimit) public {
        (MockERC721 nft,) = placeTokens();
        nft.mint(address(this), 7);
        nft.safeTransferFrom(address(this), address(vault), 7);
        gasLimit = 50_000 + gasLimit % 250_000;
        (bool ok,) = address(vault).call{gas: gasLimit}(execCall(F.NFT, 0, F.NFT_DATA, F.EXEC0_NFT));
        if (ok) require(vault.nonce() == 1 && nft.ownerOf(7) == F.BOB, "succeeded without moving the NFT");
        else require(vault.nonce() == 0 && nft.ownerOf(7) == address(vault), "failed but changed state");
    }

    /// An action submitted after its deadline is refused, however late, and changes nothing.
    function testFuzz_expired_action_never_executes(uint64 late) public {
        vm.warp(F.DEADLINE + 1 + late);
        refused(execCall(F.BOB, 1 ether, "", F.EXEC0), QuantumVault.Expired.selector, "an expired signature executed");
    }

    /// F-2, fixed (1 of 2): a signed action whose call fails (here: the vault does not own the NFT yet) keeps its
    /// nonce, but its signature dies at its deadline. Submitted after the NFT arrives and the deadline passed, it fails.
    function test_failed_action_signature_expires() public {
        (MockERC721 nft,) = placeTokens();
        bytes memory call = execCall(F.NFT, 0, F.NFT_DATA, F.EXEC0_NFT);
        require(attempt(address(vault), call) == QuantumVault.CallFailed.selector);
        nft.mint(address(this), 7);                       // much later, the NFT is deposited...
        nft.safeTransferFrom(address(this), address(vault), 7);
        vm.warp(F.DEADLINE + 1);
        vm.prank(address(uint160(0x5ca1e)));            // ...and a stranger submits the old signature
        require(attempt(address(vault), call) == QuantumVault.Expired.selector, "a stale signature executed");
        require(nft.ownerOf(7) == address(vault) && vault.nonce() == 0);
    }

    /// F-2, fixed (2 of 2): the custodian need not wait for the deadline: a signed cancel uses up the nonce at once.
    function test_failed_action_signature_can_be_cancelled() public {
        (MockERC721 nft,) = placeTokens();
        bytes memory call = execCall(F.NFT, 0, F.NFT_DATA, F.EXEC0_NFT);
        require(attempt(address(vault), call) == QuantumVault.CallFailed.selector);
        require(attempt(address(vault), cancelCall(F.CANCEL0)) == 0, "the cancel is refused");
        nft.mint(address(this), 7);
        nft.safeTransferFrom(address(this), address(vault), 7);
        vm.prank(address(uint160(0x5ca1e)));
        require(attempt(address(vault), call) == INVALID, "a cancelled signature executed");
        require(nft.ownerOf(7) == address(vault) && vault.nonce() == 1);
    }

    /// INFORMATIONAL I-2: `execute` copies the target's return data and returns it, so a signed call to a contract
    /// that returns a large payload costs the relayer memory gas, quadratic in its size. It harms only that action,
    /// which the key signed: the vault has no other caller-controlled call. (The verifier is swapped for one that
    /// accepts everything after deployment, to skip signing a fixture for the bomb.)
    function test_return_bomb_costs_only_its_own_action() public {
        vm.etch(VERIFIER, address(new AcceptAllVerifier()).code);
        address bomb = address(new ReturnBomb());
        bytes memory cd = execCall(bomb, 0, "", hex"");
        address target = address(vault);
        bool ok;
        uint256 g = gasleft();
        assembly {
            ok := call(gas(), target, 0, add(cd, 32), mload(cd), 0, 0)     // the test copies nothing back
        }
        g -= gasleft();
        require(ok);
        emit log_named_uint("execute of a 100 kB return: gas", g);
        require(g < 400_000, "a 100 kB return costs more than expected");
    }

    event log_named_uint(string key, uint256 val);

    // ================================================================== 4. key lifecycle

    /// F-6, fixed: a rotation may not return to a retired key, even validly signed, nor "rotate" to the current key
    /// (the vault refuses before it checks a signature). The use count of a key therefore never restarts.
    function test_rotation_to_a_used_key_is_refused() public {
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.EXEC0)) == 0);
        require(attempt(address(vault), rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.ROTATE1)) == 0);
        require(attempt(address(vault), execCall(F.BOB, 2 ether, "", F.EXEC2_B)) == 0);
        refused(rotateCall(F.KEY_A_P, F.KEY_A_ROOT, F.ROTATE3_TO_A), QuantumVault.KeyReused.selector, "key A was reinstated");
        refused(rotateCall(F.KEY_B_P, F.KEY_B_ROOT, hex""), QuantumVault.KeyReused.selector, "the current key was reinstalled");
        require(attempt(address(vault), rotateCall(F.KEY_C_P, F.KEY_C_ROOT, F.ROTATE3_TO_C)) == 0, "a new key is refused");
        require(vault.pkP() == F.KEY_C_P && vault.keyEpoch() == 2 && vault.keyUses() == 0);
    }

    function test_initialize_rejects_unusable_settings() public {
        require(tryDeployAt(SPARE, verifier, bytes20(0), bytes20(0), 5) == QuantumVault.InvalidKey.selector, "a zero key is accepted");
        bytes4 err = tryDeployAt(SPARE, verifier, F.KEY_A_P, F.KEY_A_ROOT, 1);
        require(err == QuantumVault.InvalidLimit.selector, "a limit with no room for rotation is accepted");
    }

    // ================================================================== 5. receiver hooks

    /// The hooks answer every caller and change nothing.
    function testFuzz_hooks_change_nothing(address caller, address op, address from, uint256 id, uint256 amount, bytes calldata data) public {
        bytes32 before = snapshot(vault);
        vm.prank(caller);
        require(vault.onERC721Received(op, from, id, data) == IERC721Receiver.onERC721Received.selector);
        vm.prank(caller);
        require(vault.onERC1155Received(op, from, id, amount, data) == IERC1155Receiver.onERC1155Received.selector);
        uint256[] memory ids = new uint256[](1);
        ids[0] = id;
        vm.prank(caller);
        require(vault.onERC1155BatchReceived(op, from, ids, ids, data) == IERC1155Receiver.onERC1155BatchReceived.selector);
        require(snapshot(vault) == before, "a hook changed the vault");
    }

    function testFuzz_supports_only_its_interfaces(bytes4 id) public view {
        bool expected = id == type(IERC165).interfaceId || id == type(IERC721Receiver).interfaceId
            || id == type(IERC1155Receiver).interfaceId || id == type(IVaultRecovery).interfaceId;
        require(vault.supportsInterface(id) == expected);
    }
}
