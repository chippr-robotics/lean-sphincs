// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {QuantumVault} from "../src/QuantumVault.sol";
import {IVaultRecovery} from "../src/IVaultRecovery.sol";
import {GuardianRecovery} from "../src/GuardianRecovery.sol";
import {RoleRecovery} from "../src/RoleRecovery.sol";
import {Fixtures as F} from "./Fixtures.sol";
import {VaultBase} from "./Base.sol";

/// Recovery (SECURITY.md, F-3): the vault's rules, whoever its recovery address is.
contract RecoveryTest is VaultBase {
    QuantumVault vault;
    address constant RECOVERY = address(uint160(0x7ec0));
    uint64 constant DELAY = 2 days;

    function setUp() public {
        deployVerifier();
        vault = deployWithRecovery(F.VAULT, verifier, 5, RECOVERY, DELAY, "");
    }

    function initiate(address caller, bytes20 p, bytes20 root) internal returns (bytes4) {
        vm.prank(caller);
        return attempt(address(vault), abi.encodeCall(QuantumVault.initiateRecovery, (p, root)));
    }

    function complete() internal returns (bytes4) {
        return attempt(address(vault), abi.encodeCall(QuantumVault.completeRecovery, ()));
    }

    function readyAt() internal view returns (uint64 t) {
        (, t,) = vault.pendingRecovery();
    }

    /// The lost-key story: key A is gone, the recovery address installs key B after the delay, and key B signs.
    function test_lost_key_is_recovered_after_the_delay() public {
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.EXEC0)) == 0);
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        require(readyAt() == block.timestamp + DELAY);
        require(complete() == QuantumVault.RecoveryNotReady.selector, "completed before the delay");
        vm.warp(block.timestamp + DELAY);
        vm.prank(address(0xa11ce));     // anyone completes
        require(attempt(address(vault), abi.encodeCall(QuantumVault.completeRecovery, ())) == 0);
        require(vault.pkP() == F.KEY_B_P && vault.pkRoot() == F.KEY_B_ROOT && vault.keyEpoch() == 1);
        require(vault.nonce() == 2 && vault.keyUses() == 0 && readyAt() == 0);
        require(attempt(address(vault), execCall(F.BOB, 2 ether, "", F.EXEC2_A)) == QuantumVault.InvalidSignature.selector,
            "the lost key still signs");
        require(attempt(address(vault), execCall(F.BOB, 2 ether, "", F.EXEC2_B)) == 0, "the recovered key cannot sign");
        require(F.BOB.balance == 3 ether);
    }

    /// The case recovery exists for: a key used up with its rotation signature lost. Recovery ignores the use count.
    function test_used_up_key_is_recovered() public {
        vault = deployWithRecovery(F.VAULT, verifier, 2, RECOVERY, DELAY, "");
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.EXEC0)) == 0);
        require(attempt(address(vault), execCall(F.BOB, 2 ether, "", F.EXEC2_A)) == QuantumVault.KeyExhausted.selector);
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        vm.warp(block.timestamp + DELAY);
        require(complete() == 0);
        require(attempt(address(vault), execCall(F.BOB, 2 ether, "", F.EXEC2_B)) == 0);
    }

    function testFuzz_only_the_recovery_address_starts_or_withdraws(address caller) public {
        vm.assume(caller != RECOVERY);
        bytes32 before = snapshot(vault);
        require(initiate(caller, F.KEY_B_P, F.KEY_B_ROOT) == QuantumVault.NotRecovery.selector);
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        bytes32 pending = snapshot(vault);
        vm.prank(caller);
        require(attempt(address(vault), abi.encodeCall(QuantumVault.cancelRecovery, ())) == QuantumVault.NotRecovery.selector);
        require(snapshot(vault) == pending && pending != before);
    }

    /// No recovery address: no caller starts a recovery, address 0 included.
    function testFuzz_no_recovery_address_means_no_recovery(address caller) public {
        vault = deployAt(F.VAULT, verifier, 5);
        require(initiate(caller, F.KEY_B_P, F.KEY_B_ROOT) == QuantumVault.NotRecovery.selector);
        require(initiate(address(0), F.KEY_B_P, F.KEY_B_ROOT) == QuantumVault.NotRecovery.selector);
    }

    function testFuzz_recovery_never_completes_early(uint64 elapsed) public {
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        vm.warp(block.timestamp + elapsed % DELAY);
        require(complete() == QuantumVault.RecoveryNotReady.selector);
        require(vault.pkP() == F.KEY_A_P && vault.keyEpoch() == 0);
    }

    /// The veto: the key's signed cancel drops the recovery, and nothing is left to complete.
    function test_key_vetoes_with_a_signed_cancel() public {
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        require(attempt(address(vault), cancelCall(F.CANCEL0)) == 0);
        require(readyAt() == 0, "the veto left the recovery pending");
        vm.warp(block.timestamp + DELAY);
        require(complete() == QuantumVault.NoRecoveryPending.selector);
        require(vault.pkP() == F.KEY_A_P);
    }

    /// A rotation by the key drops the recovery too (it would otherwise overwrite the key the owner chose).
    function test_rotation_drops_the_recovery() public {
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.EXEC0)) == 0);
        require(initiate(RECOVERY, F.KEY_C_P, F.KEY_C_ROOT) == 0);
        require(attempt(address(vault), rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.ROTATE1)) == 0);
        require(readyAt() == 0);
        vm.warp(block.timestamp + DELAY);
        require(complete() == QuantumVault.NoRecoveryPending.selector);
        require(vault.pkP() == F.KEY_B_P);
    }

    function test_recovery_address_withdraws() public {
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        vm.prank(RECOVERY);
        vault.cancelRecovery();
        require(readyAt() == 0);
        vm.prank(RECOVERY);
        require(attempt(address(vault), abi.encodeCall(QuantumVault.cancelRecovery, ())) == QuantumVault.NoRecoveryPending.selector);
        require(complete() == QuantumVault.NoRecoveryPending.selector);
    }

    function test_one_recovery_at_a_time() public {
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        uint64 t = readyAt();
        vm.warp(block.timestamp + 1 days);
        require(initiate(RECOVERY, F.KEY_C_P, F.KEY_C_ROOT) == QuantumVault.RecoveryPending.selector);
        require(readyAt() == t, "the delay restarted");
    }

    /// F-6 holds for recovery: never the current key, a retired key, or the zero key.
    function test_recovery_refuses_used_keys() public {
        require(initiate(RECOVERY, F.KEY_A_P, F.KEY_A_ROOT) == QuantumVault.KeyReused.selector, "the current key");
        require(initiate(RECOVERY, bytes20(0), bytes20(0)) == QuantumVault.InvalidKey.selector);
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.EXEC0)) == 0);
        require(attempt(address(vault), rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.ROTATE1)) == 0);
        require(initiate(RECOVERY, F.KEY_A_P, F.KEY_A_ROOT) == QuantumVault.KeyReused.selector, "a retired key");
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == QuantumVault.KeyReused.selector, "the current key");
        require(initiate(RECOVERY, F.KEY_C_P, F.KEY_C_ROOT) == 0);
    }

    /// The key hands recovery to another address by a signed execute of setRecovery on the vault itself; the old
    /// address loses its power and any recovery it started.
    function test_key_changes_recovery_by_signed_execute() public {
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        require(attempt(address(vault), execCall(F.VAULT, 0, F.SET_RECOVERY_DATA, F.EXEC0_SET_RECOVERY)) == 0);
        require(vault.recovery() == F.RECOVERER && vault.recoveryDelay() == F.SET_RECOVERY_DELAY);
        require(readyAt() == 0, "the old recovery address's recovery survived");
        require(initiate(RECOVERY, F.KEY_B_P, F.KEY_B_ROOT) == QuantumVault.NotRecovery.selector);
        require(initiate(F.RECOVERER, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        require(readyAt() == block.timestamp + F.SET_RECOVERY_DELAY);
    }

    function testFuzz_only_the_vault_changes_recovery(address caller) public {
        vm.assume(caller != address(vault));
        vm.prank(caller);
        bytes memory call = abi.encodeCall(QuantumVault.setRecovery, (caller, DELAY, ""));
        require(attempt(address(vault), call) == QuantumVault.NotSelf.selector);
        require(vault.recovery() == RECOVERY);
    }

    function test_recovery_settings_are_checked() public {
        bytes4 bad = QuantumVault.InvalidRecovery.selector;
        address spare = address(uint160(0xc0ffee03));
        require(tryDeploy(spare, verifier, F.KEY_A_P, F.KEY_A_ROOT, 5, RECOVERY, 1 days - 1, "") == bad, "delay too short");
        require(tryDeploy(spare, verifier, F.KEY_A_P, F.KEY_A_ROOT, 5, RECOVERY, 90 days + 1, "") == bad, "delay too long");
        require(tryDeploy(spare, verifier, F.KEY_A_P, F.KEY_A_ROOT, 5, address(0), DELAY, "") == bad, "a delay for no one");
        require(tryDeploy(spare, verifier, F.KEY_A_P, F.KEY_A_ROOT, 5, address(0), 0, hex"00") == bad, "setup for no one");
        require(tryDeploy(spare, verifier, F.KEY_A_P, F.KEY_A_ROOT, 5, spare, DELAY, "") == bad, "the vault as its own recovery");
        require(tryDeploy(spare, verifier, F.KEY_A_P, F.KEY_A_ROOT, 5, RECOVERY, 1 days, "") == 0);
        require(tryDeploy(spare, verifier, F.KEY_A_P, F.KEY_A_ROOT, 5, RECOVERY, 90 days, "") == 0);
    }

    function test_supports_the_recovery_interface() public view {
        require(vault.supportsInterface(type(IVaultRecovery).interfaceId));
    }
}

/// M-of-N guardians (GuardianRecovery), with a quantum-safe guardian: a QuantumVault under key D, which approves by a
/// signed execute.
contract GuardianRecoveryTest is VaultBase {
    QuantumVault vault;
    GuardianRecovery guardians = GuardianRecovery(F.GUARDIANS);
    address constant G1 = address(uint160(0x6001));
    address constant G2 = address(uint160(0x6002));
    address constant G3 = address(uint160(0x6003));
    uint64 constant DELAY = 2 days;

    function setUp() public {
        deployVerifier();
        vm.etch(F.GUARDIANS, address(new GuardianRecovery()).code);      // the fixtures' signatures name F.GUARDIANS
        require(tryDeploy(F.GUARDIAN_VAULT, verifier, F.KEY_D_P, F.KEY_D_ROOT, 5, address(0), 0, "") == 0);
        address[] memory set = new address[](3);
        (set[0], set[1], set[2]) = (G1, G2, F.GUARDIAN_VAULT);
        vault = deployWithRecovery(F.VAULT, verifier, 5, F.GUARDIANS, DELAY, abi.encode(set, 2));
    }

    function approve(address guardian, bytes20 p, bytes20 root) internal returns (bytes4) {
        vm.prank(guardian);
        return attempt(F.GUARDIANS, abi.encodeCall(GuardianRecovery.approve, (F.VAULT, p, root)));
    }

    function pending() internal view returns (bytes20 p, uint64 t) {
        (p, t,) = vault.pendingRecovery();
    }

    function test_installed_at_initialization() public view {
        (uint64 threshold, uint64 count, uint64 setupId,) = guardians.configs(F.VAULT);
        require(threshold == 2 && count == 3 && setupId == 1);
        require(guardians.isGuardian(F.VAULT, G1) && guardians.isGuardian(F.VAULT, F.GUARDIAN_VAULT));
        require(!guardians.isGuardian(F.VAULT, G3));
    }

    /// End to end: an ECDSA guardian and a leanSPHINCS guardian (a vault) recover key A's vault to key B.
    function test_two_of_three_guardians_recover_a_lost_key() public {
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.EXEC0)) == 0);
        require(approve(G1, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        (, uint64 t) = pending();
        require(t == 0, "one approval started a recovery");
        bytes memory call = execCall(F.GUARDIANS, 0, F.APPROVE_B_DATA, F.GUARDIAN_APPROVE_B);
        require(attempt(F.GUARDIAN_VAULT, call) == 0, "the guardian vault's signed approval failed");
        (bytes20 p, uint64 ready) = pending();
        require(p == F.KEY_B_P && ready == block.timestamp + DELAY);
        vm.warp(ready);
        vault.completeRecovery();
        require(attempt(address(vault), execCall(F.BOB, 2 ether, "", F.EXEC2_B)) == 0);
        require(F.BOB.balance == 3 ether);
    }

    function test_approvals_for_different_keys_do_not_add_up() public {
        require(approve(G1, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        require(approve(G2, F.KEY_C_P, F.KEY_C_ROOT) == 0);
        (, uint64 t) = pending();
        require(t == 0);
    }

    function test_guardian_rules() public {
        require(approve(G3, F.KEY_B_P, F.KEY_B_ROOT) == GuardianRecovery.NotGuardian.selector);
        require(approve(G1, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        require(approve(G1, F.KEY_B_P, F.KEY_B_ROOT) == GuardianRecovery.AlreadyApproved.selector, "one guardian voted twice");
        vm.prank(G1);
        guardians.revoke(F.VAULT, F.KEY_B_P, F.KEY_B_ROOT);
        require(guardians.approvals(guardians.ballot(F.VAULT, F.KEY_B_P, F.KEY_B_ROOT)) == 0);
        vm.prank(G1);
        bytes memory again = abi.encodeCall(GuardianRecovery.revoke, (F.VAULT, F.KEY_B_P, F.KEY_B_ROOT));
        require(attempt(F.GUARDIANS, again) == GuardianRecovery.NotApproved.selector);
        require(approve(G2, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        (, uint64 t) = pending();
        require(t == 0, "a revoked approval still counted");
    }

    function testFuzz_non_guardians_never_approve(address who) public {
        vm.assume(who != G1 && who != G2 && who != F.GUARDIAN_VAULT);
        require(approve(who, F.KEY_B_P, F.KEY_B_ROOT) == GuardianRecovery.NotGuardian.selector);
    }

    /// After a veto, the same guardians must approve again: approvals belong to one round.
    function test_vetoed_recovery_needs_fresh_approvals() public {
        require(approve(G1, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        require(approve(G2, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        require(attempt(address(vault), cancelCall(F.CANCEL0)) == 0);   // the key's veto
        require(approve(G1, F.KEY_B_P, F.KEY_B_ROOT) == 0, "a guardian cannot approve in the new round");
        (, uint64 t) = pending();
        require(t == 0, "the old round's approvals counted");
    }

    /// A new guardian set voids every approval of the old one. (The vault reconfigures by a signed execute of
    /// onInstall; here the call is made as the vault.)
    function test_new_guardian_set_voids_old_approvals() public {
        require(approve(G1, F.KEY_B_P, F.KEY_B_ROOT) == 0);
        address[] memory set = new address[](2);
        (set[0], set[1]) = (G2, G3);
        vm.prank(F.VAULT);
        guardians.onInstall(abi.encode(set, 1));
        require(!guardians.isGuardian(F.VAULT, G1), "a removed guardian is still one");
        require(approve(G1, F.KEY_B_P, F.KEY_B_ROOT) == GuardianRecovery.NotGuardian.selector);
        require(approve(G3, F.KEY_C_P, F.KEY_C_ROOT) == 0);
        (bytes20 p,) = pending();
        require(p == F.KEY_C_P);
    }

    function test_invalid_setups_are_refused() public {
        address[] memory none = new address[](0);
        address[] memory two = new address[](2);
        (two[0], two[1]) = (G1, G2);
        address[] memory dup = new address[](2);
        (dup[0], dup[1]) = (G1, G1);
        address[] memory zero = new address[](2);
        zero[0] = G1;
        address[] memory many = new address[](17);
        for (uint256 i = 0; i < many.length; i++) many[i] = address(uint160(0x7000 + i));
        bytes[5] memory bad = [abi.encode(none, 1), abi.encode(two, 0), abi.encode(two, 3), abi.encode(dup, 1), abi.encode(zero, 1)];
        for (uint256 i = 0; i < bad.length; i++) {
            require(attempt(F.GUARDIANS, abi.encodeCall(GuardianRecovery.onInstall, (bad[i]))) == GuardianRecovery.InvalidSetup.selector);
        }
        require(attempt(F.GUARDIANS, abi.encodeCall(GuardianRecovery.onInstall, (abi.encode(many, 1)))) == GuardianRecovery.InvalidSetup.selector);
    }

    /// A module can only act for the vaults that name it: the threshold is reached, but the vault refuses.
    function test_module_cannot_recover_a_vault_that_does_not_name_it() public {
        address[] memory set = new address[](1);
        set[0] = G1;
        vm.prank(F.VAULT);
        guardians.onInstall(abi.encode(set, 1));
        require(attempt(address(vault), execCall(F.VAULT, 0, F.SET_RECOVERY_DATA, F.EXEC0_SET_RECOVERY)) == 0);
        require(approve(G1, F.KEY_B_P, F.KEY_B_ROOT) == QuantumVault.NotRecovery.selector);
    }
}

/// Role-based recovery on OpenZeppelin AccessControl (RoleRecovery): separation of duties between who starts and
/// who stops a recovery, roles managed by an admin.
contract RoleRecoveryTest is VaultBase {
    QuantumVault vault;
    RoleRecovery roles;
    address constant ADMIN = address(uint160(0xad));
    address constant OPS = address(uint160(0x0905));
    address constant COMPLIANCE = address(uint160(0xc0c0));
    uint64 constant DELAY = 2 days;

    function setUp() public {
        deployVerifier();
        roles = new RoleRecovery(ADMIN);
        vault = deployWithRecovery(F.VAULT, verifier, 5, address(roles), DELAY, "");
        (bytes32 initiator, bytes32 canceller) = (roles.INITIATOR_ROLE(), roles.CANCELLER_ROLE());
        vm.prank(ADMIN);
        roles.grantRole(initiator, OPS);
        vm.prank(ADMIN);
        roles.grantRole(canceller, COMPLIANCE);
    }

    function as_(address who, bytes memory call) internal returns (bytes4) {
        vm.prank(who);
        return attempt(address(roles), call);
    }

    function initiateB() internal pure returns (bytes memory) {
        return abi.encodeCall(RoleRecovery.initiate, (IVaultRecovery(F.VAULT), F.KEY_B_P, F.KEY_B_ROOT));
    }

    function test_operator_recovers_a_lost_key() public {
        require(attempt(address(vault), execCall(F.BOB, 1 ether, "", F.EXEC0)) == 0);
        require(as_(OPS, initiateB()) == 0);
        vm.warp(block.timestamp + DELAY);
        vault.completeRecovery();
        require(attempt(address(vault), execCall(F.BOB, 2 ether, "", F.EXEC2_B)) == 0);
    }

    function test_compliance_stops_a_recovery() public {
        require(as_(OPS, initiateB()) == 0);
        require(as_(COMPLIANCE, abi.encodeCall(RoleRecovery.cancel, (IVaultRecovery(F.VAULT)))) == 0);
        (, uint64 t,) = vault.pendingRecovery();
        require(t == 0);
    }

    function test_roles_are_separate() public {
        bytes4 denied = IAccessControl.AccessControlUnauthorizedAccount.selector;
        require(as_(COMPLIANCE, initiateB()) == denied, "the canceller started a recovery");
        require(as_(ADMIN, initiateB()) == denied, "the admin started a recovery without the role");
        require(as_(OPS, initiateB()) == 0);
        require(as_(OPS, abi.encodeCall(RoleRecovery.cancel, (IVaultRecovery(F.VAULT)))) == denied, "the operator cancelled");
    }

    function testFuzz_outsiders_have_no_role(address who) public {
        vm.assume(who != OPS && who != ADMIN);
        bytes4 denied = IAccessControl.AccessControlUnauthorizedAccount.selector;
        require(as_(who, initiateB()) == denied);
        bytes32 initiator = roles.INITIATOR_ROLE();
        require(as_(who, abi.encodeCall(IAccessControl.grantRole, (initiator, who))) == denied, "an outsider granted a role");
    }

    function test_revoked_operator_loses_power() public {
        bytes32 initiator = roles.INITIATOR_ROLE();
        vm.prank(ADMIN);
        roles.revokeRole(initiator, OPS);
        require(as_(OPS, initiateB()) == IAccessControl.AccessControlUnauthorizedAccount.selector);
    }

    function test_needs_an_admin() public {
        try new RoleRecovery(address(0)) {
            revert("deployed without an admin");
        } catch (bytes memory ret) {
            require(bytes4(ret) == RoleRecovery.NoAdmin.selector);
        }
    }
}
