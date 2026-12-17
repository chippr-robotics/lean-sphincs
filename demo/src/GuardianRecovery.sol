// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {IVaultRecovery, IRecoveryModule} from "./IVaultRecovery.sol";

/// DEMO ONLY. M-of-N guardian recovery for QuantumVaults: one deployment serves every vault that names it.
///
/// A vault installs its guardians and threshold with `onInstall(abi.encode(address[] guardians, uint256 threshold))`,
/// at initialization or later by a signed `execute`. When `threshold` of its guardians approve the same new key, this
/// module starts the vault's recovery; the vault's delay and its key's veto then apply.
///
/// A guardian is any address. An EOA's ECDSA key is not quantum-safe, and a quantum attacker who forges enough of them
/// can start a recovery: the delay and the veto are what stop it. A guardian that is itself a QuantumVault (it approves
/// by a signed `execute`) is as quantum-safe as the vault it guards.
///
/// Approvals count for one guardian set and one round. Installing a new set, or reaching the threshold, starts a new
/// round: a recovery that is vetoed or withdrawn needs fresh approvals.
contract GuardianRecovery is IRecoveryModule {
    uint256 public constant MAX_GUARDIANS = 16;

    struct Config {
        uint64 threshold;
        uint64 guardianCount;
        uint64 setupId;     // increments with every onInstall
        uint64 round;       // increments when a recovery starts
    }

    mapping(address vault => Config) public configs;
    mapping(address vault => mapping(uint64 setupId => mapping(address guardian => bool))) private _guardian;
    mapping(bytes32 ballot => uint256) public approvals;
    mapping(bytes32 ballot => mapping(address guardian => bool)) public approved;

    event GuardiansSet(address indexed vault, uint64 setupId, address[] guardians, uint256 threshold);
    event Approved(address indexed vault, address indexed guardian, bytes20 newP, bytes20 newRoot, uint256 approvals);
    event Revoked(address indexed vault, address indexed guardian, bytes20 newP, bytes20 newRoot, uint256 approvals);
    /// A round closed: its approvals reached the threshold and the vault's recovery is being started.
    event ThresholdReached(address indexed vault, uint64 round, bytes20 newP, bytes20 newRoot);

    error InvalidSetup();
    error NotGuardian();
    error AlreadyApproved();
    error NotApproved();

    /// Installs the caller's guardian set, replacing any earlier one (and its approvals).
    function onInstall(bytes calldata setup) external {
        (address[] memory guardians, uint256 threshold) = abi.decode(setup, (address[], uint256));
        uint256 n = guardians.length;
        if (n == 0 || n > MAX_GUARDIANS || threshold == 0 || threshold > n) revert InvalidSetup();
        Config storage c = configs[msg.sender];
        uint64 id = c.setupId + 1;
        for (uint256 i = 0; i < n; i++) {
            address g = guardians[i];
            // a bad set is refused whole: no zero, no duplicate
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (g == address(0) || _guardian[msg.sender][id][g]) revert InvalidSetup();
            _guardian[msg.sender][id][g] = true;
        }
        // both are at most MAX_GUARDIANS (checked above)
        // forge-lint: disable-next-line(unsafe-typecast)
        c.threshold = uint64(threshold);
        // forge-lint: disable-next-line(unsafe-typecast)
        c.guardianCount = uint64(n);
        c.setupId = id;
        emit GuardiansSet(msg.sender, id, guardians, threshold);
    }

    function isGuardian(address vault, address who) public view returns (bool) {
        return _guardian[vault][configs[vault].setupId][who];
    }

    /// The ballot of a new key for `vault` in its current guardian set and round.
    function ballot(address vault, bytes20 newP, bytes20 newRoot) public view returns (bytes32) {
        Config memory c = configs[vault];
        return keccak256(abi.encode(vault, c.setupId, c.round, newP, newRoot));
    }

    /// Approves recovering `vault` to `newP || newRoot`. The approval that reaches the threshold starts the recovery.
    function approve(address vault, bytes20 newP, bytes20 newRoot) external {
        if (!isGuardian(vault, msg.sender)) revert NotGuardian();
        bytes32 b = ballot(vault, newP, newRoot);
        if (approved[b][msg.sender]) revert AlreadyApproved();
        approved[b][msg.sender] = true;
        uint256 count = approvals[b] + 1;
        approvals[b] = count;
        emit Approved(vault, msg.sender, newP, newRoot, count);
        if (count == configs[vault].threshold) {
            uint64 round = configs[vault].round + 1;
            // logged by ThresholdReached below
            // forge-lint: disable-next-line(missing-events-access-control)
            configs[vault].round = round;
            emit ThresholdReached(vault, round, newP, newRoot);
            IVaultRecovery(vault).initiateRecovery(newP, newRoot);
        }
    }

    /// Withdraws an approval that has not yet reached the threshold.
    function revoke(address vault, bytes20 newP, bytes20 newRoot) external {
        bytes32 b = ballot(vault, newP, newRoot);
        if (!approved[b][msg.sender]) revert NotApproved();
        // logged by Revoked below
        // forge-lint: disable-next-line(missing-events-access-control)
        approved[b][msg.sender] = false;
        uint256 count = approvals[b] - 1;
        approvals[b] = count;
        emit Revoked(vault, msg.sender, newP, newRoot, count);
    }
}
