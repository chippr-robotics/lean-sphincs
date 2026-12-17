// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

/// What a QuantumVault offers its recovery address (SECURITY.md, F-3).
///
/// A vault names one recovery address, or none. That address may start a recovery to a new leanSPHINCS key; the key
/// is installed when the vault's delay has passed, by anyone. Until then the vault's current key can veto it with a
/// signed `cancel` (or a rotation), and the recovery address can withdraw it. Recovery is for a key that is lost or
/// used up: a key that is stolen can veto it too.
///
/// The vault does not care what the recovery address is. The modules of this demo are an M-of-N guardian set
/// (GuardianRecovery) and an OpenZeppelin AccessControl role set (RoleRecovery); a Safe, a TimelockController or
/// another QuantumVault work as they are.
interface IVaultRecovery {
    event RecoveryChanged(address indexed recovery, uint64 delay);
    event RecoveryInitiated(bytes20 newP, bytes20 newRoot, uint64 readyAt);
    event RecoveryCancelled();
    event RecoveryCompleted(bytes20 newP, bytes20 newRoot);

    function recovery() external view returns (address);
    function recoveryDelay() external view returns (uint64);
    /// The recovery under way: readyAt is 0 when there is none.
    function pendingRecovery() external view returns (bytes20 newP, uint64 readyAt, bytes20 newRoot);

    /// Recovery address only: starts a recovery to `newP || newRoot`, a key the vault has never had.
    function initiateRecovery(bytes20 newP, bytes20 newRoot) external;
    /// Recovery address only: withdraws the recovery under way.
    function cancelRecovery() external;
    /// Anyone, once the delay has passed: installs the new key.
    function completeRecovery() external;
}

/// An optional hook for a recovery module that keeps a configuration per vault. The vault calls it with the setup
/// bytes it is given (at initialization or in `setRecovery`), so `msg.sender` is the vault being configured. A vault
/// reconfigures its module later by a signed `execute` of the same call.
interface IRecoveryModule {
    function onInstall(bytes calldata setup) external;
}
