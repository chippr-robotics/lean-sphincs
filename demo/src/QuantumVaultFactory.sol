// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {QuantumVault} from "./QuantumVault.sol";

/// DEMO ONLY. Creates QuantumVaults as EIP-1167 clones of one singleton, at deterministic addresses, as Safe's proxy
/// factory does.
///
/// A vault's address is CREATE2(this factory, salt, clone of the singleton), with
///     salt = keccak256(abi.encode(keccak256(initializer), saltNonce))
/// where `initializer` is the vault's `initialize` call. The address therefore commits to every parameter: whoever
/// creates the vault at that address, it has the key, limit and recovery its owner chose. It can be computed, and
/// funded, before the vault exists (`vaultAddress`).
///
/// The same address on every chain: deploy the verifier, the singleton and this factory through the deterministic-
/// deployment proxy (0x4e59b44847b379578588920cA78FbF26c0B4956C) with the same bytecode and salts, and each is at
/// the same address everywhere, and so is every vault. Signatures still cannot cross chains: the vault's EIP-712
/// domain includes the chain id.
contract QuantumVaultFactory {
    QuantumVault public immutable singleton;

    event VaultCreated(
        QuantumVault indexed vault, bytes20 keyP, bytes20 keyRoot, address indexed recovery, uint256 saltNonce
    );

    error NoSingleton();

    constructor(QuantumVault singleton_) {
        if (address(singleton_).code.length == 0) revert NoSingleton();
        singleton = singleton_;
    }

    /// Creates and initializes the vault of these parameters, in one transaction. If it exists already, returns it
    /// unchanged: someone who creates it first (front-running included) can only create it exactly as asked.
    function createVault(
        bytes20 keyP,
        bytes20 keyRoot,
        uint64 maxUsesPerKey,
        address recovery,
        uint64 recoveryDelay,
        bytes calldata recoverySetup,
        uint256 saltNonce
    ) external returns (QuantumVault vault) {
        bytes32 salt = _salt(keyP, keyRoot, maxUsesPerKey, recovery, recoveryDelay, recoverySetup, saltNonce);
        address existing = Clones.predictDeterministicAddress(address(singleton), salt);
        if (existing.code.length != 0) return QuantumVault(payable(existing));
        vault = QuantumVault(payable(Clones.cloneDeterministic(address(singleton), salt)));
        // The call before is the clone's CREATE2, which runs no code; the event reverts with the rest if
        // initialize fails.
        // forge-lint: disable-next-line(reentrancy-events)
        emit VaultCreated(vault, keyP, keyRoot, recovery, saltNonce);
        vault.initialize(keyP, keyRoot, maxUsesPerKey, recovery, recoveryDelay, recoverySetup);
    }

    /// The address of the vault of these parameters, whether or not it exists yet.
    function vaultAddress(
        bytes20 keyP,
        bytes20 keyRoot,
        uint64 maxUsesPerKey,
        address recovery,
        uint64 recoveryDelay,
        bytes calldata recoverySetup,
        uint256 saltNonce
    ) external view returns (address) {
        bytes32 salt = _salt(keyP, keyRoot, maxUsesPerKey, recovery, recoveryDelay, recoverySetup, saltNonce);
        return Clones.predictDeterministicAddress(address(singleton), salt);
    }

    function _salt(
        bytes20 keyP,
        bytes20 keyRoot,
        uint64 maxUsesPerKey,
        address recovery,
        uint64 recoveryDelay,
        bytes calldata recoverySetup,
        uint256 saltNonce
    ) private pure returns (bytes32) {
        bytes memory initializer = abi.encodeCall(
            QuantumVault.initialize, (keyP, keyRoot, maxUsesPerKey, recovery, recoveryDelay, recoverySetup)
        );
        return keccak256(abi.encode(keccak256(initializer), saltNonce));
    }
}
