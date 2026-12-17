// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {IVaultRecovery} from "./IVaultRecovery.sol";

/// DEMO ONLY. Role-based recovery for QuantumVaults, on OpenZeppelin's AccessControl: one deployment per custodian,
/// for every vault that names it as its recovery address.
///
/// Holders of INITIATOR_ROLE start a recovery; holders of CANCELLER_ROLE withdraw one. Keeping the two roles apart is
/// a separation of duties: a compliance officer can stop a recovery that an operator started. DEFAULT_ADMIN_ROLE
/// grants and revokes both; give it to a Safe or a TimelockController, not to a single EOA, since the admin decides
/// who can recover every vault that names this contract. The vault's delay and its key's veto apply as always.
contract RoleRecovery is AccessControl {
    bytes32 public constant INITIATOR_ROLE = keccak256("INITIATOR_ROLE");
    bytes32 public constant CANCELLER_ROLE = keccak256("CANCELLER_ROLE");

    error NoAdmin();

    constructor(address admin) {
        if (admin == address(0)) revert NoAdmin();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    function initiate(IVaultRecovery vault, bytes20 newP, bytes20 newRoot) external onlyRole(INITIATOR_ROLE) {
        vault.initiateRecovery(newP, newRoot);
    }

    function cancel(IVaultRecovery vault) external onlyRole(CANCELLER_ROLE) {
        vault.cancelRecovery();
    }
}
