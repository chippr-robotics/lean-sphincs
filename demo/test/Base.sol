// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {QuantumVault, ILeanSphincs} from "../src/QuantumVault.sol";
import {Fixtures as F} from "./Fixtures.sol";
import {MockERC721, MockERC1155} from "./MockTokens.sol";

/// The Foundry cheatcodes the tests use (no forge-std, as in evm/test).
interface Vm {
    function etch(address target, bytes calldata code) external;
    function chainId(uint256 id) external;
    function warp(uint256 timestamp) external;
    function store(address target, bytes32 slot, bytes32 value) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
    function prank(address sender) external;
    function deal(address who, uint256 amount) external;
    function snapshotState() external returns (uint256);
    function revertToState(uint256 id) external returns (bool);
    function assume(bool condition) external pure;
}

/// The vault's storage slots (forge inspect QuantumVault storageLayout).
library Slots {
    bytes32 internal constant KEY_P_AND_EPOCH = bytes32(uint256(0));   // pkP: bytes 0-19, keyEpoch: bytes 20-27
    bytes32 internal constant KEY_ROOT = bytes32(uint256(1));
    bytes32 internal constant NONCE = bytes32(uint256(2));
    bytes32 internal constant KEY_USES = bytes32(uint256(3));   // keyUses: bytes 0-7, maxUsesPerKey: bytes 8-15
}

abstract contract VaultBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address internal constant VERIFIER = address(uint160(0xc0ffee00));
    ILeanSphincs internal verifier;

    /// Places the pinned verifier's runtime code (src/VerifierPin.sol) at VERIFIER. The tests place these bytes rather
    /// than compile the verifier, whose code hash changes when forge recompiles with other settings (coverage).
    function deployVerifier() internal {
        vm.etch(VERIFIER, F.VERIFIER_RUNTIME);
        verifier = ILeanSphincs(VERIFIER);
    }

    QuantumVault internal singleton;    // the singleton of the last vault deployed
    /// OpenZeppelin Initializable's storage (ERC-7201 namespace "openzeppelin.storage.Initializable").
    bytes32 internal constant INITIALIZABLE_SLOT = 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    /// The runtime code of an EIP-1167 clone of `impl`: what QuantumVaultFactory deploys.
    function cloneCode(address impl) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3");
    }

    /// A singleton for `verifier_` (its constructor checks the verifier), then a clone of it at `where` (the
    /// fixtures' signatures name that address), initialized. Returns the selector of the first revert, 0 if none.
    function tryDeploy(
        address where,
        ILeanSphincs verifier_,
        bytes20 p,
        bytes20 root,
        uint64 maxUses,
        address recovery,
        uint64 delay,
        bytes memory setup
    ) internal returns (bytes4) {
        try new QuantumVault(verifier_) returns (QuantumVault s) {
            singleton = s;
        } catch (bytes memory ret) {
            return ret.length < 4 ? bytes4(0xffffffff) : bytes4(ret);
        }
        vm.etch(where, cloneCode(address(singleton)));
        // A test that places a fresh vault where setUp placed one: clear OpenZeppelin's "initialized" flag, or the
        // initializer refuses (as it must on chain: test_clone_initializes_once).
        vm.store(where, INITIALIZABLE_SLOT, 0);
        bytes4 err = attempt(where, abi.encodeCall(QuantumVault.initialize, (p, root, maxUses, recovery, delay, setup)));
        if (err != 0) vm.etch(where, "");
        return err;
    }

    function tryDeployAt(address where, ILeanSphincs verifier_, bytes20 p, bytes20 root, uint64 maxUses)
        internal
        returns (bytes4)
    {
        return tryDeploy(where, verifier_, p, root, maxUses, address(0), 0, "");
    }

    /// Deploys a vault with key A, `verifier_` and no recovery at `where`, funded with 10 ether.
    function deployAt(address where, ILeanSphincs verifier_, uint64 maxUses) internal returns (QuantumVault) {
        return deployWithRecovery(where, verifier_, maxUses, address(0), 0, "");
    }

    function deployWithRecovery(
        address where,
        ILeanSphincs verifier_,
        uint64 maxUses,
        address recovery,
        uint64 delay,
        bytes memory setup
    ) internal returns (QuantumVault) {
        bytes4 err = tryDeploy(where, verifier_, F.KEY_A_P, F.KEY_A_ROOT, maxUses, recovery, delay, setup);
        require(err == 0, "deployment failed");
        vm.deal(where, 10 ether);
        return QuantumVault(payable(where));
    }

    function placeTokens() internal returns (MockERC721 nft, MockERC1155 multi) {
        vm.etch(F.NFT, address(new MockERC721()).code);
        vm.etch(F.MULTI, address(new MockERC1155()).code);
        return (MockERC721(F.NFT), MockERC1155(F.MULTI));
    }

    /// Calls `target` and returns the selector of its revert (0 if the call succeeds).
    function attempt(address target, bytes memory data) internal returns (bytes4 err) {
        (bool ok, bytes memory ret) = target.call(data);
        if (ok) return 0;
        if (ret.length < 4) return bytes4(0xffffffff);     // a revert without a selector
        assembly {
            err := mload(add(ret, 32))
        }
    }

    /// An execute call with the fixtures' deadline, which every fixture transfer signs.
    function execCall(address to, uint256 value, bytes memory data, bytes memory sig) internal pure returns (bytes memory) {
        return execCall(to, value, data, F.DEADLINE, sig);
    }

    function execCall(address to, uint256 value, bytes memory data, uint256 deadline, bytes memory sig)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeCall(QuantumVault.execute, (to, value, data, deadline, sig));
    }

    function cancelCall(bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodeCall(QuantumVault.cancel, (sig));
    }

    function rotateCall(bytes20 p, bytes20 root, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodeCall(QuantumVault.rotateKey, (p, root, sig));
    }

    /// The state an unauthorized call must leave untouched.
    function snapshot(QuantumVault v) internal view returns (bytes32) {
        (bytes20 rp, uint64 readyAt, bytes20 rr) = v.pendingRecovery();
        return keccak256(abi.encode(
            v.pkP(), v.pkRoot(), v.keyEpoch(), v.nonce(), v.keyUses(), address(v).balance,
            v.recovery(), v.recoveryDelay(), rp, readyAt, rr
        ));
    }
}
