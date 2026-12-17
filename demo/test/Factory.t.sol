// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {QuantumVault, ILeanSphincs} from "../src/QuantumVault.sol";
import {QuantumVaultFactory} from "../src/QuantumVaultFactory.sol";
import {Fixtures as F} from "./Fixtures.sol";
import {VaultBase} from "./Base.sol";

/// Deterministic deployment: QuantumVaultFactory's CREATE2 clones, and the singleton they share.
contract FactoryTest is VaultBase {
    QuantumVaultFactory factory;
    address constant RECOVERY = address(uint160(0x7ec0));
    uint64 constant DELAY = 2 days;
    bytes4 constant REINIT = Initializable.InvalidInitialization.selector;

    /// Arachnid's deterministic-deployment proxy, at its address on every chain: calldata salt || initcode, CREATE2.
    address constant DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes constant DEPLOYER_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    function setUp() public {
        deployVerifier();
        singleton = new QuantumVault(verifier);
        factory = new QuantumVaultFactory(singleton);
    }

    function predict(uint256 saltNonce) internal view returns (address) {
        return factory.vaultAddress(F.KEY_A_P, F.KEY_A_ROOT, 5, RECOVERY, DELAY, "", saltNonce);
    }

    function create(uint256 saltNonce) internal returns (QuantumVault) {
        return factory.createVault(F.KEY_A_P, F.KEY_A_ROOT, 5, RECOVERY, DELAY, "", saltNonce);
    }

    /// The address is known, and can be funded, before the vault exists (as with Safe).
    function test_vault_is_created_where_predicted() public {
        address predicted = predict(0);
        require(predicted.code.length == 0);
        vm.deal(predicted, 3 ether);
        QuantumVault v = create(0);
        require(address(v) == predicted && address(v).balance == 3 ether);
        require(v.pkP() == F.KEY_A_P && v.maxUsesPerKey() == 5 && v.recovery() == RECOVERY && v.recoveryDelay() == DELAY);
        require(address(v.verifier()) == VERIFIER, "the clone does not see the singleton's verifier");
    }

    /// What the factory deploys is the clone every other test places at F.VAULT.
    function test_factory_deploys_the_clone_the_tests_use() public {
        require(keccak256(address(create(0)).code) == keccak256(cloneCode(address(singleton))));
    }

    /// The EIP-712 domain names the clone, not the singleton: a signature for one vault is refused by every other.
    function test_each_clone_has_its_own_domain() public {
        QuantumVault a = create(0);
        QuantumVault b = create(1);
        require(a.domainSeparator() != b.domainSeparator() && a.domainSeparator() != singleton.domainSeparator());
    }

    /// Creating a vault that exists returns it unchanged, so front-running can only create the vault as asked.
    function test_front_running_creates_the_owners_vault() public {
        vm.prank(address(0xbad));
        QuantumVault first = create(0);
        bytes32 before = snapshot(first);
        QuantumVault second = create(0);
        require(address(first) == address(second) && snapshot(second) == before);
        require(first.pkP() == F.KEY_A_P && first.recovery() == RECOVERY);
    }

    /// Every parameter is part of the address: an attacker cannot create the owner's address with other settings.
    function testFuzz_every_parameter_moves_the_address(bytes20 p, bytes20 root, uint64 uses, address r, uint64 delay, bytes calldata setup, uint256 salt) public view {
        address base = predict(0);
        if (p != F.KEY_A_P) require(factory.vaultAddress(p, F.KEY_A_ROOT, 5, RECOVERY, DELAY, "", 0) != base);
        if (root != F.KEY_A_ROOT) require(factory.vaultAddress(F.KEY_A_P, root, 5, RECOVERY, DELAY, "", 0) != base);
        if (uses != 5) require(factory.vaultAddress(F.KEY_A_P, F.KEY_A_ROOT, uses, RECOVERY, DELAY, "", 0) != base);
        if (r != RECOVERY) require(factory.vaultAddress(F.KEY_A_P, F.KEY_A_ROOT, 5, r, DELAY, "", 0) != base);
        if (delay != DELAY) require(factory.vaultAddress(F.KEY_A_P, F.KEY_A_ROOT, 5, RECOVERY, delay, "", 0) != base);
        if (setup.length != 0) require(factory.vaultAddress(F.KEY_A_P, F.KEY_A_ROOT, 5, RECOVERY, DELAY, setup, 0) != base);
        if (salt != 0) require(predict(salt) != base);
    }

    /// A clone is initialized once, in the factory's transaction: no one can initialize it again.
    function testFuzz_clone_initializes_once(address caller) public {
        QuantumVault v = create(0);
        bytes32 before = snapshot(v);
        vm.prank(caller);
        bytes memory call = abi.encodeCall(QuantumVault.initialize, (F.KEY_B_P, F.KEY_B_ROOT, 5, caller, DELAY, ""));
        require(attempt(address(v), call) == REINIT);
        require(snapshot(v) == before);
    }

    /// Bad parameters revert the whole creation: no uninitialized clone is left behind for someone else to claim.
    function test_failed_creation_leaves_nothing() public {
        address predicted = factory.vaultAddress(bytes20(0), bytes20(0), 5, RECOVERY, DELAY, "", 0);
        bytes memory call = abi.encodeCall(QuantumVaultFactory.createVault, (bytes20(0), bytes20(0), 5, RECOVERY, DELAY, "", 0));
        require(attempt(address(factory), call) == QuantumVault.InvalidKey.selector);
        require(predicted.code.length == 0);
    }

    /// The singleton holds no key and authorizes nothing: its initializer is locked and its limit is 0.
    function test_singleton_is_inert() public {
        bytes32 before = snapshot(singleton);
        bytes memory init = abi.encodeCall(QuantumVault.initialize, (F.KEY_A_P, F.KEY_A_ROOT, 5, address(this), DELAY, ""));
        require(attempt(address(singleton), init) == REINIT, "the singleton could be initialized");
        bytes4 exhausted = QuantumVault.KeyExhausted.selector;
        require(attempt(address(singleton), execCall(F.BOB, 0, "", F.EXEC0)) == exhausted);
        require(attempt(address(singleton), cancelCall(F.CANCEL0)) == exhausted);
        require(attempt(address(singleton), rotateCall(F.KEY_B_P, F.KEY_B_ROOT, F.ROTATE1)) == exhausted);
        require(attempt(address(singleton), abi.encodeCall(QuantumVault.initiateRecovery, (F.KEY_B_P, F.KEY_B_ROOT))) == QuantumVault.NotRecovery.selector);
        require(attempt(address(singleton), abi.encodeCall(QuantumVault.completeRecovery, ())) == QuantumVault.NoRecoveryPending.selector);
        require(snapshot(singleton) == before);
    }

    function test_factory_needs_a_singleton() public {
        try new QuantumVaultFactory(QuantumVault(payable(address(0x1234)))) {
            revert("a factory without a singleton");
        } catch (bytes memory ret) {
            require(bytes4(ret) == QuantumVaultFactory.NoSingleton.selector);
        }
    }

    // ------------------------------------------------------------------ the same addresses on every chain

    function deploy2(bytes memory initcode) internal returns (address a) {
        (bool ok, bytes memory ret) = DEPLOYER.call(abi.encodePacked(bytes32(0), initcode));
        require(ok && ret.length == 20, "deterministic deployment failed");
        a = address(bytes20(ret));
    }

    /// Initcode that deploys `runtime` as it is: the verifier's runtime is what the pin names.
    function loader(bytes memory runtime) internal pure returns (bytes memory) {
        // PUSH2 len, DUP1, PUSH1 12, PUSH1 0, CODECOPY, PUSH1 0, RETURN, then the runtime at offset 12
        return abi.encodePacked(hex"61", uint16(runtime.length), hex"80600c6000396000f3", runtime);
    }

    struct Deployment {
        address verifier;
        address singleton;
        address factory;
        address vault;
        bytes32 domain;
    }

    function deployEverything() internal returns (Deployment memory d) {
        d.verifier = deploy2(loader(F.VERIFIER_RUNTIME));
        d.singleton = deploy2(abi.encodePacked(type(QuantumVault).creationCode, abi.encode(d.verifier)));
        d.factory = deploy2(abi.encodePacked(type(QuantumVaultFactory).creationCode, abi.encode(d.singleton)));
        QuantumVault v = QuantumVaultFactory(d.factory).createVault(F.KEY_A_P, F.KEY_A_ROOT, 5, RECOVERY, DELAY, "", 0);
        (d.vault, d.domain) = (address(v), v.domainSeparator());
    }

    /// Verifier, singleton, factory and vault deployed through the deterministic-deployment proxy land at the same
    /// addresses on mainnet, Sepolia and a local chain; the vault's signatures still cannot cross (the domains differ).
    function test_same_addresses_on_every_chain() public {
        vm.etch(DEPLOYER, DEPLOYER_CODE);
        uint256 clean = vm.snapshotState();
        uint64[3] memory chains = [uint64(1), 11155111, 31337];
        Deployment[3] memory d;
        for (uint256 i = 0; i < chains.length; i++) {
            vm.revertToState(clean);
            vm.chainId(chains[i]);
            d[i] = deployEverything();
        }
        for (uint256 i = 1; i < chains.length; i++) {
            require(d[i].verifier == d[0].verifier && d[i].singleton == d[0].singleton, "infrastructure moved");
            require(d[i].factory == d[0].factory && d[i].vault == d[0].vault, "the vault moved");
            require(d[i].domain != d[0].domain, "signatures would cross chains");
        }
        require(d[0].verifier.codehash == keccak256(F.VERIFIER_RUNTIME));
    }
}
