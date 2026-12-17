// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {VerifierPin} from "./VerifierPin.sol";
import {IVaultRecovery, IRecoveryModule} from "./IVaultRecovery.sol";

/// The stateless leanSPHINCS verifier of evm/src/LeanSphincs.sol.
interface ILeanSphincs {
    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) external pure returns (bool);
}

/// ERC-165: interface detection.
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// ERC-721's receiver: `safeTransferFrom` to a contract reverts unless the contract returns this selector.
interface IERC721Receiver {
    function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
        external
        returns (bytes4);
}

/// ERC-1155's receiver: every transfer to a contract reverts unless the contract returns these selectors.
interface IERC1155Receiver is IERC165 {
    function onERC1155Received(address operator, address from, uint256 id, uint256 value, bytes calldata data)
        external
        returns (bytes4);
    function onERC1155BatchReceived(
        address operator,
        address from,
        uint256[] calldata ids,
        uint256[] calldata values,
        bytes calldata data
    ) external returns (bytes4);
}

/// DEMO ONLY: leanSPHINCS is under audit and this contract is not audited. Do not hold real funds with it.
///
/// A custody vault whose only owner is a leanSPHINCS public key. It holds no ECDSA owner, so a quantum attacker who
/// can forge ECDSA signatures cannot move its funds. Anyone may relay a signed action: authority comes from the
/// signature alone.
///
/// The signed message is 40 bytes, the length leanSPHINCS signs:
///   m0 (32 bytes) = the EIP-712 digest of the action (Execute, Cancel or Rotate), bound to this chain, this vault
///                   and the vault's nonce;
///   m1 (8 bytes)  = the key epoch, which increments with every key rotation.
///
/// An Execute signature carries a deadline, and a signed Cancel uses up a nonce, so a signature that failed or went
/// missing can be retired (SECURITY.md, F-2). A rotation has no deadline: the signer retires the old key when it
/// signs one, so the rotation must stay valid until it lands.
///
/// A leanSPHINCS key is proven secure only up to a fixed number of signing requests (130,687 for the standard
/// profile). The custody signer enforces that limit, because it alone sees requests that never reach the chain.
/// This vault adds an on-chain backstop, `maxUsesPerKey`, keeps the last use of each key for `rotateKey`, and never
/// installs a key twice (F-6), so the backstop's count of a key's uses never restarts.
///
/// The verifier is the trust anchor. The constructor refuses any verifier but the pinned build (F-1).
///
/// Deployment: this contract is a singleton. Each vault is an EIP-1167 clone of it, created and initialized in one
/// transaction by QuantumVaultFactory at a CREATE2 address that commits to the vault's parameters. The singleton
/// checks the verifier once, for every clone; its own initializer is locked, so it holds no key and authorizes
/// nothing. The vault never delegatecalls, so no call can destroy or repoint the code its clones run.
///
/// Recovery (F-3): an optional recovery address, with a delay of 1 to 90 days, can replace a lost or used-up key
/// (IVaultRecovery). The current key vetoes a recovery with a signed `cancel` or a rotation, and changes the
/// recovery address with a signed `execute` of `setRecovery` on the vault itself.
///
/// Assets: the vault receives ETH, ERC-20 tokens (no hook needed), ERC-721 tokens (also by `safeTransferFrom`) and
/// ERC-1155 tokens (single and batch). Every outgoing transfer, of any asset, is a signed `execute` call.
contract QuantumVault is Initializable, IERC721Receiver, IERC1155Receiver, IVaultRecovery {
    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant EXECUTE_TYPEHASH =
        keccak256("Execute(address to,uint256 value,bytes data,uint256 nonce,uint256 deadline)");
    bytes32 public constant CANCEL_TYPEHASH = keccak256("Cancel(uint256 nonce)");
    bytes32 public constant ROTATE_TYPEHASH = keccak256("Rotate(bytes20 newP,bytes20 newRoot,uint256 nonce)");

    uint64 public constant MIN_RECOVERY_DELAY = 1 days;
    uint64 public constant MAX_RECOVERY_DELAY = 90 days;

    /// Shared by every clone: an immutable lives in the singleton's code, which the clones run.
    ILeanSphincs public immutable verifier;

    struct Recovery {
        bytes20 newP;
        uint64 readyAt;     // 0: no recovery under way
        bytes20 newRoot;
    }

    bytes20 public pkP;        // the public key P || root, 20 bytes each
    uint64 public keyEpoch;
    bytes20 public pkRoot;
    uint256 public nonce;      // one sequence for every signed action
    uint64 public keyUses;          // actions authorized by the current key
    uint64 public maxUsesPerKey;    // the on-chain backstop of the signing limit (one storage slot with keyUses)
    mapping(bytes32 => bool) public keyUsed;    // keyId of every key ever installed, the current one included
    address public recovery;        // 0: no recovery
    uint64 public recoveryDelay;
    Recovery public pendingRecovery;

    event Executed(uint256 indexed nonce, address indexed to, uint256 value, bytes data);
    event Cancelled(uint256 indexed nonce);
    event KeyRotated(uint64 indexed newEpoch, bytes20 newP, bytes20 newRoot);
    event Deposit(address indexed from, uint256 value);

    error InvalidSignature();
    error KeyExhausted();
    error InvalidKey();
    error InvalidLimit();
    error KeyReused();
    error Expired();
    error UntrustedVerifier();
    error CallFailed(bytes reason);
    error NotSelf();
    error NotRecovery();
    error InvalidRecovery();
    error RecoveryPending();
    error NoRecoveryPending();
    error RecoveryNotReady(uint64 readyAt);

    /// Deploys the singleton. It checks the verifier, the trust anchor of every clone, and locks its own initializer.
    constructor(ILeanSphincs verifier_) {
        _checkVerifier(verifier_);
        verifier = verifier_;
        _disableInitializers();
    }

    /// Sets up a clone: its first key `p || root`, the on-chain limit of each key's uses (at least 2: an action and a
    /// rotation), and its recovery address and delay (address 0 and delay 0 for none). A non-empty `recoverySetup` is
    /// passed to the recovery module's `onInstall`. QuantumVaultFactory calls this in the transaction that creates the
    /// clone, so no one else can.
    function initialize(
        bytes20 p,
        bytes20 root,
        uint64 maxUses,
        address recovery_,
        uint64 recoveryDelay_,
        bytes calldata recoverySetup
    ) external initializer {
        if (p == bytes20(0) && root == bytes20(0)) revert InvalidKey();
        if (maxUses < 2) revert InvalidLimit();
        pkP = p;
        pkRoot = root;
        maxUsesPerKey = maxUses;
        keyUsed[keyId(p, root)] = true;
        _setRecovery(recovery_, recoveryDelay_, recoverySetup);
    }

    receive() external payable {
        emit Deposit(msg.sender, msg.value);
    }

    // ------------------------------------------------------------------ receiving tokens
    // The hooks accept every transfer, as a token holder must: they change no state and grant no authority. Anyone
    // can therefore send the vault unsolicited tokens; the custodian's books, not the vault, decide what is an asset.

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return IERC721Receiver.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return IERC1155Receiver.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return IERC1155Receiver.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IERC721Receiver).interfaceId
            || interfaceId == type(IERC1155Receiver).interfaceId || interfaceId == type(IVaultRecovery).interfaceId;
    }

    // ------------------------------------------------------------------ signed actions

    /// Calls `to` with `value` and `data`, if `sig` signs that action at the current nonce and `deadline` has not
    /// passed. If the call fails, nothing changes and the signature stays valid until its deadline, or until a
    /// signed `cancel` (or a rotation) uses up its nonce.
    // forge-lint: disable-next-line(missing-zero-check)
    function execute(address to, uint256 value, bytes calldata data, uint256 deadline, bytes calldata sig)
        external
        returns (bytes memory result)
    {
        // a validator can skew the timestamp by seconds; deadlines are minutes to hours
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert Expired();
        if (keyUses + 1 >= maxUsesPerKey) revert KeyExhausted();    // the last use is kept for rotation
        uint256 n = nonce;
        _authorize(executeDigest(to, value, data, n, deadline), sig);
        nonce = n + 1;
        keyUses += 1;
        emit Executed(n, to, value, data);
        bool ok;
        // forge-lint: disable-next-line(arbitrary-send-eth)
        (ok, result) = to.call{value: value}(data);   // the destination is what the key signed
        if (!ok) revert CallFailed(result);
    }

    /// Uses up the current nonce, if `sig` signs that cancellation: every other signature issued for this nonce,
    /// failed or lost, stops working. It also vetoes the recovery under way, if any. It costs a use of the key, as an
    /// action does. A key at its limit cannot cancel, but its rotation uses up the nonce (and vetoes) just the same.
    function cancel(bytes calldata sig) external {
        if (keyUses + 1 >= maxUsesPerKey) revert KeyExhausted();
        uint256 n = nonce;
        _authorize(cancelDigest(n), sig);
        nonce = n + 1;
        keyUses += 1;
        emit Cancelled(n);
        _clearPendingRecovery();
    }

    /// Replaces the key with `newP || newRoot`, if `sig` signs that rotation at the current nonce with the current key.
    /// A key is installed at most once: rotating to the current key or a retired one would restart its use count.
    function rotateKey(bytes20 newP, bytes20 newRoot, bytes calldata sig) external {
        if (keyUses >= maxUsesPerKey) revert KeyExhausted();
        if (newP == bytes20(0) && newRoot == bytes20(0)) revert InvalidKey();
        bytes32 id = keyId(newP, newRoot);
        if (keyUsed[id]) revert KeyReused();
        uint256 n = nonce;
        _authorize(rotateDigest(newP, newRoot, n), sig);
        nonce = n + 1;
        _installKey(newP, newRoot, id);
    }

    function keyId(bytes20 p, bytes20 root) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(p, root));
    }

    // ------------------------------------------------------------------ recovery (F-3)

    /// Replaces the recovery address and delay, and drops the recovery under way. Only the vault itself may call it:
    /// the key signs an `execute` of this call to the vault's own address.
    function setRecovery(address recovery_, uint64 recoveryDelay_, bytes calldata recoverySetup) external {
        if (msg.sender != address(this)) revert NotSelf();
        _setRecovery(recovery_, recoveryDelay_, recoverySetup);
    }

    function initiateRecovery(bytes20 newP, bytes20 newRoot) external {
        _onlyRecovery();
        if (pendingRecovery.readyAt != 0) revert RecoveryPending();
        if (newP == bytes20(0) && newRoot == bytes20(0)) revert InvalidKey();
        // Checked here only: every other change of key drops the recovery under way (_installKey, _setRecovery).
        if (keyUsed[keyId(newP, newRoot)]) revert KeyReused();
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 readyAt = uint64(block.timestamp) + recoveryDelay;   // a uint64 of seconds lasts 584 billion years
        pendingRecovery = Recovery(newP, readyAt, newRoot);
        emit RecoveryInitiated(newP, newRoot, readyAt);
    }

    function cancelRecovery() external {
        _onlyRecovery();
        if (pendingRecovery.readyAt == 0) revert NoRecoveryPending();
        _clearPendingRecovery();
    }

    /// No recovery address (0) means no recovery, whatever the caller: not even a call from address 0.
    function _onlyRecovery() private view {
        address r = recovery;
        if (r == address(0) || msg.sender != r) revert NotRecovery();
    }

    /// Installs the recovered key as a rotation does: the key epoch and the nonce advance, so every signature of the
    /// old key stops working.
    function completeRecovery() external {
        Recovery memory r = pendingRecovery;
        if (r.readyAt == 0) revert NoRecoveryPending();
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < r.readyAt) revert RecoveryNotReady(r.readyAt);    // the delay is days
        delete pendingRecovery;
        nonce += 1;
        _installKey(r.newP, r.newRoot, keyId(r.newP, r.newRoot));
        emit RecoveryCompleted(r.newP, r.newRoot);
    }

    function _setRecovery(address r, uint64 delay, bytes calldata setup) private {
        bool none = r == address(0);
        if (none ? delay != 0 || setup.length != 0 : delay < MIN_RECOVERY_DELAY || delay > MAX_RECOVERY_DELAY) {
            revert InvalidRecovery();
        }
        if (r == address(this)) revert InvalidRecovery();   // the key already controls the vault
        recovery = r;
        recoveryDelay = delay;
        _clearPendingRecovery();
        // The external call before this event is `execute` calling the vault itself, to reach setRecovery.
        // forge-lint: disable-next-line(reentrancy-events)
        emit RecoveryChanged(r, delay);
        if (setup.length != 0) IRecoveryModule(r).onInstall(setup);
    }

    function _clearPendingRecovery() private {
        if (pendingRecovery.readyAt == 0) return;
        delete pendingRecovery;
        // After the verifier's staticcall (cancel, rotateKey) or execute's self-call (setRecovery): neither re-enters.
        // forge-lint: disable-next-line(reentrancy-events)
        emit RecoveryCancelled();
    }

    function _installKey(bytes20 newP, bytes20 newRoot, bytes32 id) private {
        keyEpoch += 1;
        pkP = newP;
        pkRoot = newRoot;
        keyUses = 0;
        keyUsed[id] = true;
        _clearPendingRecovery();
        emit KeyRotated(keyEpoch, newP, newRoot);
    }

    // ------------------------------------------------------------------ what is signed

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("QuantumVault"), keccak256("1"), block.chainid, address(this)));
    }

    function executeDigest(address to, uint256 value, bytes calldata data, uint256 n, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(EXECUTE_TYPEHASH, to, value, keccak256(data), n, deadline));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function cancelDigest(uint256 n) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), keccak256(abi.encode(CANCEL_TYPEHASH, n))));
    }

    function rotateDigest(bytes20 newP, bytes20 newRoot, uint256 n) public view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(ROTATE_TYPEHASH, newP, newRoot, n));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// The second word of the message: the key epoch in its first 8 bytes, the rest zero (the verifier requires it).
    function messageTail() public view returns (bytes32) {
        return bytes32(bytes8(keyEpoch));
    }

    // ------------------------------------------------------------------ verification

    function _authorize(bytes32 m0, bytes calldata sig) internal view {
        // The verifier returns false for a bad signature and reverts on malformed calldata: both are a rejection.
        (bool ok, bytes memory ret) = address(verifier).staticcall(
            abi.encodeCall(ILeanSphincs.verify, (bytes32(pkP), bytes32(pkRoot), m0, messageTail(), sig))
        );
        if (!ok || ret.length != 32 || abi.decode(ret, (uint256)) != 1) revert InvalidSignature();
    }

    /// Refuses a verifier unless it is the pinned build and answers the known-answer test. The test runs first, and
    /// catches a wrong address, a broken or incompatible build, or a chain whose EVM runs it differently. The code
    /// hash then catches what answers correctly today but could change: a proxy or a wrapper around a real verifier.
    function _checkVerifier(ILeanSphincs v) private view {
        bytes memory sig = VerifierPin.KAT_SIG;
        if (!_accepts(v, sig)) revert UntrustedVerifier();
        sig[0] ^= 0x01;
        if (_accepts(v, sig)) revert UntrustedVerifier();
        if (address(v).codehash != VerifierPin.CODEHASH) revert UntrustedVerifier();
    }

    function _accepts(ILeanSphincs v, bytes memory sig) private view returns (bool) {
        (bool ok, bytes memory ret) = address(v).staticcall(
            abi.encodeCall(ILeanSphincs.verify, (VerifierPin.KAT_P, VerifierPin.KAT_ROOT, VerifierPin.KAT_M0, VerifierPin.KAT_M1, sig))
        );
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }
}
