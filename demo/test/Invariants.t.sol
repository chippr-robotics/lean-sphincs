// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {QuantumVault} from "../src/QuantumVault.sol";
import {Fixtures as F} from "./Fixtures.sol";
import {VaultBase} from "./Base.sol";

/// Drives the vault with random sequences of actions: every signed action of the fixtures, in any order, mutated or
/// not, with tampered arguments, interleaved with recoveries (started, withdrawn, completed, attempted by strangers),
/// deposits, hook calls and the passing of time. Ghost variables record what was legitimately authorized;
/// VaultInvariants checks the vault against them after every call.
contract Handler is VaultBase {
    address public constant RECOVERY = address(uint160(0x7ec0));
    uint64 public constant DELAY = 2 days;

    enum Kind {
        Execute,
        Cancel,
        Rotate
    }

    struct Signed {
        Kind kind;
        uint256 nonce;      // the nonce it is signed for
        address to;
        uint256 value;
        bytes20 p;
        bytes20 root;
        bytes sig;
    }

    // The pool's honest paths: {EXEC0 | CANCEL0} -> ROTATE1 -> {EXEC2_B | CANCEL2_B} -> ROTATE3_TO_C.
    uint256 public constant EXEC2_A = 4;        // signed by the retired key A: must never succeed
    uint256 public constant ROTATE3_TO_A = 7;   // validly signed, back to the retired key A: must never succeed

    QuantumVault public immutable vault;
    Signed[] internal pool;
    uint256[] public successes;     // per pool entry

    uint256 public ghostDeposits;
    uint256 public ghostPaidToBob;
    uint256 public ghostActions;
    uint256 public ghostRotations;
    bool public ghostForgery;       // a mutated or tampered signature authorized something
    bool public ghostLate;          // a transfer executed after its deadline
    bytes20 public ghostKeyP;       // the key the vault should have
    uint256 public ghostRecoveries;
    uint256 internal ghostInitiatedAt;
    bool public ghostEarly;         // a recovery completed before its delay
    bool public ghostStranger;      // someone other than the recovery address started or withdrew a recovery
    bool public ghostVetoIgnored;   // a signed cancel or a rotation left a recovery pending
    bool public ghostReinstalled;   // a key was installed a second time
    mapping(bytes20 => bool) internal installed;

    constructor(QuantumVault v) {
        vault = v;
        ghostKeyP = F.KEY_A_P;
        installed[F.KEY_A_P] = true;
        pool.push(Signed(Kind.Execute, 0, F.BOB, 1 ether, 0, 0, F.EXEC0));                // 0
        pool.push(Signed(Kind.Cancel, 0, address(0), 0, 0, 0, F.CANCEL0));               // 1
        pool.push(Signed(Kind.Rotate, 1, address(0), 0, F.KEY_B_P, F.KEY_B_ROOT, F.ROTATE1)); // 2: A -> B
        pool.push(Signed(Kind.Execute, 2, F.BOB, 2 ether, 0, 0, F.EXEC2_B));              // 3
        pool.push(Signed(Kind.Execute, 2, F.BOB, 2 ether, 0, 0, F.EXEC2_A));              // 4: retired key A
        pool.push(Signed(Kind.Cancel, 2, address(0), 0, 0, 0, F.CANCEL2_B));             // 5
        pool.push(Signed(Kind.Rotate, 3, address(0), 0, F.KEY_C_P, F.KEY_C_ROOT, F.ROTATE3_TO_C)); // 6: B -> C
        pool.push(Signed(Kind.Rotate, 3, address(0), 0, F.KEY_A_P, F.KEY_A_ROOT, F.ROTATE3_TO_A)); // 7: B -> A
        successes = new uint256[](pool.length);
    }

    function poolSize() external view returns (uint256) {
        return pool.length;
    }

    /// Steers the campaign along an honest path: submits one of the signed actions due at the current nonce, so that
    /// the deep states (cancelled or paid, rotated, rotated again) are reached and attacked. Unsteered, four specific
    /// calls in a row are rarely drawn.
    function advance(uint256 choice, bool mutate, uint256 pos) external {
        uint256 n = vault.nonce();
        uint256[] memory due = new uint256[](pool.length);
        uint256 count;
        for (uint256 i = 0; i < pool.length; i++) {
            if (pool[i].nonce == n) due[count++] = i;
        }
        if (count > 0) submit(due[choice % count], mutate, pos);
    }

    function submit(uint256 which, bool mutate, uint256 pos) public {
        which %= pool.length;
        Signed memory s = pool[which];
        bytes memory sig = bytes.concat(s.sig);
        if (mutate) sig[pos % sig.length] ^= 0x01;
        bytes memory call = s.kind == Kind.Rotate
            ? rotateCall(s.p, s.root, sig)
            : s.kind == Kind.Cancel ? cancelCall(sig) : execCall(s.to, s.value, "", sig);
        if (attempt(address(vault), call) != 0) return;
        if (mutate) ghostForgery = true;
        successes[which] += 1;
        ghostActions += 1;
        if (s.kind == Kind.Rotate) {
            ghostRotations += 1;
            install(s.p);
        }
        if (s.kind != Kind.Execute && pendingReadyAt() != 0) ghostVetoIgnored = true;
        if (s.kind == Kind.Execute) {
            ghostPaidToBob += s.value;
            if (block.timestamp > F.DEADLINE) ghostLate = true;
        }
    }

    function submitTampered(uint256 which, address to, uint96 value) external {
        Signed memory s = pool[which % pool.length];
        if (s.kind != Kind.Execute || (to == s.to && value == s.value)) return;
        if (attempt(address(vault), execCall(to, value, "", s.sig)) == 0) ghostForgery = true;
    }

    // ---------------------------------------------------------------- recovery

    function install(bytes20 p) internal {
        if (installed[p]) ghostReinstalled = true;
        installed[p] = true;
        ghostKeyP = p;
    }

    function pendingReadyAt() internal view returns (uint64 t) {
        (, t,) = vault.pendingRecovery();
    }

    function key(uint256 which) internal pure returns (bytes20, bytes20) {
        which %= 3;
        return which == 0 ? (F.KEY_A_P, F.KEY_A_ROOT) : which == 1 ? (F.KEY_B_P, F.KEY_B_ROOT) : (F.KEY_C_P, F.KEY_C_ROOT);
    }

    /// The recovery address starts a recovery to key A, B or C (A, and whichever is installed, must be refused).
    function recover(uint256 which) external {
        (bytes20 p, bytes20 root) = key(which);
        vm.prank(RECOVERY);
        if (attempt(address(vault), abi.encodeCall(QuantumVault.initiateRecovery, (p, root))) == 0) {
            ghostInitiatedAt = block.timestamp;
        }
    }

    function withdrawRecovery() external {
        vm.prank(RECOVERY);
        attempt(address(vault), abi.encodeCall(QuantumVault.cancelRecovery, ()));
    }

    /// Anyone else tries to start or withdraw a recovery.
    function strangerRecovers(address caller, uint256 which, bool withdraw) external {
        if (caller == RECOVERY) return;
        (bytes20 p, bytes20 root) = key(which);
        vm.prank(caller);
        bytes memory call = withdraw
            ? abi.encodeCall(QuantumVault.cancelRecovery, ())
            : abi.encodeCall(QuantumVault.initiateRecovery, (p, root));
        if (attempt(address(vault), call) == 0) ghostStranger = true;
    }

    function completeRecovery() external {
        (bytes20 p,,) = vault.pendingRecovery();
        if (attempt(address(vault), abi.encodeCall(QuantumVault.completeRecovery, ())) != 0) return;
        if (block.timestamp < ghostInitiatedAt + DELAY) ghostEarly = true;
        ghostActions += 1;      // a recovery uses up a nonce, as a rotation does
        ghostRotations += 1;
        ghostRecoveries += 1;
        install(p);
    }

    /// Time passes: up to 5 days per call, so that about half the runs cross the transfers' deadline (11.6 days in)
    /// with transfers still unspent. (With 1 day, no run crossed it: removing the deadline check went unnoticed.)
    function wait(uint256 secondsLater) external {
        vm.warp(block.timestamp + secondsLater % 5 days);
    }

    function deposit(uint96 amount) external {
        vm.deal(address(this), amount);
        (bool ok,) = address(vault).call{value: amount}("");
        require(ok);
        ghostDeposits += amount;
    }

    uint256 public hookCalls;

    function callHooks(address op, uint256 id, bytes calldata data) external {
        hookCalls += 1;
        vault.onERC721Received(op, address(this), id, data);
        vault.onERC1155Received(op, address(this), id, id, data);
    }
}

contract VaultInvariants is VaultBase {
    QuantumVault vault;
    Handler handler;

    function setUp() public {
        deployVerifier();
        vault = deployWithRecovery(F.VAULT, verifier, 5, address(uint160(0x7ec0)), 2 days, "");
        handler = new Handler(vault);
        require(handler.RECOVERY() == vault.recovery() && handler.DELAY() == vault.recoveryDelay());
    }

    /// Foundry's invariant fuzzer calls only the handler (forge-std's StdInvariant spells this the same way).
    function targetContracts() public view returns (address[] memory t) {
        t = new address[](1);
        t[0] = address(handler);
    }

    /// No mutated or tampered signature ever authorizes anything.
    function invariant_no_forgery() public view {
        require(!handler.ghostForgery(), "a forged or tampered signature authorized an action");
    }

    /// Value leaves the vault only as signed: balance = funding + deposits - signed withdrawals.
    function invariant_balance_matches_signed_withdrawals() public view {
        require(address(vault).balance == 10 ether + handler.ghostDeposits() - handler.ghostPaidToBob(), "unaccounted value moved");
        require(F.BOB.balance == handler.ghostPaidToBob(), "Bob was paid outside a signed action");
    }

    /// The nonce counts exactly the authorized actions, cancels and recoveries included.
    function invariant_nonce_counts_authorized_actions() public view {
        require(vault.nonce() == handler.ghostActions());
    }

    /// Each signed action takes effect at most once, however often and in whatever order it is replayed.
    function invariant_each_signed_action_at_most_once() public view {
        for (uint256 i = 0; i < handler.poolSize(); i++) require(handler.successes(i) <= 1, "a signed action took effect twice");
    }

    /// Of the signatures issued for one nonce, at most one takes effect: a cancel and a transfer exclude each other.
    function invariant_one_action_per_nonce() public view {
        require(handler.successes(0) + handler.successes(1) <= 1, "nonce 0 authorized two actions");
        require(handler.successes(3) + handler.successes(4) + handler.successes(5) <= 1, "nonce 2 authorized two actions");
        require(handler.successes(6) + handler.successes(7) <= 1, "nonce 3 authorized two actions");
    }

    /// A key's signatures stop working when it is rotated out, and a retired key is never installed again.
    function invariant_retired_key_never_authorizes() public view {
        require(handler.successes(handler.EXEC2_A()) == 0, "a signature of the retired key authorized an action");
        require(handler.successes(handler.ROTATE3_TO_A()) == 0, "the retired key was installed again");
    }

    /// The key and the epoch follow the rotations and recoveries that took effect, and no key is installed twice.
    function invariant_key_follows_rotations_and_recoveries() public view {
        require(vault.keyEpoch() == handler.ghostRotations());
        require(vault.pkP() == handler.ghostKeyP());
        require(!handler.ghostReinstalled(), "a key was installed twice");
    }

    /// A recovery completes only after the vault's delay.
    function invariant_recovery_respects_its_delay() public view {
        require(!handler.ghostEarly(), "a recovery completed early");
    }

    /// Only the recovery address starts or withdraws a recovery.
    function invariant_only_the_recovery_address_recovers() public view {
        require(!handler.ghostStranger(), "a stranger started or withdrew a recovery");
    }

    /// The key's veto always wins: after a signed cancel or a rotation, no recovery is pending.
    function invariant_the_key_vetoes_recovery() public view {
        require(!handler.ghostVetoIgnored(), "a recovery survived the key's veto");
    }

    /// No transfer executes after its deadline.
    function invariant_no_transfer_after_its_deadline() public view {
        require(!handler.ghostLate(), "a transfer executed after its deadline");
    }

    /// The on-chain backstop: an execute or a cancel never uses the last use of a key.
    function invariant_key_uses_below_limit() public view {
        require(vault.keyUses() < vault.maxUsesPerKey());
    }

    /// Not an invariant: checks that the handler's steering reaches the deepest state, so the campaign attacks it.
    /// (A canary invariant `nonce < 4` fails within the default runs; without `advance` it never did.)
    function test_handler_reaches_the_deepest_state() public {
        for (uint256 i = 0; i < 4; i++) handler.advance(0, false, 0);
        require(vault.nonce() == 4 && vault.keyEpoch() == 2 && vault.pkP() == F.KEY_C_P && handler.ghostPaidToBob() == 3 ether);
    }

    /// Not an invariant: the handler's recovery path (pay, recover to B, wait, complete, pay with B) works, so the
    /// campaign can take it. (A canary invariant `ghostRecoveries == 0` fails within the default runs.)
    function test_handler_reaches_a_completed_recovery() public {
        handler.advance(0, false, 0);
        handler.recover(1);
        handler.wait(2 days);
        handler.completeRecovery();
        handler.advance(0, false, 0);
        require(handler.ghostRecoveries() == 1 && vault.nonce() == 3 && vault.pkP() == F.KEY_B_P);
        require(handler.ghostPaidToBob() == 3 ether);
    }
}
