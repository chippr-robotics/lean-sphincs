#!/usr/bin/env python3
"""A quantum-safe custody vault on a local chain, end to end, in five acts.

    python3 walkthrough.py            runs it (starts anvil on port 8547 unless a node is already there)
    python3 walkthrough.py --step     pauses between acts, for a live demo

Act 1  Key ceremony and deployment: a leanSPHINCS key, deterministic infrastructure, and a vault from the factory.
Act 2  A withdrawal: policy approval, signing, relaying, on-chain verification.
Act 3  Attacks that fail: replay, tampering, another vault, a bit flip, takeovers, and requests the policy refuses.
Act 4  Key lifecycle: the signing limit, a lost signature, rotation to a new key.
Act 5  Recovery: the monitor vetoes a hostile recovery, then a lost key is recovered by 2 of 3 guardians.

DEMO ONLY: leanSPHINCS is under audit and none of this is production code.
"""

import argparse
import atexit
import os
import shutil
import subprocess
import sys
import time

import custody
from chain import CREATE2_DEPLOYER, Chain, Reverted, address_of, calldata, encode
from custody import CustodySigner, Domain, RequestRefused, keccak256
from monitor import Monitor

HERE = os.path.dirname(os.path.abspath(__file__))
ETHER = 10**18
DAY = 24 * 3600
LIMIT = 5   # signing requests per key in the demo (production: up to 130,642 for the standard profile)
VALIDITY = 600      # seconds a withdrawal signature stays valid (its deadline)
RECOVERY_DELAY = 2 * DAY
EXECUTE = "execute(address,uint256,bytes,uint256,bytes)"
VAULT_PARAMS = "bytes20,bytes20,uint64,address,uint64,bytes,uint256"   # QuantumVaultFactory.createVault

# ---------------------------------------------------------------- output


def act(n, title, step):
    if step:
        input("\n[Enter] ")
    print(f"\n{'=' * 78}\nACT {n}  {title}\n{'=' * 78}")


def say(msg=""):
    print(f"  {msg}")


def good(msg):
    print(f"  ✔ {msg}")


def eth(wei):
    return f"{wei / ETHER:g} ETH"


def short(x):
    h = x.hex() if isinstance(x, bytes) else x
    return h[:10] + "…" + h[-8:] if len(h) > 24 else h


# ---------------------------------------------------------------- the custodian's off-chain pieces


class PolicyRejected(Exception):
    pass


class Policy:
    """The approval rules a request passes before the signer is asked: only approved requests cost a signature."""

    def __init__(self, allowlist, per_tx_cap):
        self.allowlist, self.cap = {a.lower() for a in allowlist}, per_tx_cap

    def approve(self, to, value):
        if to.lower() not in self.allowlist:
            raise PolicyRejected(f"{to} is not an approved destination")
        if value > self.cap:
            raise PolicyRejected(f"{eth(value)} is over the per-transaction cap of {eth(self.cap)}")


class Desk:
    """The withdrawal desk: policy, signer, relayer and the vault, wired together."""

    def __init__(self, chain, signer, policy, vault, relayer):
        self.chain, self.signer, self.policy, self.vault, self.relayer = chain, signer, policy, vault, relayer

    def read(self, fn, vault=None):
        return int.from_bytes(self.chain.call(vault or self.vault, calldata(fn + "()")), "big")

    def domain(self):
        return Domain(self.chain.chain_id, self.vault, self.read("keyEpoch"))

    def pending_recovery(self):
        """The recovery under way: (new key, readyAt), or None."""
        ret = self.chain.call(self.vault, calldata("pendingRecovery()"))
        ready = int.from_bytes(ret[32:64], "big")
        return (ret[:20] + ret[64:84], ready) if ready else None

    def withdraw(self, key_id, to, value, data=b"", submit=True):
        """Policy, then signature, then (if `submit`) the relayed transaction. Returns the signature, the calldata
        and the deadline."""
        self.policy.approve(to, value)
        good(f"policy approves {eth(value)} to {to}")
        n, domain = self.read("nonce"), self.domain()
        deadline = self.chain.timestamp() + VALIDITY
        started = time.time()
        sig = self.signer.sign_execute(key_id, domain, to, value, data, n, deadline)
        st = self.signer.status(key_id)
        good(f"signer: request {st['requests']}/{st['limit']} for {key_id}, nonce {n}, epoch {domain.key_epoch}, "
             f"valid {VALIDITY // 60} min: {len(sig):,}-byte signature in {time.time() - started:.1f}s")
        # The signer computed the message itself; the vault must agree, or the signature would be useless.
        mine = custody.execute_message(domain, to, value, data, n, deadline)[:32]
        theirs = self.chain.call(self.vault, calldata("executeDigest(address,uint256,bytes,uint256,uint256)",
                                                      to, value, data, n, deadline))
        assert mine == theirs, "the signer and the vault disagree on the message"
        cd = calldata(EXECUTE, to, value, data, deadline, sig)
        if submit:
            r = self.chain.send(self.relayer, self.vault, cd)
            good(f"relayer submits it: block {int(r['blockNumber'], 16)}, gas used {int(r['gasUsed'], 16):,} "
                 f"(calldata {len(cd):,} bytes)")
        return sig, cd, deadline

    def configure(self, key_id, data):
        """A signed execute of `data` on the vault itself (its own settings, such as setRecovery). It moves no
        assets, so it is not the withdrawal policy's to approve."""
        n, domain = self.read("nonce"), self.domain()
        deadline = self.chain.timestamp() + VALIDITY
        sig = self.signer.sign_execute(key_id, domain, self.vault, 0, data, n, deadline)
        return self.chain.send(self.relayer, self.vault, calldata(EXECUTE, self.vault, 0, data, deadline, sig))

    def expect_refusal(self, what, cd, vault=None):
        try:
            self.chain.call(vault or self.vault, cd, self.relayer)
        except Reverted as e:
            good(f"{what}: refused on chain ({e.name})")
            return
        raise SystemExit(f"FAILED: {what} was accepted")


# ---------------------------------------------------------------- the node


def foundry(tool):
    return shutil.which(tool) or os.path.expanduser(f"~/.foundry/bin/{tool}")


def start_node(chain, port):
    if chain.alive():
        say(f"using the node at {chain.url}")
        return
    node = subprocess.Popen([foundry("anvil"), "--port", str(port), "--silent"])
    atexit.register(node.terminate)
    for _ in range(100):
        if chain.alive():
            say(f"started anvil on port {port}")
            return
        time.sleep(0.1)
    raise SystemExit("anvil did not start")


# ---------------------------------------------------------------- the acts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8547)
    ap.add_argument("--step", action="store_true", help="pause between acts")
    args = ap.parse_args()

    print(__doc__.split("\n")[0])
    if not custody.FAST:
        say("pycryptodome not found (run ./setup.sh): the pure-Python Keccak makes each key take minutes")
    subprocess.run([foundry("forge"), "build", "--quiet"], cwd=HERE, check=True)
    chain = Chain(f"http://127.0.0.1:{args.port}")
    start_node(chain, args.port)
    chain.connect()
    treasury, bob, mallory, relayer = chain.accounts[0], chain.accounts[1], chain.accounts[2], chain.accounts[9]

    guardian_accounts = chain.accounts[3:6]     # three officers; any two can recover

    state = os.path.join(HERE, ".state")
    shutil.rmtree(state, ignore_errors=True)            # the demo's signer starts empty on every run
    signer = CustodySigner(state, log=print, clock=chain.timestamp)

    # ------------------------------------------------------------ act 1
    act(1, "Key ceremony and deployment", args.step)
    started = time.time()
    pk_a = signer.create_key("vault-key-A", limit=LIMIT)
    good(f"generated leanSPHINCS key A in {time.time() - started:.1f}s (standard profile)")
    say(f"public key  {pk_a.hex()}  (40 bytes: P || root)")
    say("secret      a 32-byte seed; everything else is derived from it. Back it up like any seed (HSM, shards).")
    say(f"limit       {LIMIT} signing requests in this demo; {custody.PROVEN_LIMITS[custody.STANDARD]:,} proven for the profile")
    say("")
    say(f"Infrastructure, deployed once per chain through the deterministic-deployment proxy ({short(CREATE2_DEPLOYER)}):")
    say("same bytecode and salt, so the same addresses on every EVM chain.")
    verifier = chain.deploy2(treasury, "LeanSphincs.sol/LeanSphincs.json")
    good(f"verifier         {verifier}  (evm/src/LeanSphincs.sol, unchanged)")
    try:
        chain.deploy(treasury, "QuantumVault.sol/QuantumVault.json", encode(["address"], [mallory]))
        raise SystemExit("FAILED: a vault singleton was deployed with a wrong verifier")
    except Reverted as e:
        good(f"a vault singleton pointed at the wrong verifier address: refused at deployment ({e.name})")
    singleton = chain.deploy2(treasury, "QuantumVault.sol/QuantumVault.json", encode(["address"], [verifier]))
    good(f"vault singleton  {singleton}  (checked the verifier: pinned code hash, known-answer signature)")
    factory = chain.deploy2(treasury, "QuantumVaultFactory.sol/QuantumVaultFactory.json", encode(["address"], [singleton]))
    good(f"vault factory    {factory}  (EIP-1167 clones at CREATE2 addresses, as Safe's proxy factory)")
    guardians = chain.deploy2(treasury, "GuardianRecovery.sol/GuardianRecovery.json")
    good(f"guardian module  {guardians}  (M-of-N recovery, shared by every vault that names it)")

    say("")
    setup = encode(["address[]", "uint256"], [guardian_accounts, 2])
    params = [pk_a[:20], pk_a[20:], LIMIT, guardians, RECOVERY_DELAY, setup]
    say(f"The client's vault: key A, at most {LIMIT} uses per key, recovery by 2 of 3 guardians after {RECOVERY_DELAY // DAY} days.")
    vault = address_of(chain.call(factory, calldata(f"vaultAddress({VAULT_PARAMS})", *params, 0)))
    good(f"its address, computed before it exists: {vault} (it commits to every parameter)")
    chain.send(treasury, vault, value=10 * ETHER)
    good(f"the client funds that address first: {eth(chain.balance(vault))}, no code there yet ({len(chain.code(vault))} bytes)")
    r = chain.send(relayer, factory, calldata(f"createVault({VAULT_PARAMS})", *params, 0))
    assert chain.code(vault), "the factory did not create the vault where it said"
    good(f"anyone creates it there (the relayer did): a {len(chain.code(vault))}-byte clone, gas used {int(r['gasUsed'], 16):,}")
    good("its only owner is key A, there is no ECDSA owner")
    chain.send(relayer, factory, calldata(f"createVault({VAULT_PARAMS})", *params, 0))
    good("creating it again changes nothing: a front-runner can only create the vault exactly as the client asked")
    vault2 = address_of(chain.call(factory, calldata(f"vaultAddress({VAULT_PARAMS})", *params, 1)))
    chain.send(relayer, factory, calldata(f"createVault({VAULT_PARAMS})", *params, 1))
    good(f"a second vault at {vault2} under the same key (salt nonce 1), to show signatures cannot cross")

    policy = Policy(allowlist=[bob], per_tx_cap=5 * ETHER)
    desk = Desk(chain, signer, policy, vault, relayer)
    say(f"policy: destinations {{Bob {bob}}}, at most {eth(policy.cap)} per transaction")
    say(f"relayer {relayer}: any account may relay; authority comes only from the signature")
    say("")
    say("The veto monitor (monitor.py) watches the vault for recoveries the desk did not start:")
    monitor_dir = os.path.join(state, "monitor")
    monitor = Monitor(chain, signer, relayer, monitor_dir, log=print)
    monitor.watch(vault)

    # ------------------------------------------------------------ act 2
    act(2, "A withdrawal: 1 ETH to Bob", args.step)
    bob_before = chain.balance(bob)
    sig0, cd0, deadline0 = desk.withdraw("vault-key-A", bob, 1 * ETHER)
    good(f"Bob received {eth(chain.balance(bob) - bob_before)}; vault holds {eth(chain.balance(vault))}")
    say(f"vault nonce {desk.read('nonce')}, key uses on chain {desk.read('keyUses')}")

    # ------------------------------------------------------------ act 3
    act(3, "Attacks that fail", args.step)
    desk.expect_refusal("the same transaction, replayed", cd0)
    desk.expect_refusal("the signature with the amount raised to 5 ETH",
                        calldata(EXECUTE, bob, 5 * ETHER, b"", deadline0, sig0))
    desk.expect_refusal("the signature redirected to Mallory",
                        calldata(EXECUTE, mallory, 1 * ETHER, b"", deadline0, sig0))
    desk.expect_refusal("the signature with its deadline extended by a day",
                        calldata(EXECUTE, bob, 1 * ETHER, b"", deadline0 + 86400, sig0))
    flipped = bytearray(sig0)
    flipped[3000] ^= 1
    desk.expect_refusal("the signature with one bit flipped",
                        calldata(EXECUTE, bob, 1 * ETHER, b"", deadline0, bytes(flipped)))
    desk.expect_refusal("the signature submitted to the second vault (same key, same nonce)", cd0, vault2)
    mallory_key = keccak256(b"mallory's key") + bytes(8)
    desk.expect_refusal("Mallory initializes the vault again, with her key",
                        calldata("initialize(bytes20,bytes20,uint64,address,uint64,bytes)",
                                 mallory_key[:20], mallory_key[20:], LIMIT, mallory, RECOVERY_DELAY, b""))
    desk.expect_refusal("Mallory makes herself the recovery address",
                        calldata("setRecovery(address,uint64,bytes)", mallory, RECOVERY_DELAY, b""))
    desk.expect_refusal("Mallory starts a recovery to her key",
                        calldata("initiateRecovery(bytes20,bytes20)", mallory_key[:20], mallory_key[20:]))
    used = signer.status("vault-key-A")["requests"]
    for to, value, who in ((mallory, 1 * ETHER, "Mallory"), (bob, 20 * ETHER, "Bob")):
        try:
            desk.withdraw("vault-key-A", to, value)
            raise SystemExit("FAILED: the policy approved a bad request")
        except PolicyRejected as e:
            good(f"{eth(value)} to {who}: refused by policy ({e}), never signed")
    try:
        signer.sign_execute("vault-key-A", Domain(1, vault, 0), bob, ETHER, b"", 1, chain.timestamp() + VALIDITY)
        raise SystemExit("FAILED: the demo signer signed for mainnet")
    except RequestRefused as e:
        good(f"the same request for chain 1 (mainnet): refused by the demo signer ({e.args[0].split(':')[0]})")
    assert signer.status("vault-key-A")["requests"] == used
    say(f"signing requests used: still {used}: refused requests cost no signature")

    # ------------------------------------------------------------ act 4
    act(4, "Key lifecycle: the signing limit and rotation", args.step)
    say("Every signing request counts against the key's limit, whether or not its signature reaches the chain.")
    desk.withdraw("vault-key-A", bob, ETHER // 2)
    say("")
    say("A signature is made, then the relayer crashes and never submits it:")
    _, cd_lost, _ = desk.withdraw("vault-key-A", bob, ETHER // 4, submit=False)
    say(f"The desk cannot tell whether it went out. It waits out the deadline ({VALIDITY // 60} min; here the node's")
    say("clock is moved forward). A signed cancel would retire it at once, at the cost of a request.")
    chain.advance(VALIDITY + 1)
    desk.expect_refusal("the lost signature, found and submitted after its deadline", cd_lost)
    say("")
    say("Now certain the lost signature is dead, the desk re-signs the withdrawal and it lands:")
    desk.withdraw("vault-key-A", bob, ETHER // 4)
    st = signer.status("vault-key-A")
    say(f"signer counted {st['requests']} requests; the vault saw {desk.read('keyUses')} uses: "
        "the signer's count is the one that bounds security")
    say("")
    try:
        desk.withdraw("vault-key-A", bob, ETHER // 10)
        raise SystemExit("FAILED: the signer exceeded its limit")
    except RequestRefused as e:
        good(f"another withdrawal with key A: refused by the signer ({e})")

    say("")
    say("Rotation, signed with key A's last request:")
    started = time.time()
    pk_b = signer.create_key("vault-key-B", limit=LIMIT)
    good(f"generated key B in {time.time() - started:.1f}s: {short(pk_b)}")
    n = desk.read("nonce")
    sig = signer.sign_rotate("vault-key-A", desk.domain(), pk_b, n)
    r = chain.send(relayer, vault, calldata("rotateKey(bytes20,bytes20,bytes)", pk_b[:20], pk_b[20:], sig))
    good(f"vault rotated to key B: epoch {desk.read('keyEpoch')}, gas used {int(r['gasUsed'], 16):,}")
    try:
        signer.sign_execute("vault-key-A", desk.domain(), bob, ETHER, b"", desk.read("nonce"), chain.timestamp() + VALIDITY)
        raise SystemExit("FAILED: the retired key signed")
    except RequestRefused as e:
        good(f"key A: {e}")
    try:
        signer.sign_rotate("vault-key-B", desk.domain(), pk_a, desk.read("nonce"))
        raise SystemExit("FAILED: the signer signed a rotation back to a retired key")
    except RequestRefused as e:
        good(f"a rotation back to key A: refused by the signer ({e})")
    desk.expect_refusal("a rotation back to key A, even if it were signed",
                        calldata("rotateKey(bytes20,bytes20,bytes)", pk_a[:20], pk_a[20:], b""))
    say("")
    desk.withdraw("vault-key-B", bob, 1 * ETHER)

    # ------------------------------------------------------------ act 5
    act(5, "Recovery: guardians, the delay, and the monitor's veto", args.step)
    say(f"The vault's guardians: 2 of {len(guardian_accounts)} officers' accounts, then a {RECOVERY_DELAY // DAY}-day delay. Their ECDSA keys are")
    say("not quantum-safe; the delay and the vault key's veto are what make that acceptable. (A guardian can")
    say("also be a QuantumVault, approving by a signed execute: test/Recovery.t.sol.)")

    def approve(guardian, pk):
        return chain.send(guardian, guardians, calldata("approve(address,bytes20,bytes20)", vault, pk[:20], pk[20:]))

    say("")
    say("Two guardians' keys are stolen (or forged with a quantum computer). The first approves Mallory's key,")
    say("and the monitor's next poll reports it, before any recovery has started:")
    approve(guardian_accounts[0], mallory_key)
    monitor.poll()
    approve(guardian_accounts[1], mallory_key)
    _, ready = desk.pending_recovery()
    good(f"the second approval reaches the threshold: recovery to Mallory's key starts, ready in "
         f"{(ready - chain.timestamp()) / DAY:.1f} days")
    say("The monitor's next poll finds it in the vault's storage, and vetoes it with the vault's key, unprompted:")
    alerts = monitor.poll()
    assert desk.pending_recovery() is None and any("vetoed" in a["message"] for a in alerts), "the monitor did not veto"
    good(f"recovery vetoed; key B has used {signer.status('vault-key-B')['requests']} of its {LIMIT} requests")
    desk.expect_refusal("Mallory completes her recovery anyway", calldata("completeRecovery()"))
    say("")
    say("As the alert says, the desk replaces the compromised guardians (F-9); otherwise they could start a new")
    say("recovery after every veto, and each veto costs the key a use. Key B signs the new set:")
    new_guardians = [guardian_accounts[2]] + chain.accounts[6:8]
    r = desk.configure("vault-key-B", calldata("setRecovery(address,uint64,bytes)", guardians, RECOVERY_DELAY,
                                               encode(["address[]", "uint256"], [new_guardians, 2])))
    good(f"a signed execute of setRecovery: guardians 1 and 2 are out, 2 new officers are in, gas used "
         f"{int(r['gasUsed'], 16):,}")
    monitor.poll()

    say("")
    say("Later, key B's HSM fails and there is no backup: the vault's key is lost.")
    signer.mark_lost("vault-key-B")
    started = time.time()
    pk_c = signer.create_key("vault-key-C", limit=LIMIT)
    good(f"the desk generates key C in {time.time() - started:.1f}s: {short(pk_c)}")
    say("and tells the monitor to expect a recovery to it, so that its own recovery is not vetoed:")
    monitor.expect(vault, pk_c, "vault-key-C")
    approve(new_guardians[0], pk_c)
    approve(new_guardians[1], pk_c)
    good("two of the new guardians approve key C: recovery starts")
    monitor.poll()
    desk.expect_refusal("completing it at once", calldata("completeRecovery()"))
    chain.advance(RECOVERY_DELAY)
    say(f"{RECOVERY_DELAY // DAY} days pass (the node's clock is moved forward). The monitor is restarted during the wait;")
    say("its state, the expected recovery included, is on disk:")
    monitor = Monitor(chain, signer, relayer, monitor_dir, log=print)
    monitor.poll()
    r = chain.send(relayer, vault, calldata("completeRecovery()"))
    good(f"anyone completes it: the vault is on key C, epoch {desk.read('keyEpoch')}, gas used {int(r['gasUsed'], 16):,}")
    monitor.poll()
    desk.expect_refusal("a rotation back to key B, the lost key", calldata("rotateKey(bytes20,bytes20,bytes)",
                                                                           pk_b[:20], pk_b[20:], b""))
    say("")
    desk.withdraw("vault-key-C", bob, 1 * ETHER)

    # ------------------------------------------------------------ summary
    print(f"\n{'=' * 78}\nSUMMARY\n{'=' * 78}")
    say(f"vault {vault}: {eth(chain.balance(vault))}, nonce {desk.read('nonce')}, key epoch {desk.read('keyEpoch')}")
    say(f"Bob received {eth(chain.balance(bob) - bob_before)} in total")
    for k in ("vault-key-A", "vault-key-B", "vault-key-C"):
        s = signer.status(k)
        say(f"{k}: {s['status']:8} {s['requests']}/{s['limit']} signing requests  {short(s['public_key'])}")
    say(f"audit log of every signing request: {os.path.join(state, 'audit.jsonl')}")
    say(f"the monitor's alerts: {os.path.join(monitor_dir, 'alerts.jsonl')}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
