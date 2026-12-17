#!/usr/bin/env python3
"""The recovery veto monitor: it watches QuantumVaults for recoveries the desk did not start, and vetoes them with
the vault's own key (SECURITY.md, F-8).

A vault's recovery address (guardians, roles, a Safe) can start a recovery to a new key, and after the vault's delay
anyone can install it. If that address's authority rests on ECDSA, a quantum attacker who forges enough of its keys
can start a recovery to a key the attacker holds. The vault's key vetoing within the delay is what stops it. This
process makes sure the veto happens, and does not rely on someone reading the right log in time.

    python3 monitor.py --vault 0x… [--vault 0x…]          polls every --interval seconds (see --help)
    python3 monitor.py --vault 0x… --once                  one poll, then exits

Each poll:
1. Reads the new logs of the watched vaults and their recovery modules, and reports them. A guardian approving a
   key the desk does not hold is an early warning, before any recovery starts.
2. Reads each vault's pending recovery from its storage. The storage decides, not the logs: a log the monitor missed
   (it was down, the node dropped it, a reorg moved it) cannot hide a recovery.
3. Vetoes every pending recovery the desk did not announce with `expect()`. It uses the vault's current key: a
   signed `cancel` if the key has a use to spare, or else a rotation to a new key (which vetoes too, and keeps the
   vault usable). The signed veto is saved before it is relayed. A retry after a crash or a failed relay re-sends
   it, rather than spending another of the key's signing requests.
4. If it cannot veto (the vault's key is lost, retired, or held by another signer), it escalates. It retries on every
   poll and reports the time left before anyone can complete the recovery.

The desk announces, with `expect()`, a recovery to a key its own signer holds. Such a recovery cannot give the vault
away, whoever started it.

Run one monitor per signer: two would both sign vetoes, and the second would spend a signing request for nothing. A
veto by `cancel` uses up the vault's current nonce, so it also retires any withdrawal signed but not yet landed.

DEMO ONLY: alerts go to a log callback and to alerts.jsonl. Production pages someone, and reads logs in bounded block
ranges from more than one node.
"""

import argparse
import json
import os
import sys
import time

from chain import Chain, Reverted, address_of, calldata, topic
from custody import CustodySigner, Domain, RequestRefused

HERE = os.path.dirname(os.path.abspath(__file__))
DAY = 24 * 3600
ZERO = "0x" + "00" * 20
INFO, WARNING, CRITICAL = "info", "warning", "critical"

RECOVERY_INITIATED = topic("RecoveryInitiated(bytes20,bytes20,uint64)")
RECOVERY_CANCELLED = topic("RecoveryCancelled()")
RECOVERY_COMPLETED = topic("RecoveryCompleted(bytes20,bytes20)")
RECOVERY_CHANGED = topic("RecoveryChanged(address,uint64)")
APPROVED = topic("Approved(address,address,bytes20,bytes20,uint256)")     # GuardianRecovery
REVOKED = topic("Revoked(address,address,bytes20,bytes20,uint256)")


class CannotVeto(Exception):
    pass


def span(seconds):
    return f"{seconds / DAY:.1f} days" if abs(seconds) >= DAY else f"{seconds / 3600:.1f} h"


def short(x):
    h = x.hex() if isinstance(x, bytes) else x
    return h[:10] + "…" + h[-6:] if len(h) > 20 else h


def _words(data):
    b = bytes.fromhex(data[2:])
    return [b[i:i + 32] for i in range(0, len(b), 32)]


class Monitor:
    """Watches vaults for recoveries and vetoes the ones the desk did not start. Its state (the vaults, the next
    block to read, the expected recoveries, and every incident with its signed veto) is a JSON file in `state_dir`."""

    def __init__(self, chain, signer, relayer, state_dir, log=print, max_response=DAY, escalate_within=12 * 3600,
                 confirmations=0):
        """`max_response`: the longest the desk may take to land a veto, counting alerts, people and signer
        outages. A vault whose recovery delay is not longer is reported. `escalate_within`: a veto that keeps
        failing becomes critical when this little time is left. `confirmations`: blocks to wait before reading
        logs (the storage check does not wait)."""
        self.chain, self.signer, self.relayer, self.dir = chain, signer, relayer, state_dir
        self.log, self.max_response, self.escalate_within = log, max_response, escalate_within
        self.confirmations = confirmations
        self.alerts = []        # the alerts of the last poll
        os.makedirs(state_dir, exist_ok=True)
        self.state = self._load() or {"vaults": [], "next_block": chain.block_number() + 1, "expected": {},
                                      "approvals": {}, "incidents": {}}
        self._save()

    # ------------------------------------------------ what the desk tells the monitor

    def watch(self, vault):
        """Adds `vault` to the watch list and reports its recovery settings."""
        vault = vault.lower()
        if vault not in self.state["vaults"]:
            self.state["vaults"].append(vault)
            self._save()
        self._check_settings(vault, "watching")

    def expect(self, vault, public_key, note=""):
        """Announces a recovery the desk is starting: to `public_key`, a key this desk's signer holds and has not
        retired. The monitor lets that recovery run, and forgets it once it completes."""
        vault = vault.lower()
        key_id = self.signer.key_for(public_key)
        if key_id is None or self.signer.status(key_id)["status"] != "active":
            raise ValueError("expect only recoveries to a key this desk's signer holds and has not retired: "
                             "a recovery to any other key could give the vault away")
        self.state["expected"].setdefault(vault, {})[public_key.hex()] = note or key_id
        self._save()
        self._alert(INFO, vault, f"expecting a recovery to {key_id} ({short(public_key)}): it will not be vetoed")

    # ------------------------------------------------ polling

    def poll(self):
        """One round: read the new logs, then check every vault's pending recovery and veto it if it is not
        expected. Returns this poll's alerts."""
        self.alerts = []
        self._read_logs()
        for vault in self.state["vaults"]:
            self._check_vault(vault)
        self._save()
        return self.alerts

    def run(self, interval):
        while True:
            try:
                self.poll()
            except OSError as e:    # the node is unreachable: say so, and keep going
                self._alert(WARNING, None, f"poll failed ({e}); retrying in {interval:g} s")
            time.sleep(interval)

    def _read_logs(self):
        start, last = self.state["next_block"], self.chain.block_number() - self.confirmations
        vaults = self.state["vaults"]
        if start > last or not vaults:
            self.state["next_block"] = max(start, last + 1)
            return
        events = self.chain.logs(vaults, [[RECOVERY_CHANGED, RECOVERY_COMPLETED, RECOVERY_CANCELLED]], start, last)
        modules = sorted({self._recovery(v) for v in vaults} - {ZERO})
        if modules:     # any recovery address; only those that emit GuardianRecovery's events match
            events += self.chain.logs(modules, [[APPROVED, REVOKED], [topic(v) for v in vaults]], start, last)
        for e in sorted(events, key=lambda e: (int(e["blockNumber"], 16), int(e["logIndex"], 16))):
            self._on_log(e)
        self.state["next_block"] = last + 1

    def _on_log(self, e):
        kind, w = e["topics"][0], _words(e["data"])
        if kind in (APPROVED, REVOKED):
            vault, guardian = "0x" + e["topics"][1][-40:], "0x" + e["topics"][2][-40:]
            pk, count = w[0][:20] + w[1][:20], int.from_bytes(w[2], "big")
            voters = self.state["approvals"].setdefault(vault, {}).setdefault(pk.hex(), [])
            if kind == REVOKED:
                voters[:] = [g for g in voters if g != guardian]
                self._alert(INFO, vault, f"guardian {guardian} revoked its approval of {short(pk)} ({count} left)")
            elif guardian not in voters:
                voters.append(guardian)
                if self._expected(vault, pk):
                    self._alert(INFO, vault, f"guardian {guardian} approved the expected key "
                                f"{self._expected(vault, pk)} ({count} approval{'s' * (count != 1)})")
                else:
                    self._alert(WARNING, vault, f"guardian {guardian} approved a key this desk does not hold, "
                                f"{short(pk)} ({count} approval{'s' * (count != 1)}): this guardian may be "
                                "compromised")
            return
        vault = e["address"].lower()
        if kind == RECOVERY_CHANGED:
            self._check_settings(vault, "recovery settings changed")
        elif kind == RECOVERY_COMPLETED:
            pk = w[0][:20] + w[1][:20]
            self.state["approvals"].pop(vault, None)
            name = self.state["expected"].get(vault, {}).pop(pk.hex(), None)
            if name:
                self._alert(INFO, vault, f"the expected recovery completed: the vault is on {name}")
            else:
                self._alert(CRITICAL, vault, f"a recovery to {short(pk)}, a key this desk does not hold, COMPLETED "
                            f"in block {int(e['blockNumber'], 16)}: whoever holds that key controls the vault")
        # RecoveryCancelled needs nothing: the storage check sees the recovery is gone

    def _check_vault(self, vault):
        new_p, ready_at, new_root = self._pending(vault)
        if not ready_at:
            return
        pk, left = new_p + new_root, ready_at - self.chain.timestamp()
        incident_id = f"{vault}:{pk.hex()}:{ready_at}"
        incident = self.state["incidents"].get(incident_id)
        name = self._expected(vault, pk)
        if name:
            if incident is None:
                self.state["incidents"][incident_id] = incident = {"expected": name, "ready": False}
                self._alert(INFO, vault, f"the expected recovery to {name} is under way: ready in {span(left)}")
            if left <= 0 and not incident["ready"]:
                incident["ready"] = True
                self._alert(INFO, vault, f"the expected recovery to {name} is ready: anyone may complete it")
            return
        if incident is None:
            self.state["incidents"][incident_id] = incident = {"key": pk.hex(), "ready_at": ready_at, "attempts": 0}
            self._alert(CRITICAL, vault, f"a recovery to {short(pk)}, a key this desk does not hold, started "
                        f"(by {self._recovery(vault)}); it can complete in {span(left)}. Vetoing")
        self._veto(vault, pk, left, incident)

    # ------------------------------------------------ the veto

    def _veto(self, vault, pk, left, incident):
        incident["attempts"] += 1
        try:
            veto = self._signed_veto(vault, incident)
            r = self.chain.send(self.relayer, vault, bytes.fromhex(veto["calldata"]))
        except (CannotVeto, RequestRefused, Reverted, OSError, ValueError) as e:
            cannot = isinstance(e, CannotVeto)
            level = CRITICAL if cannot or left <= self.escalate_within else WARNING
            hint = (" Only the key vetoes: ask the recovery address to withdraw it (cancelRecovery), if its signers "
                    "are honest." if cannot else "")
            self._alert(level, vault, f"veto attempt {incident['attempts']} failed ({e}); "
                        f"{span(left)} left before anyone can complete the recovery. Retrying every poll.{hint}")
            return
        # The veto landed (send raises on a revert), and a landed cancel or rotation always drops the recovery. A
        # new one started since is a new incident, which the next poll finds.
        incident["vetoed"] = {"tx": r["transactionHash"], "by": veto["by"]}
        approvers = self.state["approvals"].get(vault, {}).pop(pk.hex(), [])
        who = (f"The guardians who approved it, {', '.join(approvers)}, are compromised: replace them (a signed "
               "execute of setRecovery, SECURITY.md F-9)" if approvers else
               "Find out how the recovery address was used, and replace its signers (SECURITY.md F-9)")
        self._alert(WARNING, vault, f"vetoed by {veto['by']} (gas used {int(r['gasUsed'], 16):,}). {who}")

    def _signed_veto(self, vault, incident):
        """The veto to send: the one signed for this incident at the vault's current nonce and epoch, if any, or a
        new one, saved before it is returned (write-ahead, as the signer counts its requests)."""
        nonce, epoch = self._uint(vault, "nonce"), self._uint(vault, "keyEpoch")
        veto = incident.get("veto")
        if veto and veto["nonce"] == nonce and veto["epoch"] == epoch:
            return veto     # signed before and not yet landed: send it again, at no new signing request
        key = self._call(vault, "pkP")[:20] + self._call(vault, "pkRoot")[:20]
        key_id = self.signer.key_for(key)
        if key_id is None:
            raise CannotVeto(f"the vault's key {short(key)} is not held by this signer")
        st = self.signer.status(key_id)
        if st["status"] != "active":
            raise CannotVeto(f"the vault's key {key_id} is {st['status']}")
        domain = Domain(self.chain.chain_id, vault, epoch)
        if st["requests"] < st["limit"] - 1 and self._uint(vault, "keyUses") + 1 < self._uint(vault, "maxUsesPerKey"):
            sig = self.signer.sign_cancel(key_id, domain, nonce)
            by, data = f"a signed cancel with {key_id}", calldata("cancel(bytes)", sig)
        else:   # the key has only its rotation left, and a rotation vetoes too
            new_id = f"{key_id}.{vault[2:10]}.epoch{epoch + 1}"
            try:
                new_pk = self.signer.create_key(new_id, profile=st["profile"], limit=st["limit"])
            except ValueError:  # generated by an attempt that was interrupted before it signed
                new_pk = self.signer.public_key(new_id)
            sig = self.signer.sign_rotate(key_id, domain, new_pk, nonce)
            by = f"a rotation from {key_id} (at its last use) to the new key {new_id}"
            data = calldata("rotateKey(bytes20,bytes20,bytes)", new_pk[:20], new_pk[20:], sig)
        incident["veto"] = {"nonce": nonce, "epoch": epoch, "by": by, "calldata": data.hex()}
        self._save()
        return incident["veto"]

    # ------------------------------------------------ helpers

    def _check_settings(self, vault, what):
        recovery, delay = self._recovery(vault), self._uint(vault, "recoveryDelay")
        if recovery == ZERO:
            self._alert(INFO, vault, f"{what}: no recovery address, so only the key can change the key")
        elif delay <= self.max_response:
            self._alert(WARNING, vault, f"{what}: the recovery delay ({span(delay)}) is not longer than the desk's "
                        f"worst-case veto ({span(self.max_response)}): a hostile recovery could complete first. Raise "
                        "it with a signed execute of setRecovery")
        else:
            self._alert(INFO, vault, f"{what}: recovery by {recovery} after {span(delay)}; the desk vetoes within "
                        f"{span(self.max_response)}")

    def _expected(self, vault, pk):
        return self.state["expected"].get(vault, {}).get(pk.hex())

    def _call(self, vault, fn):
        return self.chain.call(vault, calldata(fn + "()"))

    def _uint(self, vault, fn):
        return int.from_bytes(self._call(vault, fn), "big")

    def _recovery(self, vault):
        return address_of(self._call(vault, "recovery"))

    def _pending(self, vault):
        ret = self._call(vault, "pendingRecovery")
        return ret[:20], int.from_bytes(ret[32:64], "big"), ret[64:84]

    def _alert(self, level, vault, message):
        entry = {"time": time.time(), "level": level, "vault": vault, "message": message}
        self.alerts.append(entry)
        with open(os.path.join(self.dir, "alerts.jsonl"), "a") as f:
            f.write(json.dumps(entry) + "\n")
        self.log(f"  [monitor] {level.upper()}: {short(vault) + ': ' if vault else ''}{message}")

    def _path(self):
        return os.path.join(self.dir, "state.json")

    def _load(self):
        if os.path.exists(self._path()):
            with open(self._path()) as f:
                return json.load(f)
        return None

    def _save(self):
        tmp = self._path() + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.state, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._path())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vault", action="append", required=True, help="a vault to watch (repeat for more)")
    ap.add_argument("--rpc", default="http://127.0.0.1:8547")
    ap.add_argument("--relayer", help="an unlocked account that pays for vetoes (default: the node's first)")
    ap.add_argument("--signer-state", default=os.path.join(HERE, ".state"), help="the custody signer's directory")
    ap.add_argument("--state", default=os.path.join(HERE, ".state", "monitor"), help="the monitor's directory")
    ap.add_argument("--interval", type=float, default=12, help="seconds between polls")
    ap.add_argument("--max-response", type=float, default=1, help="days the desk may take to land a veto")
    ap.add_argument("--once", action="store_true", help="poll once and exit (status 2 on a critical alert)")
    args = ap.parse_args()

    chain = Chain(args.rpc).connect()
    signer = CustodySigner(args.signer_state, log=print, clock=chain.timestamp)
    monitor = Monitor(chain, signer, args.relayer or chain.accounts[0], args.state, max_response=args.max_response * DAY)
    for v in args.vault:
        monitor.watch(v)
    if args.once:
        alerts = monitor.poll()
        sys.exit(2 if any(a["level"] == CRITICAL for a in alerts) else 0)
    monitor.run(args.interval)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
