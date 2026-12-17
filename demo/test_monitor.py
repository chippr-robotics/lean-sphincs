#!/usr/bin/env python3
"""Tests of the recovery veto monitor (monitor.py) against a local chain: the cases the walkthrough does not reach.

    python3 test_monitor.py         starts anvil on port 8548 (or uses the node there), about 25 seconds
"""

import os
import shutil
import subprocess
import tempfile
import unittest

from chain import Chain, address_of, calldata, encode
from custody import CustodySigner, Domain
from monitor import CRITICAL, DAY, INFO, WARNING, Monitor
from walkthrough import HERE, foundry, start_node

PORT = 8548
LIMIT = 5
DELAY = 2 * DAY
VAULT_PARAMS = "bytes20,bytes20,uint64,address,uint64,bytes,uint256"


def quiet(_):
    pass


class MonitorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([foundry("forge"), "build", "--quiet"], cwd=HERE, check=True)
        cls.chain = chain = Chain(f"http://127.0.0.1:{PORT}")
        start_node(chain, PORT)
        chain.connect()
        cls.deployer, cls.relayer, cls.recoverer = chain.accounts[0], chain.accounts[9], chain.accounts[3]
        cls.guardian_accounts = chain.accounts[4:7]
        verifier = chain.deploy2(cls.deployer, "LeanSphincs.sol/LeanSphincs.json")
        singleton = chain.deploy2(cls.deployer, "QuantumVault.sol/QuantumVault.json", encode(["address"], [verifier]))
        cls.factory = chain.deploy2(cls.deployer, "QuantumVaultFactory.sol/QuantumVaultFactory.json",
                                    encode(["address"], [singleton]))
        cls.guardians = chain.deploy2(cls.deployer, "GuardianRecovery.sol/GuardianRecovery.json")
        cls.tmp = tempfile.mkdtemp(prefix="monitor-test-")
        cls.signer = CustodySigner(os.path.join(cls.tmp, "signer"), log=quiet, clock=chain.timestamp)
        cls.salt = int.from_bytes(os.urandom(8), "big")     # fresh vault addresses on a reused node

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ------------------------------------------------ helpers

    def vault(self, name, limit=LIMIT, recovery=None, delay=DELAY, setup=b""):
        """A new vault under a new signer key `name`, with the EOA recoverer as its recovery address by default."""
        pk = self.signer.create_key(name, limit=limit)
        MonitorTest.salt += 1
        params = [pk[:20], pk[20:], limit, recovery or self.recoverer, delay, setup, self.salt]
        vault = address_of(self.chain.call(self.factory, calldata(f"vaultAddress({VAULT_PARAMS})", *params)))
        self.chain.send(self.relayer, self.factory, calldata(f"createVault({VAULT_PARAMS})", *params))
        return vault

    def monitor(self, vault, relayer=None, **kw):
        m = Monitor(self.chain, self.signer, relayer or self.relayer, os.path.join(self.tmp, "monitor-" + vault),
                    log=quiet, **kw)
        m.watch(vault)
        return m

    def initiate(self, vault, pk=None):
        pk = pk or os.urandom(40)
        self.chain.send(self.recoverer, vault, calldata("initiateRecovery(bytes20,bytes20)", pk[:20], pk[20:]))
        return pk

    def pending(self, vault):
        return int.from_bytes(self.chain.call(vault, calldata("pendingRecovery()"))[32:64], "big")

    def uint(self, vault, fn):
        return int.from_bytes(self.chain.call(vault, calldata(fn + "()")), "big")

    def requests(self, key_id):
        return self.signer.status(key_id)["requests"]

    def levels(self, alerts):
        return [a["level"] for a in alerts]

    # ------------------------------------------------ tests

    def test_vetoes_a_recovery_that_started_before_it_ran(self):
        """The storage check, not the logs, decides: a recovery whose log the monitor never read is vetoed."""
        vault = self.vault("started-early")
        self.initiate(vault)
        m = self.monitor(vault)     # its first block is after the RecoveryInitiated log
        alerts = m.poll()
        self.assertEqual(self.pending(vault), 0)
        self.assertEqual(self.levels(alerts), [CRITICAL, WARNING])
        self.assertIn("vetoed by a signed cancel", alerts[1]["message"])
        self.assertEqual(self.requests("started-early"), 1)
        self.assertEqual(m.poll(), [])      # nothing more to do

    def test_vetoes_by_rotation_when_only_the_rotation_is_left(self):
        """A key with only its last use left cannot cancel; the monitor rotates it to a new key, which vetoes too."""
        vault = self.vault("last-use", limit=2)
        m = self.monitor(vault)
        # the desk spends the key's one action (a cancel), so that only its rotation is left
        sig = self.signer.sign_cancel("last-use", Domain(self.chain.chain_id, vault, 0), self.uint(vault, "nonce"))
        self.chain.send(self.relayer, vault, calldata("cancel(bytes)", sig))
        self.initiate(vault)
        alerts = m.poll()
        self.assertEqual(self.pending(vault), 0)
        self.assertIn("a rotation from last-use", alerts[-1]["message"])
        self.assertEqual(self.signer.status("last-use")["status"], "retired")
        new_id = f"last-use.{vault[2:10]}.epoch1"
        self.assertEqual(self.signer.status(new_id)["status"], "active")
        on_chain = self.chain.call(vault, calldata("pkP()"))[:20] + self.chain.call(vault, calldata("pkRoot()"))[:20]
        self.assertEqual(on_chain, self.signer.public_key(new_id))
        self.assertEqual(self.uint(vault, "keyEpoch"), 1)

    def test_escalates_when_the_key_is_lost(self):
        """Only the key vetoes. A lost key cannot: every poll retries, critically, and nothing is signed."""
        vault = self.vault("hsm-gone")
        m = self.monitor(vault)
        self.signer.mark_lost("hsm-gone")
        self.initiate(vault)
        for attempt in (1, 2):
            alerts = m.poll()
            self.assertEqual(alerts[-1]["level"], CRITICAL)
            self.assertIn(f"veto attempt {attempt} failed (the vault's key hsm-gone is lost)", alerts[-1]["message"])
            self.assertIn("cancelRecovery", alerts[-1]["message"])
        self.assertNotEqual(self.pending(vault), 0)
        self.assertEqual(self.requests("hsm-gone"), 0)
        self.chain.send(self.recoverer, vault, calldata("cancelRecovery()"))   # the recovery address withdraws it
        self.assertEqual(m.poll(), [])

    def test_a_failed_relay_resends_the_same_signature(self):
        """The signed veto is saved before it is relayed: a retry, even by a restarted monitor, signs nothing new."""
        vault = self.vault("flaky-relay")
        dead = "0x000000000000000000000000000000000000dead"    # not an unlocked account: the relay fails
        m = self.monitor(vault, relayer=dead)
        self.initiate(vault)
        alerts = m.poll()
        self.assertEqual(self.levels(alerts), [CRITICAL, WARNING])      # failed, with more than 12 h left
        self.assertIn("veto attempt 1 failed", alerts[-1]["message"])
        self.assertEqual(self.requests("flaky-relay"), 1)
        restarted = Monitor(self.chain, self.signer, self.relayer, m.dir, log=quiet)
        alerts = restarted.poll()
        self.assertIn("vetoed by a signed cancel", alerts[-1]["message"])
        self.assertEqual(self.pending(vault), 0)
        self.assertEqual(self.requests("flaky-relay"), 1)              # the same signature, sent again

    def test_a_saved_veto_is_signed_again_once_the_nonce_moves(self):
        """A withdrawal can land between a failed relay and the retry (it uses up the nonce but does not drop the
        recovery). The saved cancel is then dead, and the monitor signs a new one rather than re-sending it."""
        vault = self.vault("nonce-moved")
        m = self.monitor(vault, relayer="0x000000000000000000000000000000000000dead")
        self.initiate(vault)
        self.assertIn("veto attempt 1 failed", m.poll()[-1]["message"])
        n, deadline = self.uint(vault, "nonce"), self.chain.timestamp() + 600
        sig = self.signer.sign_execute("nonce-moved", Domain(self.chain.chain_id, vault, 0), self.relayer, 0, b"", n,
                                       deadline)
        self.chain.send(self.relayer, vault, calldata("execute(address,uint256,bytes,uint256,bytes)",
                                                      self.relayer, 0, b"", deadline, sig))
        m.relayer = self.relayer
        self.assertIn("vetoed by a signed cancel", m.poll()[-1]["message"])
        self.assertEqual(self.pending(vault), 0)
        self.assertEqual(self.requests("nonce-moved"), 3)     # the dead veto, the withdrawal, the new veto

    def test_a_failing_veto_becomes_critical_near_the_deadline(self):
        vault = self.vault("near-deadline")
        m = self.monitor(vault, relayer="0x000000000000000000000000000000000000dead")
        self.initiate(vault)
        self.assertEqual(m.poll()[-1]["level"], WARNING)
        self.chain.advance(DELAY - 6 * 3600)        # 6 hours left
        self.assertEqual(m.poll()[-1]["level"], CRITICAL)
        self.assertEqual(self.requests("near-deadline"), 1)
        m.relayer = self.relayer
        self.assertIn("vetoed", m.poll()[-1]["message"])

    def test_lets_the_expected_recovery_through(self):
        """A recovery the desk announced, to a key its signer holds, runs; any other is still vetoed."""
        vault = self.vault("expected-old")
        m = self.monitor(vault)
        pk_new = self.signer.create_key("expected-new", limit=LIMIT)
        m.expect(vault, pk_new)
        self.initiate(vault)                        # someone else's key, while the desk's is expected
        self.assertIn("vetoed", m.poll()[-1]["message"])
        self.initiate(vault, pk_new)
        alerts = m.poll()
        self.assertEqual(self.levels(alerts), [INFO])
        self.assertIn("under way", alerts[0]["message"])
        self.assertNotEqual(self.pending(vault), 0)
        self.chain.advance(DELAY)
        self.assertIn("is ready", m.poll()[0]["message"])
        self.chain.send(self.relayer, vault, calldata("completeRecovery()"))
        self.assertIn("the expected recovery completed", m.poll()[0]["message"])
        self.assertEqual(m.state["expected"][vault], {})
        self.assertEqual(self.requests("expected-new"), 0)

    def test_expect_refuses_a_key_the_signer_does_not_hold(self):
        vault = self.vault("expect-check")
        m = self.monitor(vault)
        with self.assertRaises(ValueError):
            m.expect(vault, os.urandom(40))
        self.signer.mark_lost("expect-check")
        with self.assertRaises(ValueError):
            m.expect(vault, self.signer.public_key("expect-check"))

    def test_reports_a_recovery_it_was_too_late_to_veto(self):
        """If the monitor is down for the whole delay, the recovery completes; its log is reported, critically."""
        vault = self.vault("too-late")
        m = self.monitor(vault)
        pk = self.initiate(vault)
        self.chain.advance(DELAY)
        self.chain.send(self.relayer, vault, calldata("completeRecovery()"))
        alerts = m.poll()
        self.assertEqual(self.levels(alerts), [CRITICAL])
        self.assertIn("COMPLETED", alerts[0]["message"])
        self.assertIn(pk[:5].hex(), alerts[0]["message"])

    def test_warns_about_a_delay_it_cannot_beat(self):
        vault = self.vault("short-delay", delay=DAY)
        m = self.monitor(vault, max_response=DAY)
        self.assertEqual(m.alerts[-1]["level"], WARNING)
        self.assertIn("not longer than the desk's worst-case veto", m.alerts[-1]["message"])

    def test_guardian_approvals_warn_early_and_name_the_compromised(self):
        g = self.guardian_accounts
        vault = self.vault("guarded", recovery=self.guardians,
                           setup=encode(["address[]", "uint256"], [g, 2]))
        m = self.monitor(vault)
        pk = os.urandom(40)
        approve = calldata("approve(address,bytes20,bytes20)", vault, pk[:20], pk[20:])
        self.chain.send(g[0], self.guardians, approve)
        alerts = m.poll()
        self.assertEqual(self.levels(alerts), [WARNING])
        self.assertIn(f"guardian {g[0].lower()} approved a key this desk does not hold", alerts[0]["message"])
        self.assertEqual(self.pending(vault), 0)       # an early warning: no recovery yet
        self.chain.send(g[2], self.guardians, approve)
        alerts = m.poll()
        self.assertEqual(self.pending(vault), 0)
        self.assertIn(f"{g[0].lower()}, {g[2].lower()}, are compromised", alerts[-1]["message"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
