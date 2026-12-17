# QuantumVault: security review

Scope:
- the vault ([src/QuantumVault.sol](src/QuantumVault.sol));
- its factory ([src/QuantumVaultFactory.sol](src/QuantumVaultFactory.sol));
- its recovery interface and modules ([src/IVaultRecovery.sol](src/IVaultRecovery.sol),
  [src/GuardianRecovery.sol](src/GuardianRecovery.sol), [src/RoleRecovery.sol](src/RoleRecovery.sol));
- how the custody signer ([custody.py](custody.py)) uses them;
- the recovery veto monitor ([monitor.py](monitor.py)), from round 4.

Out of scope: the leanSPHINCS verifier (`evm/src/LeanSphincs.sol`), which has its own tests and is under external
audit, and OpenZeppelin Contracts v5.7.0, which is used as published.

| Round | Date | Work |
|---|---|---|
| 1 | 2026-12-14 | Review and findings |
| 2 | 2026-12-14 | Fixes for F-1, F-2, F-5 and F-6, re-tested |
| 3 | 2026-12-15 | Recovery (F-3): pluggable, with M-of-N and role-based modules. Deterministic deployment: a Safe-style factory of EIP-1167 clones. Re-tested; new findings F-8 and F-9 |
| 4 | 2026-12-15 | The recovery veto monitor, the operational control F-8 relies on; the walkthrough replaces compromised guardians (F-9). Contracts unchanged |

**Summary.** The tests found no way to move assets or change the key without either:
- a valid signature from the current key; or
- a recovery started by the vault's recovery address, left unvetoed by the key for the whole delay.

The authorization logic holds under every property and invariant tested. The weaknesses were in the *design around*
that core. After round 4, the status of each finding is:

| Finding | Severity | Status |
|---|---|---|
| F-1 · The verifier is an unchecked trust anchor | High | **Fixed** (round 2) |
| F-2 · A failed action's signature stays valid indefinitely | Medium | **Fixed** (round 2; signer-side tracking still open) |
| F-3 · No recovery path | Medium | **Fixed** (round 3) |
| F-4 · Signed approvals can bring back quantum-vulnerable authority | Medium | Open: a policy change |
| F-5 · The demo stack is not safe to operate for real | Medium | **Fixed** in the signer (round 2) |
| F-6 · A rotation can return to a retired key | Low | **Fixed** (round 2; holds for recovery too) |
| F-7 · A token transfer that returns `false` counts as success | Low | Open |
| F-8 · ECDSA guardians can start a recovery a quantum attacker controls | Medium | By design: bounded by the delay and the veto, which the veto monitor now automates (round 4) |
| F-9 · Compromised guardians can make the key spend uses on vetoes | Low | Operational: the monitor names the guardians to replace, and the walkthrough replaces them (round 4) |

## Method

The order follows Trail of Bits' guidance: static analysis first, then properties written as tests and checked by
fuzzing. The steps are scripted in [security.sh](security.sh). Figures are from round 3.

| Step | Tool | Result |
|---|---|---|
| Static analysis | Slither 0.11.6, 102 detectors | 12 results, all triaged below (I-4); no high-confidence issue |
| Authorization map | Slither `vars-and-auth` printer, reviewed by hand | The vault checks `msg.sender` in only three places: the recovery address (`initiateRecovery`, `cancelRecovery`) and the vault itself (`setRecovery`, reached by a signed `execute`). Everything else is authorized by the signature alone. `completeRecovery` is open to anyone, once the delay has passed |
| Lint | `forge lint` (forge 1.8.7) | Clean. The lint exceptions are intentional, and each is commented in the source |
| Unit and attack tests | forge | 64 tests: 21 functional, 10 attacks, 31 for recovery and the factory, 2 that check the invariant handler |
| Fuzz properties | forge fuzz | 22 properties; 256 runs each, and 2,560 with `--deep` |
| Stateful invariants | forge invariant, with a guided handler | 12 invariants, with recovery in the campaign. Default: 64 × 32 calls. `--deep`: 640 × 64 = 40,960 calls, all passing |
| Mutation check | each safeguard removed in turn (rounds 2 and 3) | Round 3: all 23 mutants caught. Round 2: all caught except the known-answer check (I-7) |
| Coverage | `forge coverage --ir-minimum` | 100% of branches (36/36) and functions; 96% of lines (see I-3) |
| Monitor tests (round 4) | `python3 test_monitor.py`, against anvil | 11 tests, and all 12 mutants of the monitor's safeguards caught (see "Round 4") |

Two notes on the method:
- **The invariant campaign is guided.** Random sequences almost never chain four signed actions in order. A canary
  invariant showed that the deepest state was **never reached** in round 1. `Handler.advance` steers the campaign
  along one of the honest paths while random replays, bit flips and tampering continue around it. The paths are
  {transfer | cancel} → rotate to B → {transfer | cancel} → rotate to C. `test_handler_reaches_the_deepest_state`
  keeps that steering honest. In round 2, the mutation check showed that time never passed far enough in the campaign
  to reach the transfers' deadline. `Handler.wait` now advances up to 5 days per call, and the campaign catches a
  missing deadline check.
- **Fuzzing can't forge leanSPHINCS signatures.** The properties test the vault's handling of signatures: what is
  signed, replay, binding to a domain, expiry, atomicity, and failing closed. They do not test the cryptography.
  In round 2, the `--deep` campaign reported that a random signature authorized a cancel. The "random" signature was
  byte for byte `CANCEL0`, the fixtures' genuine cancel of nonce 0. Forge seeds its fuzz dictionary with constants
  from the test's bytecode, and a cancel needs no other matching argument. That was a test bug, not a forgery:
  `testFuzz_random_signature_never_authorizes` now excludes the fixtures' genuine signatures.
- **Recovery is in the campaign (round 3).** The handler can:
  - start a recovery to key A, B or C as the recovery address;
  - withdraw or complete a recovery;
  - attempt either as a stranger.

  These are mixed with signed actions, vetoes and time passing. A canary invariant (`ghostRecoveries == 0`) fails
  within the default runs, so completed recoveries are reached. `test_handler_reaches_a_completed_recovery` keeps
  that path working.

## Properties that hold

| Property | Test |
|---|---|
| Random signature bytes, of any length or exactly 6,772 bytes, never authorize an action or a cancel, and never cause a revert other than `InvalidSignature` | `testFuzz_random_signature_never_authorizes`, `testFuzz_random_full_length_signature_never_authorizes` |
| Flipping any bit of a valid signature makes it invalid | `testFuzz_flipped_bit_never_authorizes`, `invariant_no_forgery` |
| A signature authorizes only the recipient, amount, data and deadline it signed | `testFuzz_tampered_action_never_authorizes`, `test_withdraws_erc721`, `test_withdraws_erc1155` |
| A signature is valid only at its own nonce, key epoch, chain and vault | `testFuzz_wrong_nonce_*`, `testFuzz_wrong_epoch_*`, `testFuzz_other_chain_*`, `test_other_vault_*` |
| A transfer is refused after its deadline, however late, and changes nothing | `testFuzz_expired_action_never_executes`, `invariant_no_transfer_after_its_deadline` |
| A cancel retires every other signature for its nonce; of the signatures for one nonce, at most one takes effect | `test_cancel_retires_an_outstanding_signature`, `invariant_one_action_per_nonce` |
| A rotation signature installs only the key it signed | `testFuzz_tampered_rotation_never_authorizes` |
| Execute, cancel and rotate signatures do not cross over | `test_signatures_do_not_cross_action_types`, `testFuzz_digests_of_the_three_actions_never_collide` |
| Each signed action takes effect at most once, in any order | `invariant_each_signed_action_at_most_once`, `invariant_nonce_counts_authorized_actions` |
| Value leaves the vault only through signed withdrawals | `invariant_balance_matches_signed_withdrawals` |
| A retired key's signatures stop working, and a key is never installed twice, by rotation or by recovery | `invariant_retired_key_never_authorizes`, `invariant_key_follows_rotations_and_recoveries`, `test_rotation_to_a_used_key_is_refused`, `test_recovery_refuses_used_keys` |
| Only the recovery address starts or withdraws a recovery; with none, no one can, address 0 included | `testFuzz_only_the_recovery_address_starts_or_withdraws`, `testFuzz_no_recovery_address_means_no_recovery`, `invariant_only_the_recovery_address_recovers` |
| A recovery never completes before its delay | `testFuzz_recovery_never_completes_early`, `invariant_recovery_respects_its_delay` |
| The key's veto always wins: a signed cancel or a rotation drops the pending recovery | `test_key_vetoes_with_a_signed_cancel`, `test_rotation_drops_the_recovery`, `invariant_the_key_vetoes_recovery` |
| A recovered key replaces the old one completely: the epoch and nonce advance, and the old key's signatures die | `test_lost_key_is_recovered_after_the_delay`, `invariant_nonce_counts_authorized_actions` |
| A used-up key (the F-3 case) can be recovered | `test_used_up_key_is_recovered` |
| Only the key changes the recovery settings (a signed `execute` to the vault itself), and doing so drops the pending recovery | `testFuzz_only_the_vault_changes_recovery`, `test_key_changes_recovery_by_signed_execute` |
| Guardians: only members vote, once each per round; approvals for different keys don't add up; a new set or a new round voids old approvals | `testFuzz_non_guardians_never_approve`, `test_guardian_rules`, `test_approvals_for_different_keys_do_not_add_up`, `test_new_guardian_set_voids_old_approvals`, `test_vetoed_recovery_needs_fresh_approvals` |
| A module can act only for vaults that name it | `test_module_cannot_recover_a_vault_that_does_not_name_it` |
| Roles: only initiators start, only cancellers stop, only the admin grants | `test_roles_are_separate`, `testFuzz_outsiders_have_no_role`, `test_revoked_operator_loses_power` |
| A vault's address commits to every parameter; creating it again, front-running included, changes nothing | `testFuzz_every_parameter_moves_the_address`, `test_front_running_creates_the_owners_vault` |
| A clone is initialized exactly once, in the factory's transaction; a failed creation leaves no clone behind | `testFuzz_clone_initializes_once`, `test_failed_creation_leaves_nothing` |
| The singleton is inert: locked initializer, no key, authorizes nothing | `test_singleton_is_inert` |
| Each clone has its own EIP-712 domain, distinct from the singleton's | `test_each_clone_has_its_own_domain` |
| Deterministic deployment gives the same addresses on every chain, with distinct domains | `test_same_addresses_on_every_chain` |
| The vault singleton deploys only against the pinned verifier | `test_constructor_refuses_untrusted_verifiers`, `testFuzz_constructor_refuses_any_other_verifier` |
| A verifier that broke after deployment would fail closed: no code, or a malformed answer | `test_verifier_broken_after_deployment_fails_closed` |
| A re-entrant payee cannot replay the signature that pays it | `test_reentrant_payee_cannot_replay` |
| A withdrawal is all or nothing under any gas limit, so a relayer cannot burn a signed action | `testFuzz_withdrawal_is_atomic_under_any_gas` |
| The receiver hooks change nothing, for any caller or input | `testFuzz_hooks_change_nothing` |
| `execute` and `cancel` always leave the key's last use for rotation | `invariant_key_uses_below_limit`, `test_last_use_is_kept_for_rotation` |

## Findings

Severity is for this contract deployed as written and holding real assets, which is the "used inappropriately"
case. In round 1, each finding with a proof-of-concept test (`test_poc_*`) passed by demonstrating the weakness. In
round 2, the proofs of concept of the fixed findings were changed to expect the safe behavior, and renamed.

### F-1 · High · The verifier is an unchecked trust anchor · Fixed

The vault's whole security rests on the `verifier` address passed to its constructor, and nothing checked it. A
verifier that wrongly returns `true` lets anyone drain the vault. That could be a wrong address, a buggy or outdated
build (the scheme "may change for security reasons"), or a malicious contract.

**Fix (round 2).** The constructor refuses any verifier except the pinned build, with `UntrustedVerifier`:
1. **A known-answer test.** The verifier must accept a signature by a public test key, and reject the same
   signature with one bit flipped. This catches a wrong address, a broken or incompatible build, and a chain whose
   EVM runs the verifier differently.
2. **A code-hash pin.** `verifier.codehash` must equal `VerifierPin.CODEHASH`. This catches anything that answers
   correctly today but could change: for example, a proxy or wrapper around a genuine verifier.

[src/VerifierPin.sol](src/VerifierPin.sol) is generated by `make_fixtures.py` from the build. The demo compiles
without metadata (`cbor_metadata = false`), so the hash depends only on the source and the compiler settings. If
`evm/src` changes, deployment fails until the new build is pinned. That is deliberate: a new verifier should be a
reviewed decision. In production, pin the code hash of the audited deployment.

**Tests:** `test_constructor_refuses_untrusted_verifiers` checks an address without code, a verifier that accepts
everything, one with a malformed answer, and a forwarding wrapper around the real verifier. Also
`testFuzz_constructor_refuses_any_other_verifier` (any other address, including precompiles) and
`test_pinned_verifier_is_this_build`. The walkthrough shows a deployment against a wrong address being refused.

### F-2 · Medium · A failed action's signature stays valid indefinitely · Fixed

When the call inside `execute` fails, the whole transaction reverts and the nonce isn't used up, so the signature
remained valid with no expiry. Anyone holding it could submit it once it would succeed: after the asset arrives, or
after an allowance or balance changes. That can be long after the custodian treated the request as dead.

**Fix (round 2).**
- **A deadline on `Execute`.** The signed type is now
  `Execute(address to,uint256 value,bytes data,uint256 nonce,uint256 deadline)`, and `execute` reverts `Expired`
  after the deadline. `custody.py` refuses deadlines more than 24 hours ahead. The walkthrough signs 10-minute
  deadlines and shows a lost signature expiring.
- **`cancel(sig)`.** A signed `Cancel(uint256 nonce)` uses up the current nonce and does nothing else, so every
  other signature for that nonce dies at once. It costs a use of the key, like an action, and cannot take the last
  use, which is kept for rotation. A key at its limit cannot cancel, but its rotation uses up the nonce just the
  same.

**Changed from the round-1 recommendation:** `Rotate` gets no deadline. The signer retires the old key when it signs
a rotation, so an expired rotation signature would leave the vault on a key the signer no longer serves, and freeze
it (F-3). A rotation signature that leaks can only install the key the custodian chose.

**Still open:** signer-side tracking of each issued signature until its nonce is used or its deadline passes.

**Tests:** `test_failed_action_signature_expires` and `test_failed_action_signature_can_be_cancelled` (formerly the
proof of concept `test_poc_failed_action_signature_stays_live`). Also `test_transfer_is_valid_until_its_deadline`,
`test_cancel_retires_an_outstanding_signature`, `testFuzz_expired_action_never_executes` and the invariants.

### F-3 · Medium · No recovery path · Fixed

A vault could only be unlocked by its current key. Its assets were frozen permanently if any of these happened:
- the seed is lost;
- the key is exhausted and the rotation signature is lost before it is submitted;
- the signer's request counter is lost or reset.

**Fix (round 3).** The fix is a pluggable recovery interface, [IVaultRecovery](src/IVaultRecovery.sol), rather
than a fixed recovery key. A vault names one recovery address, or none, and a delay of 1 to 90 days. The flow:
1. The recovery address starts a recovery to a key the vault has never had (F-6 holds).
2. Any time before the delay ends, the vault's key vetoes: a signed `cancel` or a rotation drops it. The recovery
   address can also withdraw it.
3. After the delay, anyone completes it. The new key is installed as a rotation would install it: the epoch and
   the nonce advance.

Recovery ignores the key's use count, so it covers a used-up key too. The key changes the recovery settings by a
signed `execute` of `setRecovery` on the vault itself. Any change, like any key change, drops the pending recovery.

The vault only checks `msg.sender`, so recovery composes with whatever a custodian already runs. Two modules are
included:
- **[GuardianRecovery](src/GuardianRecovery.sol): M of N guardians.** One deployment serves every vault. A vault
  installs its set through `onInstall`. Approvals are counted per guardian set and per round, so a veto or a new
  set voids them.
- **[RoleRecovery](src/RoleRecovery.sol): OpenZeppelin `AccessControl`.** An initiator role and a separate
  canceller role, managed by an admin.

A Safe or a `TimelockController` works as a recovery address as it is.

**Changed from the round-1 recommendation:** the round-1 fix was a single recovery key, a second leanSPHINCS key
kept cold. That can still be done: make the recovery address a QuantumVault under the cold key. Its "approval" is
then a signed `execute` of `initiateRecovery`, or of `GuardianRecovery.approve`, as
`test_two_of_three_guardians_recover_a_lost_key` does.

**Tests:** 29 in [test/Recovery.t.sol](test/Recovery.t.sol), 4 recovery invariants, and act 5 of the walkthrough.

### F-4 · Medium · Signed approvals can bring back quantum-vulnerable authority · Open

`execute` can call anything, including ERC-20 `approve` and ERC-721/1155 `setApprovalForAll`. An approval to a
spender controlled by an ECDSA key hands that key, which is not quantum-safe, lasting control over the vault's
tokens. The vault itself would then no longer be the only gate on them. The walkthrough's policy only understands
ETH (README item 8).
**Fix:** use a policy that decodes each call and allowlists specific functions. Refuse approvals, or allow them only
to vetted contracts. The vault could also refuse those selectors on chain.

### F-5 · Medium · The demo stack is not safe to operate for real · Fixed in the signer

Nothing prevented the stack from being pointed at a real network, although:
- `custody.py` stores the seed in a plain JSON file in `demo/.state/`;
- the reference signer is not constant-time;
- the walkthrough uses anvil's public development accounts.

**Fix (round 2).** `custody.py` signs only for the chain ids in `DEMO_CHAIN_IDS`: anvil/Hardhat (31337), geth
`--dev`/Ganache (1337), Sepolia, Holesky and Hoodi. It refuses every other chain before counting the request. The
round-1 recommendation allowed an override; the fix has none, deliberately. The walkthrough shows a mainnet request
being refused.

**Not done:** a chain-id guard in the vault's constructor. The vault itself still deploys on any chain. The signer is
the component that holds the secret, so the guard sits there.

### F-6 · Low · A rotation can return to a retired key · Fixed

`rotateKey` accepted any key, including the current one or one already retired. The on-chain use counter then
restarted at 0 for a key that had already signed, so the backstop undercounted.

**Fix (round 2).** `keyUsed[keyId(P, root)]` records every key the vault has had, starting with the constructor's.
`rotateKey` refuses a key already in it, with `KeyReused`, before it checks the signature. `custody.py` also refuses
to sign a rotation to itself or to a retired key, before counting the request.

**Tests:** `test_rotation_to_a_used_key_is_refused` (formerly the proof of concept
`test_poc_rotation_back_to_a_retired_key`), using a validly signed rotation back to key A. Also
`invariant_retired_key_never_authorizes`, `invariant_key_follows_rotations_and_recoveries`, and the walkthrough.
Round 3 applies the same rule to recovery: `test_recovery_refuses_used_keys`.

### F-7 · Low · A token transfer that returns `false` counts as success · Open

`execute` treats any call that doesn't revert as a success. A non-standard ERC-20 whose `transfer` returns `false`
would use up the nonce without moving anything (README item 8).
**Fix:** decode the return data for token calls as SafeERC20 does, or have the policy refuse such tokens.

### F-8 · Medium · ECDSA guardians can start a recovery a quantum attacker controls · By design, bounded

A recovery address is a second way to change the key. If its authority rests on ECDSA (EOA guardians, a Safe of
EOAs, `AccessControl` roles held by EOAs), a quantum attacker who forges enough of those keys can start a
recovery to a key the attacker holds. After the delay, the vault is the attacker's. The vault's own key stays
quantum-safe, but the vault as a whole is then only as strong as its recovery path. The exception is the case
where the key vetoes in time.

**Bounded by:**
- the delay, 1 day at least;
- the key's veto;
- operations: the veto monitor, [monitor.py](monitor.py) (round 4). It watches every vault, and has the signer veto
  any recovery the desk did not announce, within the delay. Choose a delay longer than the desk's worst-case
  response, including holidays and signer outages; the monitor warns about a delay that is not.

**The monitor (round 4).** Each poll reads the vaults' `pendingRecovery()` from storage, so a missed or reorged log
cannot hide a recovery. The logs serve as early warnings: a guardian approving a key the desk does not hold is
reported before the threshold is reached. The desk announces its own recoveries with `expect()`, and only to a key
its signer holds. Every other recovery is vetoed:
- with a signed `cancel`, if the key has a use to spare;
- otherwise with a rotation to a new key, since the last use is kept for rotation.

The signed veto is saved before it is relayed. A retry, after a failed relay or a restart, re-sends it without a new
signing request. If the nonce has moved, the monitor signs a new veto. When the monitor cannot veto, because the key
is lost, retired or held elsewhere, or because relaying keeps failing, it escalates and retries on every poll. A
recovery that completes unannounced, because the monitor was down for the whole delay, is reported as critical.

What the monitor does not remove:
- The key's veto is still the only veto. A vault whose key is lost has no defense against hostile guardians during
  the delay, except its recovery address withdrawing the recovery. `test_escalates_when_the_key_is_lost` shows this.
- The monitor is a single process on a single node. Production needs paging, several nodes, and high availability
  that never lets two monitors sign (README, item 5).
- A veto by `cancel` also retires any withdrawal signed but not yet landed at that nonce. The desk re-signs it.

**Tests:** 11 in [test_monitor.py](test_monitor.py), against anvil, and act 5 of the walkthrough. See "Round 4: the
veto monitor" below.

**Removing it:** make every guardian a QuantumVault, so that approvals are leanSPHINCS signatures. In
`test_two_of_three_guardians_recover_a_lost_key`, one of the guardians is a QuantumVault. Either way, the module
contracts themselves hold no keys.

### F-9 · Low · Compromised guardians can make the key spend uses on vetoes · Operational

Guardians who have turned hostile can start a new recovery after every veto. Each veto is a signed `cancel`, which
costs a use of the key, and each round needs fresh guardian approvals. So the key does not lose the race, but its
uses run down. The way out is to replace the guardians: either a signed `execute` of the module's `onInstall` with a
new set, or a `setRecovery` to another address. Either one costs a single use. A rotation also vetoes, and resets
the use count. The monitor vetoes by rotation once the key has only its last use left, so the race never leaves the
vault on an exhausted key.

**Round 4.** Replacing the guardian set is part of the veto procedure:
- the monitor's veto alert names the guardians whose approvals started the recovery;
- act 5 of the walkthrough then replaces them with a signed `execute` of `setRecovery` and a new set, for about
  343,000 gas.

Choosing the replacements stays a human decision.

### Informational

- **I-1 · A signed action is a bearer instrument.** Anyone holding it can submit it, until its deadline: before the
  relayer, or even from inside another action's call. `test_poc_presigned_action_can_be_submitted_by_anyone_even_reentrantly`
  shows a payee submitting a rotation the custodian had signed but not yet sent. That's correct behavior, but signed
  actions waiting to be sent must be kept as confidential as keys until they land.
- **I-2 · Large return data.** `execute` copies and returns the target's return data, so a signed call to a target
  that returns 100 kB costs the relayer about 201k gas (`test_return_bomb_costs_only_its_own_action`). Only that
  action, which the key signed, is affected.
- **I-3 · Dead check, and coverage.**
  - **The dead check.** In a clone, the `KeyExhausted` check in `rotateKey` can never trigger, because `execute`
    and `cancel` stop at `maxUsesPerKey - 1`. It is harmless; keep it as a defense or remove it. It does trigger on
    the singleton (limit 0), which is why every branch is now covered.
  - **Uncovered lines.** The 7 lines coverage reports as unhit are calls into private functions: `_disableInitializers`,
    `_clearPendingRecovery` and `_onlyRecovery`. `--ir-minimum` doesn't attribute them. The mutation check removed
    each one, and tests failed every time, so they do run.
  - **The skipped test.** The coverage run skips `test_pinned_verifier_is_this_build`, because coverage recompiles
    the verifier with other settings. The other tests place the pinned bytes, so they run either way.
- **I-4 · Slither results, triaged:**
  - `arbitrary-send-eth`, `missing-zero-check`: by design, since the signature fixes the destination. Policy should
    still refuse `to = address(0)`.
  - `timestamp`: the deadline and the recovery delay. A validator can skew the timestamp by seconds; deadlines are
    minutes to hours, and delays are days.
  - `incorrect-equality` (`readyAt == 0`): a sentinel for "no recovery under way", not a balance, so a strict
    equality is correct.
  - `low-level-calls`: intentional. Both verifier calls fail closed, as tested.
  - `naming-convention` (`P`): matches the scheme's notation.
  - `too-many-digits` in the generated `src/VerifierPin.sol` (the known-answer constants): excluded from the run, as
    is `lib/` (OpenZeppelin).
  - Round 3 also fixed two real results: the factory ignored `cloneDeterministic`'s return value (`unused-return`),
    and emitted `VaultCreated` after an external call (`reentrancy-events`).
- **I-5 · Malleability doesn't apply.** Replay protection uses the nonce, not a hash of the signature, so an
  alternative encoding of a valid signature can't be replayed. The verifier also proves strong unforgeability.
- **I-6 · Unsolicited deposits.** The hooks accept any token, so spam NFTs and dust tokens will arrive. Account for
  assets off chain, against expected deposits.
- **I-7 · The known-answer check is not tested on its own.** With the code-hash pin in place, any verifier that fails
  the known-answer test also fails the pin, so removing the known-answer check fails no test. It matters only if
  the pin is generated from a broken build, or on a chain whose EVM runs the verifier differently, and neither can
  be set up in forge. It costs two verifier calls (about 90k gas each), once, when the singleton is deployed.
- **I-8 · Recovery doesn't help against a stolen key.** Whoever holds the key can veto every recovery and move the
  assets during the delay. Recovery is for a key that is lost or used up. Defending against theft would take a
  freeze that the guardians can trigger, which this demo doesn't have.
- **I-9 · A module keeps the configuration of a vault that left it.** If a vault moves its recovery to another
  address and later back to `GuardianRecovery` without setup bytes, its old guardian set is live again. Pass the
  setup again when re-attaching a module.
- **I-10 · Counterfactual funds need the canonical infrastructure on that chain.** A vault's address is the same
  on every chain, so assets sent there on a chain where the vault doesn't exist yet are safe: only the owner's
  parameters can create a vault at that address. But they can't be reached until the verifier, the singleton and
  the factory are deployed on that chain, with the same bytecode, through the deterministic-deployment proxy.
  Anyone can do that. On a chain where the proxy can't be used, or the verifier behaves differently (I-7), the
  address can't be created.
- **I-11 · Clones aren't upgradeable.** A clone's singleton is fixed in its 45 bytes of code. Fixing a vault bug
  means a new singleton and factory, new vaults, and a signed transfer of the assets. This was chosen on purpose
  over an upgradeable proxy: an upgrade path is a second way to change the vault's logic, and so a second trust
  anchor.
- **I-12 · `completeRecovery` is open to anyone.** As with a timelock's execution, once the delay has passed there
  is nothing left to decide, and any account may pay for the transaction.

## Round 2: the mutation check

Each fix was removed from `src/QuantumVault.sol` in turn, and the full suite was run. Every mutant except one is
caught:

| Fix removed | Tests that fail |
|---|---|
| `KeyReused` check | 4: `test_rotation_to_a_used_key_is_refused`, `test_rotation_replay_is_refused`, `invariant_retired_key_never_authorizes`, `invariant_key_follows_rotations` |
| Constructor marks the initial key as used | 4: the same rotation tests and invariants, with `test_rotation` |
| Deadline check | 3 unit and fuzz tests, and `invariant_no_transfer_after_its_deadline` (the latter only after `Handler.wait` was widened) |
| Deadline in the signed message | `test_tampered_deadline_is_refused` |
| Signature check in `cancel` | 7, including `invariant_no_forgery` and `invariant_one_action_per_nonce` |
| `cancel` respects the last use | `test_last_use_is_kept_for_rotation` |
| Code-hash pin | `test_constructor_refuses_untrusted_verifiers` (the forwarding wrapper) |
| Known-answer check | none: see I-7 |

## Round 3: the mutation check

Each recovery and deployment safeguard was removed in turn, across the vault, the factory and both modules, and the
full suite was run. All 23 mutants are caught:

| Safeguard removed | Tests that fail |
|---|---|
| `initiateRecovery` checks the caller | 6, including `invariant_only_the_recovery_address_recovers` |
| No recovery address means no recovery (address 0) | `testFuzz_no_recovery_address_means_no_recovery` |
| The delay is enforced | 3, including `invariant_recovery_respects_its_delay` |
| The delay is computed correctly (mutated to one day short) | 5, including the fuzz test and the invariant |
| `KeyReused` at recovery | `test_recovery_refuses_used_keys`, `invariant_key_follows_rotations_and_recoveries` |
| One recovery at a time | `test_one_recovery_at_a_time` |
| Recovery advances the nonce | 6, including `invariant_nonce_counts_authorized_actions` |
| A signed `cancel` vetoes | 3, including `invariant_the_key_vetoes_recovery` |
| A rotation drops the recovery | 3, including two invariants |
| `setRecovery` only from the vault itself | `testFuzz_only_the_vault_changes_recovery` |
| `setRecovery` drops the pending recovery | `test_key_changes_recovery_by_signed_execute` |
| Delay bounds | `test_recovery_settings_are_checked` |
| The singleton's initializer is locked | `test_singleton_is_inert` |
| `initialize` runs once | `testFuzz_clone_initializes_once`, `test_singleton_is_inert` |
| The factory's salt covers the parameters | `testFuzz_every_parameter_moves_the_address` |
| `createVault` returns an existing vault | `test_front_running_creates_the_owners_vault` |
| Only guardians approve | 3 |
| One vote per guardian | `test_guardian_rules` |
| A round ends at the threshold | `test_vetoed_recovery_needs_fresh_approvals` |
| No duplicate guardians | `test_invalid_setups_are_refused` |
| Guardian sets are versioned | 2, including `test_new_guardian_set_voids_old_approvals` |
| `initiate` needs `INITIATOR_ROLE` | 3 |
| The initiator and canceller roles are distinct | 4 |

## Round 4: the veto monitor

[test_monitor.py](test_monitor.py) runs the monitor against anvil, with real vaults, real leanSPHINCS keys and real
vetoes. Each test covers a case the walkthrough does not reach:

| Property | Test |
|---|---|
| A recovery that started before the monitor ran, whose log it never read, is vetoed | `test_vetoes_a_recovery_that_started_before_it_ran` |
| A key with only its rotation left vetoes by rotating to a new key, which the vault then runs on | `test_vetoes_by_rotation_when_only_the_rotation_is_left` |
| A lost key cannot veto: every poll escalates, critically, and nothing is signed | `test_escalates_when_the_key_is_lost` |
| A veto whose relay failed is re-sent by a restarted monitor, with no new signing request | `test_a_failed_relay_resends_the_same_signature` |
| A saved veto whose nonce has been used up is signed again | `test_a_saved_veto_is_signed_again_once_the_nonce_moves` |
| A veto that keeps failing turns critical within 12 hours of the recovery's readiness | `test_a_failing_veto_becomes_critical_near_the_deadline` |
| The desk's announced recovery runs and completes; another one, meanwhile, is vetoed | `test_lets_the_expected_recovery_through` |
| `expect()` accepts only a key the signer holds and has not retired | `test_expect_refuses_a_key_the_signer_does_not_hold` |
| A recovery that completed while the monitor was down is reported as critical | `test_reports_a_recovery_it_was_too_late_to_veto` |
| A delay no longer than the desk's response time is reported | `test_warns_about_a_delay_it_cannot_beat` |
| A guardian's approval of an unknown key is reported before the threshold; the veto names the approvers | `test_guardian_approvals_warn_early_and_name_the_compromised` |

**The mutation check.** Each safeguard of `monitor.py` was removed in turn and the tests were run. All 12 mutants
are caught. The safeguards: the storage check decides; a saved veto is re-sent; a stale one is replaced; expected
recoveries run; the rotation fallback; escalation near the deadline; `expect()` only for held keys, and only for
active ones; a key that is not active does not sign; the delay check; an unexpected completion is critical; the
approvers are named.

One check was removed rather than tested. After a veto landed, the monitor checked that no recovery was pending.
That can only fail if a new recovery starts in the very next block, and then it is a new incident, which the next
poll vetoes. No test could reach it, and it would have mislabeled the case it was meant for.

## Not covered

- **The verifier's own correctness:** see the repository's tests and the audit.
- **Echidna or Medusa campaigns:** the invariants are written so they could be ported.
- **Symbolic proofs** (Halmos or Certora). Candidates: the hooks never write state, and the digest is injective over
  its inputs.
- **The off-chain signer:** `custody.py` is a demo by design (F-5).
- **The monitor in production.** The demo monitor is tested on one local node. Not tested: paging, reading logs
  from several nodes over long block ranges, reorgs deeper than the storage check absorbs, and two monitors racing.
- **Integration with ERC-4337 accounts.** A Safe has been considered only as a recovery address.
- **OpenZeppelin Contracts**, used as published (v5.7.0): `Initializable`, `Clones`, `AccessControl`.

## Re-running

```sh
./security.sh           # Slither, forge lint, all tests, the monitor's tests (about a minute)
./security.sh --deep    # 10x fuzz and invariant runs
python3 test_monitor.py # the monitor's tests alone (anvil on port 8548)
forge coverage --ir-minimum --report summary --no-match-coverage '(test/|lib/|evm/|VerifierPin)' \
    --no-match-test test_pinned_verifier_is_this_build
python3 make_fixtures.py    # after any change to evm/src or the signed types: re-pins the verifier, re-signs fixtures
```
