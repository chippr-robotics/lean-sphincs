# leanSPHINCS custody MVP

A quantum-safe custody vault on Ethereum, end to end:
- a vault contract whose only owner is a leanSPHINCS key;
- deployed as cheap clones at deterministic addresses, as Safe does;
- with pluggable recovery: M-of-N guardians, or OpenZeppelin role-based access control;
- a custody signing service that enforces the key's signing limit;
- a veto monitor that vetoes, with the vault's own key, any recovery the desk did not start;
- a scripted walkthrough on a local chain.

> [!WARNING]
> **Demo only.** leanSPHINCS is under audit and may change. Nothing here is audited. The signer keeps its seed
> in a plain file. Do not hold real funds with any of it.

## Run it

```sh
./setup.sh                    # pycryptodome into demo/.deps, then forge build
python3 walkthrough.py        # the five acts on a fresh anvil chain (about 15 seconds)
python3 walkthrough.py --step # the same, pausing between acts, for presenting
forge test -vv                # the vault's tests, replaying the signatures of test/Fixtures.sol
python3 test_monitor.py       # the veto monitor's tests, on anvil at port 8548 (about 30 seconds)
./security.sh                 # Slither, forge lint, fuzz and invariant tests, the monitor's tests (--deep: 10x the runs)
```

To run the monitor on its own against a node, with the signer's keys in `.state/`:

```sh
python3 monitor.py --rpc http://127.0.0.1:8547 --vault 0x… [--vault 0x…]   # polls every 12 s; --once for one poll
```

The security review, with its findings and the properties tested, is in [SECURITY.md](SECURITY.md).

You need Python 3 with pip, and Foundry (`forge` and `anvil`). The walkthrough starts anvil on port 8547, and the
monitor's tests on port 8548. If a node is already listening there, they use that node.

OpenZeppelin Contracts v5.7.0 sits in `lib/`, installed without a git submodule:
`forge install --no-git OpenZeppelin/openzeppelin-contracts@v5.7.0`. The vault uses its `Initializable`, the
factory its `Clones`, and the role module its `AccessControl`.

## What is built

```
  withdrawal request
        │
        ▼
  ┌──────────────┐ approved ┌──────────────────────────────┐ 6,772-byte  ┌─────────┐
  │ policy       ├─────────►│ custody signer (custody.py)  ├────────────►│ relayer │ any account
  │ allowlist,   │          │ · rebuilds the 40-byte msg   │  signature  └────┬────┘
  │ per-tx cap   │          │ · counts the request first   │                  │ execute(to, value, data,
  └──────────────┘          │ · refuses past the limit     │                  │         deadline, sig)
                            │ · test networks only         │                  ▼
                            │ · audit log                  │  ┌──────────────────────────────────┐
                            └──────────────────────────────┘  │ QuantumVault: an EIP-1167 clone  │
                                                              │ · owner = leanSPHINCS public key │
  ┌──────────────────────┐ createVault: a CREATE2             │ · nonce, key epoch, deadline     │
  │ QuantumVaultFactory  ├─ clone at an address that ────────►│ · cancel, rotateKey (new keys)   │
  └──────────────────────┘ commits to every parameter         │ · staticcall ──► LeanSphincs     │
                                                              │   (pinned; checked once, by the  │
  ┌──────────────────────┐ initiateRecovery,                  │    singleton; evm/src, as is)    │
  │ recovery address:    ├─ cancelRecovery ──────────────────►│ · recovery after a delay; the    │
  │ GuardianRecovery     │ (after the delay, anyone:          │   key vetoes (cancel, rotation)  │
  │ (M of N), or         │  completeRecovery)                 └──────────────────────────────────┘
  │ RoleRecovery (OZ),   │                                                       ▲
  │ a Safe, a timelock   │                                                       │ cancel(sig), or
  └──────────────────────┘                                                       │ rotateKey(…, sig)
                                                                                 │ (the veto)
  ┌──────────────────────┐ watches every vault: logs, and    ┌─────────────────┐ │
  │ veto monitor         │ pendingRecovery() in storage.     │ custody signer  │ │
  │ (monitor.py)         ├─ A recovery the desk did not ────►│ signs the veto  ├─┘
  │                      │  expect() is vetoed at once       │ with the key    │ via the relayer
  └──────────────────────┘                                   └─────────────────┘
```

| File | What it is |
|---|---|
| [src/QuantumVault.sol](src/QuantumVault.sol) | The vault singleton that every clone runs: `execute` (with a deadline), `cancel`, `rotateKey` (to keys it has never had), EIP-712 digests, an on-chain use counter as a backstop, recovery (`IVaultRecovery`), a verifier check in the singleton's constructor, and ERC-721 / ERC-1155 receiver hooks |
| [src/QuantumVaultFactory.sol](src/QuantumVaultFactory.sol) | Creates and initializes vaults in one transaction, as EIP-1167 clones at CREATE2 addresses that commit to every parameter (`vaultAddress`, `createVault`) |
| [src/IVaultRecovery.sol](src/IVaultRecovery.sol) | The recovery interface the vault offers its recovery address, and the optional `onInstall` hook for modules |
| [src/GuardianRecovery.sol](src/GuardianRecovery.sol) | M-of-N guardian recovery: one deployment for every vault; guardians may be EOAs, Safes or QuantumVaults |
| [src/RoleRecovery.sol](src/RoleRecovery.sol) | Role-based recovery on OpenZeppelin `AccessControl`: an initiator role and a separate canceller role |
| [src/VerifierPin.sol](src/VerifierPin.sol) | Generated: the code hash of the verifier the vault accepts, and a known-answer signature it must verify |
| [custody.py](custody.py) | The signing service: the reference signer of `evm/sphincs.py` with native hashes, a write-ahead request counter, the limit, bounded deadlines, a test-network allowlist and an audit log |
| [monitor.py](monitor.py) | The recovery veto monitor: watches vaults, vetoes any recovery the desk did not announce with the vault's key (a signed `cancel`, or a rotation at the key's last use), and escalates when it cannot |
| [chain.py](chain.py) | A minimal JSON-RPC and ABI client, with event logs, and no dependencies |
| [walkthrough.py](walkthrough.py) | The demo |
| [test_monitor.py](test_monitor.py) | The monitor's tests against anvil: recoveries it never saw start, a key with only its rotation left, a lost key, failed relays and restarts, expected recoveries, a recovery found too late, guardian warnings |
| [test/QuantumVault.t.sol](test/QuantumVault.t.sol) | Foundry tests: a valid withdrawal; replay, tampering, another vault, another chain and bit flips refused; deadline and cancel; rotation; the limit; NFTs and multi-tokens in and out |
| [test/Recovery.t.sol](test/Recovery.t.sol) | Recovery: the delay, the veto, who may start it, F-6 for recovered keys; 2-of-3 guardians with a QuantumVault as a guardian; operator and compliance roles |
| [test/Factory.t.sol](test/Factory.t.sol) | Deterministic deployment: predicted addresses, front-running, one-time initialization, the inert singleton, and the same addresses on mainnet, Sepolia and a local chain |
| [test/Security.t.sol](test/Security.t.sol), [test/Invariants.t.sol](test/Invariants.t.sol) | Fuzz properties, attacks and stateful invariants (see [SECURITY.md](SECURITY.md)) |
| [test/MockTokens.sol](test/MockTokens.sol) | Minimal ERC-721 and ERC-1155 test tokens |
| [make_fixtures.py](make_fixtures.py) | Writes [src/VerifierPin.sol](src/VerifierPin.sol) and [test/Fixtures.sol](test/Fixtures.sol): test keys from public seeds and their signatures. Run it again whenever the verifier changes |

The verifier is the repository's `evm/src/LeanSphincs.sol`, unchanged. It is compiled with the settings of
`evm/foundry.toml`, without metadata, so its code hash depends only on the source and the compiler settings. The
vault singleton refuses to deploy against any other verifier. If `evm/src` changes, deployment fails with
`UntrustedVerifier` until `make_fixtures.py` pins the new build.

### Deployment: a singleton, a factory, and clones

As with Safe:
- one singleton holds the code;
- each vault is a 45-byte EIP-1167 clone that delegates to it;
- a factory creates each clone with CREATE2 and initializes it in the same transaction.

The vault's address is computed from the factory's address, a salt and the clone's code. The salt is
`keccak256(abi.encode(keccak256(initializer), saltNonce))`, where `initializer` is the vault's `initialize` call.
Three consequences:

- **The address is known before the vault exists.** A client can be given its deposit address, and fund it, before
  anything is deployed (`vaultAddress`). Act 1 of the walkthrough does this.
- **The address commits to the key, the limit and the recovery settings.** Anyone can create the vault, but only as
  the owner asked. `createVault` on an existing vault returns it unchanged, so front-running achieves nothing.
- **The same address on every chain.** Deploy the verifier, the singleton and the factory through the
  deterministic-deployment proxy (`0x4e59b448…`, present on Ethereum, its testnets, most EVM chains and anvil). Use
  the same bytecode and salt, and every vault lands at the same address everywhere. Signatures still cannot cross
  chains, because the EIP-712 domain includes the chain id. `test_same_addresses_on_every_chain` checks this.

The clones are not upgradeable: a clone's singleton is fixed in its code. The vault never `delegatecall`s, so no
call can destroy or repoint the code it runs. The singleton's initializer is locked; it holds no key and authorizes
nothing. A clone costs about 213,000 gas to create, against deploying the whole contract and re-running the
verifier check for each vault.

### Recovery: a pluggable interface

A vault names one **recovery address**, or none, and a **delay** of 1 to 90 days ([IVaultRecovery](src/IVaultRecovery.sol)):

1. The recovery address calls `initiateRecovery(newP, newRoot)`. The new key must be one the vault has never had.
2. During the delay, the vault's key can **veto**: a signed `cancel`, or a rotation, drops the recovery. The
   recovery address can also withdraw it.
3. After the delay, anyone calls `completeRecovery()`. The new key is installed as a rotation would install it: the
   epoch and the nonce advance, so the old key's signatures die.

The vault only checks `msg.sender`, so the recovery address can be any contract:

| Recovery address | Who recovers | Notes |
|---|---|---|
| [GuardianRecovery](src/GuardianRecovery.sol) | any M of N guardians approving the same key | One deployment serves every vault; each vault installs its guardians through `onInstall(abi.encode(guardians, threshold))`. A guardian can be an EOA, a Safe, or a QuantumVault, which makes it quantum-safe |
| [RoleRecovery](src/RoleRecovery.sol) | holders of `INITIATOR_ROLE`; holders of `CANCELLER_ROLE` stop a recovery | OpenZeppelin `AccessControl`, one per custodian; give the admin role to a Safe or a `TimelockController` |
| a Safe, a `TimelockController`, a custom module | whoever controls it | Nothing to install |

The key changes its recovery address with a signed `execute` of `setRecovery` on the vault itself. A new module is
configured through `onInstall`, called with the setup bytes at initialization or by `setRecovery`.

Recovery is for a key that is **lost or used up**. It does not help against a **stolen** key: whoever holds the key
can veto. An ECDSA guardian is not quantum-safe. The delay, together with the veto monitor below, is what bounds that
risk (SECURITY.md, F-8).

### The veto monitor

The delay only protects the vault if someone vetoes within it. [monitor.py](monitor.py) is that someone: a process
beside the custody signer that watches every vault and vetoes, with the vault's own key, any recovery the desk did
not start. Each poll:

1. **Reads the logs** of the vaults and their recovery modules. A guardian approving a key the desk does not hold is
   an early warning, before the threshold is reached and any recovery starts.
2. **Reads each vault's `pendingRecovery()` from storage.** The storage decides, not the logs, so a missed log
   cannot hide a recovery. A missed log can come from the monitor being down, a node dropping it, or a reorg.
3. **Vetoes every pending recovery the desk did not announce.** The desk announces its own recoveries with
   `expect(vault, key)`, and only to a key its signer holds, since a recovery to a desk-held key cannot give the vault
   away. The veto is a signed `cancel`. If the key has only its last use left, which is kept for rotation, the veto
   is instead a rotation to a new key: it vetoes too, and leaves the vault usable.
4. **Saves the signed veto before relaying it.** If the relay fails, or the monitor crashes, the retry re-sends the
   same signature and spends no new signing request. If the vault's nonce has moved in the meantime, for example
   because a withdrawal landed, the monitor signs a new veto.
5. **Escalates when it cannot veto.** That happens when the vault's key is lost, retired or held by another signer,
   or when relaying keeps failing. The monitor retries on every poll. The alert turns critical with 12 hours left,
   and at once if the key cannot sign. It names the only other way out: the recovery address withdrawing
   (`cancelRecovery`).

After a veto, the alert names the guardians who approved the recovery, so they can be replaced (SECURITY.md, F-9).
When the monitor starts watching a vault, or the vault's recovery settings change, it checks that the delay is
longer than the desk's worst-case response (`max_response`, 1 day by default). A completed recovery the desk did not
expect is reported as critical: that is the case where the monitor was down for the whole delay.

Run one monitor per signer: two would both sign vetoes, and the second would spend a signing request for nothing. A
`cancel` uses up the vault's current nonce, so a veto also retires any withdrawal signed but not yet landed. The desk
re-signs it. The monitor's state (vaults, next block, expected recoveries, incidents with their signed vetoes) and
its alerts are in `.state/monitor/`.

### Assets the vault holds

| Asset | Receiving | Sending (a signed `execute`) |
|---|---|---|
| ETH | plain transfer (`receive`) | `to` = recipient, `value` = amount |
| ERC-20 | plain `transfer` to the vault, no hook | `to` = token, `data` = `transfer(recipient, amount)` |
| ERC-721 | `transferFrom`, or `safeTransferFrom` through `onERC721Received` | `to` = token, `data` = `safeTransferFrom(vault, recipient, id)` |
| ERC-1155 | single and batch transfers, through `onERC1155Received` / `onERC1155BatchReceived` | `to` = token, `data` = `safeTransferFrom(vault, recipient, id, amount, "")` |

The vault declares these hooks through ERC-165 (`supportsInterface`). The hooks accept any token and change
nothing, so anyone can send the vault unsolicited tokens (spam NFTs, for example). Which holdings count as client
assets is up to the custodian's books, not the vault. The `data` of a token transfer is part of the signed message,
so the signature fixes the token id and amount: the tests show that a changed id or amount is refused.

## The walkthrough, act by act

**1. Key ceremony and deployment.** The demo generates a leanSPHINCS key (standard profile) in about 2 s. The
public key is 40 bytes and the secret is a 32-byte seed; everything else is derived from the seed.

It deploys the infrastructure through the deterministic-deployment proxy: the verifier, the vault singleton, the
factory and the guardian module. The singleton checks the verifier as it deploys, so one pointed at a wrong address
is refused.

Then the client's vault:
1. Its address is computed from its parameters: key A, a limit of 5, recovery by 2 of 3 guardians after 2 days.
2. The address is funded before any code exists there.
3. The relayer creates the vault, which lands at that address. Creating it again changes nothing.

The vault has no ECDSA owner, so breaking ECDSA does not unlock it. A second vault under the same key (salt nonce 1)
stands in for another client. The veto monitor starts watching the client's vault, and checks its 2-day delay
against the desk's 1-day worst-case response.

*Talking point:* do not use an EOA here, not even one delegated through EIP-7702. Its ECDSA key could still move
the funds.

**2. A withdrawal.** The request passes the policy (allowlist, per-transaction cap). The signer rebuilds the
message itself from the action, counts the request, and signs in about 0.3 s. Then it checks its digest against
the vault's `executeDigest`. A relayer (any account) submits the transaction, and the vault verifies and pays out.

*Talking point:* the signer approves *actions*, not opaque hashes. The message is
`m0 = EIP-712 digest(to, value, data, nonce, deadline; chain, vault)` and `m1 = key epoch`: the 40 bytes
leanSPHINCS signs. Each withdrawal signature is valid for 10 minutes.

**3. Attacks that fail.** The chain refuses each of these:
- a replay;
- a raised amount;
- a redirected recipient;
- an extended deadline;
- a flipped bit;
- the same signature on the second vault;
- Mallory initializing the vault again with her key (`InvalidInitialization`);
- Mallory making herself the recovery address (`NotSelf`), or starting a recovery (`NotRecovery`).

The policy refuses requests to unknown addresses and over the cap before they reach the signer, so they cost no
signing request. The signer refuses to sign for mainnet: this demo stack signs only for development and test
networks.

**4. Key lifecycle.** A signature is made but never submitted (the relayer "crashes"). The desk can't tell whether
it went out, so it lets the deadline pass (the node's clock is moved forward), and the lost signature is refused as
`Expired`. Now certain it is dead, the desk re-signs and the transfer lands. The signer has now counted 4 requests
and the chain has seen 3 uses.

*Talking point:* the security proof bounds *signing requests*, including ones that never reach the chain. Only the
signer sees them all, so its counter is the authoritative one. A desk that can't wait for the deadline signs a
`cancel` instead, which uses up the nonce at once.

Then:
1. The signer warns as the key nears its limit and refuses a further withdrawal, keeping the last request for
   rotation.
2. Key A signs the rotation to key B, and key A is retired. A rotation has no deadline: once key A is retired, its
   rotation signature must stay valid until it lands.
3. A rotation back to key A is refused, by the signer and by the vault (`KeyReused`).
4. Key B withdraws.

The demo uses a limit of 5. A production signer would use the proven limit, minus a margin.

**5. Recovery.**
1. Two guardians' keys are stolen (or forged with a quantum computer). The first approves Mallory's key, and the
   monitor's next poll warns that a guardian approved a key the desk does not hold. No recovery has started yet.
2. The second approval reaches the threshold and starts a recovery, ready in 2 days. The monitor's next poll finds
   it in the vault's storage and vetoes it, unprompted: key B signs a `cancel` and the relayer sends it. The alert
   names the two guardians who approved. Mallory's attempt to complete the recovery is refused.
3. The desk replaces those two guardians (F-9). Otherwise they could start a new recovery after every veto, each
   costing the key a use. Key B signs an `execute` of `setRecovery` on the vault itself, with a new 2-of-3 set: the
   honest guardian and two new officers. The monitor reports the changed settings.
4. Later, key B's HSM fails with no backup. The desk generates key C and tells the monitor to `expect` a recovery to
   it. Two of the new guardians approve key C, and the monitor reports the expected recovery without vetoing it.
5. Completing at once is refused (`RecoveryNotReady`). The node's clock is moved forward 2 days, and the monitor is
   restarted during the wait: it reloads its state from disk and reports the recovery as ready. Anyone completes it,
   and the vault is on key C.
6. A rotation back to the lost key B is refused (`KeyReused`). Key C withdraws.

*Talking point:* recovery turns "lost key = lost funds" into "lost key = a 2-day wait". The guardians alone cannot
take the vault while its key is alive and the monitor is running. Making a guardian a QuantumVault removes ECDSA from
the recovery path entirely.

## Numbers (measured here)

| | |
|---|---|
| Key generation (standard profile) | ~1.7 s in Python with native Keccak; 32-byte seed, 40-byte public key, 41 KB cached tree |
| Signing | ~0.3 s in Python |
| Signature / calldata of `execute` | 6,772 B / 7,012 B |
| Vault execution gas | ~183,000 (verifier ~90,000; first nonce and use-counter writes; ETH to a new account) |
| Withdrawal transaction on anvil | ~294,000 gas, calldata included (unchanged by the clones: the delegatecall's cost is offset by packing the use counters into one slot) |
| Creating a vault | ~213,000 gas; ~314,000 with a 2-of-3 guardian set installed |
| Completing a recovery | ~71,000 gas; a veto is a signed `cancel`, ~292,000 |
| Replacing the guardians | ~343,000 gas: a signed `execute` of `setRecovery` with a new 2-of-3 set |
| After Glamsterdam | the calldata floor alone is about 461,720 gas per signature (repository README) |

## From MVP to production: what is not solved here

1. **Audit status.** The scheme is under audit and may change. The signing limits also differ between the
   repository's README (130,687 / 33,981,680) and `audit/audit-scope.md` (130,642 / 33,965,736).
   `custody.py` uses the lower figures until the authors confirm which is current.
2. **Signer hardening.** Production needs a native, constant-time implementation of `formal/Scheme/Spec.lean`
   inside an HSM or enclave, and the request counter must live with the key there. Backing up the seed is ordinary
   seed backup (for example, split shares). If the seed is restored, the counter must be restored too, or kept
   above its last value.
3. **No threshold signing.** Hash-based signatures have no practical MPC/TSS. The options are m-of-n approval in
   the vault (one leanSPHINCS key per approver, about 300k–460k gas each), or one key whose HSM releases it only to
   a quorum.
4. **Many keys at one custodian.** The proven bits fall with the number of keys: about 148 at 2^20 keys (standard
   profile), see `formal/SECURITYMODEL.md`. Multi-user security is outside the current audit.
5. **Recovery operations.** The contracts (F-3) and a veto monitor (F-8) are here. The monitor is a demo: one
   process, one node, alerts to a log file. Production also needs:
   - paging and an on-call rota behind the monitor's alerts;
   - logs read in bounded block ranges, from more than one node, for thousands of vaults;
   - high availability without two monitors signing (a lease or a lock in front of the signer);
   - a procedure for choosing and installing replacement guardians, which the monitor only prompts;
   - a delay longer than the desk's real worst-case response, holidays and signer outages included.
6. **BUFF properties are not proven.** Sign only digests the contract itself derives, as here. Do not treat a
   signature as off-chain non-repudiation evidence.
7. **Integration.** The next step after this vault is an ERC-4337 account (`validateUserOp` over the same message
   format), batching, and hybrid ECDSA plus leanSPHINCS approval for a transition period.
8. **Token-aware policy.** The vault moves any asset, but the walkthrough's policy only understands ETH: it checks
   `to` and `value`. For a token transfer, `to` is the token contract, and the real recipient and amount are inside
   `data`. A production policy decodes the call and checks the token, the recipient and the amount. It refuses calls
   it does not recognize, such as `approve`, `setApprovalForAll` or arbitrary contract calls. The vault also counts
   a call as successful if it does not revert, so it would treat an ERC-20 that returns `false` as a completed
   transfer. Check the return value, as SafeERC20 does, before holding such tokens. ERC-777 hooks (registry-based)
   are not implemented.
