"""The custody side of the demo: a leanSPHINCS signing service for QuantumVault.

DEMO ONLY. The seed is kept in a plain JSON file and the reference signer is neither constant-time nor hardened. In
production the seed lives in an HSM or enclave, and the signer is a native implementation of formal/Scheme/Spec.lean.

What this module shows, and production keeps:

* The signer is asked to approve an *action* (a transfer, a key rotation) and computes the 40-byte message itself,
  exactly as QuantumVault does. It never signs a digest it cannot explain.
* Every signing request is counted *before* it is served, and the count is persisted first (write-ahead). The
  security proof holds up to a fixed number of signing requests per key, and every request counts: repeats, failed
  searches, and signatures that never reach the chain. Only the signer sees all of them, so its counter is the
  authoritative one; the vault's on-chain counter is a backstop.
* The last request of a key is kept for its rotation.
* Every request is appended to an audit log.
* Every transfer it signs expires (a deadline at most MAX_VALIDITY ahead), so a signature that fails or goes missing
  does not stay valid forever (SECURITY.md, F-2).
* A signed cancel also vetoes the vault's pending recovery: the signer is how the key says "I am not lost" (F-3, F-8).
  The veto monitor (monitor.py) asks for one whenever a recovery the desk did not start appears.
  A key whose seed is lost is marked so, and signs nothing more; the vault's recovery address installs its successor.

What this module adds because it is a demo: it signs only for development and test networks (DEMO_CHAIN_IDS), so the
demo stack cannot be pointed at real assets by mistake (SECURITY.md, F-5).
"""

import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".deps"))             # pycryptodome, installed by setup.sh
sys.path.insert(0, os.path.join(HERE, "..", "evm"))
import sphincs  # noqa: E402  the reference implementation of the scheme

# ---------------------------------------------------------------- hashes

# sphincs.py carries a pure-Python Keccak sponge: correct, but about 6,000 permutations a second, so a key takes
# minutes. As evm/gen.py does, swap in pycryptodome's Keccak-256 and hashlib's SHAKE256 (same functions, native code).
try:
    from Crypto.Hash import keccak as _keccak

    def keccak256(data):
        return _keccak.new(digest_bits=256, data=data).digest()

    FAST = True
except ImportError:
    keccak256 = sphincs.keccak256
    FAST = False

sphincs.keccak256 = keccak256
sphincs.shake256 = lambda data, length: hashlib.shake_256(data).digest(length)

STANDARD, AUTOMATED = sphincs.STANDARD, sphincs.AUTOMATED
# The proven signing limits per key. README.md and scripts/scheme.py give 130,687 and 33,981,680; audit/audit-scope.md
# gives 130,642 and 33,965,736. Until the authors settle it, the signer uses the lower figures.
PROVEN_LIMITS = {STANDARD: 130_642, AUTOMATED: 33_965_736}

# The only chains this demo signer serves. Its seed sits in a plain file and its signer is not hardened, so it refuses
# every other chain, mainnet and L2s included, and there is deliberately no override (SECURITY.md, F-5).
DEMO_CHAIN_IDS = {
    31337: "anvil / Hardhat",
    1337: "geth --dev / Ganache",
    11155111: "Sepolia",
    17000: "Holesky",
    560048: "Hoodi",
}

MAX_VALIDITY = 24 * 3600    # a transfer signature expires at most this many seconds after it is signed

# ---------------------------------------------------------------- what QuantumVault signs (src/QuantumVault.sol)


def word(x):
    """A 32-byte ABI word: an int, or bytes left-aligned (bytesN) as Solidity encodes them."""
    if isinstance(x, int):
        return x.to_bytes(32, "big")
    return x.ljust(32, b"\x00")


def address_word(a):
    return bytes.fromhex(a[2:] if a.startswith("0x") else a).rjust(32, b"\x00")


DOMAIN_TYPEHASH = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
EXECUTE_TYPEHASH = keccak256(b"Execute(address to,uint256 value,bytes data,uint256 nonce,uint256 deadline)")
CANCEL_TYPEHASH = keccak256(b"Cancel(uint256 nonce)")
ROTATE_TYPEHASH = keccak256(b"Rotate(bytes20 newP,bytes20 newRoot,uint256 nonce)")


class Domain:
    """Where a signature may be used: one chain, one vault, one key epoch."""

    def __init__(self, chain_id, vault, key_epoch):
        self.chain_id, self.vault, self.key_epoch = chain_id, vault, key_epoch

    def separator(self):
        return keccak256(DOMAIN_TYPEHASH + keccak256(b"QuantumVault") + keccak256(b"1") + word(self.chain_id)
                         + address_word(self.vault))

    def message(self, struct_hash):
        """The 40-byte leanSPHINCS message: m0 (the EIP-712 digest) || m1 (the key epoch, 8 bytes)."""
        m0 = keccak256(b"\x19\x01" + self.separator() + struct_hash)
        return m0 + self.key_epoch.to_bytes(8, "big")


def execute_message(domain, to, value, data, nonce, deadline):
    return domain.message(keccak256(EXECUTE_TYPEHASH + address_word(to) + word(value) + keccak256(data) + word(nonce)
                                    + word(deadline)))


def cancel_message(domain, nonce):
    return domain.message(keccak256(CANCEL_TYPEHASH + word(nonce)))


def rotate_message(domain, new_pk, nonce):
    return domain.message(keccak256(ROTATE_TYPEHASH + word(new_pk[:20]) + word(new_pk[20:]) + word(nonce)))


# ---------------------------------------------------------------- the signing service


class RequestRefused(Exception):
    pass


class CustodySigner:
    """Holds leanSPHINCS keys in `state_dir`, one JSON file per key, and an append-only audit log."""

    def __init__(self, state_dir, log=print, clock=time.time):
        """`clock` returns the time deadlines are measured against: the vault compares them with the block
        timestamp, so a signer should use a trusted source of chain time. The demo moves its node's clock forward
        by days, and passes the node's time."""
        self.dir = state_dir
        self.log = log
        self.clock = clock
        os.makedirs(state_dir, exist_ok=True)

    # ------------------------------------------------ keys

    def create_key(self, key_id, seed=None, profile=STANDARD, limit=None, warn_ratio=0.8):
        """Generates a key and returns its 40-byte public key. `limit` lowers the signing limit below the proven
        one (the demo uses a handful, to show rotation)."""
        if os.path.exists(self._path(key_id)):
            raise ValueError(f"key {key_id} exists")
        seed = seed if seed is not None else os.urandom(sphincs.SEED_LEN)
        limit = min(limit or PROVEN_LIMITS[profile], PROVEN_LIMITS[profile])
        started = time.time()
        pk, (S, P, prf, root, b, kept, surrogates) = sphincs.keygen(seed, profile)
        self._save({
            "key_id": key_id,
            "public_key": pk.hex(),
            "profile": profile,
            "limit": limit,
            "warn_at": max(1, int(limit * warn_ratio)),
            "requests": 0,
            "status": "active",
            "created": time.time(),
            # The secret: the seed alone (32 bytes). The rest is derived from it and cached so that a signature
            # does not regenerate the key. In production all of this stays inside the HSM.
            "seed": S.hex(),
            "prf": prf.hex(),
            "kept": [[x.hex() for x in level] for level in kept],
            "surrogates": [x.hex() for x in surrogates],
        })
        self._audit(key_id, "keygen", None, f"profile 2^{profile}, limit {limit}, {time.time() - started:.1f}s")
        return pk

    def public_key(self, key_id):
        return bytes.fromhex(self._load(key_id)["public_key"])

    def key_for(self, public_key):
        """The id of the key with this 40-byte public key, if this signer holds it (in any status), else None."""
        return next((k["key_id"] for k in self._keys() if k["public_key"] == public_key.hex()), None)

    def status(self, key_id):
        k = self._load(key_id)
        return {x: k[x] for x in ("key_id", "public_key", "profile", "limit", "warn_at", "requests", "status")}

    # ------------------------------------------------ signing

    def sign_execute(self, key_id, domain, to, value, data, nonce, deadline):
        """Signs the transfer of `value` wei with `data` to `to` from the vault of `domain`, at `nonce`, valid until
        the block timestamp `deadline`."""
        message = execute_message(domain, to, value, data, nonce, deadline)
        if deadline > self.clock() + MAX_VALIDITY:
            self._refuse(key_id, "execute", message, f"deadline {deadline} is more than {MAX_VALIDITY} s ahead")
        return self._sign(key_id, domain, message, "execute",
                          f"to {to} value {value} data 0x{data.hex()} nonce {nonce} deadline {deadline} "
                          f"vault {domain.vault}")

    def sign_cancel(self, key_id, domain, nonce):
        """Signs the cancellation of `nonce`: every other signature for that nonce stops working once it lands, and
        the vault's pending recovery, if any, is vetoed."""
        return self._sign(key_id, domain, cancel_message(domain, nonce), "cancel",
                          f"cancel nonce {nonce} (and veto any pending recovery) vault {domain.vault}")

    def mark_lost(self, key_id):
        """Records that a key's seed is gone (in the demo, the stand-in for an HSM that failed with no backup). The
        key signs nothing more; the vault's recovery address must install a new one."""
        k = self._load(key_id)
        k["status"] = "lost"
        self._save(k)
        self._audit(key_id, "lost", None, "seed lost: the vault needs recovery")

    def sign_rotate(self, key_id, domain, new_pk, nonce):
        """Signs the rotation of the vault of `domain` to `new_pk`, and retires `key_id`."""
        message = rotate_message(domain, new_pk, nonce)
        # the vault refuses a key it has had before (KeyReused); refuse it here too, before it costs a request
        if any(k["public_key"] == new_pk.hex() and (k["key_id"] == key_id or k["status"] != "active")
               for k in self._keys()):
            self._refuse(key_id, "rotate", message, f"new key {new_pk.hex()} is this key or a retired one")
        sig = self._sign(key_id, domain, message, "rotate", f"new key {new_pk.hex()} nonce {nonce} vault {domain.vault}")
        k = self._load(key_id)
        k["status"] = "retired"
        self._save(k)
        return sig

    def _refuse(self, key_id, purpose, message, reason):
        self._audit(key_id, purpose, message, f"REFUSED: {reason}")
        raise RequestRefused(reason)

    def _sign(self, key_id, domain, message, purpose, description):
        if domain.chain_id not in DEMO_CHAIN_IDS:
            self._refuse(key_id, purpose, message,
                         f"chain {domain.chain_id} is not a development or test network: this demo signer "
                         "keeps its seed in a plain file and must not sign for real assets")
        k = self._load(key_id)
        if k["status"] != "active":
            self._refuse(key_id, purpose, message, f"key {key_id} is {k['status']}")
        # an action may not take the last request: it is kept for the rotation
        room = k["limit"] - (0 if purpose == "rotate" else 1)
        if k["requests"] >= room:
            self._refuse(key_id, purpose, message, f"key {key_id} has used {k['requests']} of its {k['limit']} "
                         "signing requests" + ("" if purpose == "rotate" else "; the last one is kept for rotation"))
        # write-ahead: the request is counted and persisted before it is served, so a crash cannot undercount
        k["requests"] += 1
        self._save(k)
        n = k["requests"]
        self._audit(key_id, purpose, message, f"request {n}/{k['limit']}: {description}")
        if n >= k["warn_at"] and purpose != "rotate":
            self.log(f"  [signer] WARNING: key {key_id} has used {n} of {k['limit']} signing requests: rotate it")

        sk = (bytes.fromhex(k["seed"]), bytes.fromhex(k["public_key"][:40]), bytes.fromhex(k["prf"]),
              bytes.fromhex(k["public_key"][40:]), k["profile"], [[bytes.fromhex(x) for x in level] for level in k["kept"]],
              [bytes.fromhex(x) for x in k["surrogates"]])
        sig = sphincs.sign(sk, message)
        if sig is None:     # a search ran out of attempts: astronomically unlikely, and the request still counts
            self._audit(key_id, purpose, message, "FAILED: no signature")
            raise RequestRefused("the signer found no signature")
        return sig

    # ------------------------------------------------ storage

    def _path(self, key_id):
        return os.path.join(self.dir, f"{key_id}.json")

    def _load(self, key_id):
        with open(self._path(key_id)) as f:
            return json.load(f)

    def _keys(self):
        return [self._load(n[:-5]) for n in sorted(os.listdir(self.dir)) if n.endswith(".json")]

    def _save(self, k):
        tmp = self._path(k["key_id"]) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(k, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._path(k["key_id"]))

    def _audit(self, key_id, purpose, message, note):
        entry = {"time": time.time(), "key": key_id, "purpose": purpose,
                 "message": message.hex() if message else None, "note": note}
        with open(os.path.join(self.dir, "audit.jsonl"), "a") as f:
            f.write(json.dumps(entry) + "\n")


def verify(public_key, message, sig):
    """The reference verifier: what the chain will check, run off chain."""
    return sphincs.verify(public_key, message, sig)


if __name__ == "__main__":
    # python3 demo/custody.py [state_dir]: the status of every key in the state directory
    d = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, ".state")
    signer = CustodySigner(d)
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if name.endswith(".json"):
            print(json.dumps(signer.status(name[:-5])))
