"""A minimal Ethereum client for the walkthrough: JSON-RPC over HTTP, ABI encoding of the few types the vault uses,
and the vault's custom errors. Transactions are sent from anvil's unlocked development accounts."""

import json
import os
import time
import urllib.error
import urllib.request

from custody import keccak256

HERE = os.path.dirname(os.path.abspath(__file__))


class Reverted(Exception):
    def __init__(self, name, data):
        super().__init__(name)
        self.name, self.data = name, data


def selector(signature):
    return keccak256(signature.encode())[:4]


ERRORS = {selector(e): e for e in
          ("InvalidSignature()", "KeyExhausted()", "InvalidKey()", "InvalidLimit()", "KeyReused()", "Expired()",
           "UntrustedVerifier()", "CallFailed(bytes)", "NotSelf()", "NotRecovery()", "InvalidRecovery()",
           "RecoveryPending()", "NoRecoveryPending()", "RecoveryNotReady(uint64)", "InvalidInitialization()",
           "NoSingleton()", "InvalidSetup()", "NotGuardian()", "AlreadyApproved()", "NotApproved()",
           "Error(string)")}

# Arachnid's deterministic-deployment proxy: at this address on Ethereum, its testnets, most EVM chains and anvil. It
# deploys calldata[32:] with CREATE2 and salt calldata[:32], so an address depends only on the code and the salt.
CREATE2_DEPLOYER = "0x4e59b44847b379578588920ca78fbf26c0b4956c"


def create2_address(deployer, salt, initcode):
    return "0x" + keccak256(b"\xff" + bytes.fromhex(deployer[2:]) + salt + keccak256(initcode))[12:].hex()


def address_of(word):
    """The address in a 32-byte ABI word."""
    return "0x" + word[12:32].hex()


def topic(signature):
    """The topic of an event, or of an address as an indexed argument (a 0x-prefixed hex string either way)."""
    if signature.startswith("0x"):
        return "0x" + bytes.fromhex(signature[2:]).rjust(32, b"\x00").hex()
    return "0x" + keccak256(signature.encode()).hex()

# ---------------------------------------------------------------- ABI


def _head(t, v):
    if t == "address":
        return bytes.fromhex(v[2:]).rjust(32, b"\x00")
    if t.startswith("uint"):
        return v.to_bytes(32, "big")
    if t.startswith("bytes") and t != "bytes":
        return v.ljust(32, b"\x00")
    raise ValueError(t)


def encode(types, values):
    """ABI-encodes a tuple of address, uintN, bytesN, bytes and address[] values."""
    head, tail = b"", b""
    offset = 32 * len(types)
    for t, v in zip(types, values):
        if t == "bytes":
            head += (offset + len(tail)).to_bytes(32, "big")
            tail += len(v).to_bytes(32, "big") + v + bytes(-len(v) % 32)
        elif t == "address[]":
            head += (offset + len(tail)).to_bytes(32, "big")
            tail += len(v).to_bytes(32, "big") + b"".join(_head("address", a) for a in v)
        else:
            head += _head(t, v)
    return head + tail


def calldata(signature, *values):
    types = signature[signature.index("(") + 1:-1].split(",") if not signature.endswith("()") else []
    return selector(signature) + encode(types, values)


# ---------------------------------------------------------------- JSON-RPC


class Chain:
    def __init__(self, url="http://127.0.0.1:8545"):
        self.url = url
        self.accounts = []

    def rpc(self, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            out = json.load(r)
        if "error" in out:
            raise _reverted(out["error"])
        return out["result"]

    def alive(self):
        try:
            self.rpc("eth_chainId")
            return True
        except (urllib.error.URLError, ConnectionError, OSError):
            return False

    def connect(self):
        self.accounts = self.rpc("eth_accounts")
        self.chain_id = int(self.rpc("eth_chainId"), 16)
        return self

    def balance(self, a):
        return int(self.rpc("eth_getBalance", a, "latest"), 16)

    def timestamp(self):
        return int(self.rpc("eth_getBlockByNumber", "latest", False)["timestamp"], 16)

    def block_number(self):
        return int(self.rpc("eth_blockNumber"), 16)

    def logs(self, addresses, topics, from_block, to_block):
        """The logs of `addresses` in blocks [from_block, to_block] that match `topics` (eth_getLogs: one entry per
        topic position, each a hex topic, a list of alternatives, or None for any), oldest first."""
        out = self.rpc("eth_getLogs", {"address": addresses, "topics": topics,
                                       "fromBlock": hex(from_block), "toBlock": hex(to_block)})
        return sorted(out, key=lambda e: (int(e["blockNumber"], 16), int(e["logIndex"], 16)))

    def advance(self, seconds):
        """Moves a development node's clock forward and mines a block (anvil, Hardhat)."""
        self.rpc("evm_increaseTime", seconds)
        self.rpc("evm_mine")

    def call(self, to, data, sender=None):
        tx = {"to": to, "data": "0x" + data.hex()}
        if sender:
            tx["from"] = sender
        return bytes.fromhex(self.rpc("eth_call", tx, "latest")[2:])

    def send(self, sender, to=None, data=b"", value=0):
        """Sends a transaction from an unlocked account and returns its receipt; raises Reverted if it would fail."""
        tx = {"from": sender, "data": "0x" + data.hex(), "value": hex(value)}
        if to:
            tx["to"] = to
        tx["gas"] = hex(int(int(self.rpc("eth_estimateGas", tx), 16) * 1.2) + 50_000)   # reverts surface here
        h = self.rpc("eth_sendTransaction", tx)
        for _ in range(600):
            r = self.rpc("eth_getTransactionReceipt", h)
            if r:
                if r["status"] != "0x1":
                    raise Reverted("reverted on chain", b"")
                return r
            time.sleep(0.05)
        raise TimeoutError(h)

    def code(self, a):
        return bytes.fromhex(self.rpc("eth_getCode", a, "latest")[2:])

    def deploy(self, sender, artifact, args=b"", value=0):
        """Deploys the contract of the forge artifact out/<file>/<name>.json and returns its address."""
        return self.send(sender, data=initcode(artifact) + args, value=value)["contractAddress"]

    def deploy2(self, sender, artifact, args=b"", salt=bytes(32)):
        """Deploys through the deterministic-deployment proxy and returns the address, which is the same on every
        chain for the same code, arguments and salt. If the contract is there already, deploys nothing."""
        code = initcode(artifact) + args
        a = create2_address(CREATE2_DEPLOYER, salt, code)
        if not self.code(a):
            if not self.code(CREATE2_DEPLOYER):
                raise SystemExit(f"this chain has no deterministic-deployment proxy at {CREATE2_DEPLOYER}")
            self.send(sender, CREATE2_DEPLOYER, salt + code)
        return a


def initcode(artifact):
    """The creation code of the forge artifact out/<file>/<name>.json."""
    with open(os.path.join(HERE, "out", artifact)) as f:
        return bytes.fromhex(json.load(f)["bytecode"]["object"][2:])


def _reverted(err):
    data = err.get("data")
    if isinstance(data, dict):
        data = data.get("data")
    raw = bytes.fromhex(data[2:]) if isinstance(data, str) and data.startswith("0x") else b""
    name = ERRORS.get(raw[:4], err.get("message", "reverted"))
    return Reverted(name, raw)
