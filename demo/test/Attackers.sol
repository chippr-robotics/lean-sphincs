// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.39;

import {QuantumVault} from "../src/QuantumVault.sol";

/// A payee that re-enters the vault while it is being paid: it replays the signature that paid it, and tries a
/// rotation with whatever signature it was given. It records what happened instead of reverting.
contract ReentrantPayee {
    bytes public replaySig;
    uint256 public replayDeadline;
    bytes public rotateSig;
    bytes20 public rotateP;
    bytes20 public rotateRoot;
    bool public replaySucceeded;
    bool public rotateSucceeded;
    uint256 public entered;

    function arm(bytes calldata replay, uint256 deadline, bytes calldata rotate, bytes20 p, bytes20 root) external {
        replaySig = replay;
        replayDeadline = deadline;
        rotateSig = rotate;
        rotateP = p;
        rotateRoot = root;
    }

    receive() external payable {
        entered += 1;
        if (entered > 1) return;
        QuantumVault v = QuantumVault(payable(msg.sender));
        try v.execute(address(this), msg.value, "", replayDeadline, replaySig) {
            replaySucceeded = true;
        } catch {}
        if (rotateSig.length > 0) {
            try v.rotateKey(rotateP, rotateRoot, rotateSig) {
                rotateSucceeded = true;
            } catch {}
        }
    }
}

/// A "verifier" that accepts everything: what a vault deployed against the wrong address would trust.
contract AcceptAllVerifier {
    function verify(bytes32, bytes32, bytes32, bytes32, bytes calldata) external pure returns (bool) {
        return true;
    }
}

/// A "verifier" that returns a malformed answer: 2, not a boolean.
contract MalformedVerifier {
    function verify(bytes32, bytes32, bytes32, bytes32, bytes calldata) external pure returns (uint256) {
        return 2;
    }
}

/// A "verifier" that forwards to a genuine one: it passes the vault's known-answer test today, but whoever controls
/// it can change what it forwards to (an upgradeable proxy is the common case). Only the code-hash pin refuses it.
contract ForwardingVerifier {
    address public immutable target;

    constructor(address target_) {
        target = target_;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory ret) = target.staticcall(data);
        require(ok);
        return ret;
    }
}

/// A target that returns a large payload, to measure what a signed call to it costs the vault.
contract ReturnBomb {
    fallback() external payable {
        assembly {
            return(0, 100000)
        }
    }
}
