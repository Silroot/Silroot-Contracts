// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import { Test } from "forge-std/Test.sol";

import { PackedUserOperation } from "account-abstraction/interfaces/PackedUserOperation.sol";
import { MessageHashUtils } from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import { SilrootSessionValidator } from "../src/SilrootSessionValidator.sol";
import { SilrootAccount } from "../src/SilrootAccount.sol";
import { Policy } from "../src/lib/Policy.sol";

/// @dev Trivial sink so a target call has somewhere to land and we can assert value transfer.
contract Target {
    uint256 public pings;

    receive() external payable {
        pings++;
    }

    function ping() external payable {
        pings++;
    }
}

abstract contract SilrootTestBase is Test {
    bytes4 internal constant EXECUTE_SELECTOR = 0xb61d27f6; // execute(address,uint256,bytes)

    /// @dev Build account `execute(target, value, "")` calldata.
    function _executeCalldata(address target, uint256 value) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(EXECUTE_SELECTOR, target, value, bytes(""));
    }

    /// @dev Sign `userOpHash` (EIP-191 prefixed, as the validator expects) with `pk`.
    function _sign(uint256 pk, bytes32 userOpHash) internal pure returns (bytes memory) {
        bytes32 ethHash = MessageHashUtils.toEthSignedMessageHash(userOpHash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, ethHash);
        return abi.encodePacked(r, s, v);
    }

    /// @dev A minimal userOp carrying only the fields the validator reads
    ///      (sender, callData, signature). Used for validator unit tests.
    function _userOp(address sender, uint256 signerPk, bytes32 userOpHash, address target, uint256 value)
        internal
        pure
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.callData = _executeCalldata(target, value);
        op.signature = _sign(signerPk, userOpHash);
    }

    function _addrs(address a) internal pure returns (address[] memory out) {
        out = new address[](1);
        out[0] = a;
    }

    function _empty() internal pure returns (address[] memory out) {
        out = new address[](0);
    }

    function _config(
        uint256 perTxCap,
        uint256 dailyCap,
        uint48 validUntil,
        address[] memory allowlist,
        address[] memory denylist
    ) internal pure returns (Policy.Config memory c) {
        c.perTxCap = perTxCap;
        c.dailyCap = dailyCap;
        c.validUntil = validUntil;
        c.enabled = true;
        c.allowlist = allowlist;
        c.denylist = denylist;
    }
}
