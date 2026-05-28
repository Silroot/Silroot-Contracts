// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import { SilrootTestBase, Target } from "./SilrootTestBase.sol";

import { EntryPoint } from "account-abstraction/core/EntryPoint.sol";
import { IEntryPoint } from "account-abstraction/interfaces/IEntryPoint.sol";
import { PackedUserOperation } from "account-abstraction/interfaces/PackedUserOperation.sol";

import { SilrootSessionValidator } from "../src/SilrootSessionValidator.sol";
import { SilrootAccount } from "../src/SilrootAccount.sol";
import { Policy } from "../src/lib/Policy.sol";

/// @dev End-to-end tests that drive a real ERC-4337 EntryPoint: a session-key
///      signed userOp validates and executes, and replaying the same userOp is
///      blocked by the EntryPoint nonce.
contract SilrootAccountIntegrationTest is SilrootTestBase {
    EntryPoint internal entryPoint;
    SilrootSessionValidator internal validator;
    SilrootAccount internal account;
    Target internal target;

    uint256 internal ownerPk = 0x0E7E5;
    address internal owner;
    uint256 internal sessionPk = 0x5E5510;
    address internal sessionKey;

    address payable internal beneficiary = payable(address(0xB0B));
    address internal bundler = address(0xBEEF); // EOA submitting handleOps

    uint256 internal constant PER_TX = 1 ether;
    uint256 internal constant DAILY = 2 ether;

    function setUp() public {
        owner = vm.addr(ownerPk);
        sessionKey = vm.addr(sessionPk);

        entryPoint = new EntryPoint();
        validator = new SilrootSessionValidator();
        account = new SilrootAccount(IEntryPoint(address(entryPoint)), validator, owner);
        target = new Target();

        vm.deal(address(account), 10 ether);

        vm.warp(10 days);

        vm.prank(owner);
        account.enrollSessionKey(sessionKey, _config(PER_TX, DAILY, 0, _addrs(address(target)), _empty()));
    }

    function _packGas(uint128 hi, uint128 lo) internal pure returns (bytes32) {
        return bytes32((uint256(hi) << 128) | uint256(lo));
    }

    /// @dev Assemble a fully-formed userOp, signed by `sessionPk` over the
    ///      EntryPoint's canonical userOpHash.
    function _buildSignedOp(address to, uint256 value) internal view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.nonce = entryPoint.getNonce(address(account), 0);
        op.callData = _executeCalldata(to, value);
        op.accountGasLimits = _packGas(500_000, 300_000); // verificationGasLimit | callGasLimit
        op.preVerificationGas = 50_000;
        op.gasFees = _packGas(0, 0); // zero fees => no prefund needed
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _sign(sessionPk, hash);
    }

    function _ops(PackedUserOperation memory op) internal pure returns (PackedUserOperation[] memory arr) {
        arr = new PackedUserOperation[](1);
        arr[0] = op;
    }

    /// @dev Submit `op` as a bundler EOA. The v0.9 EntryPoint requires
    ///      `tx.origin == msg.sender` with no code on the caller.
    function _handle(PackedUserOperation memory op) internal {
        vm.prank(bundler, bundler);
        entryPoint.handleOps(_ops(op), beneficiary);
    }

    // ----------------------------- happy path -----------------------------

    function test_e2e_enrolledKeyWithinBounds_executes() public {
        PackedUserOperation memory op = _buildSignedOp(address(target), 0.5 ether);

        _handle(op);

        assertEq(address(target).balance, 0.5 ether);
        assertEq(target.pings(), 1);

        (,,,,, uint256 spentToday,) = validator.policyOf(address(account), sessionKey);
        assertEq(spentToday, 0.5 ether);
    }

    // ------------------------------- replay --------------------------------

    /// @dev Re-submitting the exact same userOp is rejected by the EntryPoint
    ///      nonce — this is the only replay protection the contracts rely on.
    function test_e2e_replayBlockedByEntryPointNonce() public {
        PackedUserOperation memory op = _buildSignedOp(address(target), 0.5 ether);

        _handle(op);
        assertEq(target.pings(), 1);

        // Same op, same (already-consumed) nonce => AA25.
        vm.prank(bundler, bundler);
        vm.expectRevert(
            abi.encodeWithSignature("FailedOp(uint256,string)", uint256(0), "AA25 invalid account nonce")
        );
        entryPoint.handleOps(_ops(op), beneficiary);

        // A fresh op with the next nonce works, proving funds weren't double-spent.
        PackedUserOperation memory op2 = _buildSignedOp(address(target), 0.5 ether);
        _handle(op2);
        assertEq(target.pings(), 2);
        assertEq(address(target).balance, 1 ether);
    }

    // -------------------- policy revert surfaces via EntryPoint -------------

    function test_e2e_offAllowlistTarget_failsValidation() public {
        Target stranger = new Target();
        PackedUserOperation memory op = _buildSignedOp(address(stranger), 0.1 ether);

        vm.prank(bundler, bundler);
        vm.expectRevert(
            abi.encodeWithSignature(
                "FailedOpWithRevert(uint256,string,bytes)",
                uint256(0),
                "AA23 reverted",
                abi.encodeWithSelector(Policy.TargetNotAllowlisted.selector)
            )
        );
        entryPoint.handleOps(_ops(op), beneficiary);
    }

    // --------------------------- owner gating -------------------------------

    function test_revert_nonOwnerCannotEnroll() public {
        vm.prank(address(0xBAD));
        vm.expectRevert(SilrootAccount.NotOwner.selector);
        account.enrollSessionKey(address(0x1234), _config(PER_TX, DAILY, 0, _empty(), _empty()));
    }
}
