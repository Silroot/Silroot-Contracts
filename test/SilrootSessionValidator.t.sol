// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import { SilrootTestBase, Target } from "./SilrootTestBase.sol";

import { PackedUserOperation } from "account-abstraction/interfaces/PackedUserOperation.sol";
import { SIG_VALIDATION_SUCCESS } from "account-abstraction/core/Helpers.sol";

import { SilrootSessionValidator } from "../src/SilrootSessionValidator.sol";
import { Policy } from "../src/lib/Policy.sol";

/// @dev Unit tests that exercise the validator's policy enforcement directly,
///      pranking as the account so we can assert the exact named errors. The
///      account is a plain EOA-as-address here; only the validator is under test.
contract SilrootSessionValidatorTest is SilrootTestBase {
    SilrootSessionValidator internal validator;

    address internal account = address(0xACC0);
    address internal allowedTarget = address(0xA11);
    address internal otherTarget = address(0xB22);
    address internal deniedTarget = address(0xDEAD);

    uint256 internal sessionPk = 0xA11CE;
    address internal sessionKey;

    uint256 internal constant PER_TX = 1 ether;
    uint256 internal constant DAILY = 2 ether;

    function setUp() public {
        validator = new SilrootSessionValidator();
        sessionKey = vm.addr(sessionPk);

        // Start at a non-zero timestamp so day boundaries are meaningful.
        vm.warp(10 days);

        vm.prank(account);
        validator.enrollSessionKey(
            sessionKey, _config(PER_TX, DAILY, 0, _addrs(allowedTarget), _addrs(deniedTarget))
        );
    }

    function _validate(uint256 pk, address target, uint256 value, bytes32 hash) internal {
        PackedUserOperation memory op = _userOp(account, pk, hash, target, value);
        vm.prank(account);
        validator.validateUserOp(op, hash);
    }

    // ----------------------------- happy path -----------------------------

    function test_happyPath_withinBounds_validates() public {
        PackedUserOperation memory op =
            _userOp(account, sessionPk, keccak256("op1"), allowedTarget, 0.5 ether);
        vm.prank(account);
        uint256 vd = validator.validateUserOp(op, keccak256("op1"));
        assertEq(vd, SIG_VALIDATION_SUCCESS);

        (,,,,, uint256 spentToday,) = validator.policyOf(account, sessionKey);
        assertEq(spentToday, 0.5 ether);
    }

    // ----------------------------- revert cases ----------------------------

    function test_revert_perTxCapExceeded() public {
        vm.expectRevert(Policy.PerTxCapExceeded.selector);
        _validate(sessionPk, allowedTarget, PER_TX + 1, keccak256("x"));
    }

    function test_revert_dailyCapExceeded_acrossOps() public {
        // Two ops at the per-tx cap (1 ether each) total 2 ether == dailyCap: both OK.
        _validate(sessionPk, allowedTarget, 1 ether, keccak256("a"));
        _validate(sessionPk, allowedTarget, 1 ether, keccak256("b"));

        // The third op pushes spentToday over the daily cap.
        vm.expectRevert(Policy.DailyCapExceeded.selector);
        _validate(sessionPk, allowedTarget, 1, keccak256("c"));
    }

    function test_dailyCounter_resetsAfterDayBoundary() public {
        _validate(sessionPk, allowedTarget, 1 ether, keccak256("a"));
        _validate(sessionPk, allowedTarget, 1 ether, keccak256("b"));
        (,,,,, uint256 spent,) = validator.policyOf(account, sessionKey);
        assertEq(spent, DAILY);

        // Cross a UTC day boundary; the counter resets and spending is allowed again.
        vm.warp(block.timestamp + 1 days);
        _validate(sessionPk, allowedTarget, 1 ether, keccak256("c"));
        (,,,,, spent,) = validator.policyOf(account, sessionKey);
        assertEq(spent, 1 ether);
    }

    function test_revert_offAllowlistTarget() public {
        vm.expectRevert(Policy.TargetNotAllowlisted.selector);
        _validate(sessionPk, otherTarget, 0.1 ether, keccak256("x"));
    }

    function test_revert_denylistedTarget() public {
        vm.expectRevert(Policy.TargetDenylisted.selector);
        _validate(sessionPk, deniedTarget, 0.1 ether, keccak256("x"));
    }

    function test_revert_revokedKey() public {
        vm.prank(account);
        validator.revokeSessionKey(sessionKey);

        vm.expectRevert(Policy.KeyRevoked.selector);
        _validate(sessionPk, allowedTarget, 0.1 ether, keccak256("x"));
    }

    function test_revert_expiredKey() public {
        uint48 expiry = uint48(block.timestamp + 1 hours);
        vm.prank(account);
        validator.updatePolicy(
            sessionKey, _config(PER_TX, DAILY, expiry, _addrs(allowedTarget), _addrs(deniedTarget))
        );

        // Before expiry: ok.
        _validate(sessionPk, allowedTarget, 0.1 ether, keccak256("ok"));

        // After expiry: revert.
        vm.warp(uint256(expiry) + 1);
        vm.expectRevert(Policy.KeyExpired.selector);
        _validate(sessionPk, allowedTarget, 0.1 ether, keccak256("x"));
    }

    function test_revert_nonEnrolledSigner() public {
        uint256 strangerPk = 0xBEEF;
        vm.expectRevert(Policy.KeyNotEnrolled.selector);
        _validate(strangerPk, allowedTarget, 0.1 ether, keccak256("x"));
    }

    function test_revert_unsupportedCallData() public {
        // executeBatch / arbitrary selector cannot be policy-checked => reject.
        PackedUserOperation memory op = _userOp(account, sessionPk, keccak256("x"), allowedTarget, 0);
        op.callData = abi.encodeWithSignature("executeBatch((address,uint256,bytes)[])");
        vm.prank(account);
        vm.expectRevert(SilrootSessionValidator.UnsupportedCallData.selector);
        validator.validateUserOp(op, keccak256("x"));
    }

    // ----------------------------- management -------------------------------

    function test_revert_doubleEnroll() public {
        vm.prank(account);
        vm.expectRevert(SilrootSessionValidator.AlreadyEnrolled.selector);
        validator.enrollSessionKey(sessionKey, _config(PER_TX, DAILY, 0, _addrs(allowedTarget), _empty()));
    }

    function test_updatePolicy_replacesAllowlist() public {
        // Move the allowlist from allowedTarget to otherTarget.
        vm.prank(account);
        validator.updatePolicy(sessionKey, _config(PER_TX, DAILY, 0, _addrs(otherTarget), _empty()));

        assertFalse(validator.isAllowlisted(account, sessionKey, allowedTarget));
        assertTrue(validator.isAllowlisted(account, sessionKey, otherTarget));

        vm.expectRevert(Policy.TargetNotAllowlisted.selector);
        _validate(sessionPk, allowedTarget, 0.1 ether, keccak256("x"));

        _validate(sessionPk, otherTarget, 0.1 ether, keccak256("y"));
    }

    function test_registry_isNamespacedByCaller() public {
        // A different "account" never enrolled this key, so validation under it
        // fails even though the same key is enrolled under `account`.
        address otherAccount = address(0xF00D);
        PackedUserOperation memory op = _userOp(otherAccount, sessionPk, keccak256("x"), allowedTarget, 0);
        vm.prank(otherAccount);
        vm.expectRevert(Policy.KeyNotEnrolled.selector);
        validator.validateUserOp(op, keccak256("x"));
    }

    // ------------------------------- fuzz -----------------------------------

    /// @dev Random amounts/targets must always respect the cap and allowlist
    ///      invariants: a call is authorized iff it is on the allowlist, not on
    ///      the denylist, within the per-tx cap, and within the remaining daily
    ///      budget. spentToday only ever increases by authorized value.
    function testFuzz_respectsCapsAndAllowlist(uint96 value, uint8 targetSel, bytes32 hash) public {
        address[3] memory targets = [allowedTarget, otherTarget, deniedTarget];
        address target = targets[targetSel % 3];

        (,,,,, uint256 spentBefore,) = validator.policyOf(account, sessionKey);

        bool onAllow = target == allowedTarget;
        bool onDeny = target == deniedTarget;
        bool withinPerTx = value <= PER_TX;
        bool withinDaily = spentBefore + value <= DAILY;
        bool shouldPass = onAllow && !onDeny && withinPerTx && withinDaily;

        PackedUserOperation memory op = _userOp(account, sessionPk, hash, target, value);
        vm.prank(account);
        if (shouldPass) {
            validator.validateUserOp(op, hash);
            (,,,,, uint256 spentAfter,) = validator.policyOf(account, sessionKey);
            assertEq(spentAfter, spentBefore + value);
        } else {
            vm.expectRevert();
            validator.validateUserOp(op, hash);
            (,,,,, uint256 spentAfter,) = validator.policyOf(account, sessionKey);
            assertEq(spentAfter, spentBefore);
        }
    }
}
