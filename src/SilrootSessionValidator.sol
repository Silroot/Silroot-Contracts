// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import { PackedUserOperation } from "account-abstraction/interfaces/PackedUserOperation.sol";
import { SIG_VALIDATION_SUCCESS } from "account-abstraction/core/Helpers.sol";
import { ECDSA } from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import { MessageHashUtils } from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import { Policy } from "./lib/Policy.sol";

/**
 * @title SilrootSessionValidator
 * @notice ERC-4337 validation module for Silroot session keys.
 *
 *         A Silroot session key is a bounded-authority signer enrolled on a
 *         smart account by that account's OWNER. This module is the last-line
 *         defense that the untrusted host cannot bypass: for every fund-moving
 *         userOp it verifies the op was signed by an enrolled, non-revoked,
 *         non-expired session key AND that the call stays within the key's
 *         money-bound Policy (allowlist / denylist / per-tx cap / daily
 *         cap). It reverts with a named error on any violation.
 *
 *         SIGNING SCHEME (see CLAUDE.md and ../silroot-spec/spec/05-signing.md):
 *         fund-moving signatures are STANDARD ERC-4337 — the session key signs
 *         the EIP-191 prefixed `userOpHash` (keccak256-based) and this module
 *         recovers the signer with secp256k1 `ecrecover`. The off-chain Silroot
 *         SHA-256 digest over {to, amount, skill, signer} is a SEPARATE artifact
 *         used only for the module's local decision and escalation binding; it
 *         is NOT verified on-chain. Replay protection comes entirely from the
 *         ERC-4337 EntryPoint nonce.
 *
 *         Registry storage is namespaced by `msg.sender` (the calling account),
 *         so enrollment authority is enforced by the account, not here: an
 *         account's session keys live under that account's address and only that
 *         account ever validates against them.
 */
contract SilrootSessionValidator {
    using Policy for Policy.Stored;

    /// @dev account => sessionKey => policy state.
    mapping(address => mapping(address => Policy.Stored)) private _keys;

    event SessionKeyEnrolled(address indexed account, address indexed sessionKey, uint48 validUntil);
    event SessionKeyRevoked(address indexed account, address indexed sessionKey);
    event PolicyUpdated(address indexed account, address indexed sessionKey);

    error AlreadyEnrolled();
    error KeyNotEnrolled();
    error UnsupportedCallData();

    // ---------------------------------------------------------------------
    // Enrollment management. The caller (`msg.sender`) is the account; the
    // account is responsible for restricting these to its owner.
    // ---------------------------------------------------------------------

    /// @notice Enroll a new session key on the calling account with `config`.
    function enrollSessionKey(address sessionKey, Policy.Config calldata config) external {
        Policy.Stored storage s = _keys[msg.sender][sessionKey];
        if (s.exists) revert AlreadyEnrolled();
        s.set(config);
        emit SessionKeyEnrolled(msg.sender, sessionKey, config.validUntil);
    }

    /// @notice Replace the policy of an already-enrolled session key.
    function updatePolicy(address sessionKey, Policy.Config calldata config) external {
        Policy.Stored storage s = _keys[msg.sender][sessionKey];
        if (!s.exists) revert KeyNotEnrolled();
        s.set(config);
        emit PolicyUpdated(msg.sender, sessionKey);
    }

    /// @notice Revoke a session key. The record is retained but disabled, so a
    ///         revoked key is distinguishable from one that was never enrolled.
    function revokeSessionKey(address sessionKey) external {
        Policy.Stored storage s = _keys[msg.sender][sessionKey];
        if (!s.exists) revert KeyNotEnrolled();
        s.enabled = false;
        emit SessionKeyRevoked(msg.sender, sessionKey);
    }

    // ---------------------------------------------------------------------
    // Validation (called by the account during validateUserOp).
    // ---------------------------------------------------------------------

    /**
     * @notice Validate `userOp` for the calling account.
     * @dev Recovers the session key from the signature over the EIP-191 prefixed
     *      `userOpHash`, decodes the single-call target/value out of the account
     *      `execute` calldata, and enforces that key's money-bound policy
     *      (charging the daily counter on success). Reverts with a named error on
     *      any violation. Returns `SIG_VALIDATION_SUCCESS` (0) when authorized.
     */
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        returns (uint256 validationData)
    {
        bytes32 ethHash = MessageHashUtils.toEthSignedMessageHash(userOpHash);
        address sessionKey = ECDSA.recover(ethHash, userOp.signature);

        (address target, uint256 value) = _decodeExecuteCall(userOp.callData);

        _keys[msg.sender][sessionKey].enforce(target, value);

        return SIG_VALIDATION_SUCCESS;
    }

    // ---------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------

    function isEnrolled(address account, address sessionKey) external view returns (bool) {
        Policy.Stored storage s = _keys[account][sessionKey];
        return s.exists && s.enabled;
    }

    function policyOf(address account, address sessionKey)
        external
        view
        returns (
            bool exists,
            bool enabled,
            uint48 validUntil,
            uint256 perTxCap,
            uint256 dailyCap,
            uint256 spentToday,
            uint48 spendDay
        )
    {
        Policy.Stored storage s = _keys[account][sessionKey];
        return (s.exists, s.enabled, s.validUntil, s.perTxCap, s.dailyCap, s.spentToday, s.spendDay);
    }

    function isAllowlisted(address account, address sessionKey, address target) external view returns (bool) {
        return _keys[account][sessionKey].allowlisted[target];
    }

    function isDenylisted(address account, address sessionKey, address target) external view returns (bool) {
        return _keys[account][sessionKey].denylisted[target];
    }

    // ---------------------------------------------------------------------
    // Internal
    // ---------------------------------------------------------------------

    /// @dev Decode `(target, value)` from `SilrootAccount.execute(address,uint256,bytes)`
    ///      calldata. Only the single-call `execute` shape is policy-checkable;
    ///      any other selector (e.g. batched calls) is rejected so it cannot
    ///      smuggle an unbounded transfer past the money checks.
    function _decodeExecuteCall(bytes calldata callData)
        private
        pure
        returns (address target, uint256 value)
    {
        // bytes4 selector of execute(address,uint256,bytes)
        if (callData.length < 4 + 96 || bytes4(callData[:4]) != 0xb61d27f6) {
            revert UnsupportedCallData();
        }
        (target, value) = abi.decode(callData[4:], (address, uint256));
    }
}
