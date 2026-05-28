// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

/**
 * @title Policy
 * @notice On-chain, money-bound policy for a Silroot session key. This is the
 *         LAST-LINE DEFENSE: it encodes only the hard money bounds that must be
 *         enforced by code that the untrusted host cannot bypass.
 *
 *         The richer Silroot policy (velocity / max_actions, active_hours,
 *         skills, allowlist_required, escalation) lives OFF-CHAIN in the module
 *         and SDK and is intentionally NOT represented here. See CLAUDE.md and
 *         ../silroot-spec/spec/04-policy.md for the on-chain / off-chain split.
 *
 *         Field names mirror the spec's `Policy` where they overlap
 *         (`per_tx_cap` -> `perTxCap`, `daily_cap` -> `dailyCap`, `allowlist`,
 *         `denylist`) so the two layers are obviously the same policy expressed
 *         twice. `validUntil` and `enabled` are on-chain lifecycle controls.
 */
library Policy {
    /// @notice Length of an on-chain accounting day. The daily counter is keyed
    ///         by `block.timestamp / 1 days` and resets on a day change, mirroring
    ///         the spec's UTC-day reset (`ts // 86400`).
    uint256 internal constant ONE_DAY = 1 days;

    /**
     * @notice Owner-supplied policy configuration (calldata input for enrollment
     *         and updates). Contains only the money-bound subset.
     * @param perTxCap   Maximum value (wei) permitted in a single transaction.
     * @param dailyCap   Maximum cumulative value (wei) permitted per accounting day.
     * @param validUntil Last unix timestamp the key may sign at; 0 means no expiry.
     * @param enabled    Whether the key is active. Normally true at enrollment.
     * @param allowlist  Targets the key is permitted to call. A target MUST be on
     *                   this list (on-chain the allowlist is mandatory).
     * @param denylist   Targets the key may never call, checked before the allowlist.
     */
    struct Config {
        uint256 perTxCap;
        uint256 dailyCap;
        uint48 validUntil;
        bool enabled;
        address[] allowlist;
        address[] denylist;
    }

    /**
     * @notice Per-session-key storage: the configured bounds plus the live daily
     *         spend counter. `allowlist` / `denylist` are kept both as membership
     *         mappings (O(1) enforcement) and as member arrays (so a re-config can
     *         clear the previous sets).
     */
    struct Stored {
        bool exists;
        bool enabled;
        uint48 validUntil;
        uint48 spendDay; // block.timestamp / 1 days at last spend
        uint256 perTxCap;
        uint256 dailyCap;
        uint256 spentToday;
        mapping(address => bool) allowlisted;
        mapping(address => bool) denylisted;
        address[] allowlistMembers;
        address[] denylistMembers;
    }

    error KeyNotEnrolled();
    error KeyRevoked();
    error KeyExpired();
    error TargetDenylisted();
    error TargetNotAllowlisted();
    error PerTxCapExceeded();
    error DailyCapExceeded();

    /// @notice Write `c` into storage `s`, replacing any previously configured
    ///         allowlist/denylist sets. Marks the key as existing.
    function set(Stored storage s, Config calldata c) internal {
        s.exists = true;
        s.enabled = c.enabled;
        s.validUntil = c.validUntil;
        s.perTxCap = c.perTxCap;
        s.dailyCap = c.dailyCap;

        // Clear the previous membership mappings before installing the new sets.
        address[] storage prevAllow = s.allowlistMembers;
        for (uint256 i = 0; i < prevAllow.length; i++) {
            s.allowlisted[prevAllow[i]] = false;
        }
        address[] storage prevDeny = s.denylistMembers;
        for (uint256 i = 0; i < prevDeny.length; i++) {
            s.denylisted[prevDeny[i]] = false;
        }
        delete s.allowlistMembers;
        delete s.denylistMembers;

        for (uint256 i = 0; i < c.allowlist.length; i++) {
            s.allowlisted[c.allowlist[i]] = true;
            s.allowlistMembers.push(c.allowlist[i]);
        }
        for (uint256 i = 0; i < c.denylist.length; i++) {
            s.denylisted[c.denylist[i]] = true;
            s.denylistMembers.push(c.denylist[i]);
        }
    }

    /// @notice Enforce the money bounds for a `(target, value)` call and, on
    ///         success, charge `value` against the daily counter. Reverts with a
    ///         named error on the first violation. Order is fixed and intentional.
    function enforce(Stored storage s, address target, uint256 value) internal {
        if (!s.exists) revert KeyNotEnrolled();
        if (!s.enabled) revert KeyRevoked();
        // Expiry is day/hour-scale; validator timestamp manipulation is irrelevant here.
        // forge-lint: disable-next-line(block-timestamp)
        if (s.validUntil != 0 && block.timestamp > s.validUntil) revert KeyExpired();
        if (s.denylisted[target]) revert TargetDenylisted();
        if (!s.allowlisted[target]) revert TargetNotAllowlisted();
        if (value > s.perTxCap) revert PerTxCapExceeded();

        // day index fits uint48 until ~the year 750e9; cast is safe.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint48 today = uint48(block.timestamp / ONE_DAY);
        uint256 spent = s.spendDay == today ? s.spentToday : 0;
        if (spent + value > s.dailyCap) revert DailyCapExceeded();

        s.spendDay = today;
        s.spentToday = spent + value;
    }
}
