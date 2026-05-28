// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import { BaseAccount } from "account-abstraction/core/BaseAccount.sol";
import { IEntryPoint } from "account-abstraction/interfaces/IEntryPoint.sol";
import { PackedUserOperation } from "account-abstraction/interfaces/PackedUserOperation.sol";

import { SilrootSessionValidator } from "./SilrootSessionValidator.sol";
import { Policy } from "./lib/Policy.sol";

/**
 * @title SilrootAccount
 * @notice Minimal ERC-4337 smart account for Silroot.
 *
 *         Funds live in this account. The OWNER key is the root of authority: it
 *         enrolls / revokes session keys and sets their money-bound policy. A
 *         Silroot module's signing key is enrolled here as a bounded SESSION KEY
 *         — which is why resetting or losing a module never loses funds, the
 *         owner simply enrolls a replacement.
 *
 *         UserOp validation is delegated to SilrootSessionValidator: the
 *         session key signs the userOpHash (standard ERC-4337) and the validator
 *         both recovers the signer and enforces the on-chain money bounds.
 *         Replay protection is the EntryPoint nonce.
 */
contract SilrootAccount is BaseAccount {
    IEntryPoint private immutable _entryPoint;
    SilrootSessionValidator public immutable validator;

    address public owner;

    event OwnerChanged(address indexed previousOwner, address indexed newOwner);

    error NotOwner();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(IEntryPoint entryPoint_, SilrootSessionValidator validator_, address owner_) {
        _entryPoint = entryPoint_;
        validator = validator_;
        owner = owner_;
        emit OwnerChanged(address(0), owner_);
    }

    /// @dev Accept ETH (e.g. funding the account directly).
    receive() external payable { }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    // ---------------------------------------------------------------------
    // Owner-gated session key management (forwarded to the validator, which
    // namespaces all state by this account's address).
    // ---------------------------------------------------------------------

    function enrollSessionKey(address sessionKey, Policy.Config calldata config) external onlyOwner {
        validator.enrollSessionKey(sessionKey, config);
    }

    function updatePolicy(address sessionKey, Policy.Config calldata config) external onlyOwner {
        validator.updatePolicy(sessionKey, config);
    }

    function revokeSessionKey(address sessionKey) external onlyOwner {
        validator.revokeSessionKey(sessionKey);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }

    // ---------------------------------------------------------------------
    // ERC-4337 validation
    // ---------------------------------------------------------------------

    /// @inheritdoc BaseAccount
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        override
        returns (uint256 validationData)
    {
        return validator.validateUserOp(userOp, userOpHash);
    }
}
