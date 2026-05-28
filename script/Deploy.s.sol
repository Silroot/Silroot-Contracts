// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import { Script, console2 } from "forge-std/Script.sol";

import { IEntryPoint } from "account-abstraction/interfaces/IEntryPoint.sol";

import { SilrootSessionValidator } from "../src/SilrootSessionValidator.sol";
import { SilrootAccount } from "../src/SilrootAccount.sol";

/**
 * @title Deploy
 * @notice Deploys the Silroot session validator and one SilrootAccount.
 *
 * Env vars:
 *   ENTRY_POINT  - address of the canonical ERC-4337 EntryPoint on the target chain.
 *   OWNER        - owner key (account owner) that will enroll/revoke session keys.
 *
 * Example:
 *   forge script script/Deploy.s.sol \
 *     --rpc-url $RPC_URL --broadcast \
 *     --sig "run()"
 */
contract Deploy is Script {
    function run() external returns (SilrootSessionValidator validator, SilrootAccount account) {
        address entryPoint = vm.envAddress("ENTRY_POINT");
        address owner = vm.envAddress("OWNER");

        vm.startBroadcast();

        validator = new SilrootSessionValidator();
        account = new SilrootAccount(IEntryPoint(entryPoint), validator, owner);

        vm.stopBroadcast();

        console2.log("SilrootSessionValidator:", address(validator));
        console2.log("SilrootAccount:", address(account));
        console2.log("EntryPoint:", entryPoint);
        console2.log("Owner:", owner);
    }
}
