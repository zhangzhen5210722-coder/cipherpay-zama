// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Script, console2} from "forge-std/Script.sol";
import {CipherPayrollVault} from "../src/CipherPayrollVault.sol";

contract DeployCipherPay is Script {
    function run() external returns (CipherPayrollVault vault) {
        vm.startBroadcast();
        vault = new CipherPayrollVault(address(0));
        vm.stopBroadcast();
        console2.log("CipherPayrollVault deployed at:", address(vault));
        console2.log("Settlement token (cUSDCMock):", vault.settlementToken());
        console2.log("Confidential Protocol ID:", vault.confidentialProtocolId());
    }
}
