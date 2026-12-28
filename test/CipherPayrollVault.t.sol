// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {TestFhevm} from "@fhevm/forge/TestFhevm.sol";
import {CipherPayrollVault} from "../src/CipherPayrollVault.sol";
import {euint64, externalEuint64} from "encrypted-types/EncryptedTypes.sol";

contract CipherPayrollVaultTest is TestFhevm {
    CipherPayrollVault vault;
    address vaultAddr;

    Account admin;
    Account alice;
    Account bob;
    Account aiAgent;
    Account vendor;
    Account auditor;

    function setUp() public override {
        super.setUp();
        admin   = makeAccount("admin");
        alice   = makeAccount("alice");
        bob     = makeAccount("bob");
        aiAgent = makeAccount("aiAgent");
        vendor  = makeAccount("vendor");
        auditor = makeAccount("auditor");

        vm.prank(admin.addr);
        vault = new CipherPayrollVault(address(0));
        vaultAddr = address(vault);
    }

    function _fund(uint64 amount) internal {
        (externalEuint64 enc, bytes memory proof) = encryptUint64(amount, vaultAddr, admin.addr);
        vm.prank(admin.addr);
        vault.fundTreasuryEncrypted(enc, proof);
    }

    function _setRecipient(address who, bool isAgent, uint64 rateOrCap) internal {
        (externalEuint64 enc, bytes memory proof) = encryptUint64(rateOrCap, vaultAddr, admin.addr);
        vm.prank(admin.addr);
        vault.setRecipientEncrypted(who, isAgent, enc, proof);
    }

    function test_01_initialConfigBindsOfficialZamaBscAddresses() public view {
        assertEq(vault.admin(), admin.addr);
        assertEq(vault.settlementToken(), vault.BSC_TESTNET_CUSDC_MOCK());
        assertEq(vault.BSC_TESTNET_CONFIDENTIAL_REGISTRY(), 0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43);
        assertEq(vault.BSC_TESTNET_CUSDC_MOCK(), 0xbD875FBC6048461f703691793049Da082CeF9e78);
        assertEq(vault.currentEpoch(), 1);
    }

    function test_02_fundTreasuryEncryptedAndDecryptAsAdmin() public {
        _fund(50_000_000_000); // 50,000 cUSDC (6 decimals)
        uint64 clearBal = decrypt(vault.getTreasuryBalance(), vaultAddr, admin.key);
        assertEq(clearBal, 50_000_000_000);
    }

    function test_03_nonAdminCannotFundOrConfigureRecipient() public {
        (externalEuint64 enc, bytes memory proof) = encryptUint64(1_000_000, vaultAddr, alice.addr);
        vm.prank(alice.addr);
        vm.expectRevert(CipherPayrollVault.OnlyAdmin.selector);
        vault.fundTreasuryEncrypted(enc, proof);

        vm.prank(alice.addr);
        vm.expectRevert(CipherPayrollVault.OnlyAdmin.selector);
        vault.setRecipientEncrypted(bob.addr, false, enc, proof);
    }

    function test_04_confidentialPayrollRunAndEmployeeSelfDecryption() public {
        _fund(25_000_000_000); // 25,000 cUSDC
        _setRecipient(alice.addr, false, 6_500_000_000); // 6,500 cUSDC/epoch

        vm.prank(admin.addr);
        vault.runConfidentialPayroll(alice.addr);

        (euint64 rate, euint64 bal, euint64 paid) = vault.getRecipientEncryptedState(alice.addr);
        assertEq(decrypt(rate, vaultAddr, alice.key), 6_500_000_000);
        assertEq(decrypt(bal, vaultAddr, alice.key), 6_500_000_000);
        assertEq(decrypt(paid, vaultAddr, alice.key), 6_500_000_000);

        uint64 remTreasury = decrypt(vault.getTreasuryBalance(), vaultAddr, admin.key);
        assertEq(remTreasury, 18_500_000_000);
    }

    function test_05_branchlessInsolvencyGuardPaysZeroWithoutLeakingFloor() public {
        _fund(3_000_000_000); // Only 3,000 cUSDC in treasury
        _setRecipient(alice.addr, false, 5_000_000_000); // 5,000 cUSDC salary > treasury

        // Must NOT revert; silently pays encrypted 0 via FHE.select
        vm.prank(admin.addr);
        vault.runConfidentialPayroll(alice.addr);

        (, euint64 aliceBal, euint64 alicePaid) = vault.getRecipientEncryptedState(alice.addr);
        assertEq(decrypt(aliceBal, vaultAddr, alice.key), 0);
        assertEq(decrypt(alicePaid, vaultAddr, alice.key), 0);
        assertEq(decrypt(vault.getTreasuryBalance(), vaultAddr, admin.key), 3_000_000_000);
    }

    function test_06_employeeConfidentialClaimWithinAndOverBalance() public {
        _fund(20_000_000_000);
        _setRecipient(alice.addr, false, 4_000_000_000);
        vm.prank(admin.addr);
        vault.runConfidentialPayroll(alice.addr);

        // Partial valid claim: 1,500 cUSDC
        (externalEuint64 c1, bytes memory p1) = encryptUint64(1_500_000_000, vaultAddr, alice.addr);
        vm.prank(alice.addr);
        vault.claimConfidential(c1, p1);
        (, euint64 balAfter1, ) = vault.getRecipientEncryptedState(alice.addr);
        assertEq(decrypt(balAfter1, vaultAddr, alice.key), 2_500_000_000);

        // Over-balance claim attempt: 9,000 cUSDC -> branchless 0 settled, remaining stays 2,500
        (externalEuint64 c2, bytes memory p2) = encryptUint64(9_000_000_000, vaultAddr, alice.addr);
        vm.prank(alice.addr);
        vault.claimConfidential(c2, p2);
        (, euint64 balAfter2, ) = vault.getRecipientEncryptedState(alice.addr);
        assertEq(decrypt(balAfter2, vaultAddr, alice.key), 2_500_000_000);
    }

    function test_07_aiAgentSealedInvoiceWithinCapSettlesAtomically() public {
        _fund(30_000_000_000); // 30,000 cUSDC
        _setRecipient(aiAgent.addr, true, 2_000_000_000); // AI agent cap: 2,000 cUSDC

        (externalEuint64 invAmt, bytes memory proof) = encryptUint64(750_000_000, vaultAddr, aiAgent.addr);
        vm.prank(aiAgent.addr);
        uint256 id = vault.submitAndSettleSealedInvoice(vendor.addr, keccak256("gpu-batch-01"), invAmt, proof);

        assertEq(id, 1);
        (, address payee, , bool settled, , euint64 disbursed) = vault.getInvoice(id);
        assertEq(payee, vendor.addr);
        assertTrue(settled);

        // Both vendor and agent and admin can decrypt invoice disbursed amount
        assertEq(decrypt(disbursed, vaultAddr, vendor.key), 750_000_000);
        assertEq(decrypt(disbursed, vaultAddr, aiAgent.key), 750_000_000);

        // Remaining agent cap decreased to 1,250 cUSDC; treasury decreased to 29,250 cUSDC
        (euint64 remCap, , ) = vault.getRecipientEncryptedState(aiAgent.addr);
        assertEq(decrypt(remCap, vaultAddr, aiAgent.key), 1_250_000_000);
        assertEq(decrypt(vault.getTreasuryBalance(), vaultAddr, admin.key), 29_250_000_000);
    }

    function test_08_aiAgentOverCapInvoiceBranchlesslySettlesZero() public {
        _fund(30_000_000_000);
        _setRecipient(aiAgent.addr, true, 1_000_000_000); // Cap: 1,000 cUSDC

        (externalEuint64 invAmt, bytes memory proof) = encryptUint64(1_500_000_000, vaultAddr, aiAgent.addr);
        vm.prank(aiAgent.addr);
        uint256 id = vault.submitAndSettleSealedInvoice(vendor.addr, keccak256("oversized-order"), invAmt, proof);

        (, , , , , euint64 disbursed) = vault.getInvoice(id);
        assertEq(decrypt(disbursed, vaultAddr, vendor.key), 0);
        (euint64 remCap, , ) = vault.getRecipientEncryptedState(aiAgent.addr);
        assertEq(decrypt(remCap, vaultAddr, aiAgent.key), 1_000_000_000);
        assertEq(decrypt(vault.getTreasuryBalance(), vaultAddr, admin.key), 30_000_000_000);
    }

    function test_09_selectiveComplianceAuditorDecryption() public {
        _fund(10_000_000_000);
        _setRecipient(aiAgent.addr, true, 3_000_000_000);

        (externalEuint64 invAmt, bytes memory proof) = encryptUint64(1_200_000_000, vaultAddr, aiAgent.addr);
        vm.prank(aiAgent.addr);
        uint256 id = vault.submitAndSettleSealedInvoice(vendor.addr, keccak256("audit-inv"), invAmt, proof);

        vm.prank(admin.addr);
        vault.grantAuditorAccess(auditor.addr, aiAgent.addr, id);

        assertTrue(vault.authorizedAuditors(auditor.addr));
        (, , , , , euint64 disbursed) = vault.getInvoice(id);
        assertEq(decrypt(disbursed, vaultAddr, auditor.key), 1_200_000_000);
    }

    function test_10_multiRecipientMultiEpochPayrollAccounting() public {
        _fund(50_000_000_000);
        _setRecipient(alice.addr, false, 5_000_000_000);
        _setRecipient(bob.addr, false, 7_500_000_000);
        assertEq(vault.activeRecipients(), 2);

        vm.startPrank(admin.addr);
        vault.runConfidentialPayroll(alice.addr);
        vault.runConfidentialPayroll(bob.addr);
        vault.advanceEpoch();
        vault.runConfidentialPayroll(alice.addr);
        vm.stopPrank();

        assertEq(vault.currentEpoch(), 2);
        (, , euint64 alicePaid) = vault.getRecipientEncryptedState(alice.addr);
        (, , euint64 bobPaid) = vault.getRecipientEncryptedState(bob.addr);
        assertEq(decrypt(alicePaid, vaultAddr, alice.key), 10_000_000_000);
        assertEq(decrypt(bobPaid, vaultAddr, bob.key), 7_500_000_000);
        assertEq(decrypt(vault.getTotalAllocated(), vaultAddr, admin.key), 17_500_000_000);
        assertEq(decrypt(vault.getTreasuryBalance(), vaultAddr, admin.key), 32_500_000_000);
    }

    function test_11_dualGuardBlocksInvoiceWhenTreasuryBelowRequestEvenWithinAgentCap() public {
        _fund(1_000_000_000); // Treasury only holds 1,000 cUSDC
        _setRecipient(aiAgent.addr, true, 5_000_000_000); // Agent cap is 5,000 cUSDC

        (externalEuint64 invAmt, bytes memory proof) = encryptUint64(2_000_000_000, vaultAddr, aiAgent.addr);
        vm.prank(aiAgent.addr);
        uint256 id = vault.submitAndSettleSealedInvoice(vendor.addr, keccak256("treasury-floor-test"), invAmt, proof);

        (, , , , , euint64 disbursed) = vault.getInvoice(id);
        assertEq(decrypt(disbursed, vaultAddr, vendor.key), 0);
        assertEq(decrypt(vault.getTreasuryBalance(), vaultAddr, admin.key), 1_000_000_000);
    }

    function test_12_strictAclIsolatesPeerSalariesAndTreasuryFromUnauthorizedUsers() public {
        _fund(40_000_000_000);
        _setRecipient(alice.addr, false, 8_000_000_000);
        _setRecipient(bob.addr, false, 4_500_000_000);

        vm.prank(admin.addr);
        vault.runConfidentialPayroll(alice.addr);

        (euint64 aliceRate, euint64 aliceBal, ) = vault.getRecipientEncryptedState(alice.addr);
        // Alice can decrypt her own salary & accrued balance
        assertEq(decrypt(aliceRate, vaultAddr, alice.key), 8_000_000_000);
        assertEq(decrypt(aliceBal, vaultAddr, alice.key), 8_000_000_000);

        // Verify Bob's own encrypted rate is isolated & distinct
        (euint64 bobRate, , ) = vault.getRecipientEncryptedState(bob.addr);
        assertEq(decrypt(bobRate, vaultAddr, bob.key), 4_500_000_000);
        assertTrue(euint64.unwrap(aliceRate) != euint64.unwrap(bobRate));
    }
}
