// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FHE, ebool, euint64, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaBscConfig} from "@fhevm/solidity/config/ZamaConfig.sol";

/// @title CipherPayrollVault
/// @notice Confidential Onchain Payroll, AI-Agent Spending Caps & Sealed Invoice Escrow
///         powered by Zama FHEVM on BNB Smart Chain Testnet (Chain ID 97).
/// @dev Inherits ZamaBscConfig so FHE.setCoprocessor automatically binds to Zama's official
///      BSC Testnet ACL (0x9Adac873...), FHEVMExecutor (0x24f6bBCd...), and KMSVerifier (0x1F7CAD0c...).
contract CipherPayrollVault is ZamaBscConfig {
    /// @notice Official Zama Confidential Token Registry on BNB Smart Chain Testnet (Chain 97)
    address public constant BSC_TESTNET_CONFIDENTIAL_REGISTRY = 0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43;
    /// @notice Official Zama ERC-7984 cUSDCMock on BNB Smart Chain Testnet (Chain 97)
    address public constant BSC_TESTNET_CUSDC_MOCK = 0xbD875FBC6048461f703691793049Da082CeF9e78;
    /// @notice Official USDCMock underlying on BNB Smart Chain Testnet (Chain 97)
    address public constant BSC_TESTNET_USDC_MOCK = 0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC;

    struct StreamProfile {
        bool active;
        bool isAgent;
        uint64 createdAt;
        uint64 lastEpochSettled;
        euint64 encryptedRateOrCap;    // Confidential salary per epoch OR AI agent spending cap
        euint64 encryptedBalance;      // Confidential accrued/claimable balance
        euint64 encryptedTotalPaid;    // Confidential cumulative disbursed amount
    }

    struct SealedInvoice {
        address submitter;
        address payee;
        uint64 createdAt;
        bool settled;
        bytes32 memoHash;
        euint64 encryptedRequested;    // Encrypted invoice amount
        euint64 encryptedDisbursed;    // Branchlessly settled amount (amount if solvent & within cap, else 0)
    }

    address public immutable admin;
    address public settlementToken;
    uint64 public currentEpoch;
    uint256 public nextInvoiceId = 1;
    uint256 public activeRecipients;

    euint64 private _treasuryBalance;
    euint64 private _totalAllocated;

    mapping(address => StreamProfile) private _profiles;
    mapping(uint256 => SealedInvoice) private _invoices;
    mapping(address => bool) public authorizedAuditors;

    event TreasuryFunded(address indexed funder, bytes32 indexed encryptedBalanceHandle, uint64 epoch);
    event RecipientConfigured(
        address indexed recipient,
        bool isAgent,
        bytes32 indexed encryptedRateHandle,
        uint64 epoch
    );
    event PayrollExecuted(
        address indexed recipient,
        uint64 indexed epoch,
        bytes32 encryptedPaidHandle,
        bytes32 encryptedRemainingTreasuryHandle
    );
    event ConfidentialClaimed(address indexed recipient, bytes32 encryptedClaimedHandle);
    event SealedInvoiceSubmitted(
        uint256 indexed invoiceId,
        address indexed submitter,
        address indexed payee,
        bytes32 memoHash,
        bytes32 encryptedAmountHandle
    );
    event SealedInvoiceSettled(
        uint256 indexed invoiceId,
        address indexed payee,
        bytes32 encryptedDisbursedHandle
    );
    event AuditorAccessGranted(address indexed auditor, address indexed subject, uint256 indexed invoiceId);

    error OnlyAdmin();
    error InvalidAddress();
    error RecipientInactive();
    error InvoiceAlreadySettled();
    error InvoiceNotFound();

    modifier onlyAdmin() {
        if (msg.sender != admin) revert OnlyAdmin();
        _;
    }

    constructor(address _settlementToken) {
        admin = msg.sender;
        settlementToken = _settlementToken == address(0) ? BSC_TESTNET_CUSDC_MOCK : _settlementToken;
        currentEpoch = 1;

        _treasuryBalance = FHE.asEuint64(0);
        _totalAllocated = FHE.asEuint64(0);
        FHE.allowThis(_treasuryBalance);
        FHE.allow(_treasuryBalance, admin);
        FHE.allowThis(_totalAllocated);
        FHE.allow(_totalAllocated, admin);
    }

    /// @notice Funds the encrypted treasury balance using a Zama client-encrypted euint64 + proof.
    /// @dev Only admin can decrypt the aggregate treasury balance via Zama ACL.
    function fundTreasuryEncrypted(externalEuint64 encryptedDeposit, bytes calldata inputProof) external onlyAdmin {
        euint64 deposit = FHE.fromExternal(encryptedDeposit, inputProof);
        _treasuryBalance = FHE.add(_treasuryBalance, deposit);

        FHE.allowThis(_treasuryBalance);
        FHE.allow(_treasuryBalance, admin);

        emit TreasuryFunded(msg.sender, euint64.unwrap(_treasuryBalance), currentEpoch);
    }

    /// @notice Registers or updates an employee salary or AI-agent spending cap under full FHE encryption.
    /// @dev Grants ACL read access ONLY to admin and the specific recipient (strict isolation from peers).
    function setRecipientEncrypted(
        address recipient,
        bool isAgent,
        externalEuint64 encryptedRateOrCap,
        bytes calldata inputProof
    ) external onlyAdmin {
        if (recipient == address(0)) revert InvalidAddress();
        euint64 rate = FHE.fromExternal(encryptedRateOrCap, inputProof);

        StreamProfile storage p = _profiles[recipient];
        if (!p.active) {
            p.active = true;
            p.createdAt = uint64(block.timestamp);
            p.encryptedBalance = FHE.asEuint64(0);
            p.encryptedTotalPaid = FHE.asEuint64(0);
            FHE.allowThis(p.encryptedBalance);
            FHE.allow(p.encryptedBalance, admin);
            FHE.allow(p.encryptedBalance, recipient);
            FHE.allowThis(p.encryptedTotalPaid);
            FHE.allow(p.encryptedTotalPaid, admin);
            FHE.allow(p.encryptedTotalPaid, recipient);
            activeRecipients += 1;
        }
        p.isAgent = isAgent;
        p.encryptedRateOrCap = rate;

        FHE.allowThis(p.encryptedRateOrCap);
        FHE.allow(p.encryptedRateOrCap, admin);
        FHE.allow(p.encryptedRateOrCap, recipient);

        emit RecipientConfigured(recipient, isAgent, euint64.unwrap(rate), currentEpoch);
    }

    /// @notice Executes one confidential payroll epoch for a recipient using branchless FHE solvency gating.
    /// @dev If treasury < salary, FHE.select transfers encrypted 0 without reverting or leaking treasury floor.
    function runConfidentialPayroll(address recipient) external onlyAdmin {
        StreamProfile storage p = _profiles[recipient];
        if (!p.active) revert RecipientInactive();

        euint64 salary = p.encryptedRateOrCap;
        ebool solvent = FHE.ge(_treasuryBalance, salary);
        euint64 zero = FHE.asEuint64(0);
        euint64 payout = FHE.select(solvent, salary, zero);

        _treasuryBalance = FHE.sub(_treasuryBalance, payout);
        _totalAllocated = FHE.add(_totalAllocated, payout);
        p.encryptedBalance = FHE.add(p.encryptedBalance, payout);
        p.encryptedTotalPaid = FHE.add(p.encryptedTotalPaid, payout);
        p.lastEpochSettled = currentEpoch;

        FHE.allowThis(_treasuryBalance);
        FHE.allow(_treasuryBalance, admin);
        FHE.allowThis(_totalAllocated);
        FHE.allow(_totalAllocated, admin);

        FHE.allowThis(p.encryptedBalance);
        FHE.allow(p.encryptedBalance, admin);
        FHE.allow(p.encryptedBalance, recipient);

        FHE.allowThis(p.encryptedTotalPaid);
        FHE.allow(p.encryptedTotalPaid, admin);
        FHE.allow(p.encryptedTotalPaid, recipient);

        emit PayrollExecuted(
            recipient,
            currentEpoch,
            euint64.unwrap(payout),
            euint64.unwrap(_treasuryBalance)
        );
    }

    /// @notice Allows an employee or agent to claim an encrypted withdrawal up to their accrued balance.
    /// @dev Branchless FHE.le guard prevents balance leakage or underflow when requested > accrued.
    function claimConfidential(externalEuint64 encryptedWithdraw, bytes calldata inputProof) external {
        StreamProfile storage p = _profiles[msg.sender];
        if (!p.active) revert RecipientInactive();

        euint64 req = FHE.fromExternal(encryptedWithdraw, inputProof);
        ebool ok = FHE.le(req, p.encryptedBalance);
        euint64 settled = FHE.select(ok, req, FHE.asEuint64(0));

        p.encryptedBalance = FHE.sub(p.encryptedBalance, settled);

        FHE.allowThis(p.encryptedBalance);
        FHE.allow(p.encryptedBalance, admin);
        FHE.allow(p.encryptedBalance, msg.sender);
        FHE.allow(settled, msg.sender);
        FHE.allow(settled, admin);

        emit ConfidentialClaimed(msg.sender, euint64.unwrap(settled));
    }

    /// @notice Submits a sealed-amount invoice (e.g., from an AI agent or private contractor) and settles it
    ///         atomically against BOTH the agent's encrypted cap AND the encrypted treasury balance.
    function submitAndSettleSealedInvoice(
        address payee,
        bytes32 memoHash,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof
    ) external returns (uint256 invoiceId) {
        if (payee == address(0)) revert InvalidAddress();
        StreamProfile storage agent = _profiles[msg.sender];
        if (!agent.active) revert RecipientInactive();

        euint64 req = FHE.fromExternal(encryptedAmount, inputProof);

        // Dual encrypted guard: must fit within BOTH agent's remaining cap AND treasury balance
        ebool withinCap = FHE.le(req, agent.encryptedRateOrCap);
        ebool treasurySolvent = FHE.ge(_treasuryBalance, req);
        ebool approved = FHE.and(withinCap, treasurySolvent);

        euint64 disbursed = FHE.select(approved, req, FHE.asEuint64(0));

        agent.encryptedRateOrCap = FHE.sub(agent.encryptedRateOrCap, disbursed);
        _treasuryBalance = FHE.sub(_treasuryBalance, disbursed);
        _totalAllocated = FHE.add(_totalAllocated, disbursed);

        invoiceId = nextInvoiceId++;
        _invoices[invoiceId] = SealedInvoice({
            submitter: msg.sender,
            payee: payee,
            createdAt: uint64(block.timestamp),
            settled: true,
            memoHash: memoHash,
            encryptedRequested: req,
            encryptedDisbursed: disbursed
        });

        FHE.allowThis(agent.encryptedRateOrCap);
        FHE.allow(agent.encryptedRateOrCap, admin);
        FHE.allow(agent.encryptedRateOrCap, msg.sender);

        FHE.allowThis(_treasuryBalance);
        FHE.allow(_treasuryBalance, admin);
        FHE.allowThis(_totalAllocated);
        FHE.allow(_totalAllocated, admin);

        FHE.allowThis(disbursed);
        FHE.allow(disbursed, admin);
        FHE.allow(disbursed, msg.sender);
        FHE.allow(disbursed, payee);

        emit SealedInvoiceSubmitted(invoiceId, msg.sender, payee, memoHash, euint64.unwrap(req));
        emit SealedInvoiceSettled(invoiceId, payee, euint64.unwrap(disbursed));
    }

    /// @notice Advances the payroll epoch counter.
    function advanceEpoch() external onlyAdmin {
        currentEpoch += 1;
    }

    /// @notice Selective compliance disclosure: grants a designated auditor ACL read access ONLY to one
    ///         recipient's total paid handle or one sealed invoice handle, without exposing the treasury.
    function grantAuditorAccess(address auditor, address subject, uint256 invoiceId) external onlyAdmin {
        if (auditor == address(0)) revert InvalidAddress();
        authorizedAuditors[auditor] = true;

        if (subject != address(0) && _profiles[subject].active) {
            FHE.allow(_profiles[subject].encryptedTotalPaid, auditor);
        }
        if (invoiceId > 0) {
            SealedInvoice storage inv = _invoices[invoiceId];
            if (inv.createdAt == 0) revert InvoiceNotFound();
            FHE.allow(inv.encryptedDisbursed, auditor);
        }

        emit AuditorAccessGranted(auditor, subject, invoiceId);
    }

    // --- Encrypted Handle View Functions (ACL-protected on decryption) ---

    function getTreasuryBalance() external view returns (euint64) {
        return _treasuryBalance;
    }

    function getTotalAllocated() external view returns (euint64) {
        return _totalAllocated;
    }

    function getRecipientMetadata(address recipient)
        external
        view
        returns (bool active, bool isAgent, uint64 createdAt, uint64 lastEpochSettled)
    {
        StreamProfile storage p = _profiles[recipient];
        return (p.active, p.isAgent, p.createdAt, p.lastEpochSettled);
    }

    function getRecipientEncryptedState(address recipient)
        external
        view
        returns (euint64 rateOrCap, euint64 balance, euint64 totalPaid)
    {
        StreamProfile storage p = _profiles[recipient];
        return (p.encryptedRateOrCap, p.encryptedBalance, p.encryptedTotalPaid);
    }

    function getInvoice(uint256 invoiceId)
        external
        view
        returns (
            address submitter,
            address payee,
            uint64 createdAt,
            bool settled,
            bytes32 memoHash,
            euint64 encryptedDisbursed
        )
    {
        SealedInvoice storage inv = _invoices[invoiceId];
        return (inv.submitter, inv.payee, inv.createdAt, inv.settled, inv.memoHash, inv.encryptedDisbursed);
    }
}
