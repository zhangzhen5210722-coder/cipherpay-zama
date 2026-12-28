# CipherPay — Confidential Payroll & Sealed AI-Agent Budgets on BNB Smart Chain (Zama FHEVM)

> **BNB Chain Privacy Hackathon — Zama Confidential Onchain Finance Track (`$10,000 cUSDT`)**

- **Live Web App:** https://zhangzhen5210722-coder.github.io/cipherpay-zama/
- **Live BSC Testnet Deployment (Chain ID `97`):** [`0xD82278f44b7CE93e97C5779550a0E2F3381B534E`](https://testnet.bscscan.com/address/0xD82278f44b7CE93e97C5779550a0E2F3381B534E) (`7,638` runtime bytes, `confidentialProtocolId() == 10001`, live encrypted `euint64` treasury handle `0xceed7908839051749e23a579bc95d54378cdfc58e5ff00000000000000610500`)
- **Deployment Tx Hash (`status = 0x1`):** [`0x212d332be9c52cf9a1f9fb3354d316f0b598d4fe10ddeb7a7645c089335c609c`](https://testnet.bscscan.com/tx/0x212d332be9c52cf9a1f9fb3354d316f0b598d4fe10ddeb7a7645c089335c609c)

**CipherPay** is an end-to-end confidential onchain payroll, AI-agent spending cap, and sealed invoice escrow vault powered by **Zama Protocol FHEVM (`@fhevm/solidity@0.14.9`)** on **BNB Smart Chain Testnet (Chain ID `97`)** and bound to Zama's official ERC-7984 **`cUSDCMock`** (`0xbD875FBC6048461f703691793049Da082CeF9e78`).

---

## Why Confidential Onchain Finance Matters Here

Transparent stablecoin payroll and autonomous AI-agent treasuries leak sensitive business intelligence on BscScan: every competitor sees salaries, vendor pricing, burn rate, and agent spending caps. **CipherPay** computes salaries, vesting balances, AI-agent caps, and solvency checks **entirely over encrypted `euint64` ciphertexts** using Zama's FHEVM coprocessor on BNB Smart Chain Testnet.

### What Stays Encrypted & Who Can Decrypt It (Zama ACL Design)

| State Field | Type | Public BscScan | Treasury Admin | Target Employee / Agent | Other Employees | Compliance Auditor |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `_treasuryBalance` | `euint64` | Opaque `bytes32` handle | Decrypt (`FHE.allow`) | Denied | Denied | Denied |
| `encryptedRateOrCap` | `euint64` | Opaque `bytes32` handle | Decrypt (`FHE.allow`) | Own only | Denied | Denied |
| `encryptedBalance` | `euint64` | Opaque `bytes32` handle | Decrypt (`FHE.allow`) | Own only | Denied | Denied |
| `encryptedTotalPaid` | `euint64` | Opaque `bytes32` handle | Decrypt (`FHE.allow`) | Own only | Denied | Only after `grantAuditorAccess` |
| `invoice.encryptedDisbursed` | `euint64` | Opaque `bytes32` handle | Decrypt (`FHE.allow`) | Submitter + Payee | Denied | Only after `grantAuditorAccess` |

### Branchless Side-Channel Resistance
Instead of reverting with `InsufficientBalance()` (which reveals whether the hidden treasury hit its floor), `CipherPayrollVault.sol` uses **branchless homomorphic selection**:
- **Payroll:** `FHE.select(FHE.ge(_treasuryBalance, salary), salary, FHE.asEuint64(0))`
- **AI-Agent Sealed Invoices:** `FHE.select(FHE.and(FHE.le(req, agentCap), FHE.ge(_treasuryBalance, req)), req, FHE.asEuint64(0))`

---

## Official Zama Protocol BSC Testnet Integration (Chain 97)

`CipherPayrollVault` inherits **`ZamaBscConfig`** from `@fhevm/solidity@0.14.9`, automatically configuring Zama's live BSC Testnet coprocessor contracts (`protocolId = 10001`):

- **ACL:** `0x9Adac873Ae2f737AF011f0778305Cff0B220ac36`
- **FHEVMExecutor:** `0x24f6bBCd97E2FE90E43cb9C32B89A9828d8Ece08`
- **KMSVerifier:** `0x1F7CAD0c05fDED5F988683AdfDB4F242b310cdcB`
- **InputVerifier:** `0xDd378841F0125656b97818d9d371e1027Df4c424`
- **ConfidentialTokenRegistry:** `0x84c5B9669b1BA109D31096c64AFEF1473Ac4Db43`
- **cUSDCMock (ERC-7984):** `0xbD875FBC6048461f703691793049Da082CeF9e78`
- **USDCMock (Underlying):** `0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC`

---

## Build, Encrypted Tests & BSC Testnet Deployment

```bash
forge soldeer install
forge test --match-contract CipherPayrollVaultTest -vv
# Suite result: ok. 12 passed; 0 failed; 0 skipped

# Deploy to BNB Smart Chain Testnet (Chain 97)
forge script script/DeployCipherPay.s.sol:DeployCipherPay \
  --rpc-url https://data-seed-prebsc-1-s1.binance.org:8545 \
  --broadcast --private-key $PRIVATE_KEY
```

---

## Mainnet Readiness (Zero-Code-Change BSC Mainnet Migration)

Because `CipherPayrollVault` inherits `ZamaBscConfig`, deploying the exact same audited Solidity contract on **BNB Smart Chain Mainnet (`block.chainid == 56`)** automatically binds Zama's mainnet coprocessor (`protocolId = 1`) and accepts any production ERC-7984 `cUSDT` / `cUSDC` address in its constructor.

## License
MIT License — see [`LICENSE`](./LICENSE).
