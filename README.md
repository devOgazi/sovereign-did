# Sovereign DID

[![Deploy, Test & Verify](https://github.com/devOgazi/sovereign-did/actions/workflows/deploy.yml/badge.svg)](https://github.com/devOgazi/sovereign-did/actions/workflows/deploy.yml)
[![Security Scan](https://github.com/devOgazi/sovereign-did/actions/workflows/security-scan.yml/badge.svg)](https://github.com/devOgazi/sovereign-did/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Sovereign DID** is a **Self-Sovereign Identity (SSI)** and **Decentralized Identity (DID)** platform built primarily on **Stellar / Soroban** (`did:stellar`, Protocol 30), with a live **Stellar Testnet** registry, trustless asymmetric `Ed25519Signature2020` verifiable credential proofs, **SEP-10** wallet authentication, a Node.js REST microservice (`backend/`), a React web application (`frontend/`), a Python SDK (`client.py`), and legacy EVM/Hardhat contracts (`contracts/`).

> **Live Stellar Testnet Registry** ([`deployments/stellar-testnet.json`](deployments/stellar-testnet.json)):
> - **Contract ID:** `CAAH6BLNDHQ2ZV6NCN6YRSXDCWXKKIOSTEQLB3WWI6DO322ZN4ISTHO7`
> - **Explorer:** https://lab.stellar.org/r/testnet/contract/CAAH6BLNDHQ2ZV6NCN6YRSXDCWXKKIOSTEQLB3WWI6DO322ZN4ISTHO7
> - **Protocol Spec:** [`docs/DID_STELLAR_SPEC.md`](docs/DID_STELLAR_SPEC.md)

---

## Table of Contents

- [Architecture](#-architecture)
- [Key Features](#-key-features)
- [Repository Structure](#-repository-structure)
- [Prerequisites](#-prerequisites)
- [Quick Start](#-quick-start)
- [Configuration & Environment Variables](#-configuration--environment-variables)
- [Smart Contract Deployment & Verification](#-smart-contract-deployment--verification)
- [Usage Examples](#-usage-examples)
- [Testing & CI/CD](#-testing--cicd)
- [Documentation Index](#-documentation-index)
- [Security](#-security)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🏗️ Architecture

```
┌───────────────────────────────────────────────────────────────────────────┐
│                              Sovereign DID                                │
├───────────────────────┬──────────────────────────┬────────────────────────┤
│   Frontend (React)    │   Backend Microservice   │    Observability       │
│   frontend/ (:3000)   │   backend/ (:3001)       │    monitoring/         │
│                       │                          │                        │
│ • Material UI & i18n  │ • Express REST (/api/v1) │ • Prometheus           │
│ • Freighter Wallet    │ • WebSockets & Swagger   │ • Grafana Dashboards   │
│ • QR Scanner/Generator│ • SEP-10 & Ed25519 Proofs│ • Alertmanager         │
│ • PWA Service Worker  │ • Redis, Bull & MongoDB  │ • OpenTelemetry Traces │
└───────────┬───────────┴────────────┬─────────────┴────────────────────────┘
            │                        │
            └────────────┬───────────┘
                         ▼
┌───────────────────────────────────────────────────────────────────────────┐
│                         Blockchain & Smart Contracts                      │
├────────────────────────────────────┬──────────────────────────────────────┤
│        Ethereum / EVM (Hardhat)    │              Stellar                 │
│        contracts/                  │              contracts/stellar/      │
│                                    │                                      │
│ • IntegratedDIDRegistry (UUPS)     │ • DIDContract.js (Stellar SDK)       │
│ • EthereumDIDRegistry (ERC-725/735)│ • Cross-Chain Bridge Support         │
│ • EnhancedAccessControl (RBAC)     │ • Soroban Rust Contracts (contracts/ │
│ • DIDGovernor / Timelock / Token   │   rust/)                             │
│ • StateRecovery & RecoveryGov      │                                      │
└────────────────────────────────────┴──────────────────────────────────────┘
```

---

## 🌟 Key Features

### Smart Contracts (`contracts/`)
- **ERC-725 & ERC-735 Identity Standards:** On-chain DID documents, key/data management, and verifiable claims via `EthereumDIDRegistry`, `StellarDIDRegistry`, and `IntegratedDIDRegistry`.
- **Enhanced RBAC (`EnhancedAccessControl`):** Hierarchical roles (`ADMIN`, `GOVERNOR`, `ISSUER`, `VALIDATOR`, `USER`, `AUDITOR`), fine-grained resource/operation permissions, time-bound access expiration, and emergency overrides.
- **Upgradeability & State Migration (`contracts/proxy/`):** UUPS upgradeable contracts (`DIDProxy`, `EnhancedProxy`, `UpgradeableStellarDIDRegistry`, `UpgradeableProxyFactory`), `ProxyAdmin`, and `StateMigration` for safe upgrades.
- **Gas Optimization & Batching (`contracts/optimized/`):** Packed storage structs, assembly-level optimizations, Merkle proof verification, and batch DID/credential operations (`GasOptimizedDIDRegistry`, `UltraGasOptimizedDIDRegistry`).
- **On-Chain Governance (`contracts/governance/`):** `DIDGovernor` / `EnhancedDIDGovernor`, `DIDTimelock`, `DIDGovernanceToken` (ERC20Votes + ERC20Permit), and `GovernanceProxy`.
- **State Recovery (`StateRecovery`, `RecoveryGovernance`):** Governance-approved snapshots and emergency recovery workflows.

### Backend Microservice (`backend/`)
- **Versioned REST API (`/api/v1`) & WebSockets:** Express API using **`@stellar/stellar-sdk`** v13 wired directly to Soroban RPC (`ContractService`), **SEP-10** challenge authentication, asymmetric `Ed25519Signature2020` VC signing/offline verification, W3C Verifiable Presentations with selective disclosure, HMAC-signed webhooks, scoped API keys, QR workflows, and interactive Swagger/OpenAPI documentation.
- **Resilience & Performance:** Redis-backed caching and distributed rate limiting (`express-rate-limit` + `rate-limit-redis`), Bull background job queues (stubbed cleanly under `NODE_ENV=test`), `opossum` circuit breakers, and Winston structured logging.

### Frontend Web Application (`frontend/`)
- **React 18 + Material UI:** Dashboard for managing DIDs, issuing/verifying/sharing credentials, and inspecting contracts.
- **Wallet & Mobile UX:** Stellar Freighter wallet integration, QR code generation & scanning (`qrcode`, `html5-qrcode`), internationalization (`i18next`), and offline PWA support.

### Python SDK (`client.py`, `setup.py`)
- **`StellarDIDClient`:** Lightweight Python client for interacting with the Sovereign DID REST API.

---

## 📁 Repository Structure

```text
sovereign-did/
├── .github/workflows/       # CI/CD workflows (deploy.yml, security-scan.yml)
├── backend/                 # Canonical Express + WebSocket microservice (@stellar/stellar-sdk v13)
│   └── src/                 # v1 routes, Soroban RPC ContractService, Ed25519 proofs, SEP-10, Swagger
├── contracts/               # Canonical Soroban Rust registry & legacy Solidity contracts
│   ├── rust/                # Soroban v30 DID + VC Registry (live on Stellar Testnet)
│   ├── access/              # EnhancedAccessControl (RBAC, legacy EVM)
│   ├── ethereum/            # EthereumDIDRegistry (legacy EVM)
│   ├── governance/          # DIDGovernor, DIDTimelock, DIDGovernanceToken (legacy EVM)
│   ├── interfaces/          # IERC725, IERC735
│   ├── optimized/           # Legacy EVM gas-optimization variants (see optimized/README.md)
│   ├── proxy/               # UUPS proxies, ProxyAdmin, StateMigration (legacy EVM)
│   ├── stellar/             # Legacy Stellar DIDContract.js
│   └── test/                # Contract-specific test suites
├── deployments/             # Live deployment records (stellar-testnet.json)
├── docs/                    # did:stellar v2 spec, storage & upgradeability reports
├── examples/                # Usage scripts (examples/usage.js)
├── frontend/                # React 18 + Material UI web application
├── monitoring/              # Prometheus, Grafana, and Alertmanager configs
├── scripts/                 # Hardhat, Rust/Soroban, and CSP deployment/verify scripts
├── test/                    # Hardhat JS & Foundry Solidity tests
├── tests/                   # Python SDK unit tests (pytest)
├── client.py                # Python SDK client (StellarDIDClient)
├── docker-compose.yml       # Full-stack containers (backend, frontend, Redis, Mongo, Nginx)
├── docker-compose.monitoring.yml # Prometheus, Grafana & Alertmanager stack
├── hardhat.config.js        # Hardhat & Solidity 0.8.19 (viaIR) configuration
└── package.json             # Root smart contract & tooling dependencies
```

---

## 📋 Prerequisites

- **Node.js:** `>= 18.0.0` (Node 20/22 LTS recommended) and **npm**
- **Rust & Stellar CLI** (for building/deploying `contracts/rust/`): `rustc`, `cargo`, `wasm32v1-none` target, and `stellar` CLI
- **Git**
- **Docker & Docker Compose** (optional, for running the full stack + Redis + MongoDB + monitoring)
- **Python >= 3.7** (optional, for the Python SDK)

---

## 🚀 Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/devOgazi/sovereign-did.git
cd sovereign-did
```

### 2. Soroban Smart Contract (`contracts/rust/`)

```bash
cd contracts/rust

# Run unit tests
cargo test

# Build optimized wasm32v1-none artifact (0 warnings)
stellar contract build
```

### 3. Legacy EVM Smart Contracts (Hardhat, Optional)

```bash
# Install root dependencies
npm install

# Compile all Solidity contracts
npx hardhat compile

# Run Hardhat tests
npx hardhat test
```

### 3. Backend Microservice (`backend/`)

```bash
cd backend
npm install --legacy-peer-deps

# Configure environment variables (from repo root .env.example)
cp ../.env.example .env

# Start development server on http://localhost:3001
npm run dev
```

### 4. Frontend Application (`frontend/`)

```bash
cd frontend
npm install --legacy-peer-deps

# Start development server on http://localhost:3000
npm start
```

### 5. Full Stack with Docker Compose (Optional)

```bash
# Start backend, frontend, Redis, MongoDB, and Nginx
docker compose up -d

# Start Prometheus, Grafana, and Alertmanager monitoring stack
docker compose -f docker-compose.monitoring.yml up -d
```

---

## 🔧 Configuration & Environment Variables

Copy [`.env.example`](.env.example) to `.env` and update values for your environment:

| Variable | Description | Default / Example |
|---|---|---|
| `STELLAR_NETWORK` | Target Stellar network (`TESTNET` or `PUBLIC`) | `TESTNET` |
| `STELLAR_HORIZON_URL` | Stellar Horizon endpoint | `https://horizon-testnet.stellar.org` |
| `SOROBAN_RPC_URL` | Soroban RPC endpoint | `https://soroban-testnet.stellar.org` |
| `DID_CONTRACT_ADDRESS` | Deployed Soroban `DIDContract` ID | `CAAH6BLNDHQ2ZV6NCN6YRSXDCWXKKIOSTEQLB3WWI6DO322ZN4ISTHO7` |
| `STELLAR_PASSPHRASE` | Stellar network passphrase | `Test SDF Network ; September 2015` |
| `SEP10_SIGNING_KEY` | Server secret key for SEP-10 challenge transactions | *required in production* |
| `SEP10_HOME_DOMAIN` | Home domain for SEP-10 challenges | `sovereign-did.local` |
| `DID_METHOD` | Active DID method identifier | `stellar` |
| `DID_REGISTRY_PUBLIC_KEY` | Stellar registry account public key | `YOUR_REGISTRY_PUBLIC_KEY` |
| `BACKEND_PORT` | Backend microservice port | `3001` |
| `FRONTEND_URL` | Allowed CORS origin for the frontend | `http://localhost:3000` |
| `JWT_SECRET` | Secret key for JWT signing | *required in production* |
| `REDIS_URL` | Redis connection string for caching & rate limiting | `redis://localhost:6379` |
| `RATE_LIMIT_ENABLE_REDIS` | Enable Redis-backed distributed rate limiting | `true` |
| `DID_CACHE_TTL` / `CREDENTIAL_CACHE_TTL` | Cache TTL in seconds | `300` |

For **Ethereum / Hardhat** deployments (`hardhat.config.js`), configure:

| Variable | Description |
|---|---|
| `PRIVATE_KEY` | Deployer wallet private key |
| `SEPOLIA_URL` | Sepolia JSON-RPC URL |
| `MAINNET_URL` | Ethereum Mainnet JSON-RPC URL |
| `ETHERSCAN_API_KEY` | Etherscan API key for contract verification |
| `REPORT_GAS` | Set to `true` to enable Hardhat gas reporting |

---

## 📦 Smart Contract Deployment & Verification

### Local Hardhat Node

```bash
# Terminal 1: start local EVM node
npm run node

# Terminal 2: deploy contracts locally
npm run deploy:local
```

### Sepolia Testnet & Mainnet

```bash
# Deploy to Sepolia testnet
npm run deploy:testnet

# Verify deployed contracts on Etherscan
npm run deploy:verify -- --network sepolia

# Deploy to Ethereum Mainnet
npx hardhat run scripts/deploy.js --network mainnet
```

Additional deployment scripts are available in `scripts/`:
- `scripts/deploy-governance.js` — deploys governance token, timelock, governor, and governance proxy
- `scripts/deploy-upgradeable-pattern.js` — deploys the UUPS upgradeable registry pattern
- `scripts/deploy-rust-contracts.js` — deploys Soroban Rust contracts on Stellar

---

## 📖 Usage Examples

### Live Soroban Contract (Stellar Testnet)

```bash
# Query contract metadata (read-only simulation)
stellar contract invoke \
  --id CAAH6BLNDHQ2ZV6NCN6YRSXDCWXKKIOSTEQLB3WWI6DO322ZN4ISTHO7 \
  --source-account sovereign-did-testnet \
  --network testnet \
  --send=no \
  -- get_contract_info
```

### Offline-Verifiable `Ed25519Signature2020` Credential Proofs (`backend/`)

```javascript
const proofService = require('./backend/src/services/credentialProofService');

// Issuer signs credential with their Stellar secret key (no shared JWT secret)
const signed = proofService.signCredential(credential, issuerDid, issuerSecretKey);

// Any third party verifies offline using only the issuer's did:stellar:G... public key
const result = proofService.verifyCredential(signed);
// { verified: true, issuer: 'did:stellar:G...', claimsHash: '<sha256>', ... }
```

### Python SDK (`client.py`)

```bash
pip install -e .
```

```python
from client import StellarDIDClient

with StellarDIDClient(api_url="http://localhost:3001/api/v1") as client:
    did_doc = client.get_did("did:stellar:G...")
    challenge = client.request_auth_challenge("did:stellar:G...")
    vp = client.create_presentation({"holderDid": "did:stellar:G...", "credentials": [...], "holderSecretKey": "S..."})
    verified = client.verify_presentation(vp)
```

### Legacy EVM Contracts (`IntegratedDIDRegistry`)

```javascript
const integratedRegistry = await ethers.getContractAt("IntegratedDIDRegistry", registryAddress);

await integratedRegistry.createDIDIntegrated(
  "did:ethereum:0x1234567890123456789012345678901234567890",
  "0x04abc123def456...",
  "https://did.example.com/endpoint"
);
```

---

## 🧪 Testing & CI/CD

### Local Tests

```bash
# Soroban Rust contract (Protocol 30)
cd contracts/rust && cargo test && stellar contract build

# Backend unit & route tests (11 suites, 88 tests)
cd backend && npx jest src/__tests__/middlewareAndRoutes.test.js src/__tests__/inputValidation.test.js src/__tests__/qrService.test.js src/__tests__/qrRoutes.test.js src/__tests__/v1AuthAndSecurity.test.js src/__tests__/v1DidAndMonitoring.test.js src/__tests__/bridge.test.js src/__tests__/presentationService.test.js src/__tests__/webhookService.test.js src/__tests__/apiKeyScopes.test.js src/__tests__/credentialProofAndSep10.test.js

# Python SDK tests (12 tests)
pytest --rootdir=tests tests/test_python_client.py -v

# Legacy EVM contracts (Hardhat)
npx hardhat compile && npx hardhat test

# Frontend tests & lint
cd frontend && npm test && npm run lint
```

### GitHub Actions Workflows

- **[Deploy, Test & Verify](.github/workflows/deploy.yml):** Runs four CI jobs on pushes and PRs to `main`/`master`:
  - `test` — Hardhat Solidity compile, test, and coverage
  - `backend-test` — Syntax checks + 11 backend Jest unit/route suites
  - `soroban-test` — `cargo test` + `wasm32v1-none` release build
  - `python-sdk-test` — `pytest` unit tests for `StellarDIDClient`
  - Manual `workflow_dispatch` triggers Sepolia deployment (`deploy-testnet`).
- **[Security Scan](.github/workflows/security-scan.yml):** Runs `npm audit --audit-level=high` for both `backend/` and `frontend/` on pushes, PRs, and a weekly Monday schedule.

---

## 📚 Documentation Index

| Category | Document |
|---|---|
| **Stellar / Soroban Protocol** | [`did:stellar` v2 Specification](docs/DID_STELLAR_SPEC.md) · [Live Testnet Deployment](deployments/stellar-testnet.json) · [Soroban Contract](contracts/rust/src/lib.rs) |
| **Overview & Guides** | [Comprehensive Features Guide](COMPREHENSIVE_FEATURES_GUIDE.md) · [Implementation Guide](IMPLEMENTATION_GUIDE.md) · [Issues Solution Summary](docs/ISSUES_SOLUTION_SUMMARY.md) |
| **API & Integration** | [Backend API Documentation](backend/src/docs/API_DOCUMENTATION.md) · [Cross-Chain Bridge](CROSS_CHAIN_BRIDGE.md) |
| **Architecture & Governance** | [Governance Setup](GOVERNANCE_SETUP.md) · [Proxy Implementation](PROXY_IMPLEMENTATION.md) · [Upgradeable Pattern Guide](docs/UPGRADEABLE_PATTERN_GUIDE.md) |
| **Performance & Gas** | [Gas Optimization Analysis](GAS_OPTIMIZATION_ANALYSIS.md) · [Storage Optimization Report](docs/StorageOptimizationReport.md) · [Batch Operations](BATCH_OPERATIONS.md) · [Fee Estimation](FEE_ESTIMATION_FEATURE.md) · [Credential Performance](CREDENTIAL_PERFORMANCE_OPTIMIZATION.md) |
| **Security & Operations** | [Security Policy](SECURITY.md) · [CSP Implementation](CSP_IMPLEMENTATION.md) · [Error Handling](ERROR_HANDLING.md) · [Performance Monitoring](PERFORMANCE_MONITORING_GUIDE.md) |
| **Testing & Credentials** | [Testing Guide](README_TESTING.md) · [Test Coverage Analysis](TEST_COVERAGE_ANALYSIS.md) · [Credential Sharing](CREDENTIAL_SHARING_FEATURE.md) |

---

## 🛡️ Security

Please review [SECURITY.md](SECURITY.md) for security policies and vulnerability reporting instructions.

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'feat: add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request or report issues via [GitHub Issues](https://github.com/devOgazi/sovereign-did/issues)

---

## 📄 License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
