# `did:stellar` Method Specification (v2.0)

This specification defines a minimal, trustless **DID + Verifiable Credential** protocol for the Stellar ecosystem. Any third-party verifier can validate a credential **offline** using only the issuer's Stellar public key, and optionally verify on-chain anchoring and revocation status against the Soroban `DIDContract`.

---

## 1. DID Syntax

```
did:stellar:<ED25519_PUBLIC_KEY>
```

- `<ED25519_PUBLIC_KEY>` is a valid 56-character Stellar StrKey public key starting with `G` (validated via `StrKey.isValidEd25519PublicKey`).
- Example: `did:stellar:GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF`

---

## 2. Soroban Registry Contract Interface

Source: [`contracts/rust/src/lib.rs`](../contracts/rust/src/lib.rs) (`soroban-sdk` 30.x, persistent storage with automatic TTL extension).

**Live Stellar Testnet Deployment** (see [`deployments/stellar-testnet.json`](../deployments/stellar-testnet.json)):
- **Contract ID**: `CAAH6BLNDHQ2ZV6NCN6YRSXDCWXKKIOSTEQLB3WWI6DO322ZN4ISTHO7`
- **WASM Hash**: `3196f521a7c22a9b8bb4b1b0015ec2e63ba22b28d52fd1c9b2333498411c2151`
- **Explorer**: https://lab.stellar.org/r/testnet/contract/CAAH6BLNDHQ2ZV6NCN6YRSXDCWXKKIOSTEQLB3WWI6DO322ZN4ISTHO7

| Function | Mutates | Purpose |
| --- | --- | --- |
| `__constructor(version, network, owner)` | Yes | Initializes contract metadata and credential nonce. |
| `register_did(did, public_key, service_endpoint, owner)` | Yes | Registers a new DID (`owner.require_auth()`). Rejects duplicates with `Error::DIDAlreadyExists`. |
| `update_did(did, public_key, service_endpoint, updater)` | Yes | Updates an active DID owned by `updater`. |
| `deactivate_did(did, deactivator)` | Yes | Permanently deactivates a DID; blocks future updates and credential issuance. |
| `resolve_did(did)` | No | Returns `DIDDocument`. |
| `issue_credential(issuer, subject, credential_type, claims_hash, expires, issuer_address)` | Yes | Anchors a credential's 32-byte SHA-256 `claims_hash` and returns a unique `BytesN<32>` credential ID. |
| `revoke_credential(credential_id, revoker_address)` | Yes | Marks a credential revoked (`revoked = true`, `revoked_at = Some(ts)`). |
| `verify_credential(credential_id)` | No | Returns the credential anchor or errors with `AlreadyRevoked` / `CredentialExpired` / `CredentialNotFound`. |
| `get_credential(credential_id)` | No | Returns the raw credential anchor regardless of status. |
| `get_owner_dids(owner)` | No | Lists all DIDs registered by `owner`. |

### Emitted Events
- `("did_reg", owner) -> did`
- `("did_upd", updater) -> did`
- `("did_deac", deactivator) -> did`
- `("cred_iss", issuer) -> credential_id`
- `("cred_rev", revoker) -> credential_id`

---

## 3. Asymmetric Verifiable Credential Proof (`Ed25519Signature2020`)

Off-chain claims are **never** stored on-chain. Instead, the issuer computes:

```text
claimsHash = hex(sha256(canonicalJson(credentialSubject)))
```

and signs the canonicalized credential body plus `proofMeta`:

```json
{
  "@context": ["https://www.w3.org/2018/credentials/v1"],
  "id": "urn:uuid:...",
  "type": ["VerifiableCredential", "KYC"],
  "issuer": "did:stellar:G...",
  "issuanceDate": "2026-12-28T10:00:00.000Z",
  "credentialSubject": {
    "id": "did:stellar:G...",
    "country": "NG"
  },
  "proof": {
    "type": "Ed25519Signature2020",
    "created": "2026-12-28T10:00:00.000Z",
    "verificationMethod": "did:stellar:G...#key-1",
    "proofPurpose": "assertionMethod",
    "claimsHash": "<64-char sha256 hex>",
    "proofValue": "<base64 Ed25519 signature>"
  }
}
```

### Canonicalization Rules
- Object keys sorted lexicographically (`a-z`), excluding keys with `undefined` values.
- No insignificant whitespace.
- Arrays preserve element order.

### Offline Verification (No Backend Trust Required)
1. Parse `issuerPublicKey` from `credential.issuer` (`did:stellar:<G...>`).
2. Confirm `proof.verificationMethod` begins with `${credential.issuer}#`.
3. Confirm `expirationDate` (if present) is in the future.
4. Recompute `claimsHash = sha256(canonicalJson(credentialSubject))` and compare against `proof.claimsHash`.
5. Verify `proof.proofValue` (base64 Ed25519 signature) over `canonicalJson({ ...credentialWithoutProof, proofMeta })` using `Keypair.fromPublicKey(issuerPublicKey)`.
6. *(Optional on-chain check)* Call `DIDContract.verify_credential(credentialId)` on Soroban to confirm the credential is not revoked and its anchored `claims_hash` matches.

---

## 4. Authentication (SEP-10 & Ed25519 Challenge-Response)

The backend supports:
- **SEP-10 Transaction Challenge** (`GET /api/v1/auth/sep10?account=G...`, `POST /api/v1/auth/sep10`): uses standard Stellar `WebAuth.buildChallengeTx` / `WebAuth.readChallengeTx` signed by the server's signing key, compatible with Stellar wallets (Freighter, Lobstr, etc.).
- **Lightweight DID Challenge-Response** (`POST /api/v1/auth/challenge`, `POST /api/v1/auth/verify`): stateless signed challenge verified directly with the DID's Ed25519 keypair.
