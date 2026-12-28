const crypto = require('crypto');
const StellarSdk = require('@stellar/stellar-sdk');

/**
 * Deterministic JSON canonicalization (sorted object keys) so Ed25519 signatures
 * and SHA-256 claims hashes are identical across JS, Python, and Rust runtimes.
 */
function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`)
    .join(',')}}`;
}

function extractStellarPublicKey(did) {
  if (typeof did !== 'string' || !did.startsWith('did:stellar:')) {
    return null;
  }
  const publicKey = did.slice('did:stellar:'.length);
  if (!StellarSdk.StrKey.isValidEd25519PublicKey(publicKey)) {
    return null;
  }
  return publicKey;
}

/**
 * Compute the 32-byte SHA-256 digest (hex) of a credential's subject claims.
 * Matches `claims_hash: BytesN<32>` stored on-chain in the Soroban DIDContract.
 */
function computeClaimsHash(credentialSubject) {
  return crypto
    .createHash('sha256')
    .update(canonicalize(credentialSubject || {}), 'utf8')
    .digest('hex');
}

class CredentialProofService {
  /**
   * Sign a W3C Verifiable Credential with the issuer's Stellar Ed25519 keypair.
   * No shared secret is required for verification—any verifier can validate the
   * proof offline using only the issuer's `did:stellar:G...` public key.
   */
  signCredential(credential, issuerDid, issuerSecretKey) {
    if (!credential || typeof credential !== 'object') {
      throw new Error('Credential object is required');
    }
    const issuerPublicKey = extractStellarPublicKey(issuerDid);
    if (!issuerPublicKey) {
      throw new Error('Valid Stellar issuerDid (did:stellar:G...) is required');
    }
    if (!issuerSecretKey || typeof issuerSecretKey !== 'string') {
      throw new Error('issuerSecretKey is required to create an Ed25519 proof');
    }

    let keypair;
    try {
      keypair = StellarSdk.Keypair.fromSecret(issuerSecretKey);
    } catch (_err) {
      throw new Error('Invalid Stellar issuerSecretKey');
    }
    if (keypair.publicKey() !== issuerPublicKey) {
      throw new Error('issuerSecretKey does not match issuerDid');
    }

    const { proof: _ignoredProof, ...credentialBody } = credential;
    const bodyWithIssuer = {
      ...credentialBody,
      issuer: issuerDid,
    };

    const created = new Date().toISOString();
    const claimsHash = computeClaimsHash(bodyWithIssuer.credentialSubject);
    const verificationMethod = `${issuerDid}#key-1`;

    const signable = canonicalize({
      ...bodyWithIssuer,
      proofMeta: {
        type: 'Ed25519Signature2020',
        created,
        verificationMethod,
        proofPurpose: 'assertionMethod',
        claimsHash,
      },
    });

    const proofValue = keypair.sign(Buffer.from(signable, 'utf8')).toString('base64');

    return {
      ...bodyWithIssuer,
      proof: {
        type: 'Ed25519Signature2020',
        created,
        verificationMethod,
        proofPurpose: 'assertionMethod',
        claimsHash,
        proofValue,
      },
    };
  }

  /**
   * Verify a W3C Verifiable Credential's Ed25519 proof offline using only
   * the issuer's `did:stellar:G...` public key (zero backend trust required).
   */
  verifyCredential(credential) {
    if (!credential || typeof credential !== 'object') {
      return { verified: false, error: 'Credential object is required' };
    }

    const { proof, ...credentialBody } = credential;
    if (!proof || proof.type !== 'Ed25519Signature2020' || !proof.proofValue) {
      return { verified: false, error: 'Credential missing Ed25519Signature2020 proof' };
    }

    const issuerDid = credentialBody.issuer;
    const issuerPublicKey = extractStellarPublicKey(issuerDid);
    if (!issuerPublicKey) {
      return { verified: false, error: 'Invalid Stellar issuer DID' };
    }

    if (
      proof.verificationMethod &&
      !proof.verificationMethod.startsWith(`${issuerDid}#`)
    ) {
      return { verified: false, error: 'verificationMethod does not match issuer DID' };
    }

    if (
      credentialBody.expirationDate &&
      new Date(credentialBody.expirationDate) <= new Date()
    ) {
      return { verified: false, error: 'Credential has expired' };
    }

    const recomputedClaimsHash = computeClaimsHash(credentialBody.credentialSubject);
    if (proof.claimsHash && proof.claimsHash !== recomputedClaimsHash) {
      return { verified: false, error: 'claimsHash does not match credentialSubject' };
    }

    try {
      const signable = canonicalize({
        ...credentialBody,
        proofMeta: {
          type: proof.type,
          created: proof.created,
          verificationMethod: proof.verificationMethod,
          proofPurpose: proof.proofPurpose,
          claimsHash: proof.claimsHash,
        },
      });

      const keypair = StellarSdk.Keypair.fromPublicKey(issuerPublicKey);
      const sigBuffer = Buffer.from(proof.proofValue, 'base64');
      const isValid = keypair.verify(Buffer.from(signable, 'utf8'), sigBuffer);

      if (!isValid) {
        return { verified: false, error: 'Invalid Ed25519 credential signature' };
      }

      return {
        verified: true,
        issuer: issuerDid,
        subject: credentialBody.credentialSubject?.id || null,
        claimsHash: recomputedClaimsHash,
        verificationMethod: proof.verificationMethod,
        issuanceDate: credentialBody.issuanceDate || null,
        expirationDate: credentialBody.expirationDate || null,
      };
    } catch (err) {
      return { verified: false, error: err.message };
    }
  }
}

module.exports = new CredentialProofService();
module.exports.canonicalize = canonicalize;
module.exports.computeClaimsHash = computeClaimsHash;
module.exports.extractStellarPublicKey = extractStellarPublicKey;
