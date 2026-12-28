const crypto = require('crypto');
const StellarSdk = require('@stellar/stellar-sdk');

class PresentationService {
  extractPublicKey(did) {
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
   * Apply selective disclosure to a credential's credentialSubject.
   */
  applySelectiveDisclosure(credential, disclosedFields) {
    if (!Array.isArray(disclosedFields) || disclosedFields.length === 0) {
      return credential;
    }
    if (!credential || typeof credential !== 'object') {
      return credential;
    }

    const subject = credential.credentialSubject || {};
    const filteredSubject = {};
    if (subject.id !== undefined) {
      filteredSubject.id = subject.id;
    }
    for (const field of disclosedFields) {
      if (Object.prototype.hasOwnProperty.call(subject, field)) {
        filteredSubject[field] = subject[field];
      }
    }

    return {
      ...credential,
      credentialSubject: filteredSubject,
    };
  }

  /**
   * Create and sign a W3C Verifiable Presentation with optional selective disclosure.
   */
  createPresentation({
    holderDid,
    credentials,
    disclosedFields = null,
    challenge = null,
    domain = null,
    holderSecretKey,
  }) {
    const publicKey = this.extractPublicKey(holderDid);
    if (!publicKey) {
      throw new Error('Valid Stellar holderDid (did:stellar:G...) is required');
    }
    if (!Array.isArray(credentials) || credentials.length === 0) {
      throw new Error('At least one credential is required');
    }
    if (!holderSecretKey || typeof holderSecretKey !== 'string') {
      throw new Error('holderSecretKey is required to sign the presentation');
    }

    let keypair;
    try {
      keypair = StellarSdk.Keypair.fromSecret(holderSecretKey);
    } catch (_err) {
      throw new Error('Invalid Stellar holderSecretKey');
    }
    if (keypair.publicKey() !== publicKey) {
      throw new Error('holderSecretKey does not match holderDid');
    }

    const disclosedCredentials = credentials.map((cred, idx) => {
      const fields = Array.isArray(disclosedFields)
        ? disclosedFields
        : disclosedFields && Array.isArray(disclosedFields[idx])
          ? disclosedFields[idx]
          : null;
      return this.applySelectiveDisclosure(cred, fields);
    });

    const presentationBody = {
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      id: `urn:uuid:${crypto.randomUUID()}`,
      type: ['VerifiablePresentation'],
      holder: holderDid,
      verifiableCredential: disclosedCredentials,
      issuanceDate: new Date().toISOString(),
    };

    if (challenge) presentationBody.challenge = challenge;
    if (domain) presentationBody.domain = domain;

    const canonicalBytes = Buffer.from(JSON.stringify(presentationBody), 'utf8');
    const proofValue = keypair.sign(canonicalBytes).toString('base64');

    return {
      ...presentationBody,
      proof: {
        type: 'Ed25519Signature2020',
        created: presentationBody.issuanceDate,
        verificationMethod: `${holderDid}#key-1`,
        proofPurpose: 'authentication',
        ...(challenge ? { challenge } : {}),
        ...(domain ? { domain } : {}),
        proofValue,
      },
    };
  }

  /**
   * Verify a W3C Verifiable Presentation's holder signature, challenge, and domain.
   */
  verifyPresentation({ presentation, expectedChallenge = null, expectedDomain = null }) {
    if (!presentation || typeof presentation !== 'object') {
      return { verified: false, error: 'Presentation object is required' };
    }

    const { proof, ...presentationBody } = presentation;
    if (!proof || !proof.proofValue) {
      return { verified: false, error: 'Presentation missing proofValue' };
    }

    const publicKey = this.extractPublicKey(presentation.holder);
    if (!publicKey) {
      return { verified: false, error: 'Invalid holder DID' };
    }

    if (expectedChallenge && presentation.challenge !== expectedChallenge) {
      return { verified: false, error: 'Presentation challenge mismatch' };
    }

    if (expectedDomain && presentation.domain !== expectedDomain) {
      return { verified: false, error: 'Presentation domain mismatch' };
    }

    try {
      const keypair = StellarSdk.Keypair.fromPublicKey(publicKey);
      const canonicalBytes = Buffer.from(JSON.stringify(presentationBody), 'utf8');
      const sigBuffer = Buffer.from(proof.proofValue, 'base64');
      const isValid = keypair.verify(canonicalBytes, sigBuffer);

      if (!isValid) {
        return { verified: false, error: 'Invalid presentation signature' };
      }

      return {
        verified: true,
        holder: presentation.holder,
        credentialCount: Array.isArray(presentation.verifiableCredential)
          ? presentation.verifiableCredential.length
          : 0,
        challenge: presentation.challenge || null,
        domain: presentation.domain || null,
      };
    } catch (err) {
      return { verified: false, error: err.message };
    }
  }
}

module.exports = new PresentationService();
