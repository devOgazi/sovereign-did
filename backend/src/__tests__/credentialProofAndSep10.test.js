const express = require('express');
const request = require('supertest');
const StellarSdk = require('@stellar/stellar-sdk');

jest.mock('../services/sessionService', () => ({
  createSession: jest.fn(),
  validateSession: jest.fn(),
  invalidateSession: jest.fn(),
  invalidateAllUserSessions: jest.fn(),
}));

jest.mock('../services/credentialService', () => ({
  getCredentials: jest.fn().mockResolvedValue([]),
  getCredentialCount: jest.fn().mockResolvedValue(0),
  searchCredentials: jest.fn().mockResolvedValue([]),
  getCredential: jest.fn().mockResolvedValue(null),
}));

jest.mock('../middleware/logger', () => ({
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn(),
}));

const sessionService = require('../services/sessionService');
const credentialProofService = require('../services/credentialProofService');
const authRoutes = require('../routes/v1/auth');
const credentialRoutes = require('../routes/v1/credentials');

describe('Trustless Ed25519 Credential Proofs & SEP-10 Auth', () => {
  const app = express();
  app.use(express.json());
  app.use('/api/v1/auth', authRoutes);
  app.use('/api/v1/credentials', credentialRoutes);

  const issuer = StellarSdk.Keypair.random();
  const issuerDid = `did:stellar:${issuer.publicKey()}`;
  const subject = StellarSdk.Keypair.random();
  const subjectDid = `did:stellar:${subject.publicKey()}`;

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('Ed25519Signature2020 credential proofs', () => {
    const baseCredential = {
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      id: 'urn:uuid:vc-test-1',
      type: ['VerifiableCredential', 'KYC'],
      issuanceDate: '2026-12-28T10:00:00.000Z',
      credentialSubject: {
        id: subjectDid,
        country: 'NG',
        tier: 2,
      },
    };

    it('signs and verifies offline with no shared secret and is key-order invariant', async () => {
      const signRes = await request(app)
        .post('/api/v1/credentials/sign-proof')
        .send({
          credential: baseCredential,
          issuerDid,
          issuerSecretKey: issuer.secret(),
        });

      expect(signRes.status).toBe(201);
      expect(signRes.body.success).toBe(true);
      const signed = signRes.body.credential;
      expect(signed.proof.type).toBe('Ed25519Signature2020');
      expect(signed.proof.claimsHash).toMatch(/^[a-f0-9]{64}$/);

      // Reorder object keys to verify canonicalization invariance
      const reordered = {
        proof: signed.proof,
        credentialSubject: {
          tier: 2,
          id: subjectDid,
          country: 'NG',
        },
        issuanceDate: signed.issuanceDate,
        issuer: signed.issuer,
        type: signed.type,
        id: signed.id,
        '@context': signed['@context'],
      };

      const verifyRes = await request(app)
        .post('/api/v1/credentials/verify-proof')
        .send({ credential: reordered });

      expect(verifyRes.status).toBe(200);
      expect(verifyRes.body.verified).toBe(true);
      expect(verifyRes.body.issuer).toBe(issuerDid);
      expect(verifyRes.body.claimsHash).toBe(signed.proof.claimsHash);
    });

    it('rejects tampered claims, expired credentials, and wrong issuer keys', () => {
      const signed = credentialProofService.signCredential(
        baseCredential,
        issuerDid,
        issuer.secret()
      );

      const tampered = {
        ...signed,
        credentialSubject: { ...signed.credentialSubject, country: 'US' },
      };
      expect(credentialProofService.verifyCredential(tampered).verified).toBe(false);

      const expired = credentialProofService.signCredential(
        { ...baseCredential, expirationDate: '2020-01-01T00:00:00.000Z' },
        issuerDid,
        issuer.secret()
      );
      expect(credentialProofService.verifyCredential(expired)).toEqual({
        verified: false,
        error: 'Credential has expired',
      });

      const attacker = StellarSdk.Keypair.random();
      expect(() =>
        credentialProofService.signCredential(baseCredential, issuerDid, attacker.secret())
      ).toThrow('does not match issuerDid');
    });
  });

  describe('SEP-10 Authentication (/api/v1/auth/sep10)', () => {
    it('rejects invalid Stellar account on GET /sep10', async () => {
      const res = await request(app).get('/api/v1/auth/sep10?account=invalid');
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('builds and verifies a wallet-signed SEP-10 challenge transaction', async () => {
      sessionService.createSession.mockResolvedValue({
        token: 'sep10-session-tok',
        expiresAt: new Date(Date.now() + 86400000).toISOString(),
      });

      const challengeRes = await request(app).get(
        `/api/v1/auth/sep10?account=${subject.publicKey()}`
      );
      expect(challengeRes.status).toBe(200);
      expect(typeof challengeRes.body.transaction).toBe('string');
      expect(challengeRes.body.network_passphrase).toBe(StellarSdk.Networks.TESTNET);

      // Client wallet signs the challenge transaction
      const tx = new StellarSdk.Transaction(
        challengeRes.body.transaction,
        challengeRes.body.network_passphrase
      );
      tx.sign(subject);

      const verifyRes = await request(app)
        .post('/api/v1/auth/sep10')
        .send({ transaction: tx.toXDR() });

      expect(verifyRes.status).toBe(200);
      expect(verifyRes.body.token).toBe('sep10-session-tok');
      expect(verifyRes.body.did).toBe(subjectDid);
      expect(verifyRes.body.account).toBe(subject.publicKey());
    });

    it('rejects unsigned or attacker-signed SEP-10 challenge transaction', async () => {
      const challengeRes = await request(app).get(
        `/api/v1/auth/sep10?account=${subject.publicKey()}`
      );

      // Signed by wrong keypair
      const attacker = StellarSdk.Keypair.random();
      const tx = new StellarSdk.Transaction(
        challengeRes.body.transaction,
        challengeRes.body.network_passphrase
      );
      tx.sign(attacker);

      const verifyRes = await request(app)
        .post('/api/v1/auth/sep10')
        .send({ transaction: tx.toXDR() });

      expect(verifyRes.status).toBe(401);
      expect(sessionService.createSession).not.toHaveBeenCalled();
    });
  });
});
