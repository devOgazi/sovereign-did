const express = require('express');
const request = require('supertest');
const StellarSdk = require('@stellar/stellar-sdk');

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

const presentationService = require('../services/presentationService');
const credentialsRoutes = require('../routes/v1/credentials');

describe('Verifiable Presentations & Selective Disclosure', () => {
  const app = express();
  app.use(express.json());
  app.use('/api/v1/credentials', credentialsRoutes);

  const holder = StellarSdk.Keypair.random();
  const holderDid = `did:stellar:${holder.publicKey()}`;
  const sampleCred = {
    id: 'urn:uuid:cred-1',
    type: ['VerifiableCredential', 'KYC'],
    issuer: 'did:stellar:GISSUER',
    credentialSubject: {
      id: holderDid,
      fullName: 'Alice Example',
      dateOfBirth: '1990-01-01',
      country: 'NG',
    },
  };

  it('creates a signed VP with selective disclosure and verifies it', async () => {
    const createRes = await request(app)
      .post('/api/v1/credentials/present')
      .send({
        holderDid,
        credentials: [sampleCred],
        disclosedFields: ['country'],
        challenge: 'nonce-123',
        domain: 'verifier.example.com',
        holderSecretKey: holder.secret(),
      });

    expect(createRes.status).toBe(201);
    expect(createRes.body.success).toBe(true);
    const vp = createRes.body.presentation;
    expect(vp.verifiableCredential[0].credentialSubject).toEqual({
      id: holderDid,
      country: 'NG',
    });

    const verifyRes = await request(app)
      .post('/api/v1/credentials/verify-presentation')
      .send({
        presentation: vp,
        expectedChallenge: 'nonce-123',
        expectedDomain: 'verifier.example.com',
      });

    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.verified).toBe(true);
    expect(verifyRes.body.holder).toBe(holderDid);
    expect(verifyRes.body.credentialCount).toBe(1);
  });

  it('rejects a tampered presentation or challenge mismatch', () => {
    const vp = presentationService.createPresentation({
      holderDid,
      credentials: [sampleCred],
      challenge: 'nonce-123',
      holderSecretKey: holder.secret(),
    });

    const tampered = {
      ...vp,
      verifiableCredential: [{ ...sampleCred, issuer: 'did:stellar:GATTACKER' }],
    };

    expect(presentationService.verifyPresentation({ presentation: tampered }).verified).toBe(false);
    expect(
      presentationService.verifyPresentation({
        presentation: vp,
        expectedChallenge: 'wrong-nonce',
      }).verified
    ).toBe(false);
  });

  it('rejects mismatched holderSecretKey', async () => {
    const other = StellarSdk.Keypair.random();
    const res = await request(app)
      .post('/api/v1/credentials/present')
      .send({
        holderDid,
        credentials: [sampleCred],
        holderSecretKey: other.secret(),
      });

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
  });
});
