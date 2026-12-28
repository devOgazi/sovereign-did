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
  getCredentialCount: jest.fn().mockResolvedValue(42),
  searchCredentials: jest.fn().mockResolvedValue([{ id: 'cred-1' }]),
  getCredential: jest.fn().mockResolvedValue({ id: 'cred-123' }),
}));

jest.mock('../middleware/logger', () => ({
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn(),
}));

const sessionService = require('../services/sessionService');
const credentialService = require('../services/credentialService');
const v1Routes = require('../routes/v1');

describe('v1 Auth, Credentials, and Stellar Validation', () => {
  const app = express();
  app.use(express.json());
  app.use('/api/v1', v1Routes);

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('DID Challenge-Response Authentication (/api/v1/auth)', () => {
    const keypair = StellarSdk.Keypair.random();
    const did = `did:stellar:${keypair.publicKey()}`;

    it('rejects challenge request for invalid DID', async () => {
      const res = await request(app)
        .post('/api/v1/auth/challenge')
        .send({ did: 'did:stellar:invalid' });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('issues challenge and verifies valid Ed25519 signature to create session', async () => {
      sessionService.createSession.mockResolvedValue({
        token: 'session-jwt-token',
        expiresAt: new Date(Date.now() + 86400000).toISOString(),
      });

      const challengeRes = await request(app)
        .post('/api/v1/auth/challenge')
        .send({ did });

      expect(challengeRes.status).toBe(200);
      expect(challengeRes.body.success).toBe(true);
      const { challenge } = challengeRes.body.data;
      expect(typeof challenge).toBe('string');

      const signature = keypair
        .sign(Buffer.from(challenge, 'utf8'))
        .toString('base64');

      const verifyRes = await request(app)
        .post('/api/v1/auth/verify')
        .send({ did, challenge, signature });

      expect(verifyRes.status).toBe(200);
      expect(verifyRes.body.success).toBe(true);
      expect(verifyRes.body.data.token).toBe('session-jwt-token');
      expect(verifyRes.body.data.did).toBe(did);
      expect(sessionService.createSession).toHaveBeenCalledTimes(1);
    });

    it('rejects signature from a different keypair with 401', async () => {
      const challengeRes = await request(app)
        .post('/api/v1/auth/challenge')
        .send({ did });

      const { challenge } = challengeRes.body.data;
      const attacker = StellarSdk.Keypair.random();
      const badSignature = attacker
        .sign(Buffer.from(challenge, 'utf8'))
        .toString('base64');

      const verifyRes = await request(app)
        .post('/api/v1/auth/verify')
        .send({ did, challenge, signature: badSignature });

      expect(verifyRes.status).toBe(401);
      expect(verifyRes.body.success).toBe(false);
      expect(sessionService.createSession).not.toHaveBeenCalled();
    });

    it('logs out an authenticated session', async () => {
      sessionService.validateSession.mockResolvedValue({
        userId: did,
        _id: 'sess-1',
      });
      sessionService.invalidateSession.mockResolvedValue(true);

      const res = await request(app)
        .post('/api/v1/auth/logout')
        .set('Authorization', 'Bearer active-token');

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(sessionService.invalidateSession).toHaveBeenCalledWith('active-token');
    });
  });

  describe('Credentials route ordering and param validation (/api/v1/credentials)', () => {
    it('routes GET /count to count handler instead of /:id', async () => {
      const res = await request(app).get('/api/v1/credentials/count');
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ count: 42 });
      expect(credentialService.getCredentialCount).toHaveBeenCalled();
      expect(credentialService.getCredential).not.toHaveBeenCalled();
    });

    it('routes GET /search to search handler instead of /:id', async () => {
      const res = await request(app).get('/api/v1/credentials/search?q=kyc');
      expect(res.status).toBe(200);
      expect(res.body.total).toBe(1);
      expect(credentialService.searchCredentials).toHaveBeenCalledWith('kyc', 20);
      expect(credentialService.getCredential).not.toHaveBeenCalled();
    });

    it('validates :id param on GET /:id without requiring request body', async () => {
      const res = await request(app).get('/api/v1/credentials/cred-123');
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ id: 'cred-123' });
      expect(credentialService.getCredential).toHaveBeenCalledWith('cred-123');
    });
  });

  describe('Stellar key validation on /api/v1/contracts/*', () => {
    it('rejects invalid publicKey on POST /contracts/fund-account', async () => {
      const res = await request(app)
        .post('/api/v1/contracts/fund-account')
        .send({ publicKey: 'not-a-valid-key&extra=1' });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('rejects invalid publicKey on GET /contracts/account/:publicKey', async () => {
      const res = await request(app).get('/api/v1/contracts/account/invalid-key');
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('rejects invalid secretKey on POST /contracts/sign-transaction', async () => {
      const res = await request(app)
        .post('/api/v1/contracts/sign-transaction')
        .send({ transactionXDR: 'AAAA', secretKey: 'bad-secret' });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });
  });
});
