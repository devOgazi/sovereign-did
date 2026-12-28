const express = require('express');
const request = require('supertest');
const StellarSdk = require('@stellar/stellar-sdk');

jest.mock('../services/didService', () => ({
  getDIDs: jest.fn().mockResolvedValue([{ did: 'did:stellar:GTEST' }]),
  getDID: jest.fn(),
  createDID: jest.fn(),
  updateDID: jest.fn(),
  deactivateDID: jest.fn(),
}));

jest.mock('../services/sessionService', () => ({
  validateSession: jest.fn(),
}));

jest.mock('../services/monitoringService', () => ({
  getAlerts: jest.fn().mockReturnValue([
    { id: '1', severity: 'warning', timestamp: '2026-01-01T00:00:00.000Z' },
    { id: '2', severity: 'critical', timestamp: '2026-01-02T00:00:00.000Z' },
  ]),
  getApplicationErrors: jest.fn().mockReturnValue([]),
  alerts: [{ id: '1' }, { id: '2' }],
  applicationErrors: [],
  contractAddress: 'C123',
  closeStream: null,
}));

jest.mock('../middleware/logger', () => ({
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn(),
}));

const didService = require('../services/didService');
const sessionService = require('../services/sessionService');
const didRoutes = require('../routes/v1/did');
const monitoringRoutes = require('../routes/v1/monitoring');

describe('v1 DID and Monitoring routes', () => {
  const app = express();
  app.use(express.json());
  app.use('/api/v1/did', didRoutes);
  app.use('/api/v1/monitoring', monitoringRoutes);

  const keypair = StellarSdk.Keypair.random();
  const validDid = `did:stellar:${keypair.publicKey()}`;

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('GET/POST/PUT/DELETE /api/v1/did', () => {
    it('lists DIDs with pagination', async () => {
      const res = await request(app).get('/api/v1/did?limit=5&offset=0');
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(didService.getDIDs).toHaveBeenCalledWith({}, {
        limit: 5,
        offset: 0,
        sortBy: 'created',
        sortOrder: 'desc',
      });
    });

    it('rejects invalid DID format on GET /:did', async () => {
      const res = await request(app).get('/api/v1/did/invalid-did');
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('resolves valid DID on GET /:did', async () => {
      didService.getDID.mockResolvedValue({ id: validDid });
      const res = await request(app).get(`/api/v1/did/${validDid}`);
      expect(res.status).toBe(200);
      expect(res.body.data).toEqual({ id: validDid });
    });

    it('requires authentication on POST /api/v1/did', async () => {
      const res = await request(app)
        .post('/api/v1/did')
        .send({ did: validDid });
      expect(res.status).toBe(401);
    });

    it('forbids updating another user DID on PUT /:did', async () => {
      const otherDid = `did:stellar:${StellarSdk.Keypair.random().publicKey()}`;
      sessionService.validateSession.mockResolvedValue({
        userId: otherDid,
        _id: 'sess-1',
      });

      const res = await request(app)
        .put(`/api/v1/did/${validDid}`)
        .set('Authorization', 'Bearer valid-tok')
        .send({ serviceEndpoint: 'https://example.com' });

      expect(res.status).toBe(403);
      expect(didService.updateDID).not.toHaveBeenCalled();
    });

    it('allows owner to update their DID on PUT /:did', async () => {
      sessionService.validateSession.mockResolvedValue({
        userId: validDid,
        _id: 'sess-1',
      });
      didService.updateDID.mockResolvedValue({ id: validDid, updated: true });

      const res = await request(app)
        .put(`/api/v1/did/${validDid}`)
        .set('Authorization', 'Bearer valid-tok')
        .send({ serviceEndpoint: 'https://example.com' });

      expect(res.status).toBe(200);
      expect(res.body.data.updated).toBe(true);
    });
  });

  describe('GET /api/v1/monitoring/alerts', () => {
    it('validates and filters alerts using query parameters', async () => {
      const res = await request(app).get('/api/v1/monitoring/alerts?severity=critical');
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.count).toBe(1);
      expect(res.body.alerts[0].severity).toBe('critical');
    });

    it('rejects invalid severity query parameter with 400', async () => {
      const res = await request(app).get('/api/v1/monitoring/alerts?severity=invalid');
      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });
  });
});
