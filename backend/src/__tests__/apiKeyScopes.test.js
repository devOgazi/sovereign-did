const express = require('express');
const request = require('supertest');

jest.mock('../services/apiKeyService', () => ({
  generateApiKey: jest.fn(),
  validateApiKey: jest.fn(),
  listApiKeys: jest.fn().mockResolvedValue([]),
  rotateApiKey: jest.fn().mockResolvedValue({}),
  revokeApiKey: jest.fn().mockResolvedValue(true),
}));

jest.mock('../services/sessionService', () => ({
  validateSession: jest.fn(),
}));

jest.mock('../middleware/logger', () => ({
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn(),
}));

const apiKeyService = require('../services/apiKeyService');
const sessionService = require('../services/sessionService');
const { validateApiKey, requireApiKeyScope } = require('../middleware/apiKeyMiddleware');
const apiKeyRoutes = require('../routes/v1/apiKeys');

describe('Scoped API Keys', () => {
  const app = express();
  app.use(express.json());
  app.use('/api/v1/api-keys', apiKeyRoutes);
  app.get(
    '/protected-issue',
    validateApiKey,
    requireApiKeyScope('credentials:issue'),
    (req, res) => res.json({ ok: true })
  );

  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('rejects unauthenticated requests to /api/v1/api-keys', async () => {
    const res = await request(app)
      .post('/api/v1/api-keys')
      .send({ name: 'test', owner: 'did:stellar:G123' });
    expect(res.status).toBe(401);
  });

  it('rejects invalid scopes on POST /api/v1/api-keys', async () => {
    sessionService.validateSession.mockResolvedValue({ userId: 'did:stellar:G123', _id: 's1' });
    const res = await request(app)
      .post('/api/v1/api-keys')
      .set('Authorization', 'Bearer tok')
      .send({
        name: 'my-key',
        owner: 'did:stellar:G123',
        permissions: ['invalid:scope'],
      });

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
    expect(apiKeyService.generateApiKey).not.toHaveBeenCalled();
  });

  it('creates an API key with valid scopes', async () => {
    sessionService.validateSession.mockResolvedValue({ userId: 'did:stellar:G123', _id: 's1' });
    apiKeyService.generateApiKey.mockResolvedValue({
      key: 'sk_test_123',
      name: 'issuer-key',
      owner: 'did:stellar:G123',
      permissions: ['credentials:issue'],
    });

    const res = await request(app)
      .post('/api/v1/api-keys')
      .set('Authorization', 'Bearer tok')
      .send({
        name: 'issuer-key',
        owner: 'did:stellar:G123',
        permissions: ['credentials:issue'],
        expiresInDays: 90,
      });

    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
    expect(apiKeyService.generateApiKey).toHaveBeenCalledWith(
      'issuer-key',
      'did:stellar:G123',
      ['credentials:issue'],
      90
    );
  });

  it('enforces requireApiKeyScope and allows admin wildcard', async () => {
    apiKeyService.validateApiKey.mockResolvedValueOnce({
      permissions: ['did:read'],
    });
    const denied = await request(app)
      .get('/protected-issue')
      .set('x-api-key', 'key-1');
    expect(denied.status).toBe(403);
    expect(denied.body.missingScopes).toEqual(['credentials:issue']);

    apiKeyService.validateApiKey.mockResolvedValueOnce({
      permissions: ['admin'],
    });
    const allowed = await request(app)
      .get('/protected-issue')
      .set('x-api-key', 'key-admin');
    expect(allowed.status).toBe(200);
    expect(allowed.body.ok).toBe(true);
  });
});
