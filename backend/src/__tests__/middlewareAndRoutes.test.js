const express = require('express');
const request = require('supertest');

jest.mock('../services/sessionService', () => ({
  validateSession: jest.fn(),
}));

jest.mock('../middleware/logger', () => ({
  info: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
  debug: jest.fn(),
}));

jest.mock('../services/templateService', () => ({
  getTemplates: jest.fn().mockResolvedValue([]),
  createTemplate: jest.fn().mockResolvedValue({}),
  getTemplateById: jest.fn().mockResolvedValue({}),
}));

jest.mock('../services/webhookService', () => ({}));
jest.mock('../models/Webhook', () => ({
  find: jest.fn().mockResolvedValue([]),
  findByIdAndUpdate: jest.fn().mockResolvedValue({}),
}));
jest.mock('../services/analyticsService', () => ({
  getDashboardAnalytics: jest.fn().mockResolvedValue({}),
}));

const sessionService = require('../services/sessionService');
const logger = require('../middleware/logger');
const authMiddleware = require('../middleware/authMiddleware');
const { smartRateLimiter, getRateLimitStatus } = require('../middleware/rateLimiter');
const routes = require('../routes');

describe('Backend middleware and routes', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('authMiddleware', () => {
    const createRes = () => {
      const res = {};
      res.status = jest.fn().mockReturnValue(res);
      res.json = jest.fn().mockReturnValue(res);
      return res;
    };

    it('returns 401 when Authorization header is missing or malformed', async () => {
      const req = { headers: {} };
      const res = createRes();
      const next = jest.fn();

      await authMiddleware(req, res, next);
      expect(res.status).toHaveBeenCalledWith(401);
      expect(next).not.toHaveBeenCalled();

      const badReq = { headers: { authorization: 'Basic abc' } };
      const badRes = createRes();
      await authMiddleware(badReq, badRes, next);
      expect(badRes.status).toHaveBeenCalledWith(401);
      expect(next).not.toHaveBeenCalled();
    });

    it('returns 401 when session is invalid or expired', async () => {
      sessionService.validateSession.mockResolvedValue(null);
      const req = { headers: { authorization: 'Bearer expired-token' } };
      const res = createRes();
      const next = jest.fn();

      await authMiddleware(req, res, next);
      expect(sessionService.validateSession).toHaveBeenCalledWith('expired-token');
      expect(res.status).toHaveBeenCalledWith(401);
      expect(next).not.toHaveBeenCalled();
    });

    it('attaches req.user and calls next() for a valid session', async () => {
      sessionService.validateSession.mockResolvedValue({
        userId: 'user-123',
        _id: 'sess-456',
      });
      const req = { headers: { authorization: 'Bearer valid-token' } };
      const res = createRes();
      const next = jest.fn();

      await authMiddleware(req, res, next);
      expect(req.user).toEqual({ id: 'user-123', sessionId: 'sess-456' });
      expect(next).toHaveBeenCalledTimes(1);
    });

    it('returns 500 and logs error when sessionService throws', async () => {
      const err = new Error('DB failure');
      sessionService.validateSession.mockRejectedValue(err);
      const req = { headers: { authorization: 'Bearer boom-token' } };
      const res = createRes();
      const next = jest.fn();

      await authMiddleware(req, res, next);
      expect(logger.error).toHaveBeenCalledWith('Auth middleware error:', err);
      expect(res.status).toHaveBeenCalledWith(500);
      expect(next).not.toHaveBeenCalled();
    });
  });

  describe('rateLimiter', () => {
    it('exports smartRateLimiter and defaults to memory store in test mode', async () => {
      expect(typeof smartRateLimiter).toBe('function');
      const status = await getRateLimitStatus();
      expect(status.status).toBe('memory_store');
    });
  });

  describe('routes/index.js', () => {
    const app = express();
    app.use(express.json());
    app.use('/api', routes);

    it('serves GET /api with API version metadata', async () => {
      const res = await request(app).get('/api');
      expect(res.status).toBe(200);
      expect(res.body.versions).toEqual(['v1']);
    });

    it('serves GET /api/v1/analytics/test', async () => {
      const res = await request(app).get('/api/v1/analytics/test');
      expect(res.status).toBe(200);
      expect(res.body.message).toBe('V1 analytics test route working');
    });
  });
});
