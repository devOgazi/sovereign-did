jest.mock('../models/Webhook', () => ({
  find: jest.fn(),
}));

jest.mock('../middleware', () => ({
  logger: {
    info: jest.fn(),
    warn: jest.fn(),
    error: jest.fn(),
    debug: jest.fn(),
  },
}));

const Webhook = require('../models/Webhook');
const webhookService = require('../services/webhookService');

describe('WebhookService', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    global.fetch = jest.fn().mockResolvedValue({ ok: true, status: 200 });
  });

  it('generates and verifies HMAC-SHA256 signatures safely', () => {
    const payload = JSON.stringify({ event: 'did.created', data: { did: 'did:stellar:G123' } });
    const secret = 'whsec_test_secret_123';
    const sig = webhookService.generateSignature(payload, secret);

    expect(webhookService.verifySignature(payload, sig, secret)).toBe(true);
    expect(webhookService.verifySignature(payload, sig, 'wrong-secret')).toBe(false);
    expect(webhookService.verifySignature(payload, 'short', secret)).toBe(false);
    expect(webhookService.verifySignature(payload, null, secret)).toBe(false);
  });

  it('dispatches signed POST requests to matching active webhooks', async () => {
    Webhook.find.mockResolvedValue([
      {
        _id: 'wh-1',
        url: 'https://hooks.example.com/events',
        secret: 'whsec_abc',
        retryConfig: { maxRetries: 1, retryDelay: 10 },
      },
    ]);

    await webhookService.trigger('credential.issued', { id: 'cred-1' });

    expect(Webhook.find).toHaveBeenCalledWith({ events: 'credential.issued', active: true });
    expect(global.fetch).toHaveBeenCalledTimes(1);
    const [url, options] = global.fetch.mock.calls[0];
    expect(url).toBe('https://hooks.example.com/events');
    expect(options.method).toBe('POST');
    expect(options.headers['X-Webhook-Event']).toBe('credential.issued');
    expect(webhookService.verifySignature(options.body, options.headers['X-Webhook-Signature'], 'whsec_abc')).toBe(true);
  });
});
