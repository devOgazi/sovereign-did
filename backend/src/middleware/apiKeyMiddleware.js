const apiKeyService = require('../services/apiKeyService');
const { logger } = require('./index');

const VALID_API_KEY_SCOPES = [
  'read',
  'write',
  'admin',
  'did:read',
  'did:write',
  'credentials:issue',
  'credentials:verify',
  'credentials:revoke',
];

/**
 * Middleware to validate API Key from headers
 */
const validateApiKey = async (req, res, next) => {
  const apiKey = req.header('x-api-key');

  if (!apiKey) {
    return res.status(401).json({
      success: false,
      error: 'Unauthorized',
      message: 'API Key is missing'
    });
  }

  try {
    const validatedKey = await apiKeyService.validateApiKey(apiKey);

    if (!validatedKey) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden',
        message: 'Invalid or expired API Key'
      });
    }

    // Attach API key info to request
    req.apiKey = validatedKey;
    next();
  } catch (error) {
    logger.error(`API Key validation error: ${error.message}`);
    res.status(500).json({
      success: false,
      error: 'Internal Server Error',
      message: 'Failed to validate API Key'
    });
  }
};

/**
 * Middleware factory enforcing that the validated API key has all required scopes.
 */
const requireApiKeyScope = (...requiredScopes) => {
  return (req, res, next) => {
    if (!req.apiKey) {
      return res.status(401).json({
        success: false,
        error: 'Unauthorized',
        message: 'API Key authentication required',
      });
    }

    const granted = Array.isArray(req.apiKey.permissions) ? req.apiKey.permissions : [];
    if (granted.includes('admin') || granted.includes('*')) {
      return next();
    }

    const missingScopes = requiredScopes.filter((scope) => !granted.includes(scope));
    if (missingScopes.length > 0) {
      return res.status(403).json({
        success: false,
        error: 'Forbidden',
        message: 'API Key lacks required scope(s)',
        missingScopes,
      });
    }

    return next();
  };
};

module.exports = {
  VALID_API_KEY_SCOPES,
  validateApiKey,
  requireApiKeyScope,
};
