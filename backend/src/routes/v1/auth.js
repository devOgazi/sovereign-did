const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const StellarSdk = require('stellar-sdk');
const sessionService = require('../../services/sessionService');
const authMiddleware = require('../../middleware/authMiddleware');
const { logger } = require('../../middleware');

const router = express.Router();

const CHALLENGE_TTL_SECONDS = 300;
const EPHEMERAL_CHALLENGE_SECRET = crypto.randomBytes(32).toString('hex');

function getChallengeSecret() {
  if (process.env.JWT_SECRET) {
    return process.env.JWT_SECRET;
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('JWT_SECRET environment variable must be set in production');
  }
  return EPHEMERAL_CHALLENGE_SECRET;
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
 * @openapi
 * tags:
 *   name: Auth
 *   description: DID challenge-response authentication and session management
 */

/**
 * @openapi
 * /auth/challenge:
 *   post:
 *     summary: Request a signed authentication challenge for a Stellar DID
 *     tags: [Auth]
 */
router.post('/challenge', (req, res) => {
  try {
    const { did } = req.body || {};
    const publicKey = extractStellarPublicKey(did);

    if (!publicKey) {
      return res.status(400).json({
        success: false,
        error: 'Valid Stellar DID (did:stellar:G...) is required',
      });
    }

    const nonce = crypto.randomBytes(16).toString('hex');
    const challenge = jwt.sign(
      { did, nonce, type: 'did-auth-challenge' },
      getChallengeSecret(),
      { expiresIn: CHALLENGE_TTL_SECONDS }
    );

    return res.status(200).json({
      success: true,
      data: {
        did,
        challenge,
        expiresIn: CHALLENGE_TTL_SECONDS,
      },
    });
  } catch (error) {
    logger.error('Auth challenge error:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to generate authentication challenge',
    });
  }
});

/**
 * @openapi
 * /auth/verify:
 *   post:
 *     summary: Verify a signed DID challenge and issue a session token
 *     tags: [Auth]
 */
router.post('/verify', async (req, res) => {
  try {
    const { did, challenge, signature } = req.body || {};
    const publicKey = extractStellarPublicKey(did);

    if (!publicKey || typeof challenge !== 'string' || typeof signature !== 'string' || !signature) {
      return res.status(400).json({
        success: false,
        error: 'did, challenge, and base64 signature are required',
      });
    }

    let decoded;
    try {
      decoded = jwt.verify(challenge, getChallengeSecret());
    } catch (_err) {
      return res.status(401).json({
        success: false,
        error: 'Invalid or expired challenge',
      });
    }

    if (decoded.type !== 'did-auth-challenge' || decoded.did !== did) {
      return res.status(401).json({
        success: false,
        error: 'Challenge does not match DID',
      });
    }

    let isValidSignature = false;
    try {
      const keypair = StellarSdk.Keypair.fromPublicKey(publicKey);
      const sigBuffer = Buffer.from(signature, 'base64');
      isValidSignature = keypair.verify(Buffer.from(challenge, 'utf8'), sigBuffer);
    } catch (_err) {
      isValidSignature = false;
    }

    if (!isValidSignature) {
      return res.status(401).json({
        success: false,
        error: 'Invalid DID signature',
      });
    }

    const session = await sessionService.createSession(
      did,
      req.headers['user-agent'] || 'unknown',
      req.ip || 'unknown'
    );

    return res.status(200).json({
      success: true,
      data: {
        did,
        token: session.token,
        expiresAt: session.expiresAt,
      },
    });
  } catch (error) {
    logger.error('Auth verify error:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to verify authentication challenge',
    });
  }
});

/**
 * @openapi
 * /auth/logout:
 *   post:
 *     summary: Invalidate the current session token
 *     tags: [Auth]
 */
router.post('/logout', authMiddleware, async (req, res) => {
  try {
    const token = req.headers.authorization.split(' ')[1];
    await sessionService.invalidateSession(token);
    return res.status(200).json({
      success: true,
      message: 'Logged out successfully',
    });
  } catch (error) {
    logger.error('Auth logout error:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to log out',
    });
  }
});

/**
 * @openapi
 * /auth/logout-all:
 *   post:
 *     summary: Invalidate all active sessions for the authenticated DID
 *     tags: [Auth]
 */
router.post('/logout-all', authMiddleware, async (req, res) => {
  try {
    await sessionService.invalidateAllUserSessions(req.user.id);
    return res.status(200).json({
      success: true,
      message: 'All sessions invalidated',
    });
  } catch (error) {
    logger.error('Auth logout-all error:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to invalidate sessions',
    });
  }
});

module.exports = router;
