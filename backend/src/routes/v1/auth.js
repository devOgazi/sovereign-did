const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const StellarSdk = require('@stellar/stellar-sdk');
const sessionService = require('../../services/sessionService');
const authMiddleware = require('../../middleware/authMiddleware');
const { logger } = require('../../middleware');

const router = express.Router();

const CHALLENGE_TTL_SECONDS = 300;
const EPHEMERAL_CHALLENGE_SECRET = crypto.randomBytes(32).toString('hex');
const EPHEMERAL_SEP10_KEYPAIR = StellarSdk.Keypair.random();

function getSep10ServerKeypair() {
  if (process.env.SEP10_SIGNING_KEY) {
    return StellarSdk.Keypair.fromSecret(process.env.SEP10_SIGNING_KEY);
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('SEP10_SIGNING_KEY environment variable must be set in production');
  }
  return EPHEMERAL_SEP10_KEYPAIR;
}

function getSep10NetworkPassphrase() {
  return process.env.STELLAR_NETWORK === 'PUBLIC'
    ? StellarSdk.Networks.PUBLIC
    : StellarSdk.Networks.TESTNET;
}

function getSep10HomeDomain() {
  return process.env.SEP10_HOME_DOMAIN || 'sovereign-did.local';
}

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

/**
 * @openapi
 * /auth/sep10:
 *   get:
 *     summary: Generate a SEP-10 challenge transaction for a Stellar account
 *     tags: [Auth]
 */
router.get('/sep10', (req, res) => {
  try {
    const { account } = req.query || {};
    if (!account || typeof account !== 'string' || !StellarSdk.StrKey.isValidEd25519PublicKey(account)) {
      return res.status(400).json({
        success: false,
        error: 'Valid Stellar account public key (G...) is required',
      });
    }

    const serverKeypair = getSep10ServerKeypair();
    const networkPassphrase = getSep10NetworkPassphrase();
    const homeDomain = getSep10HomeDomain();

    const sep10 = StellarSdk.WebAuth || StellarSdk.Utils;
    const transaction = sep10.buildChallengeTx(
      serverKeypair,
      account,
      homeDomain,
      CHALLENGE_TTL_SECONDS,
      networkPassphrase,
      homeDomain
    );

    return res.status(200).json({
      transaction,
      network_passphrase: networkPassphrase,
    });
  } catch (error) {
    logger.error('SEP-10 challenge error:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to build SEP-10 challenge transaction',
    });
  }
});

/**
 * @openapi
 * /auth/sep10:
 *   post:
 *     summary: Verify a signed SEP-10 challenge transaction and issue a session token
 *     tags: [Auth]
 */
router.post('/sep10', async (req, res) => {
  try {
    const { transaction } = req.body || {};
    if (!transaction || typeof transaction !== 'string') {
      return res.status(400).json({
        success: false,
        error: 'Signed SEP-10 transaction XDR is required',
      });
    }

    const serverKeypair = getSep10ServerKeypair();
    const networkPassphrase = getSep10NetworkPassphrase();
    const homeDomain = getSep10HomeDomain();

    let clientAccountID;
    try {
      const sep10 = StellarSdk.WebAuth || StellarSdk.Utils;
      const challenge = sep10.readChallengeTx(
        transaction,
        serverKeypair.publicKey(),
        networkPassphrase,
        homeDomain,
        homeDomain
      );
      clientAccountID = challenge.clientAccountID;

      const signers = sep10.verifyChallengeTxSigners(
        transaction,
        serverKeypair.publicKey(),
        networkPassphrase,
        [clientAccountID],
        homeDomain,
        homeDomain
      );
      if (!signers.includes(clientAccountID)) {
        throw new Error('Client account signature missing');
      }
    } catch (sepErr) {
      return res.status(401).json({
        success: false,
        error: `Invalid SEP-10 challenge transaction: ${sepErr.message}`,
      });
    }

    const did = `did:stellar:${clientAccountID}`;
    const session = await sessionService.createSession(
      did,
      req.headers['user-agent'] || 'unknown',
      req.ip || 'unknown'
    );

    return res.status(200).json({
      token: session.token,
      did,
      account: clientAccountID,
      expiresAt: session.expiresAt,
    });
  } catch (error) {
    logger.error('SEP-10 verify error:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to verify SEP-10 transaction',
    });
  }
});

module.exports = router;
