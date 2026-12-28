const express = require('express');
const StellarSdk = require('@stellar/stellar-sdk');
const didService = require('../../services/didService');
const webhookService = require('../../services/webhookService');
const authMiddleware = require('../../middleware/authMiddleware');
const { logger } = require('../../middleware');

const router = express.Router();

function isValidStellarDID(did) {
  if (typeof did !== 'string' || !did.startsWith('did:stellar:')) {
    return false;
  }
  const publicKey = did.slice('did:stellar:'.length);
  return StellarSdk.StrKey.isValidEd25519PublicKey(publicKey);
}

/**
 * @openapi
 * tags:
 *   name: DID
 *   description: Decentralized Identifier operations
 */

/**
 * @openapi
 * /did:
 *   get:
 *     summary: List DIDs with optional pagination and filters
 *     tags: [DID]
 */
router.get('/', async (req, res) => {
  try {
    const { owner, active, limit = 10, offset = 0, sortBy = 'created', sortOrder = 'desc' } = req.query;
    const filters = {};
    if (owner) filters.owner = owner;
    if (active !== undefined) filters.active = active === 'true';

    const parsedLimit = Math.min(Math.max(parseInt(limit, 10) || 10, 1), 100);
    const parsedOffset = Math.max(parseInt(offset, 10) || 0, 0);

    const dids = await didService.getDIDs(filters, {
      limit: parsedLimit,
      offset: parsedOffset,
      sortBy,
      sortOrder,
    });

    return res.status(200).json({
      success: true,
      data: dids,
      limit: parsedLimit,
      offset: parsedOffset,
    });
  } catch (error) {
    logger.error('Error listing DIDs:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to list DIDs',
    });
  }
});

/**
 * @openapi
 * /did/{did}:
 *   get:
 *     summary: Resolve a DID document
 *     tags: [DID]
 */
router.get('/:did', async (req, res) => {
  try {
    const { did } = req.params;
    if (!isValidStellarDID(did)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid Stellar DID format (expected did:stellar:G...)',
      });
    }

    const didDocument = await didService.getDID(did);
    return res.status(200).json({
      success: true,
      data: didDocument,
    });
  } catch (error) {
    if (error.message === 'DID not found') {
      return res.status(404).json({
        success: false,
        error: 'DID not found',
      });
    }
    logger.error('Error resolving DID:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to resolve DID',
    });
  }
});

/**
 * @openapi
 * /did:
 *   post:
 *     summary: Register a new DID document
 *     tags: [DID]
 */
router.post('/', authMiddleware, async (req, res) => {
  try {
    const { did, publicKey, serviceEndpoint } = req.body || {};
    if (!isValidStellarDID(did)) {
      return res.status(400).json({
        success: false,
        error: 'Valid Stellar DID (did:stellar:G...) is required',
      });
    }
    if (publicKey && !StellarSdk.StrKey.isValidEd25519PublicKey(publicKey)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid Stellar publicKey format',
      });
    }

    const created = await didService.createDID({
      did,
      publicKey: publicKey || did.slice('did:stellar:'.length),
      owner: req.user.id,
      serviceEndpoint,
    });

    webhookService.trigger('did.created', { did, owner: req.user.id }).catch(() => {});

    return res.status(201).json({
      success: true,
      data: created,
    });
  } catch (error) {
    logger.error('Error creating DID:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to create DID',
    });
  }
});

/**
 * @openapi
 * /did/{did}:
 *   put:
 *     summary: Update a DID document
 *     tags: [DID]
 */
router.put('/:did', authMiddleware, async (req, res) => {
  try {
    const { did } = req.params;
    if (!isValidStellarDID(did)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid Stellar DID format',
      });
    }
    if (req.user.id !== did) {
      return res.status(403).json({
        success: false,
        error: 'Authenticated DID does not own this DID',
      });
    }

    const updated = await didService.updateDID(did, req.body || {});
    webhookService.trigger('did.updated', { did, owner: req.user.id }).catch(() => {});
    return res.status(200).json({
      success: true,
      data: updated,
    });
  } catch (error) {
    logger.error('Error updating DID:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to update DID',
    });
  }
});

/**
 * @openapi
 * /did/{did}:
 *   delete:
 *     summary: Deactivate a DID document
 *     tags: [DID]
 */
router.delete('/:did', authMiddleware, async (req, res) => {
  try {
    const { did } = req.params;
    if (!isValidStellarDID(did)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid Stellar DID format',
      });
    }
    if (req.user.id !== did) {
      return res.status(403).json({
        success: false,
        error: 'Authenticated DID does not own this DID',
      });
    }

    const result = await didService.deactivateDID(did);
    webhookService.trigger('did.deactivated', { did, owner: req.user.id }).catch(() => {});
    return res.status(200).json({
      success: true,
      data: result,
    });
  } catch (error) {
    logger.error('Error deactivating DID:', error);
    return res.status(500).json({
      success: false,
      error: 'Failed to deactivate DID',
    });
  }
});

module.exports = router;
