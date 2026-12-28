const express = require('express');
const StellarSdk = require('@stellar/stellar-sdk');
const router = express.Router();

const isValidStellarPublicKey = (key) =>
  typeof key === 'string' && StellarSdk.StrKey.isValidEd25519PublicKey(key);

const isValidStellarSecretKey = (key) =>
  typeof key === 'string' && StellarSdk.StrKey.isValidEd25519SecretSeed(key);

// Stellar configuration (server-side only)
const stellarConfig = {
  network: process.env.STELLAR_NETWORK || 'TESTNET',
  horizonUrl: process.env.STELLAR_HORIZON_URL || 'https://horizon-testnet.stellar.org',
  passphrase: process.env.STELLAR_PASSPHRASE || 'Test SDF Network ; September 2015',
  friendbotUrl: process.env.STELLAR_FRIENDBOT_URL || 'https://friendbot.stellar.org',
};

// Secure account creation
router.post('/contracts/create-account', async (req, res) => {
  try {
    const pair = StellarSdk.Keypair.random();

    const accountData = {
      publicKey: pair.publicKey(),
      secretKey: pair.secret(), // This will be sent to frontend but should be handled securely
      network: stellarConfig.network,
    };

    res.json({
      success: true,
      data: accountData,
    });
  } catch (error) {
    console.error('Account creation error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to create account',
    });
  }
});

// Secure account funding
router.post('/contracts/fund-account', async (req, res) => {
  try {
    const { publicKey } = req.body;

    if (!publicKey) {
      return res.status(400).json({
        success: false,
        error: 'Public key is required',
      });
    }

    if (!isValidStellarPublicKey(publicKey)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid Stellar public key format',
      });
    }

    // Use Friendbot for testnet funding
    if (stellarConfig.network === 'TESTNET') {
      const response = await fetch(
        `${stellarConfig.friendbotUrl}?addr=${encodeURIComponent(publicKey)}`
      );

      if (response.ok) {
        const result = await response.json();
        res.json({
          success: true,
          data: result,
        });
      } else {
        res.status(400).json({
          success: false,
          error: 'Failed to fund account',
        });
      }
    } else {
      res.status(400).json({
        success: false,
        error: 'Account funding only available on testnet',
      });
    }
  } catch (error) {
    console.error('Account funding error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to fund account',
    });
  }
});

// Secure account balance
router.get('/contracts/account/:publicKey', async (req, res) => {
  try {
    const { publicKey } = req.params;
    if (!isValidStellarPublicKey(publicKey)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid Stellar public key format',
      });
    }
    const HorizonServer = (StellarSdk.Horizon && StellarSdk.Horizon.Server) || StellarSdk.Server;
    const server = new HorizonServer(stellarConfig.horizonUrl);

    const account = await server.loadAccount(publicKey);

    res.json({
      success: true,
      data: {
        balances: account.balances,
        sequence: account.sequence,
      },
    });
  } catch (error) {
    console.error('Account balance error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to get account balance',
    });
  }
});

// Secure transaction signing
router.post('/contracts/sign-transaction', async (req, res) => {
  try {
    const { transactionXDR, secretKey } = req.body;

    if (!transactionXDR || !secretKey) {
      return res.status(400).json({
        success: false,
        error: 'Transaction XDR and secret key are required',
      });
    }

    if (!isValidStellarSecretKey(secretKey)) {
      return res.status(400).json({
        success: false,
        error: 'Invalid Stellar secret key format',
      });
    }

    const keypair = StellarSdk.Keypair.fromSecret(secretKey);
    const transaction = StellarSdk.TransactionBuilder.fromXDR(transactionXDR, stellarConfig.passphrase);

    transaction.sign(keypair);

    res.json({
      success: true,
      data: {
        signedXDR: transaction.toXDR(),
      },
    });
  } catch (error) {
    console.error('Transaction signing error:', error);
    res.status(500).json({
      success: false,
      error: 'Failed to sign transaction',
    });
  }
});

// API sub-routes
router.use('/auth', require('./auth'));
router.use('/analytics', require('./analytics'));
router.use('/bridge', require('./bridge'));
// router.use('/contracts', require('./contracts')); // Temporarily disabled due to contractService issue
router.use('/credentials', require('./credentials'));
router.use('/did', require('./did'));
router.use('/api-keys', require('./apiKeys'));
router.use('/monitoring', require('./monitoring'));
router.use('/qr', require('./qr'));

// Test route
router.get('/analytics/test', (req, res) => {
  res.json({ message: 'V1 analytics test route working' });
});

module.exports = router;
