const {
  BASE_FEE,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} = require('@stellar/stellar-sdk');
const logger = require('../middleware').logger;
const stellarConnection = require('../utils/stellarConnection');
const { createBreaker } = require('../utils/circuitBreaker');

const DEFAULT_TESTNET_CONTRACT_ID =
  'CAAH6BLNDHQ2ZV6NCN6YRSXDCWXKKIOSTEQLB3WWI6DO322ZN4ISTHO7';
const DEFAULT_RPC_URL = 'https://soroban-testnet.stellar.org';

class ContractService {
  constructor(options = {}) {
    this.contractAddress =
      options.contractAddress ||
      process.env.DID_CONTRACT_ADDRESS ||
      DEFAULT_TESTNET_CONTRACT_ID;
    this.rpcUrl =
      options.rpcUrl || process.env.SOROBAN_RPC_URL || DEFAULT_RPC_URL;
    this.networkPassphrase =
      options.networkPassphrase ||
      process.env.STELLAR_NETWORK_PASSPHRASE ||
      (process.env.STELLAR_NETWORK === 'PUBLIC'
        ? Networks.PUBLIC
        : Networks.TESTNET);

    this.rpcServer = new rpc.Server(this.rpcUrl, { allowHttp: true });
    this.contract = new Contract(this.contractAddress);
    this.loadAccountBreaker = createBreaker(
      stellarConnection.loadAccount.bind(stellarConnection)
    );
  }

  _toScBytes(value) {
    if (Buffer.isBuffer(value)) {
      return nativeToScVal(value, { type: 'bytes' });
    }
    return nativeToScVal(Buffer.from(String(value), 'utf8'), { type: 'bytes' });
  }

  _toScBytesN32(hexOrBuffer) {
    const buf = Buffer.isBuffer(hexOrBuffer)
      ? hexOrBuffer
      : Buffer.from(String(hexOrBuffer).replace(/^0x/, ''), 'hex');
    if (buf.length !== 32) {
      throw new Error(`Expected 32-byte value, got ${buf.length} bytes`);
    }
    return nativeToScVal(buf, { type: 'bytes' });
  }

  _toScOptionString(value) {
    if (value === undefined || value === null || value === '') {
      return xdr.ScVal.scvVoid();
    }
    return nativeToScVal(String(value), { type: 'string' });
  }

  async _simulateRead(method, args = []) {
    const sourceKeypair = Keypair.random();
    const account = await this.rpcServer.getAccount(sourceKeypair.publicKey()).catch(() => {
      // Read-only simulation does not require an existing funded source account
      return {
        accountId: () => sourceKeypair.publicKey(),
        sequenceNumber: () => '0',
        incrementSequenceNumber: () => {},
      };
    });

    const tx = new TransactionBuilder(account, {
      fee: BASE_FEE,
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(this.contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const sim = await this.rpcServer.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      throw new Error(sim.error || `Soroban simulation failed for ${method}`);
    }
    if (!sim.result || !sim.result.retval) {
      return null;
    }
    return scValToNative(sim.result.retval);
  }

  async _invokeWrite(method, args, signerSecret) {
    if (!signerSecret) {
      throw new Error(`signerSecret is required to invoke ${method}`);
    }
    const signer = Keypair.fromSecret(signerSecret);
    const account = await this.rpcServer.getAccount(signer.publicKey());

    const tx = new TransactionBuilder(account, {
      fee: BASE_FEE,
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(this.contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const prepared = await this.rpcServer.prepareTransaction(tx);
    prepared.sign(signer);

    const sent = await this.rpcServer.sendTransaction(prepared);
    if (sent.status === 'ERROR') {
      throw new Error(`Soroban transaction failed: ${JSON.stringify(sent.errorResult)}`);
    }

    let result = await this.rpcServer.getTransaction(sent.hash);
    let attempts = 0;
    while (result.status === 'NOT_FOUND' && attempts < 20) {
      await new Promise((r) => setTimeout(r, 1000));
      result = await this.rpcServer.getTransaction(sent.hash);
      attempts += 1;
    }

    if (result.status !== 'SUCCESS') {
      throw new Error(`Soroban transaction ${sent.hash} ended with status ${result.status}`);
    }

    return {
      txHash: sent.hash,
      status: result.status,
      returnValue: result.returnValue ? scValToNative(result.returnValue) : null,
    };
  }

  async getContractInfo() {
    return this._simulateRead('get_contract_info');
  }

  async registerDID(did, publicKey, serviceEndpoint, signerSecret) {
    const owner = Keypair.fromSecret(signerSecret).publicKey();
    return this._invokeWrite(
      'register_did',
      [
        this._toScBytes(did),
        this._toScBytes(publicKey),
        this._toScOptionString(serviceEndpoint),
        nativeToScVal(owner, { type: 'address' }),
      ],
      signerSecret
    );
  }

  async updateDID(did, publicKey, serviceEndpoint, signerSecret) {
    const updater = Keypair.fromSecret(signerSecret).publicKey();
    return this._invokeWrite(
      'update_did',
      [
        this._toScBytes(did),
        publicKey ? this._toScBytes(publicKey) : xdr.ScVal.scvVoid(),
        this._toScOptionString(serviceEndpoint),
        nativeToScVal(updater, { type: 'address' }),
      ],
      signerSecret
    );
  }

  async deactivateDID(did, signerSecret) {
    const deactivator = Keypair.fromSecret(signerSecret).publicKey();
    return this._invokeWrite(
      'deactivate_did',
      [this._toScBytes(did), nativeToScVal(deactivator, { type: 'address' })],
      signerSecret
    );
  }

  async getDID(did) {
    try {
      return await this._simulateRead('resolve_did', [this._toScBytes(did)]);
    } catch (error) {
      logger.error(`Error resolving DID ${did}: ${error.message}`);
      throw error;
    }
  }

  async getOwnerDIDs(ownerAddress) {
    return this._simulateRead('get_owner_dids', [
      nativeToScVal(ownerAddress, { type: 'address' }),
    ]);
  }

  async issueCredential(issuerDid, subjectDid, credentialType, claimsHash, expires, signerSecret) {
    const issuerAddress = Keypair.fromSecret(signerSecret).publicKey();
    return this._invokeWrite(
      'issue_credential',
      [
        this._toScBytes(issuerDid),
        this._toScBytes(subjectDid),
        nativeToScVal(String(credentialType), { type: 'string' }),
        this._toScBytesN32(claimsHash),
        expires != null
          ? nativeToScVal(BigInt(expires), { type: 'u64' })
          : xdr.ScVal.scvVoid(),
        nativeToScVal(issuerAddress, { type: 'address' }),
      ],
      signerSecret
    );
  }

  async revokeCredential(credentialIdHex, signerSecret) {
    const revokerAddress = Keypair.fromSecret(signerSecret).publicKey();
    return this._invokeWrite(
      'revoke_credential',
      [this._toScBytesN32(credentialIdHex), nativeToScVal(revokerAddress, { type: 'address' })],
      signerSecret
    );
  }

  async verifyCredential(credentialIdHex) {
    return this._simulateRead('verify_credential', [this._toScBytesN32(credentialIdHex)]);
  }

  async getCredential(credentialIdHex) {
    return this._simulateRead('get_credential', [this._toScBytesN32(credentialIdHex)]);
  }

  async loadAccount(publicKey) {
    return this.loadAccountBreaker.fire(publicKey);
  }
}

module.exports = ContractService;
module.exports.DEFAULT_TESTNET_CONTRACT_ID = DEFAULT_TESTNET_CONTRACT_ID;
module.exports.DEFAULT_RPC_URL = DEFAULT_RPC_URL;
