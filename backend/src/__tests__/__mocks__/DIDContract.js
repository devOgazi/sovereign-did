// Mock stub for Stellar DIDContract — not available in test environment
class DIDContract {
  constructor(horizonUrl) {
    this.horizonUrl = horizonUrl;
    this.contractAddress = null;
  }

  async deploy() { return {}; }
  async registerDID() { return {}; }
  async updateDID() { return {}; }
  async issueCredential() { return {}; }
  async revokeCredential() { return {}; }
  async getDID() { return null; }
  async getCredential() { return null; }
  async getOwnerDIDs() { return []; }
  async verifyCredential() { return { valid: false }; }
}

module.exports = DIDContract;
