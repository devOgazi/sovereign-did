process.env.NODE_ENV = "test";
process.env.JWT_SECRET = "test_secret_for_jest";

// Stub out the Stellar contract module that isn't available in test env
jest.mock("../../contracts/stellar/DIDContract", () => {
  return class DIDContract {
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
  };
}, { virtual: true });
