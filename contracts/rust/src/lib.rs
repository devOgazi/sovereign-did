#![no_std]
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, Bytes, BytesN,
    Env, String, Vec,
};

// TTL constants (in ledgers, ~5s/ledger on Stellar)
const DAY_IN_LEDGERS: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 30 * DAY_IN_LEDGERS;
const INSTANCE_LIFETIME_THRESHOLD: u32 = 7 * DAY_IN_LEDGERS;
const PERSISTENT_BUMP_AMOUNT: u32 = 90 * DAY_IN_LEDGERS;
const PERSISTENT_LIFETIME_THRESHOLD: u32 = 30 * DAY_IN_LEDGERS;

// Contract errors
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    Unauthorized = 1,
    DIDNotFound = 2,
    CredentialNotFound = 3,
    AlreadyRevoked = 4,
    InvalidInput = 5,
    DIDInactive = 6,
    ContractPaused = 7,
    CredentialExpired = 8,
    DIDAlreadyExists = 9,
}

// Storage keys
#[contracttype]
pub enum DataKey {
    ContractInfo,
    CredentialNonce,
    DID(Bytes),
    OwnerDIDs(Address),
    Credential(BytesN<32>),
}

// DID Document stored on-chain
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DIDDocument {
    pub did: Bytes,
    pub owner: Address,
    pub public_key: Bytes,
    pub service_endpoint: Option<String>,
    pub created: u64,
    pub updated: u64,
    pub active: bool,
}

// Verifiable Credential anchor stored on-chain (claims stay off-chain; only SHA-256 hash is anchored)
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiableCredential {
    pub id: BytesN<32>,
    pub issuer: Bytes,
    pub subject: Bytes,
    pub credential_type: String,
    pub claims_hash: BytesN<32>,
    pub issued: u64,
    pub expires: Option<u64>,
    pub revoked: bool,
    pub revoked_at: Option<u64>,
}

// Contract events (typed #[contractevent] for soroban-sdk 30.x)
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DidRegistered {
    #[topic]
    pub owner: Address,
    pub did: Bytes,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DidUpdated {
    #[topic]
    pub updater: Address,
    pub did: Bytes,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DidDeactivated {
    #[topic]
    pub deactivator: Address,
    pub did: Bytes,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialIssued {
    #[topic]
    pub issuer: Bytes,
    pub credential_id: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialRevoked {
    #[topic]
    pub revoker: Address,
    pub credential_id: BytesN<32>,
}

// Contract metadata
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContractInfo {
    pub version: String,
    pub network: String,
    pub created: u64,
    pub owner: Address,
}

fn extend_instance_ttl(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
}

fn extend_persistent_ttl(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
}

#[contract]
pub struct DIDContract;

#[contractimpl]
impl DIDContract {
    /// Initialize the contract with version, network name, and admin owner.
    pub fn __constructor(env: Env, version: String, network: String, owner: Address) {
        let info = ContractInfo {
            version,
            network,
            created: env.ledger().timestamp(),
            owner,
        };
        env.storage().instance().set(&DataKey::ContractInfo, &info);
        env.storage().instance().set(&DataKey::CredentialNonce, &0u64);
        extend_instance_ttl(&env);
    }

    /// Register a new DID owned by `owner`.
    pub fn register_did(
        env: Env,
        did: Bytes,
        public_key: Bytes,
        service_endpoint: Option<String>,
        owner: Address,
    ) -> Result<(), Error> {
        owner.require_auth();

        if did.is_empty() || public_key.is_empty() {
            return Err(Error::InvalidInput);
        }

        let did_key = DataKey::DID(did.clone());
        if env.storage().persistent().has(&did_key) {
            return Err(Error::DIDAlreadyExists);
        }

        let timestamp = env.ledger().timestamp();
        let did_doc = DIDDocument {
            did: did.clone(),
            owner: owner.clone(),
            public_key,
            service_endpoint,
            created: timestamp,
            updated: timestamp,
            active: true,
        };

        env.storage().persistent().set(&did_key, &did_doc);
        extend_persistent_ttl(&env, &did_key);

        let owner_key = DataKey::OwnerDIDs(owner.clone());
        let mut owner_dids: Vec<Bytes> = env
            .storage()
            .persistent()
            .get(&owner_key)
            .unwrap_or_else(|| Vec::new(&env));
        owner_dids.push_back(did.clone());
        env.storage().persistent().set(&owner_key, &owner_dids);
        extend_persistent_ttl(&env, &owner_key);

        extend_instance_ttl(&env);
        DidRegistered { owner, did }.publish(&env);

        Ok(())
    }

    /// Update an active DID's public key and/or service endpoint.
    pub fn update_did(
        env: Env,
        did: Bytes,
        public_key: Option<Bytes>,
        service_endpoint: Option<String>,
        updater: Address,
    ) -> Result<(), Error> {
        updater.require_auth();

        let did_key = DataKey::DID(did.clone());
        let mut did_doc: DIDDocument = env
            .storage()
            .persistent()
            .get(&did_key)
            .ok_or(Error::DIDNotFound)?;

        if did_doc.owner != updater {
            return Err(Error::Unauthorized);
        }
        if !did_doc.active {
            return Err(Error::DIDInactive);
        }

        if let Some(new_key) = public_key {
            if new_key.is_empty() {
                return Err(Error::InvalidInput);
            }
            did_doc.public_key = new_key;
        }
        if let Some(new_endpoint) = service_endpoint {
            did_doc.service_endpoint = Some(new_endpoint);
        }

        did_doc.updated = env.ledger().timestamp();
        env.storage().persistent().set(&did_key, &did_doc);
        extend_persistent_ttl(&env, &did_key);

        extend_instance_ttl(&env);
        DidUpdated { updater, did }.publish(&env);

        Ok(())
    }

    /// Permanently deactivate a DID. Deactivated DIDs cannot be updated or issue credentials.
    pub fn deactivate_did(env: Env, did: Bytes, deactivator: Address) -> Result<(), Error> {
        deactivator.require_auth();

        let did_key = DataKey::DID(did.clone());
        let mut did_doc: DIDDocument = env
            .storage()
            .persistent()
            .get(&did_key)
            .ok_or(Error::DIDNotFound)?;

        if did_doc.owner != deactivator {
            return Err(Error::Unauthorized);
        }
        if !did_doc.active {
            return Err(Error::DIDInactive);
        }

        did_doc.active = false;
        did_doc.updated = env.ledger().timestamp();
        env.storage().persistent().set(&did_key, &did_doc);
        extend_persistent_ttl(&env, &did_key);

        extend_instance_ttl(&env);
        DidDeactivated { deactivator, did }.publish(&env);

        Ok(())
    }

    /// Resolve a DID document.
    pub fn resolve_did(env: Env, did: Bytes) -> Result<DIDDocument, Error> {
        let did_key = DataKey::DID(did);
        let doc: DIDDocument = env
            .storage()
            .persistent()
            .get(&did_key)
            .ok_or(Error::DIDNotFound)?;
        extend_persistent_ttl(&env, &did_key);
        Ok(doc)
    }

    /// Issue a verifiable credential anchor. Returns a collision-free SHA-256 credential ID.
    pub fn issue_credential(
        env: Env,
        issuer: Bytes,
        subject: Bytes,
        credential_type: String,
        claims_hash: BytesN<32>,
        expires: Option<u64>,
        issuer_address: Address,
    ) -> Result<BytesN<32>, Error> {
        issuer_address.require_auth();

        if issuer.is_empty() || subject.is_empty() || credential_type.is_empty() {
            return Err(Error::InvalidInput);
        }

        let timestamp = env.ledger().timestamp();
        if let Some(exp) = expires {
            if exp <= timestamp {
                return Err(Error::InvalidInput);
            }
        }

        let issuer_key = DataKey::DID(issuer.clone());
        let issuer_doc: DIDDocument = env
            .storage()
            .persistent()
            .get(&issuer_key)
            .ok_or(Error::DIDNotFound)?;

        if issuer_doc.owner != issuer_address {
            return Err(Error::Unauthorized);
        }
        if !issuer_doc.active {
            return Err(Error::DIDInactive);
        }
        extend_persistent_ttl(&env, &issuer_key);

        // Monotonic nonce guarantees unique SHA-256 IDs even within the same ledger timestamp
        let nonce: u64 = env
            .storage()
            .instance()
            .get(&DataKey::CredentialNonce)
            .unwrap_or(0u64);
        env.storage()
            .instance()
            .set(&DataKey::CredentialNonce, &(nonce + 1));
        extend_instance_ttl(&env);

        // Hash deterministic inputs only (never ledger timestamp) so the computed key
        // matches the simulated Soroban storage footprint when the transaction lands.
        let mut preimage = Bytes::new(&env);
        preimage.append(&issuer);
        preimage.append(&subject);
        preimage.append(&Bytes::from_slice(&env, &nonce.to_be_bytes()));
        preimage.append(&claims_hash.clone().into());

        let credential_id: BytesN<32> = env.crypto().sha256(&preimage).into();

        let credential = VerifiableCredential {
            id: credential_id.clone(),
            issuer: issuer.clone(),
            subject,
            credential_type,
            claims_hash,
            issued: timestamp,
            expires,
            revoked: false,
            revoked_at: None,
        };

        let cred_key = DataKey::Credential(credential_id.clone());
        env.storage().persistent().set(&cred_key, &credential);
        extend_persistent_ttl(&env, &cred_key);

        CredentialIssued {
            issuer,
            credential_id: credential_id.clone(),
        }
        .publish(&env);

        Ok(credential_id)
    }

    /// Revoke an issued credential. Only the owning address of the issuer DID may revoke.
    pub fn revoke_credential(
        env: Env,
        credential_id: BytesN<32>,
        revoker_address: Address,
    ) -> Result<(), Error> {
        revoker_address.require_auth();

        let cred_key = DataKey::Credential(credential_id.clone());
        let mut credential: VerifiableCredential = env
            .storage()
            .persistent()
            .get(&cred_key)
            .ok_or(Error::CredentialNotFound)?;

        if credential.revoked {
            return Err(Error::AlreadyRevoked);
        }

        let issuer_key = DataKey::DID(credential.issuer.clone());
        let issuer_doc: DIDDocument = env
            .storage()
            .persistent()
            .get(&issuer_key)
            .ok_or(Error::DIDNotFound)?;

        if issuer_doc.owner != revoker_address {
            return Err(Error::Unauthorized);
        }

        credential.revoked = true;
        credential.revoked_at = Some(env.ledger().timestamp());
        env.storage().persistent().set(&cred_key, &credential);
        extend_persistent_ttl(&env, &cred_key);
        extend_instance_ttl(&env);

        CredentialRevoked {
            revoker: revoker_address,
            credential_id,
        }
        .publish(&env);

        Ok(())
    }

    /// Verify a credential is valid (exists, not revoked, not expired).
    pub fn verify_credential(
        env: Env,
        credential_id: BytesN<32>,
    ) -> Result<VerifiableCredential, Error> {
        let cred_key = DataKey::Credential(credential_id);
        let credential: VerifiableCredential = env
            .storage()
            .persistent()
            .get(&cred_key)
            .ok_or(Error::CredentialNotFound)?;

        if credential.revoked {
            return Err(Error::AlreadyRevoked);
        }
        if let Some(expiration) = credential.expires {
            if env.ledger().timestamp() > expiration {
                return Err(Error::CredentialExpired);
            }
        }

        extend_persistent_ttl(&env, &cred_key);
        Ok(credential)
    }

    /// Get a credential anchor by ID (regardless of revocation/expiration status).
    pub fn get_credential(
        env: Env,
        credential_id: BytesN<32>,
    ) -> Result<VerifiableCredential, Error> {
        let cred_key = DataKey::Credential(credential_id);
        let credential: VerifiableCredential = env
            .storage()
            .persistent()
            .get(&cred_key)
            .ok_or(Error::CredentialNotFound)?;
        extend_persistent_ttl(&env, &cred_key);
        Ok(credential)
    }

    /// Return all DIDs registered by `owner`.
    pub fn get_owner_dids(env: Env, owner: Address) -> Vec<Bytes> {
        let owner_key = DataKey::OwnerDIDs(owner);
        env.storage()
            .persistent()
            .get(&owner_key)
            .unwrap_or_else(|| Vec::new(&env))
    }

    /// Get contract metadata.
    pub fn get_contract_info(env: Env) -> Result<ContractInfo, Error> {
        env.storage()
            .instance()
            .get(&DataKey::ContractInfo)
            .ok_or(Error::DIDNotFound)
    }

    /// Check whether a DID is registered.
    pub fn did_exists(env: Env, did: Bytes) -> bool {
        env.storage().persistent().has(&DataKey::DID(did))
    }

    /// Check whether a credential ID exists.
    pub fn credential_exists(env: Env, credential_id: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::Credential(credential_id))
    }
}

#[cfg(test)]
mod tests;
