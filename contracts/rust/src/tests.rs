use crate::{DIDContract, DIDContractClient, Error};
use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    Address, Bytes, BytesN, Env, String,
};

fn setup() -> (Env, Address, DIDContractClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    let owner = Address::generate(&env);
    let version = String::from_str(&env, "2.0.0");
    let network = String::from_str(&env, "testnet");
    let contract_id = env.register(DIDContract, (&version, &network, &owner));
    let client = DIDContractClient::new(&env, &contract_id);
    (env, owner, client)
}

#[test]
fn test_contract_initialization() {
    let (env, owner, client) = setup();
    let info = client.get_contract_info();
    assert_eq!(info.version, String::from_str(&env, "2.0.0"));
    assert_eq!(info.network, String::from_str(&env, "testnet"));
    assert_eq!(info.owner, owner);
}

#[test]
fn test_register_resolve_and_owner_index() {
    let (env, owner, client) = setup();
    let did = Bytes::from_slice(&env, b"did:stellar:GABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
    let public_key = Bytes::from_slice(&env, b"GABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
    let endpoint = Some(String::from_str(&env, "https://example.com/did"));

    client.register_did(&did, &public_key, &endpoint, &owner);
    assert!(client.did_exists(&did));

    let resolved = client.resolve_did(&did);
    assert_eq!(resolved.did, did);
    assert_eq!(resolved.owner, owner);
    assert_eq!(resolved.public_key, public_key);
    assert_eq!(resolved.service_endpoint, endpoint);
    assert!(resolved.active);

    let owner_dids = client.get_owner_dids(&owner);
    assert_eq!(owner_dids.len(), 1);
    assert_eq!(owner_dids.get(0).unwrap(), did);

    // Duplicate registration must fail with DIDAlreadyExists
    let dup = client.try_register_did(&did, &public_key, &None, &owner);
    assert_eq!(dup, Err(Ok(Error::DIDAlreadyExists)));
}

#[test]
fn test_update_deactivate_and_authorization() {
    let (env, owner, client) = setup();
    let did = Bytes::from_slice(&env, b"did:stellar:GOWNER");
    let pk = Bytes::from_slice(&env, b"GOWNER");
    client.register_did(&did, &pk, &None, &owner);

    let other = Address::generate(&env);
    let err = client.try_update_did(&did, &Some(pk.clone()), &None, &other);
    assert_eq!(err, Err(Ok(Error::Unauthorized)));

    env.ledger().with_mut(|l| l.timestamp = 1_000);
    let new_endpoint = Some(String::from_str(&env, "https://updated.example.com"));
    client.update_did(&did, &None, &new_endpoint, &owner);
    let updated = client.resolve_did(&did);
    assert_eq!(updated.service_endpoint, new_endpoint);
    assert_eq!(updated.updated, 1_000);

    client.deactivate_did(&did, &owner);
    let inactive = client.resolve_did(&did);
    assert!(!inactive.active);

    // Deactivated DID cannot be updated or issue credentials
    let upd_err = client.try_update_did(&did, &None, &None, &owner);
    assert_eq!(upd_err, Err(Ok(Error::DIDInactive)));

    let claims_hash = BytesN::from_array(&env, &[7u8; 32]);
    let iss_err = client.try_issue_credential(
        &did,
        &Bytes::from_slice(&env, b"did:stellar:GSUB"),
        &String::from_str(&env, "KYC"),
        &claims_hash,
        &None,
        &owner,
    );
    assert_eq!(iss_err, Err(Ok(Error::DIDInactive)));
}

#[test]
fn test_unique_credential_ids_verify_expire_and_revoke() {
    let (env, owner, client) = setup();
    let issuer = Bytes::from_slice(&env, b"did:stellar:GISSUER");
    let subject = Bytes::from_slice(&env, b"did:stellar:GSUBJECT");
    client.register_did(&issuer, &Bytes::from_slice(&env, b"GISSUER"), &None, &owner);

    env.ledger().with_mut(|l| l.timestamp = 100);
    let claims_hash = BytesN::from_array(&env, &[42u8; 32]);
    let cred_type = String::from_str(&env, "KYC");

    // Two credentials issued in the exact same ledger timestamp must get distinct SHA-256 IDs
    let id1 = client.issue_credential(&issuer, &subject, &cred_type, &claims_hash, &Some(200), &owner);
    let id2 = client.issue_credential(&issuer, &subject, &cred_type, &claims_hash, &None, &owner);
    assert_ne!(id1, id2);
    assert!(client.credential_exists(&id1));
    assert!(client.credential_exists(&id2));

    let verified = client.verify_credential(&id1);
    assert_eq!(verified.issuer, issuer);
    assert_eq!(verified.claims_hash, claims_hash);
    assert!(!verified.revoked);

    // Advance ledger past expiry
    env.ledger().with_mut(|l| l.timestamp = 201);
    assert_eq!(client.try_verify_credential(&id1), Err(Ok(Error::CredentialExpired)));

    // Unauthorized revoke must fail
    let attacker = Address::generate(&env);
    assert_eq!(client.try_revoke_credential(&id2, &attacker), Err(Ok(Error::Unauthorized)));

    // Authorized revoke succeeds and blocks verification
    client.revoke_credential(&id2, &owner);
    assert_eq!(client.try_verify_credential(&id2), Err(Ok(Error::AlreadyRevoked)));
    assert_eq!(client.try_revoke_credential(&id2, &owner), Err(Ok(Error::AlreadyRevoked)));

    let stored = client.get_credential(&id2);
    assert!(stored.revoked);
    assert_eq!(stored.revoked_at, Some(201));
}
