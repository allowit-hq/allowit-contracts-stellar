//! Synthetic protocol/native fixtures verify orchestration; no model, Wasm execution or chain run is claimed.
#[path = "../../../../tests/support/provider/owner_chain.rs"]
mod chain;
#[path = "../../../../tests/support/provider/owner_server.rs"]
mod wire;
use crate::provider::runtime::{
    Runtime,
    owner::SetupRequest,
    owner_client::{
        OwnerClient,
        workflow::{self, OwnerCapabilities},
    },
};
use allowit_core::client::store::Store;
use chain::*;
fn authority(origin: &str) -> crate::host::config::ServerAuthority {
    crate::host::config::ServerAuthority::validated("stellar:testnet", origin, &account(13))
        .unwrap()
}

use serde_json::{Value, json};
use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
#[test]
fn native_setup_retains_before_sign_and_recovers_lost_reply_without_another_signature() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("proof");
    let store = Store::open(&path).unwrap();
    let c = selection().config;
    let mut chain = Chain::new(c.clone());
    chain.lose_direct = true;
    let chain = Arc::new(chain);
    let runtime = Runtime::from_rpc(chain.clone());
    let request = SetupRequest {
        network: c.network.clone(),
        owner: c.owner.clone(),
        agent: c.agent.clone(),
        server: c.server.clone(),
        request_id: "setup-test-001".into(),
        fee_per_operation: 100,
        asset: None,
        funding: None,
    };
    let clock = Cell::new(wire::now());
    let before = || {
        let saved: Value = store.load(&request.request_id).unwrap().unwrap();
        assert!(saved["setup"]["transactionXdr"].is_string());
        assert!(saved["signedXdr"].is_null());
    };
    let signer = Key {
        calls: AtomicUsize::new(0),
        bad: false,
        before: Some(&before),
    };
    let error =
        workflow::configure_native(&runtime, &store, &request, &signer, &|| Ok(clock.get()))
            .unwrap_err();
    assert_eq!(error.code, 5);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    let original: Value = store.load(&request.request_id).unwrap().unwrap();
    assert_eq!(original["submitted"], true);
    assert_eq!(
        original["signedXdr"],
        chain.direct_signed.lock().unwrap().clone().unwrap()
    );
    drop(store);
    clock.set(clock.get() + 301);
    let reopened = Store::open(&path).unwrap();
    // The resumed setup reads its retained signed bytes. It asks the signer for nothing and
    // needs no setup key: the retained bytes carry both signatures.
    let signer = Key {
        calls: AtomicUsize::new(0),
        bad: true,
        before: None,
    };
    let out =
        workflow::configure_native(&runtime, &reopened, &request, &signer, &|| Ok(clock.get()))
            .unwrap();
    assert_eq!(out["state"], "configured");
    assert_eq!(out["wallet"], original["setup"]["wallet"]);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    let recovered: Value = reopened.load(&request.request_id).unwrap().unwrap();
    assert_eq!(recovered["signedXdr"], original["signedXdr"]);
    assert_eq!(
        chain
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.as_str() == "sendTransaction")
            .count(),
        1
    );
}
/// A chain that holds no account for `address`: nobody funded it, or its owner closed it.
struct Without {
    chain: Chain,
    address: String,
}
impl crate::rpc::Rpc for Without {
    fn call(&self, method: &str, params: Value) -> crate::Result<Value> {
        let asked = params["keys"]
            .as_array()
            .and_then(|keys| match keys.as_slice() {
                [key] => crate::read::<stellar_xdr::LedgerKey>(key.as_str()?).ok(),
                _ => None,
            });
        if method == "getLedgerEntries"
            && let Some(stellar_xdr::LedgerKey::Account(key)) = asked
        {
            let stellar_xdr::PublicKey::PublicKeyTypeEd25519(key) = key.account_id.0;
            if crate::account_for_public_key(&key.0) == self.address {
                return Ok(json!({"latestLedger": 120, "entries": []}));
            }
        }
        self.chain.call(method, params)
    }
}
/// TASK-1249: the setup reads the owner's account first. An owner address without an account is
/// the owner's to fund: the refusal reaches the host with `owner_account_unfunded` and that next
/// step, before any signature and with nothing retained to resume.
#[test]
fn a_setup_whose_owner_has_no_account_is_the_owners_refusal_before_any_signature() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
    let c = selection().config;
    let runtime = Runtime::from_rpc(Arc::new(Without {
        chain: Chain::new(c.clone()),
        address: c.owner.clone(),
    }));
    let request = SetupRequest {
        network: c.network.clone(),
        owner: c.owner.clone(),
        agent: c.agent.clone(),
        server: c.server.clone(),
        request_id: "setup-unfunded-001".into(),
        fee_per_operation: 100,
        asset: None,
        funding: None,
    };
    let signer = key();
    let error =
        workflow::configure_native(&runtime, &store, &request, &signer, &|| Ok(wire::now()))
            .unwrap_err();
    assert_eq!(error.api_code.as_deref(), Some("owner_account_unfunded"));
    assert_eq!(error.message, crate::rpc::OWNER_ACCOUNT_NOT_FOUND);
    assert!(error.message.contains("Send XLM to that address"));
    // A refusal, not an unknown outcome.
    assert!(error.config);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    let saved: Option<Value> = store.load(&request.request_id).unwrap();
    assert!(saved.is_none_or(|record| record["signedXdr"].is_null()));
    // Any other failed read of the account stays one validation failure.
    struct Broken;
    impl crate::rpc::Rpc for Broken {
        fn call(&self, _: &str, _: Value) -> crate::Result<Value> {
            Ok(json!({"entries": "none"}))
        }
    }
    let other = workflow::configure_native(
        &Runtime::from_rpc(Arc::new(Broken)),
        &store,
        &SetupRequest {
            request_id: "setup-unread-001".into(),
            ..request
        },
        &signer,
        &|| Ok(wire::now()),
    )
    .unwrap_err();
    assert_eq!(other.api_code, None);
}
/// TASK-1249: an owner step on a Native wallet reads the wallet account. A wallet address without
/// an account is absent at the ledger of the read: the refusal reaches the host with
/// `wallet_closed` and the owner's next step.
#[test]
fn an_owner_step_on_a_wallet_without_an_account_is_wallet_closed() {
    let native = native_selection();
    let client = OwnerClient::with_authority(
        &authority("http://127.0.0.1:1"),
        "http://localhost:5173",
        &native.config.owner,
    )
    .unwrap();
    // The fixture chain holds the wallet account of the selection.
    let chain = Chain::new(native.config.clone());
    client.verify_binding(&native, &chain).unwrap();
    let closed = Without {
        chain,
        address: native.config.wallet.clone(),
    };
    let error = client.verify_binding(&native, &closed).unwrap_err();
    assert_eq!(error.api_code.as_deref(), Some("wallet_closed"));
    assert_eq!(error.message, crate::rpc::WALLET_ACCOUNT_NOT_FOUND);
    assert!(
        error
            .message
            .contains("set up a new wallet for this policy")
    );
    assert!(error.config);
}
/// The CLI's setup funds the wallet in its one owner transaction: the starting balance holds the
/// reserve, the float and the owner's amount, and the owner's account is its source. The request
/// binds the amount, so the same request ID with another amount signs nothing.
#[test]
fn a_funded_setup_is_one_owner_transaction_and_binds_its_amount() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
    let c = selection().config;
    let chain = Arc::new(Chain::new(c.clone()));
    let runtime = Runtime::from_rpc(chain.clone());
    let request = |funding: i64| SetupRequest {
        network: c.network.clone(),
        owner: c.owner.clone(),
        agent: c.agent.clone(),
        server: c.server.clone(),
        request_id: "setup-funded-001".into(),
        fee_per_operation: 100,
        asset: None,
        funding: Some(funding),
    };
    let now = wire::now();
    let signer = key();
    let out = workflow::configure_native(&runtime, &store, &request(200_000_000), &signer, &|| {
        Ok(now)
    })
    .unwrap();
    assert_eq!(out["state"], "configured");
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    let sent = chain.direct_signed.lock().unwrap().clone().unwrap();
    let stellar_xdr::TransactionEnvelope::Tx(envelope) = crate::read(&sent).unwrap() else {
        panic!()
    };
    assert_eq!(
        envelope.tx.source_account,
        stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256(
            crate::account_key(&c.owner).unwrap()
        ))
    );
    let stellar_xdr::OperationBody::CreateAccount(create) = &envelope.tx.operations[0].body else {
        panic!()
    };
    assert_eq!(envelope.tx.operations[0].source_account, None);
    assert_eq!(
        create.starting_balance,
        crate::owner::default_starting_balance(false) + 200_000_000
    );
    let again = signer.calls.load(Ordering::SeqCst);
    let refused = workflow::configure_native(&runtime, &store, &request(1), &signer, &|| Ok(now))
        .unwrap_err();
    assert!(
        refused.message.contains("another intent"),
        "{}",
        refused.message
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), again);
    assert!(request(0).validate().is_err());
    // The retained request of a wallet that holds XLM names no issued asset.
    assert_eq!(
        workflow::retained_setup_asset(&store, "setup-funded-001").unwrap(),
        Some(None)
    );
    // The ceiling of a request is the most that the setup transaction can carry.
    use crate::provider::runtime::owner::MAX_SETUP_FUNDING;
    assert!(request(MAX_SETUP_FUNDING).validate().is_ok());
    assert!(request(MAX_SETUP_FUNDING + 1).validate().is_err());
    // The funding of an issued asset is a payment of its own: its ceiling is the builder's,
    // which the browser package shares, and no reserve comes off it.
    let issued = |funding: i64| SetupRequest {
        asset: Some(crate::owner::Trustline {
            code: "USDC".into(),
            issuer: USDC_ISSUER.into(),
        }),
        ..request(funding)
    };
    use crate::owner::MAX_ASSET_FUNDING;
    const { assert!(MAX_ASSET_FUNDING > MAX_SETUP_FUNDING) };
    assert!(issued(MAX_ASSET_FUNDING).validate().is_ok());
    assert!(issued(MAX_ASSET_FUNDING + 1).validate().is_err());
    assert!(issued(0).validate().is_err());
    let at_ceiling = crate::owner::prepare_native_setup(
        &crate::AccountState {
            address: c.owner.clone(),
            sequence: 41,
            master_weight: 1,
            low_threshold: 0,
            medium_threshold: 0,
            high_threshold: 0,
            signers: vec![],
        },
        &crate::owner::SetupTerms {
            wallet: &crate::account_for_seed(&[21; 32]),
            agent: &c.agent,
            engine: &c.server,
            request_id: "setup-ceiling-001",
            network: &c.network,
            fee_per_operation: 100,
            starting_balance: Some(
                crate::owner::default_starting_balance(false) + MAX_SETUP_FUNDING,
            ),
            trustline: None,
            funding: None,
        },
        now,
    );
    assert!(at_ceiling.is_ok(), "{at_ceiling:?}");
}
/// The Testnet USDC of the rail's token list.
const USDC_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
/// A wallet of an issued asset is still one owner transaction: the new account adds the
/// trustline, and the owner's account pays the amount in that asset. The XLM that the owner
/// sends is the reserve of the account with its trustline and the fee float. The request binds
/// the asset, so the same request ID for a wallet that holds XLM signs nothing.
#[test]
fn a_setup_of_an_issued_asset_adds_its_trustline_and_funds_it_in_the_one_owner_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
    let c = selection().config;
    let chain = Arc::new(Chain::new(c.clone()));
    let runtime = Runtime::from_rpc(chain.clone());
    let usdc = crate::owner::Trustline {
        code: "USDC".into(),
        issuer: USDC_ISSUER.into(),
    };
    let request = |asset: Option<crate::owner::Trustline>| SetupRequest {
        network: c.network.clone(),
        owner: c.owner.clone(),
        agent: c.agent.clone(),
        server: c.server.clone(),
        request_id: "setup-asset-001".into(),
        fee_per_operation: 100,
        asset,
        funding: Some(100_000),
    };
    let now = wire::now();
    let signer = key();
    let out = workflow::configure_native(
        &runtime,
        &store,
        &request(Some(usdc.clone())),
        &signer,
        &|| Ok(now),
    )
    .unwrap();
    assert_eq!(out["state"], "configured");
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    let issued = crate::asset_from_identity("USDC", Some(USDC_ISSUER)).unwrap();
    assert_eq!(out["configuration"]["assetSymbol"], "USDC");
    assert_eq!(out["configuration"]["assetIssuer"], USDC_ISSUER);
    assert_eq!(
        out["configuration"]["asset"],
        crate::sac_address(&c.network, &issued).unwrap()
    );
    assert_eq!(
        out["reserveStroops"],
        crate::owner::wallet_reserve(true).to_string()
    );
    let sent = chain.direct_signed.lock().unwrap().clone().unwrap();
    let stellar_xdr::TransactionEnvelope::Tx(envelope) = crate::read(&sent).unwrap() else {
        panic!()
    };
    let wallet = stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256(
        crate::account_key(out["wallet"].as_str().unwrap()).unwrap(),
    ));
    let operations = envelope.tx.operations.as_slice();
    assert_eq!(operations.len(), 6);
    assert_eq!(envelope.tx.fee, 600);
    let stellar_xdr::OperationBody::CreateAccount(create) = &operations[0].body else {
        panic!()
    };
    assert_eq!(
        create.starting_balance,
        crate::owner::default_starting_balance(true)
    );
    assert_eq!(operations[1].source_account.as_ref(), Some(&wallet));
    assert!(matches!(
        operations[1].body,
        stellar_xdr::OperationBody::ChangeTrust(_)
    ));
    // The owner's account, the transaction source, pays the asset to the new account.
    let stellar_xdr::OperationBody::Payment(payment) = &operations[2].body else {
        panic!()
    };
    assert_eq!(operations[2].source_account, None);
    assert_eq!(payment.destination, wallet);
    assert_eq!(payment.asset, issued);
    assert_eq!(payment.amount, 100_000);
    // The store names the asset of the retained request, so a resume asks for the same wallet
    // whatever the server's template names now. An unknown request names none.
    assert_eq!(
        workflow::retained_setup_asset(&store, "setup-asset-001").unwrap(),
        Some(Some(usdc.clone()))
    );
    assert_eq!(
        workflow::retained_setup_asset(&store, "setup-asset-002").unwrap(),
        None
    );
    assert!(workflow::retained_setup_asset(&store, "bad id").is_err());
    let again = signer.calls.load(Ordering::SeqCst);
    let refused =
        workflow::configure_native(&runtime, &store, &request(None), &signer, &|| Ok(now))
            .unwrap_err();
    assert!(
        refused.message.contains("another intent"),
        "{}",
        refused.message
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), again);
    // An asset that is no issued Stellar asset is refused before anything is read or signed.
    for (code, issuer) in [
        ("USDC", "not-an-account"),
        ("", USDC_ISSUER),
        ("US DC", USDC_ISSUER),
        ("XLM", USDC_ISSUER),
    ] {
        let invalid = request(Some(crate::owner::Trustline {
            code: code.into(),
            issuer: issuer.into(),
        }));
        assert!(invalid.validate().is_err(), "{code} {issuer}");
    }
}
/// A setup is admitted on each network of the rail, and on no other network.
#[test]
fn a_setup_request_is_admitted_on_each_network_of_the_rail() {
    let c = selection().config;
    let request = |network: &str| SetupRequest {
        network: network.into(),
        owner: c.owner.clone(),
        agent: c.agent.clone(),
        server: c.server.clone(),
        request_id: "setup-network-001".into(),
        fee_per_operation: 100,
        asset: None,
        funding: None,
    };
    for network in crate::plugin::NETWORKS {
        request(network.id).validate().unwrap();
        // An alias is another name of the same ledger and would be another request identity.
        for alias in network.aliases {
            assert!(request(alias).validate().is_err(), "{alias}");
        }
    }
    assert!(request("stellar:futurenet").validate().is_err());
    assert!(request("example:testnet").validate().is_err());
}
/// The asset of a new wallet is the asset of the server's one template of its network: an
/// issued asset with its issuer, or XLM. A template whose contract address is not the address
/// of its named asset is refused, and so is a network without a template.
#[test]
fn the_wallet_asset_is_the_asset_of_the_servers_template_of_the_network() {
    let template = |network: &str, symbol: &str, issuer: Option<&str>| {
        let asset = crate::sac_address(
            network,
            &crate::asset_from_identity(symbol, issuer).unwrap(),
        )
        .unwrap();
        json!({"network": network, "profiles": [], "asset": asset, "assetSymbol": symbol,
            "assetIssuer": issuer, "maxFeeUnits": 100_000, "tiers": {}})
    };
    let server = selection().config.server;
    let read = |templates: Value, network: &str| {
        super::wallet_asset(
            serde_json::from_value(json!({ "templates": templates, "server": server })).unwrap(),
            network,
            &server,
        )
    };
    const PUBNET_ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    let both = json!([
        template("stellar:testnet", "XLM", None),
        template("stellar:pubnet", "USDC", Some(PUBNET_ISSUER)),
    ]);
    assert_eq!(read(both.clone(), "stellar:testnet").unwrap(), None);
    let usdc = crate::owner::Trustline {
        code: "USDC".into(),
        issuer: PUBNET_ISSUER.into(),
    };
    assert_eq!(
        read(both.clone(), "stellar:pubnet").unwrap(),
        Some(usdc.clone())
    );
    // An alias of the network names the same template.
    assert_eq!(read(both, "stellar:mainnet").unwrap(), Some(usdc));
    // No template of the network, or two of them.
    let only_testnet = json!([template("stellar:testnet", "XLM", None)]);
    assert!(read(only_testnet, "stellar:pubnet").is_err());
    let twice = json!([
        template("stellar:pubnet", "XLM", None),
        template("stellar:mainnet", "USDC", Some(PUBNET_ISSUER)),
    ]);
    assert!(read(twice, "stellar:pubnet").is_err());
    // The contract address of another network's asset, and of another asset.
    let mut foreign = template("stellar:testnet", "USDC", Some(PUBNET_ISSUER));
    foreign["network"] = json!("stellar:pubnet");
    assert!(read(json!([foreign]), "stellar:pubnet").is_err());
    let mut renamed = template("stellar:pubnet", "XLM", None);
    renamed["assetSymbol"] = json!("USDC");
    renamed["assetIssuer"] = json!(PUBNET_ISSUER);
    assert!(read(json!([renamed]), "stellar:pubnet").is_err());
    // A server whose signer on the network is another key than the configured authority's, or
    // a server that states no signer: nothing is signed for a wallet that it would not serve.
    let valid = json!([template("stellar:pubnet", "USDC", Some(PUBNET_ISSUER))]);
    for stated in [json!(selection().config.agent), Value::Null] {
        let refused = super::wallet_asset(
            serde_json::from_value(json!({ "templates": valid, "server": stated })).unwrap(),
            "stellar:pubnet",
            &server,
        )
        .unwrap_err();
        assert!(refused.message.contains("server authority"), "{stated}");
    }
    let unstated = super::wallet_asset(
        serde_json::from_value(json!({ "templates": valid })).unwrap(),
        "stellar:pubnet",
        &server,
    );
    assert!(unstated.is_err());
    // A server that states its signer on each template: the template of the network names the
    // configured key too, or nothing is signed. The template of another network is not read.
    let stated = |pubnet: &str, testnet: &str| {
        let mut on_pubnet = template("stellar:pubnet", "USDC", Some(PUBNET_ISSUER));
        on_pubnet["server"] = json!(pubnet);
        let mut on_testnet = template("stellar:testnet", "XLM", None);
        on_testnet["server"] = json!(testnet);
        super::wallet_asset(
            serde_json::from_value(
                json!({ "templates": [on_pubnet, on_testnet], "server": server }),
            )
            .unwrap(),
            "stellar:pubnet",
            &server,
        )
    };
    let other = selection().config.agent;
    assert!(stated(&server, &server).is_ok());
    assert!(stated(&server, &other).is_ok());
    let refused = stated(&other, &server).unwrap_err();
    assert!(refused.message.contains("server authority"));
    // The setup decodes the template of its network only: a field of another network's
    // template in a form that it does not know does not stop it. The contract-wallet
    // generation keeps its own decoder, which reads no signer in any form.
    let mut unknown = template("stellar:testnet", "XLM", None);
    unknown["server"] = json!({});
    unknown["asset"] = json!(7);
    let beside = super::wallet_asset(
        serde_json::from_value(json!({
            "templates": [template("stellar:pubnet", "USDC", Some(PUBNET_ISSUER)), unknown],
            "server": server,
        }))
        .unwrap(),
        "stellar:pubnet",
        &server,
    );
    assert!(beside.is_ok(), "{:?}", beside.err().map(|e| e.message));
    // An answer that states a field of a template, or its own signer, twice is refused as a
    // whole, whichever of the two values is the valid one.
    let pubnet = template("stellar:pubnet", "USDC", Some(PUBNET_ISSUER)).to_string();
    let twice = |field: &str, first: &str, top: &str| {
        let doubled = pubnet.replacen('{', &format!("{{\"{field}\":{first},"), 1);
        serde_json::from_str::<super::NativeTemplates>(&format!(
            "{{\"templates\":[{doubled}]{top},\"server\":\"{server}\"}}"
        ))
    };
    assert!(twice("unknownField", "1", "").is_ok());
    let stated_twice = format!(",\"server\":\"{other}\"");
    assert!(twice("unknownField", "1", &stated_twice).is_err());
    for (field, first) in [
        ("network", "\"stellar:testnet\"".to_owned()),
        ("asset", "\"C\"".to_owned()),
        ("assetSymbol", "\"XLM\"".to_owned()),
        ("assetIssuer", "null".to_owned()),
    ] {
        assert!(twice(field, &first, "").is_err(), "{field}");
    }
    let signer_twice = pubnet.replacen(
        '{',
        &format!("{{\"server\":\"{other}\",\"server\":\"{server}\","),
        1,
    );
    assert!(
        serde_json::from_str::<super::NativeTemplates>(&format!(
            "{{\"templates\":[{signer_twice}],\"server\":\"{server}\"}}"
        ))
        .is_err()
    );
    let mut typed = template("stellar:testnet", "XLM", None);
    typed["server"] = json!({});
    assert!(
        serde_json::from_value::<super::Templates>(json!({ "templates": [typed], "server": {} }))
            .is_ok()
    );
}
/// The Native setup asks the server for the templates of its own network: the request names
/// the network id, and the answer's signer is compared with the configured authority.
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn the_native_template_request_names_its_network() {
    let now = wire::now();
    let read = |stated: Value| {
        let mut plan = wire::Plan::new(&account(11));
        plan.templates["server"] = stated;
        let server = wire::Server::new(plan);
        let mut client = OwnerClient::with_authority(
            &authority(&server.url),
            "http://localhost:5173",
            &account(11),
        )
        .unwrap();
        client.authenticate(&key(), now).unwrap();
        let asset = client.native_wallet_asset("stellar:testnet", now);
        assert_eq!(
            server.calls("/api/native/templates?network=stellar:testnet"),
            1
        );
        assert_eq!(server.calls("/api/native/templates"), 0);
        asset
    };
    // The fixture's template of Testnet is in USDC, and the authority's key is account 13.
    assert_eq!(
        read(json!(account(13))).unwrap(),
        Some(crate::owner::Trustline {
            code: "USDC".into(),
            issuer: USDC_ISSUER.into(),
        })
    );
    let refused = read(json!(account(14))).unwrap_err();
    assert!(
        refused.message.contains("server authority"),
        "{}",
        refused.message
    );
}
/// A host reads the asset of a new Native wallet before the setup through the provider's owner
/// call, which runs the setup's network check, its template reader and its asset check: the
/// lookup names the asset that the setup funds and refuses what the setup refuses.
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn a_host_reads_the_native_wallet_asset_that_the_setup_funds() {
    use crate::host::{
        owner::{Context, NativeWalletAsset},
        vendors::OwnerProvider,
    };
    struct Owner(String, AtomicUsize);
    impl crate::host::Signer for Owner {
        fn network(&self) -> &str {
            "stellar:testnet"
        }
        fn address(&self) -> &str {
            &self.0
        }
        fn sign_hash(&self, digest: &[u8]) -> crate::host::error::Result<Vec<u8>> {
            self.1.fetch_add(1, Ordering::SeqCst);
            let digest: [u8; 32] = digest.try_into().unwrap();
            Ok(crate::test_support::sign_digest([11; 32], &digest).to_vec())
        }
    }
    let now = wire::now();
    let read_with = |asset: Option<(&str, Option<&str>)>, signer: Value, key: &str| {
        let mut plan = wire::Plan::new(&account(11));
        if let Some((symbol, issuer)) = asset {
            let identity = crate::asset_from_identity(symbol, issuer).unwrap();
            let template = &mut plan.templates["templates"][0];
            template["assetSymbol"] = json!(symbol);
            template["assetIssuer"] = json!(issuer);
            template["asset"] = json!(crate::sac_address("stellar:testnet", &identity).unwrap());
        }
        plan.templates["server"] = signer;
        let server = wire::Server::new(plan);
        let authority =
            crate::host::config::ServerAuthority::validated("stellar:testnet", &server.url, key)
                .unwrap();
        let store =
            || -> crate::host::error::Result<Store> { unreachable!("the lookup opens no store") };
        let owner = Owner(account(11), AtomicUsize::new(0));
        let cx = Context {
            network: "stellar:testnet",
            backend: &server.url,
            authority: &authority,
            origin: "http://localhost:5173",
            rpc_url: "http://127.0.0.1:1",
            store: &store,
            signer: &owner,
            clock: &|| Ok(now),
        };
        let asset = crate::provider::owner::OWNER.native_wallet_asset(&cx);
        (asset, owner.1.load(Ordering::SeqCst))
    };
    let read = |asset, signer| read_with(asset, signer, &account(13)).0;
    // The fixture's template of Testnet is in USDC, and the authority's key is account 13.
    assert_eq!(
        read(None, json!(account(13))).unwrap(),
        NativeWalletAsset {
            symbol: "USDC".into(),
            issuer: Some(USDC_ISSUER.into()),
        }
    );
    assert_eq!(
        read(Some(("XLM", None)), json!(account(13))).unwrap(),
        NativeWalletAsset {
            symbol: "XLM".into(),
            issuer: None,
        }
    );
    // An issued asset with the code of the network's own asset, which no setup funds, and a
    // signer other than the configured authority are refused.
    let issued = read(Some(("XLM", Some(USDC_ISSUER))), json!(account(13))).unwrap_err();
    assert!(
        issued.message.contains("not an issued Stellar asset"),
        "{}",
        issued.message
    );
    let other = read(None, json!(account(14))).unwrap_err();
    assert!(
        other.message.contains("server authority"),
        "{}",
        other.message
    );
    // An owner whose key is the configured authority's, and an authority key that is no
    // Stellar account, which no setup accepts, are refused before the owner signs in.
    let (same, signed) = read_with(None, json!(account(11)), &account(11));
    let same = same.unwrap_err();
    assert!(
        same.message.contains("must be distinct"),
        "{}",
        same.message
    );
    assert_eq!(signed, 0);
    let (invalid, signed) = read_with(None, json!("not-a-G-account"), "not-a-G-account");
    assert_eq!(
        invalid.unwrap_err().message,
        crate::account_key("not-a-G-account").unwrap_err()
    );
    assert_eq!(signed, 0);
}
/// The owner's key of a setup through the provider. It counts every signature: a sign-in and a
/// setup transaction each take one.
struct ConfirmingOwner(String, AtomicUsize);
impl crate::host::Signer for ConfirmingOwner {
    fn network(&self) -> &str {
        "stellar:testnet"
    }
    fn address(&self) -> &str {
        &self.0
    }
    fn sign_hash(&self, digest: &[u8]) -> crate::host::error::Result<Vec<u8>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        let digest: [u8; 32] = digest.try_into().unwrap();
        Ok(crate::test_support::sign_digest([11; 32], &digest).to_vec())
    }
}
fn confirmed(symbol: &str, issuer: Option<&str>) -> crate::host::owner::NativeWalletAsset {
    crate::host::owner::NativeWalletAsset {
        symbol: symbol.into(),
        issuer: issuer.map(Into::into),
    }
}
fn sends(chain: &Chain) -> usize {
    chain
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.as_str() == "sendTransaction")
        .count()
}
/// A setup whose signed transaction an earlier run retained is resumed only for the asset that
/// the owner confirms now. The earlier run signed a setup in USDC and lost the reply of its
/// send. The owner then confirms XLM under the same request ID: the run is refused before the
/// retained bytes are sent or settled, it asks the owner for no signature and the server for
/// nothing, and the record stays as it was.
#[test]
fn a_resumed_setup_of_another_asset_than_the_owner_confirmed_is_refused_and_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("proof");
    let c = selection().config;
    let mut chain = Chain::new(c.clone());
    chain.lose_direct = true;
    let chain = Arc::new(chain);
    let runtime = Runtime::from_rpc(chain.clone());
    let now = wire::now();
    let id = "setup-confirmed-001";
    {
        let store = Store::open(&path).unwrap();
        let lost = workflow::configure_native(
            &runtime,
            &store,
            &SetupRequest {
                network: c.network.clone(),
                owner: c.owner.clone(),
                agent: c.agent.clone(),
                server: c.server.clone(),
                request_id: id.into(),
                fee_per_operation: 100,
                asset: Some(crate::owner::Trustline {
                    code: "USDC".into(),
                    issuer: USDC_ISSUER.into(),
                }),
                funding: Some(200_000_000),
            },
            &key(),
            &|| Ok(now),
        )
        .unwrap_err();
        assert_eq!(lost.code, 5);
    }
    let kept: Value = Store::open(&path).unwrap().load(id).unwrap().unwrap();
    assert!(kept["signedXdr"].is_string());
    assert_eq!(sends(&chain), 1);
    // No server answers at this origin: a run that asks it fails with another error.
    let authority = crate::host::config::ServerAuthority::validated(
        "stellar:testnet",
        "http://127.0.0.1:1",
        &c.server,
    )
    .unwrap();
    let owner = ConfirmingOwner(c.owner.clone(), AtomicUsize::new(0));
    let cx = crate::host::owner::Context {
        network: "stellar:testnet",
        backend: authority.origin(),
        authority: &authority,
        origin: "http://localhost:5173",
        rpc_url: "http://127.0.0.1:1",
        store: &|| Store::open(&path),
        signer: &owner,
        clock: &|| Ok(now),
    };
    let xlm = confirmed("XLM", None);
    let other_issuer = confirmed("USDC", Some(&account(14)));
    for asset in [&xlm, &other_issuer] {
        let refused = crate::provider::owner::set_up(
            &cx,
            &crate::host::owner::Setup {
                agent: &c.agent,
                server: &c.server,
                request_id: id,
                fee_per_operation: "100",
                amount: Some("20"),
                asset,
            },
            &|_| Ok(Runtime::from_rpc(chain.clone())),
        )
        .unwrap_err();
        assert_eq!(
            refused.api_code.as_deref(),
            Some("asset_mismatch"),
            "{}",
            refused.message
        );
        assert!(
            refused.message.starts_with(&format!(
                "This request ID holds a signed setup in USDC of issuer {USDC_ISSUER}; the owner confirmed "
            )),
            "{}",
            refused.message
        );
    }
    assert_eq!(owner.1.load(Ordering::SeqCst), 0);
    assert_eq!(sends(&chain), 1);
    let after: Value = Store::open(&path).unwrap().load(id).unwrap().unwrap();
    assert_eq!(after, kept);
}
/// A new setup signs only for the asset that the owner confirmed. The server's template names
/// one asset and the owner confirmed another, as after a template that changed between the
/// owner's confirmation and the setup: the run signs the owner in, reads the template and is
/// refused. It signs no transaction, retains no request and sends nothing. With the asset of the
/// template confirmed, the same request sets the wallet up with one owner signature.
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn a_setup_signs_no_transaction_when_the_template_asset_differs_from_the_confirmed_asset() {
    let c = selection().config;
    let now = wire::now();
    let xlm = confirmed("XLM", None);
    let usdc = confirmed("USDC", Some(USDC_ISSUER));
    let other_issuer = confirmed("USDC", Some(&account(14)));
    // One run against a server whose template of Testnet is in `template`, with `asset`
    // confirmed: the outcome, the owner's signatures, the sends and whether a request is kept.
    let run = |template: &crate::host::owner::NativeWalletAsset,
               asset: &crate::host::owner::NativeWalletAsset,
               amount: Option<&str>| {
        let mut plan = wire::Plan::new(&c.owner);
        let identity =
            crate::asset_from_identity(&template.symbol, template.issuer.as_deref()).unwrap();
        let entry = &mut plan.templates["templates"][0];
        entry["assetSymbol"] = json!(template.symbol);
        entry["assetIssuer"] = json!(template.issuer);
        entry["asset"] = json!(crate::sac_address("stellar:testnet", &identity).unwrap());
        plan.templates["server"] = json!(c.server);
        let server = wire::Server::new(plan);
        let authority = crate::host::config::ServerAuthority::validated(
            "stellar:testnet",
            &server.url,
            &c.server,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("proof");
        let chain = Arc::new(Chain::new(c.clone()));
        let owner = ConfirmingOwner(c.owner.clone(), AtomicUsize::new(0));
        let cx = crate::host::owner::Context {
            network: "stellar:testnet",
            backend: &server.url,
            authority: &authority,
            origin: "http://localhost:5173",
            rpc_url: "http://127.0.0.1:1",
            store: &|| Store::open(&path),
            signer: &owner,
            clock: &|| Ok(now),
        };
        let outcome = crate::provider::owner::set_up(
            &cx,
            &crate::host::owner::Setup {
                agent: &c.agent,
                server: &c.server,
                request_id: "setup-confirmed-002",
                fee_per_operation: "100",
                amount,
                asset,
            },
            &|_| Ok(Runtime::from_rpc(chain.clone())),
        );
        let kept = Store::open(&path)
            .unwrap()
            .load::<Value>("setup-confirmed-002")
            .unwrap()
            .is_some();
        (
            outcome,
            owner.1.load(Ordering::SeqCst),
            sends(&chain),
            kept,
            server.state.lock().unwrap().registrations.len(),
        )
    };
    for (template, asset) in [(&usdc, &xlm), (&xlm, &usdc), (&usdc, &other_issuer)] {
        for amount in [Some("20"), None] {
            let (outcome, signatures, sent, kept, registered) = run(template, asset, amount);
            let refused = outcome.unwrap_err();
            assert_eq!(
                refused.api_code.as_deref(),
                Some("asset_mismatch"),
                "{}",
                refused.message
            );
            assert!(
                refused
                    .message
                    .starts_with("The server's wallet template names "),
                "{}",
                refused.message
            );
            // The one signature is the sign-in that reads the template.
            assert_eq!((signatures, sent, kept, registered), (1, 0, false, 0));
        }
    }
    // The confirmed asset is the template's: the sign-in and the one setup transaction.
    for (asset, symbol) in [(&usdc, "USDC"), (&xlm, "XLM")] {
        let (outcome, signatures, sent, kept, registered) = run(asset, asset, Some("20"));
        let outcome = outcome.map_err(|e| e.message).unwrap();
        assert_eq!(outcome["configuration"]["assetSymbol"], symbol);
        assert_eq!(outcome["registered"], true);
        assert_eq!((signatures, sent, kept, registered), (2, 1, true, 1));
    }
    // A setup that moves no amount is set up in the confirmed asset of the template too.
    let (outcome, signatures, sent, ..) = run(&usdc, &usdc, None);
    assert_eq!(
        outcome.map_err(|e| e.message).unwrap()["configuration"]["assetSymbol"],
        "USDC"
    );
    assert_eq!((signatures, sent), (2, 1));
}
/// A request ID binds its intent, the wallet asset included, also while nothing is signed: a
/// run for another asset or another amount under the same ID is refused and signs nothing. A
/// retained signed setup is checked under the hint of each key: a signature under another
/// hint is no signature of that key.
#[test]
fn a_request_id_binds_its_asset_and_a_signed_setup_keeps_its_hints() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
    let c = selection().config;
    let chain = Arc::new(Chain::new(c.clone()));
    let runtime = Runtime::from_rpc(chain.clone());
    let usdc = crate::owner::Trustline {
        code: "USDC".into(),
        issuer: USDC_ISSUER.into(),
    };
    let request = |asset: Option<&crate::owner::Trustline>, funding: i64| SetupRequest {
        network: c.network.clone(),
        owner: c.owner.clone(),
        agent: c.agent.clone(),
        server: c.server.clone(),
        request_id: "setup-template-001".into(),
        fee_per_operation: 100,
        asset: asset.cloned(),
        funding: Some(funding),
    };
    let now = wire::now();
    let refused = |request: &SetupRequest, signer: &Key| {
        let before = signer.calls.load(Ordering::SeqCst);
        let error =
            workflow::configure_native(&runtime, &store, request, signer, &|| Ok(now)).unwrap_err();
        assert_eq!(signer.calls.load(Ordering::SeqCst), before);
        error.message
    };
    // The owner's signer fails: the USDC request is retained unsigned.
    let failing = Key {
        calls: AtomicUsize::new(0),
        bad: true,
        before: None,
    };
    workflow::configure_native(
        &runtime,
        &store,
        &request(Some(&usdc), 100_000),
        &failing,
        &|| Ok(now),
    )
    .unwrap_err();
    let unsigned: Value = store.load("setup-template-001").unwrap().unwrap();
    assert!(unsigned["signedXdr"].is_null());
    assert_eq!(unsigned["setup"]["trustline"]["code"], "USDC");
    // Another amount, and another asset, under the same request ID: each is another intent.
    // A setup for XLM takes a new request ID.
    let signer = key();
    for other in [request(Some(&usdc), 100_001), request(None, 100_000)] {
        let message = refused(&other, &signer);
        assert!(message.contains("another intent"), "{message}");
    }
    // The same request resumes: it prepares a new account and signs once.
    let out = workflow::configure_native(
        &runtime,
        &store,
        &request(Some(&usdc), 100_000),
        &signer,
        &|| Ok(now),
    )
    .unwrap();
    assert_eq!(out["configuration"]["assetSymbol"], "USDC");
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    let message = refused(&request(None, 100_000), &signer);
    assert!(message.contains("another intent"), "{message}");
    // A retained field of the signed setup that differs from the caller's intent: the resume
    // refuses the record, as the status read does, although the signed bytes are unchanged.
    let kept: Value = store.load("setup-template-001").unwrap().unwrap();
    assert_eq!(kept["setup"]["funding"], "100000");
    for (field, value) in [
        ("funding", json!("100001")),
        ("funding", Value::Null),
        ("intentDigest", json!("00".repeat(32))),
    ] {
        let mut record = kept.clone();
        record["setup"][field] = value;
        store.save("setup-template-001", &record).unwrap();
        let message = refused(&request(Some(&usdc), 100_000), &signer);
        assert!(message.contains("failed validation"), "{field}: {message}");
    }
    store.save("setup-template-001", &kept).unwrap();
    // A record that lost its signed transaction and still holds the owner's signature, the
    // mark of its submission or its receipt: its setup may be on the ledger. No run reads it
    // as a request that stopped before its signature, so none prepares another account.
    assert!(
        kept["signature"].is_array() && kept["submitted"] == true && !kept["receipt"].is_null()
    );
    for keep in ["signature", "submitted", "receipt"] {
        let mut record = kept.clone();
        record["signedXdr"] = Value::Null;
        for field in ["signature", "receipt"] {
            if field != keep {
                record[field] = Value::Null;
            }
        }
        record["submitted"] = json!(keep == "submitted");
        store.save("setup-template-001", &record).unwrap();
        let message = refused(&request(Some(&usdc), 100_000), &signer);
        assert!(
            message.contains("lost its signed transaction"),
            "{keep}: {message}"
        );
        let asset = workflow::retained_setup_asset(&store, "setup-template-001").unwrap_err();
        assert!(
            asset.message.contains("lost its signed transaction"),
            "{keep}"
        );
        let after: Value = store.load("setup-template-001").unwrap().unwrap();
        assert_eq!(after, record, "{keep}: the damaged record was replaced");
    }
    store.save("setup-template-001", &kept).unwrap();
    // The new account's signature under another hint: the retained bytes are refused.
    let mut record: Value = store.load("setup-template-001").unwrap().unwrap();
    let stellar_xdr::TransactionEnvelope::Tx(mut envelope) =
        crate::read(record["signedXdr"].as_str().unwrap()).unwrap()
    else {
        panic!()
    };
    let mut signatures = envelope.signatures.to_vec();
    signatures[1].hint = stellar_xdr::SignatureHint([0; 4]);
    envelope.signatures = signatures.try_into().unwrap();
    record["signedXdr"] =
        json!(crate::xdr(&stellar_xdr::TransactionEnvelope::Tx(envelope)).unwrap());
    store.save("setup-template-001", &record).unwrap();
    let message = refused(&request(Some(&usdc), 100_000), &signer);
    assert!(message.contains("bytes changed"), "{message}");
}
/// A setup request binds its amount from its first run on: a request that stopped before its
/// signature and one that was signed both refuse a retry with another amount and sign nothing.
/// So a host that shows the amount of the request shows the amount that the setup signs.
#[test]
fn a_retry_with_another_amount_signs_nothing_whether_or_not_the_setup_was_signed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
    let c = selection().config;
    let chain = Arc::new(Chain::new(c.clone()));
    let runtime = Runtime::from_rpc(chain.clone());
    let request = |funding: i64| SetupRequest {
        network: c.network.clone(),
        owner: c.owner.clone(),
        agent: c.agent.clone(),
        server: c.server.clone(),
        request_id: "setup-amount-001".into(),
        fee_per_operation: 100,
        asset: None,
        funding: Some(funding),
    };
    let now = wire::now();
    // The owner's signer fails: the request is retained unsigned.
    let failing = Key {
        calls: AtomicUsize::new(0),
        bad: true,
        before: None,
    };
    workflow::configure_native(&runtime, &store, &request(200_000_000), &failing, &|| {
        Ok(now)
    })
    .unwrap_err();
    let unsigned: Value = store.load("setup-amount-001").unwrap().unwrap();
    assert!(unsigned["signedXdr"].is_null());
    let signer = key();
    let refused =
        workflow::configure_native(&runtime, &store, &request(300_000_000), &signer, &|| {
            Ok(now)
        })
        .unwrap_err();
    assert!(
        refused.message.contains("another intent"),
        "{}",
        refused.message
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    // The same amount signs; then another amount is refused again.
    workflow::configure_native(&runtime, &store, &request(200_000_000), &signer, &|| {
        Ok(now)
    })
    .unwrap();
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    let refused =
        workflow::configure_native(&runtime, &store, &request(300_000_000), &signer, &|| {
            Ok(now)
        })
        .unwrap_err();
    assert!(
        refused.message.contains("another intent"),
        "{}",
        refused.message
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
}
/// The setup key of a wallet account is random and lives in one run. A request that settled
/// reports its wallet again and signs nothing. A request that stopped before its signature
/// holds no key and nothing signed: its next run prepares another account with a new key.
#[test]
fn a_settled_setup_signs_nothing_again_and_an_unsigned_one_takes_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
    let c = selection().config;
    let chain = Arc::new(Chain::new(c.clone()));
    let runtime = Runtime::from_rpc(chain.clone());
    let request = |id: &str| SetupRequest {
        network: c.network.clone(),
        owner: c.owner.clone(),
        agent: c.agent.clone(),
        server: c.server.clone(),
        request_id: id.into(),
        fee_per_operation: 100,
        asset: None,
        funding: None,
    };
    let now = wire::now();
    let sends = || {
        chain
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.as_str() == "sendTransaction")
            .count()
    };
    // The owner's signer fails: the request is retained unsigned and nothing is sent.
    let failing = Key {
        calls: AtomicUsize::new(0),
        bad: true,
        before: None,
    };
    workflow::configure_native(
        &runtime,
        &store,
        &request("setup-first-001"),
        &failing,
        &|| Ok(now),
    )
    .unwrap_err();
    let unsigned: Value = store.load("setup-first-001").unwrap().unwrap();
    assert!(unsigned["signedXdr"].is_null());
    // Nothing of this request was signed, so it names no asset of its own for a resume: the
    // next run asks the server's template again, as a new request does.
    assert_eq!(
        workflow::retained_setup_asset(&store, "setup-first-001").unwrap(),
        None
    );
    assert_eq!(sends(), 0);
    let abandoned = unsigned["setup"]["wallet"].as_str().unwrap().to_owned();
    // No file of the store holds a seed: the record names the account and nothing else of the key.
    assert!(!unsigned.to_string().contains("seed"));

    // The next run of the same request holds no key for that account. It prepares another one.
    let signer = key();
    let first = workflow::configure_native(
        &runtime,
        &store,
        &request("setup-first-001"),
        &signer,
        &|| Ok(now),
    )
    .unwrap();
    assert_eq!(first["state"], "configured");
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    let wallet = first["wallet"].as_str().unwrap().to_owned();
    assert_ne!(wallet, abandoned);
    // The wallet is a new account, not the owner's, and the result names its roles.
    assert!(![&c.owner, &c.agent, &c.server].contains(&&wallet));
    assert_eq!(first["configuration"]["wallet"], wallet);
    assert_eq!(first["configuration"]["owner"], c.owner);
    assert!(first.get("derivation").is_none());
    assert_eq!(first["signers"]["walletKey"], 0);
    let sent = chain.direct_signed.lock().unwrap().clone().unwrap();
    let stellar_xdr::TransactionEnvelope::Tx(envelope) = crate::read(&sent).unwrap() else {
        panic!()
    };
    // The owner and the new account's own key signed the one transaction.
    assert_eq!(envelope.signatures.len(), 2);
    assert_eq!(sends(), 1);

    // The settled request again: the same wallet, no signature and nothing sent.
    let signer = key();
    let again = workflow::configure_native(
        &runtime,
        &store,
        &request("setup-first-001"),
        &signer,
        &|| Ok(now),
    )
    .unwrap();
    assert_eq!(again["wallet"], wallet);
    assert_eq!(again["installation"], first["installation"]);
    assert_eq!((signer.calls.load(Ordering::SeqCst), sends()), (0, 1));
}
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn changed_fund_packets_never_reach_the_signer_and_rebound_records_are_not_signing_authority() {
    for tamper_retained in [false, true] {
        let selected = selection();
        let now = wire::now();
        let mut plan = wire::Plan::new(&account(11));
        let step = fund_step(
            &selected.config,
            if tamper_retained {
                10_000_000
            } else {
                20_000_000
            },
            now,
        );
        plan.owner_prepare = Some(json!({"policyId":selected.policy.id,"step":step}));
        let server = wire::Server::new(plan);
        let mut client = OwnerClient::with_authority(
            &authority(&server.url),
            "http://localhost:5173",
            &account(11),
        )
        .unwrap();
        let auth = key();
        client.authenticate(&auth, now).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
        let mut chain = Chain::new(selected.config.clone());
        chain.server = Some(server.state.clone());
        let bad = Key {
            calls: AtomicUsize::new(0),
            bad: true,
            before: None,
        };
        let capabilities = OwnerCapabilities {
            store: &store,
            rpc: &chain,
            signer: &bad,
            clock: &|| Ok(now),
        };
        assert!(
            client
                .fund(capabilities, &selected, "fund-test-001", "1", 10_000)
                .is_err()
        );
        assert_eq!(
            bad.calls.load(Ordering::SeqCst),
            usize::from(tamper_retained)
        );
        assert_eq!(server.calls("/api/native/owner/submit"), 0);
        if tamper_retained {
            let mut saved: Value = store.load("fund-test-001").unwrap().unwrap();
            saved["work"]["fund"]["amount"] = json!("2");
            saved["work"]["fund"]["units"] = json!(20_000_000);
            saved["steps"][0]["packet"] = fund_step(&selected.config, 20_000_000, now);
            store.save("fund-test-001", &saved).unwrap();
            let signer = Key {
                calls: AtomicUsize::new(0),
                bad: true,
                before: None,
            };
            let capabilities = OwnerCapabilities {
                store: &store,
                rpc: &chain,
                signer: &signer,
                clock: &|| Ok(now),
            };
            assert!(
                client
                    .fund(capabilities, &selected, "fund-test-001", "1", 10_000)
                    .is_err()
            );
            assert_eq!(
                signer.calls.load(Ordering::SeqCst),
                0,
                "modified retained business fields reached the owner signer"
            );
        }
    }
}
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn funded_wallet_receipt_and_restart_preserve_exact_signed_bytes_and_single_owner_authorization() {
    let selected = selection();
    let now = wire::now();
    let mut plan = wire::Plan::new(&account(11));
    plan.owner_prepare = Some(
        json!({"policyId":selected.policy.id,"step":fund_step(&selected.config,10_000_000,now)}),
    );
    plan.lose_owner_reply = true;
    let server = wire::Server::new(plan);
    let mut client = OwnerClient::with_authority(
        &authority(&server.url),
        "http://localhost:5173",
        &account(11),
    )
    .unwrap();
    let signer = key();
    client.authenticate(&signer, now).unwrap();
    let prior = signer.calls.load(Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("proof");
    let store = Store::open(&path).unwrap();
    let mut chain = Chain::new(selected.config.clone());
    chain.server = Some(server.state.clone());
    let capabilities = OwnerCapabilities {
        store: &store,
        rpc: &chain,
        signer: &signer,
        clock: &|| Ok(now),
    };
    assert_eq!(
        client
            .fund(capabilities, &selected, "fund-lost-001", "1", 10_000)
            .unwrap_err()
            .code,
        5
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), prior + 1);
    let saved: Value = store.load("fund-lost-001").unwrap().unwrap();
    assert_eq!(saved["submitted"], Value::Null);
    assert_eq!(saved["steps"][0]["submitted"], true);
    let signed = saved["steps"][0]["signedXdr"].clone();
    drop(store);
    let reopened = Store::open(&path).unwrap();
    let capabilities = OwnerCapabilities {
        store: &reopened,
        rpc: &chain,
        signer: &signer,
        clock: &|| Ok(now + 301),
    };
    let out = client
        .fund(capabilities, &selected, "fund-lost-001", "1", 10_000)
        .unwrap();
    assert_eq!(out.state, "funded");
    assert_eq!(signer.calls.load(Ordering::SeqCst), prior + 1);
    let state = server.state.lock().unwrap();
    assert_eq!(state.owner_submissions.len(), 2);
    assert!(
        state
            .owner_submissions
            .iter()
            .all(|s| s["payload"] == signed)
    );
}

/// TASK-1333: the server refuses an owner preparation with its own code and text, and the
/// workflow's error keeps them. Nothing reaches the owner's signer, and the same workflow ID
/// continues when the server prepares the step.
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn a_refused_owner_preparation_keeps_the_servers_code_and_text_and_its_workflow_resumes() {
    const HELD: &str = "Every sending account of this server is sending an operation. Nothing was prepared. Send the request again in a few seconds.";
    let selected = selection();
    let now = wire::now();
    let mut plan = wire::Plan::new(&account(11));
    plan.owner_prepare = Some(
        json!({"policyId":selected.policy.id,"step":fund_step(&selected.config,10_000_000,now)}),
    );
    plan.prepare_refusals = vec![
        // A typed refusal: the server knows the outcome.
        (
            409,
            json!({"error":"The policy was built with another Core release. Approve it again.",
                "code":"policy_build_identity_changed","details":{"reason":"Core 0.19.1"}}),
        ),
        // Every sending account of the server is held: a server error with the server's code
        // and its advice. The outcome of a server error is unknown to this client.
        (503, json!({"error":HELD,"code":"sending_unavailable"})),
        // A server error without a code leaves the outcome unknown.
        (503, json!({"error":"upstream"})),
    ];
    let server = wire::Server::new(plan);
    let mut client = OwnerClient::with_authority(
        &authority(&server.url),
        "http://localhost:5173",
        &account(11),
    )
    .unwrap();
    let signer = key();
    client.authenticate(&signer, now).unwrap();
    let prior = signer.calls.load(Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
    let mut chain = Chain::new(selected.config.clone());
    chain.server = Some(server.state.clone());
    let fund = || {
        client.fund(
            OwnerCapabilities {
                store: &store,
                rpc: &chain,
                signer: &signer,
                clock: &|| Ok(now),
            },
            &selected,
            "fund-refused-001",
            "1",
            10_000,
        )
    };
    let typed = fund().unwrap_err();
    assert_eq!((typed.code, typed.status), (4, Some(409)));
    assert_eq!(
        typed.api_code.as_deref(),
        Some("policy_build_identity_changed")
    );
    assert!(
        typed
            .message
            .ends_with("The policy was built with another Core release. Approve it again."),
        "{typed}"
    );
    assert_eq!(typed.detail("reason"), Some("Core 0.19.1"));
    let held = fund().unwrap_err();
    assert_eq!((held.code, held.status), (5, Some(503)));
    assert_eq!(held.api_code.as_deref(), Some("sending_unavailable"));
    assert_eq!(
        held.message,
        format!("Allowit returned HTTP 503: {HELD} (retain this workflow ID)")
    );
    let untyped = fund().unwrap_err();
    assert_eq!(
        (
            untyped.code,
            untyped.api_code.as_deref(),
            untyped.message.as_str()
        ),
        (
            5,
            None,
            "Owner preparation is unavailable; retain this workflow ID"
        )
    );
    // No refusal signed or submitted anything.
    assert_eq!(signer.calls.load(Ordering::SeqCst), prior);
    assert_eq!(server.calls("/api/native/owner/submit"), 0);
    // The same workflow ID continues with the step that the server then prepares.
    assert_eq!(fund().unwrap().state, "funded");
    assert_eq!(signer.calls.load(Ordering::SeqCst), prior + 1);
    assert_eq!(server.calls("/api/native/owner/prepare"), 4);
}

#[cfg(unix)]
#[test]
fn failed_signed_retention_prevents_native_transmission() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("proof");
    let store = Store::open(&path).unwrap();
    let c = selection().config;
    let chain = Arc::new(Chain::new(c.clone()));
    let runtime = Runtime::from_rpc(chain.clone());
    let now = wire::now();
    let request = SetupRequest {
        network: c.network,
        owner: c.owner,
        agent: c.agent,
        server: c.server,
        request_id: "native-retain-001".into(),
        fee_per_operation: 100,
        asset: None,
        funding: None,
    };
    let fail_retention =
        || std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
    let signer = Key {
        calls: AtomicUsize::new(0),
        bad: false,
        before: Some(&fail_retention),
    };
    let result = workflow::configure_native(&runtime, &store, &request, &signer, &|| Ok(now));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(result.is_err());
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    assert!(
        !chain
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "sendTransaction")
    );
    let saved: Value = store.load(&request.request_id).unwrap().unwrap();
    assert!(saved["signedXdr"].is_null());
    assert_eq!(saved["submitted"], false);
}

#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn owner_funding_renews_only_the_independently_observed_relative_lifetime_target() {
    for target in [999, 1119] {
        let selected = selection();
        let now = wire::now();
        let mut plan = wire::Plan::new(&account(11));
        plan.owner_prepare = Some(
            json!({"policyId":selected.policy.id,"step":extend_step(&selected.config,target,now)}),
        );
        let mut fund = fund_step(&selected.config, 10_000_000, now);
        change_step(&mut fund, |tx| tx.seq_num.0 = 43);
        plan.owner_next_prepare = Some(json!({"policyId":selected.policy.id,"step":fund}));
        let server = wire::Server::new(plan);
        let mut client = OwnerClient::with_authority(
            &authority(&server.url),
            "http://localhost:5173",
            &account(11),
        )
        .unwrap();
        let signer = key();
        client.authenticate(&signer, now).unwrap();
        let before = signer.calls.load(Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
        let mut chain = Chain::new(selected.config.clone());
        chain.server = Some(server.state.clone());
        let out = client.fund(
            OwnerCapabilities {
                store: &store,
                rpc: &chain,
                signer: &signer,
                clock: &|| Ok(now),
            },
            &selected,
            "fund-renew-001",
            "1",
            10_000,
        );
        if target == 1119 {
            assert!(out.is_err());
            assert_eq!(signer.calls.load(Ordering::SeqCst), before);
            assert!(server.state.lock().unwrap().owner_submissions.is_empty());
        } else {
            assert_eq!(out.unwrap().state, "funded");
            assert_eq!(signer.calls.load(Ordering::SeqCst), before + 2);
            let saved: Value = store.load("fund-renew-001").unwrap().unwrap();
            assert_eq!(saved["steps"][0]["extendTo"], 999);
            assert_eq!(saved["steps"][1]["packet"]["action"], "fund");
            let bytes = saved["steps"][0]["signedXdr"].clone();
            client
                .fund(
                    OwnerCapabilities {
                        store: &store,
                        rpc: &chain,
                        signer: &signer,
                        clock: &|| Ok(now + 301),
                    },
                    &selected,
                    "fund-renew-001",
                    "1",
                    10_000,
                )
                .unwrap();
            assert_eq!(signer.calls.load(Ordering::SeqCst), before + 2);
            let retained: Value = store.load("fund-renew-001").unwrap().unwrap();
            assert_eq!(retained["steps"][0]["signedXdr"], bytes);
        }
    }
}

#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn stale_funding_destination_never_receives_an_owner_signature_or_submission() {
    let p = selection();
    let now = wire::now();
    let mut plan = wire::Plan::new(&account(11));
    plan.owner_prepare =
        Some(json!({"policyId":p.policy.id,"step":fund_step(&p.config,10_000_000,now)}));
    let server = wire::Server::new(plan);
    let mut client = OwnerClient::with_authority(
        &authority(&server.url),
        "http://localhost:5173",
        &account(11),
    )
    .unwrap();
    let signer = key();
    client.authenticate(&signer, now).unwrap();
    let before = signer.calls.load(Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
    let mut chain = Chain::new(p.config.clone());
    chain.config.agent = account(14);
    chain.server = Some(server.state.clone());
    assert!(
        client
            .fund(
                OwnerCapabilities {
                    store: &store,
                    rpc: &chain,
                    signer: &signer,
                    clock: &|| Ok(now)
                },
                &p,
                "fund-stale-001",
                "1",
                10_000
            )
            .is_err()
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), before);
    assert!(server.state.lock().unwrap().owner_submissions.is_empty());
}

#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn generation_validates_prompt_network_and_profile_before_authenticated_http() {
    use super::{GenerateRequest, Target};
    let server = wire::Server::new(wire::Plan::new(&account(11)));
    let now = wire::now();
    let mut client = OwnerClient::with_authority(
        &authority(&server.url),
        "http://localhost:5173",
        &account(11),
    )
    .unwrap();
    client.authenticate(&key(), now).unwrap();
    let mut request = GenerateRequest {
        prompt: "Allow a small payment".into(),
        network: "stellar:unsupported".into(),
        profile: "allowit-policy-wallet-v1".into(),
        target: Target::NewWallet,
        wallet_kind: None,
    };
    let error = client.generate(&request, now).unwrap_err();
    assert!(error.message.starts_with("unknown rail"));
    assert_eq!(
        server.calls("/api/micro/runtime"),
        0,
        "invalid network reached authenticated discovery"
    );
    request.prompt = "x".into();
    request.profile.clear();
    assert_eq!(
        client.generate(&request, now).unwrap_err().message,
        "Describe the policy in 5–3000 UTF-8 bytes"
    );
    request.prompt = "Allow a small payment".into();
    assert!(
        client
            .generate(&request, now)
            .unwrap_err()
            .message
            .starts_with("unknown rail"),
        "network must precede profile validation"
    );
    request.network = "stellar:testnet".into();
    assert_eq!(
        client.generate(&request, now).unwrap_err().message,
        "Select an advertised wallet profile"
    );
    assert_eq!(server.calls("/api/micro/runtime"), 0);
}

#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn generation_sends_the_chosen_wallet_kind_keeps_the_bound_one_and_reports_a_typed_refusal() {
    use super::{GenerateRequest, Target};
    use allowit_core::vendor::kinds::WalletKind;
    let now = wire::now();
    let generate = |plan: wire::Plan, kind: Option<WalletKind>| {
        let profile = plan.discovery["wallets"][0]["profile"]
            .as_str()
            .unwrap()
            .to_owned();
        let server = wire::Server::new(plan);
        let mut client = OwnerClient::with_authority(
            &authority(&server.url),
            "http://localhost:5173",
            &account(11),
        )
        .unwrap();
        client.authenticate(&key(), now).unwrap();
        let request = GenerateRequest {
            prompt: "Allow a small payment".into(),
            network: "stellar:testnet".into(),
            profile,
            target: Target::NewWallet,
            wallet_kind: kind,
        };
        let result = client.generate(&request, now);
        // The generation names the network of its templates request.
        assert_eq!(
            server.calls("/api/native/templates?network=stellar:testnet"),
            1
        );
        let sent = server.state.lock().unwrap().generated.clone();
        (result, sent)
    };
    let plan = || {
        let mut plan = wire::Plan::new(&account(11));
        // The stub advertises the profile of its fixture policy.
        let profile = plan.policy["runtime"]["wallet"]["profile"].clone();
        plan.discovery["wallets"][0]["profile"] = profile.clone();
        plan.templates["templates"][0]["profiles"] = json!([profile]);
        plan
    };
    // Without a choice the request names no kind, and a reply without one binds none.
    let (policy, sent) = generate(plan(), None);
    let policy = policy.map_err(|e| e.message).unwrap();
    assert_eq!(policy.wallet_kind, None);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].get("walletKind").is_none());
    assert!(
        serde_json::to_value(&policy)
            .unwrap()
            .get("walletKind")
            .is_none()
    );
    // The choice is the top-level `walletKind`, and the bound kind stays on the document.
    let mut bound = plan();
    bound.policy["walletKind"] = json!("standard");
    let (policy, sent) = generate(bound, Some(WalletKind::Standard));
    let policy = policy.map_err(|e| e.message).unwrap();
    assert_eq!(sent[0]["walletKind"], "standard");
    assert_eq!(policy.wallet_kind, Some(WalletKind::Standard));
    let draft = crate::host::generation::GeneratedDraft {
        document: serde_json::to_value(&policy).unwrap(),
        unresolved: Vec::new(),
    };
    assert_eq!(draft.wallet_kind(), Some(WalletKind::Standard));
    // A reply that binds another kind than the chosen one is not returned as the draft.
    let mut other = plan();
    other.policy["walletKind"] = json!("custom");
    let (result, _) = generate(other, Some(WalletKind::Standard));
    assert_eq!(result.unwrap_err().code, 5);
    // An unknown kind id in a reply is invalid; ids have no alias.
    let mut alias = plan();
    alias.policy["walletKind"] = json!("common");
    assert!(generate(alias, None).0.is_err());
    // The typed refusal keeps its code and details.
    for code in ["wallet_kind_unsupported", "wallet_kind_unknown"] {
        let mut refused = plan();
        refused.generation_refusal = Some((
            400,
            json!({"error":"This network does not offer the wallet kind","code":code,
                "details":{"walletKind":"custom","network":"stellar:testnet","reason":"No Custom template is configured"}}),
        ));
        let (result, sent) = generate(refused, Some(WalletKind::Custom));
        let error = result.unwrap_err();
        assert_eq!(sent[0]["walletKind"], "custom");
        assert_eq!(error.api_code.as_deref(), Some(code));
        assert_eq!((error.code, error.status), (4, Some(400)));
        assert_eq!(
            error.detail("reason"),
            Some("No Custom template is configured")
        );
        assert_eq!(error.details.as_ref().unwrap()["walletKind"], "custom");
        assert_eq!(
            error.details.as_ref().unwrap()["network"],
            "stellar:testnet"
        );
    }
}

fn limit_update(
    selected: &workflow::OwnerPolicy,
    units: i128,
) -> crate::host::runtime::ParamsUpdate {
    crate::host::runtime::ParamsUpdate {
        policy_id: selected.policy.id.clone(),
        expected_revision: None,
        changes: [(
            "payment_limit".to_owned(),
            allowit_core::policy::PolicyValue(allowit_core::AllowitValue::Int(units)),
        )]
        .into(),
    }
}
/// The step that a server prepares for `update` over revision 1.
fn prepared_update(
    selected: &workflow::OwnerPolicy,
    update: &crate::host::runtime::ParamsUpdate,
    now: u64,
) -> Value {
    let deployment = crate::provider::params_update::deployment(&selected.config, update).unwrap();
    update_step(&selected.config, &deployment, 2, now)
}
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn params_update_signs_one_exact_policy_packet_and_resumes_without_another_signature() {
    let selected = selection();
    let update = limit_update(&selected, 20_000_000);
    let now = wire::now();
    let mut plan = wire::Plan::new(&account(11));
    plan.owner_prepare = Some(
        json!({"policyId":selected.policy.id,"step":prepared_update(&selected, &update, now)}),
    );
    plan.lose_owner_reply = true;
    let server = wire::Server::new(plan);
    let mut client = OwnerClient::with_authority(
        &authority(&server.url),
        "http://localhost:5173",
        &account(11),
    )
    .unwrap();
    let signer = key();
    client.authenticate(&signer, now).unwrap();
    let prior = signer.calls.load(Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("proof");
    let store = Store::open(&path).unwrap();
    let mut chain = Chain::new(selected.config.clone());
    chain.server = Some(server.state.clone());
    let usage = crate::policy::params_from_json(
        &json!({"spent": 7_000_000, "day_spent": 7_000_000, "day": 20_000, "calls": 1}),
        None,
    )
    .unwrap();
    *chain.installed.lock().unwrap() = Some((selected.config.params.clone(), 1, usage.clone()));
    let before =
        crate::provider::params_update::verify(&chain, &selected.policy.id, &selected.config)
            .unwrap();
    assert!(before.matches);
    assert_eq!(before.state.revision, 1);
    // The reply of the submission is lost: the signed step stays saved and unresolved.
    let capabilities = OwnerCapabilities {
        store: &store,
        rpc: &chain,
        signer: &signer,
        clock: &|| Ok(now),
    };
    assert_eq!(
        client
            .update_params(capabilities, &selected, "update-lost-001", &update, 10_000)
            .unwrap_err()
            .code,
        5
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), prior + 1);
    let saved: Value = store.load("update-lost-001").unwrap().unwrap();
    assert_eq!(
        saved["work"]["updateParams"]["update"]["expectedRevision"],
        1
    );
    assert_eq!(saved["steps"][0]["packet"]["action"], "update_params");
    let signed = saved["steps"][0]["signedXdr"].clone();
    // The update settled: the wallet holds the new params at the next revision, and it kept
    // its recorded usage.
    let next = crate::provider::params_update::updated_config(&selected.config, &update).unwrap();
    *chain.installed.lock().unwrap() = Some((next.params.clone(), 2, usage));
    drop(store);
    let reopened = Store::open(&path).unwrap();
    let capabilities = OwnerCapabilities {
        store: &reopened,
        rpc: &chain,
        signer: &signer,
        clock: &|| Ok(now + 301),
    };
    let out = client
        .update_params(capabilities, &selected, "update-lost-001", &update, 10_000)
        .unwrap();
    assert_eq!(out.state, "updated");
    assert_eq!(out.selection.config, next);
    assert_eq!(
        out.selection
            .policy
            .runtime
            .instance_binding
            .portable
            .params,
        next.params
    );
    assert_eq!(out.receipts.len(), 1);
    assert_eq!(out.receipts[0].action, "update_params");
    // The resumed request asked for no other signature and sent the same signed bytes.
    assert_eq!(signer.calls.load(Ordering::SeqCst), prior + 1);
    {
        let state = server.state.lock().unwrap();
        assert_eq!(state.owner_submissions.len(), 2);
        assert!(
            state
                .owner_submissions
                .iter()
                .all(|s| s["payload"] == signed)
        );
    }
    // The outcome is the owner's new document: the ledger matches it and no longer matches
    // the earlier one. The counters are those from before the update.
    let after =
        crate::provider::params_update::verify(&chain, &out.selection.policy.id, &next).unwrap();
    assert!(after.matches);
    assert_eq!(after.state.revision, 2);
    assert_eq!(after.state.counters, before.state.counters);
    assert_eq!(
        after.state.counters.as_ref().unwrap().spent_total,
        7_000_000
    );
    let stale =
        crate::provider::params_update::verify(&chain, &selected.policy.id, &selected.config)
            .unwrap();
    assert!(!stale.matches);
    assert_eq!(
        stale
            .comparisons
            .iter()
            .filter(|c| !c.matches)
            .map(|c| c.field.as_str())
            .collect::<Vec<_>>(),
        ["params"]
    );
    // A completed update exports the updated installation, and only that one.
    let other = limit_update(&selected, 30_000_000);
    let capabilities = OwnerCapabilities {
        store: &reopened,
        rpc: &chain,
        signer: &signer,
        clock: &|| Ok(now + 301),
    };
    assert!(
        client
            .update_params(capabilities, &selected, "update-lost-001", &other, 10_000)
            .is_err(),
        "a request ID binds one update"
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), prior + 1);
}
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn changed_update_packets_and_invalid_updates_never_reach_the_signer() {
    let selected = selection();
    let update = limit_update(&selected, 20_000_000);
    let now = wire::now();
    let tampered = {
        // Another value than the owner selected.
        let other = limit_update(&selected, 90_000_000);
        let value = prepared_update(&selected, &other, now);
        // Another target revision.
        let deployment =
            crate::provider::params_update::deployment(&selected.config, &update).unwrap();
        let version = update_step(&selected.config, &deployment, 3, now);
        // A new owner in the packet.
        let mut handoff = deployment.clone();
        handoff.owner = account(51);
        let owner = update_step(&selected.config, &handoff, 2, now);
        // A funding transfer under the update action.
        let mut transfer = fund_step(&selected.config, 10_000_000, now);
        transfer["action"] = json!("update_params");
        [value, version, owner, transfer]
    };
    for step in tampered {
        let mut plan = wire::Plan::new(&account(11));
        plan.owner_prepare = Some(json!({"policyId":selected.policy.id,"step":step}));
        let server = wire::Server::new(plan);
        let mut client = OwnerClient::with_authority(
            &authority(&server.url),
            "http://localhost:5173",
            &account(11),
        )
        .unwrap();
        let signer = key();
        client.authenticate(&signer, now).unwrap();
        let prior = signer.calls.load(Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
        let mut chain = Chain::new(selected.config.clone());
        chain.server = Some(server.state.clone());
        let capabilities = OwnerCapabilities {
            store: &store,
            rpc: &chain,
            signer: &signer,
            clock: &|| Ok(now),
        };
        assert!(
            client
                .update_params(capabilities, &selected, "update-test-001", &update, 10_000)
                .is_err()
        );
        assert_eq!(signer.calls.load(Ordering::SeqCst), prior);
        assert_eq!(server.calls("/api/native/owner/submit"), 0);
    }
    // An update that the installation cannot take is refused before the server is asked.
    let mut plan = wire::Plan::new(&account(11));
    plan.owner_prepare = Some(json!({"policyId":selected.policy.id,"step":Value::Null}));
    let server = wire::Server::new(plan);
    let mut client = OwnerClient::with_authority(
        &authority(&server.url),
        "http://localhost:5173",
        &account(11),
    )
    .unwrap();
    let signer = key();
    client.authenticate(&signer, now).unwrap();
    let prior = signer.calls.load(Ordering::SeqCst);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
    let mut chain = Chain::new(selected.config.clone());
    chain.server = Some(server.state.clone());
    let value = |v| allowit_core::policy::PolicyValue(v);
    use allowit_core::AllowitValue as V;
    let invalid = [
        // No installed param of this name.
        ("call_limit", value(V::Int(5)), None),
        // Another type than the installed value.
        ("payment_limit", value(V::Bool(true)), None),
        // Outside the range of the rule.
        ("payment_limit", value(V::Int(-1)), None),
        // The value that is installed already.
        ("payment_limit", value(V::Int(10_000_000)), None),
        // Another configuration revision than the wallet holds.
        ("payment_limit", value(V::Int(20_000_000)), Some(7)),
    ];
    for (key, value, expected_revision) in invalid {
        let update = crate::host::runtime::ParamsUpdate {
            policy_id: selected.policy.id.clone(),
            expected_revision,
            changes: [(key.to_owned(), value)].into(),
        };
        let capabilities = OwnerCapabilities {
            store: &store,
            rpc: &chain,
            signer: &signer,
            clock: &|| Ok(now),
        };
        assert!(
            client
                .update_params(capabilities, &selected, "update-test-002", &update, 10_000)
                .is_err(),
            "{key}"
        );
        assert_eq!(server.calls("/api/native/owner/prepare"), 0, "{key}");
        assert_eq!(signer.calls.load(Ordering::SeqCst), prior, "{key}");
    }
    // Another policy's update is refused for this installation.
    let mut foreign = limit_update(&selected, 20_000_000);
    foreign.policy_id = "0".repeat(64);
    let capabilities = OwnerCapabilities {
        store: &store,
        rpc: &chain,
        signer: &signer,
        clock: &|| Ok(now),
    };
    assert!(
        client
            .update_params(capabilities, &selected, "update-test-003", &foreign, 10_000)
            .is_err()
    );
    assert_eq!(server.calls("/api/native/owner/prepare"), 0);
    // A keypair account holds no installed params to update.
    let native = native_selection();
    let update = limit_update(&native, 20_000_000);
    assert!(crate::provider::params_update::next_params(&native.config, &update).is_err());
}

/// A wallet fits the profile of its tier. A Simple or Common wallet has the policy wallet
/// profile for canonical rules and for a source that the server evaluates in full.
#[test]
fn a_wallet_fits_the_profile_of_its_tier() {
    use super::profile_fits;
    use crate::PolicyTier;
    const WALLET: &str = "allowit-policy-wallet-v1";
    const CUSTOM: &str = "allowit-custom-wallet-v1";
    for tier in [PolicyTier::Simple, PolicyTier::Common] {
        assert!(profile_fits(tier, WALLET));
        assert!(!profile_fits(tier, CUSTOM));
    }
    assert!(profile_fits(PolicyTier::Custom, CUSTOM));
    assert!(!profile_fits(PolicyTier::Custom, WALLET));
}

/// A classic account stores no policy state. The owner client takes a returned draft for an
/// owner wallet whose source the server evaluates, and refuses the same draft when its source
/// writes state.
#[test]
fn a_returned_owner_wallet_policy_that_writes_state_is_refused() {
    use super::{GenerateRequest, GeneratedPolicy, Target, validate_generated};
    const HEAD: &str = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;\n";
    let asks = format!(
        "{HEAD}    allowit::decision(ctx, &allowit::AllowitDecision {{\n        id: \"purpose\",\n        query: \"Is this payment for research data?\",\n        deny_below: 3000,\n        allow_above: 8000,\n    }})?;\n    Ok(())\n}}\n"
    );
    let writes = format!("{HEAD}    allowit::set_state(ctx, \"seen\", 1)?;\n    Ok(())\n}}\n");
    // The fixture draft, as a server returns it for the installed owner wallet `id`.
    let returned = |code: &str| {
        let mut policy: GeneratedPolicy =
            serde_json::from_value(wire::fixture()["policy"].clone()).unwrap();
        let shape = crate::policy::classic_shape(code).unwrap();
        policy.code = code.into();
        policy.source_hash = allowit_core::digest(code.as_bytes());
        policy.runtime.wallet.kind = "owner-wallet".into();
        let b = &mut policy.runtime.instance_binding;
        let d = &mut b.portable;
        d.source_hash = policy.source_hash.clone();
        d.tier = "custom".into();
        d.rules = Vec::new();
        d.build.prefix = shape.prefix;
        d.build.writes_state = shape.writes_state;
        b.module_digest = crate::host::authoring::portable_identity(
            &d.language,
            &d.tier,
            &d.rules,
            &d.source_hash,
            &d.params_hash,
        )
        .unwrap();
        b.route = "native".into();
        b.tier = None;
        b.template = None;
        b.wallet = account(12);
        b.max_fee_stroops = 100_000;
        let request = GenerateRequest {
            prompt: policy.original_intent.clone(),
            network: "stellar:testnet".into(),
            profile: policy.runtime.wallet.profile.clone(),
            target: Target::Installation(b.deployment_id.clone()),
            wallet_kind: None,
        };
        validate_generated(&policy, &request, "stellar:testnet", "owner-wallet")
    };
    returned(&asks).map_err(|e| e.message).unwrap();
    let refused = returned(&writes).unwrap_err();
    assert_eq!(refused.message, "Returned native policy identity differs");
}

/// A Native draft for a new wallet names no account: the request names the new installation, so
/// the server drafts for an account that the deployment creates, and no contract template is
/// read. A reply that names an account for a new wallet is refused.
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn a_native_draft_for_a_new_wallet_names_the_new_installation_and_no_account() {
    use super::{GenerateRequest, Target};
    let now = wire::now();
    let generate = |plan: wire::Plan| {
        let prompt = plan.policy["originalIntent"].as_str().unwrap().to_owned();
        let server = wire::Server::new(plan);
        let mut client = OwnerClient::with_authority(
            &authority(&server.url),
            "http://localhost:5173",
            &account(11),
        )
        .unwrap();
        client.authenticate(&key(), now).unwrap();
        let request = GenerateRequest {
            prompt,
            network: "stellar:testnet".into(),
            profile: "allowit-native-v1".into(),
            target: Target::NewWallet,
            wallet_kind: None,
        };
        let result = client.generate(&request, now);
        let sent = server.state.lock().unwrap().generated.clone();
        (result, sent, server.calls("/api/native/templates"))
    };
    let mut plan = wire::Plan::new(&account(11));
    plan.native_new_wallet(&account(13));
    let (policy, sent, templates) = generate(plan);
    let policy = policy.map_err(|e| e.message).unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["installationId"], "new");
    assert_eq!(sent[0]["runtime"]["wallet"]["kind"], "owner-wallet");
    assert_eq!(templates, 0);
    let b = &policy.runtime.instance_binding;
    assert_eq!(
        (b.template, b.route.as_str(), b.wallet.as_str()),
        (Some(true), "native", "")
    );
    // A Native draft for a new wallet cannot be activated: it has no account yet.
    let error =
        workflow::native_policy(policy, &account(11), &account(12), &account(13)).unwrap_err();
    assert_eq!(error.code, 2);
    assert!(
        error
            .message
            .starts_with("This Native draft has no wallet account yet.")
    );
    // A reply that names an account, or a deployment, is no draft for a new wallet.
    for (key, value) in [("wallet", account(15)), ("deploymentId", "07".repeat(32))] {
        let mut plan = wire::Plan::new(&account(11));
        plan.native_new_wallet(&account(13));
        plan.policy["runtime"]["instanceBinding"][key] = json!(value);
        let (result, _, _) = generate(plan);
        assert_eq!(result.unwrap_err().code, 5, "{key}");
    }
    // A Native draft for a new wallet holds its template's asset, an issued asset too: the
    // deployment's setup adds its trustline.
    let mut plan = wire::Plan::new(&account(11));
    plan.native_new_wallet(&account(13));
    plan.policy = wire::fixture()["policy"].clone();
    crate::test_support::server::native_new_wallet_keeping_asset(&mut plan.policy);
    assert_eq!(plan.policy["token"], "USDC");
    let (result, _, _) = generate(plan);
    let policy = result.map_err(|e| e.message).unwrap();
    let b = &policy.runtime.instance_binding;
    assert_eq!(
        (
            b.template,
            b.asset_symbol.as_str(),
            b.asset_issuer.is_some()
        ),
        (Some(true), "USDC", true)
    );
}

/// What a Native deployment test runs on: a ledger, its runtime, a journal and the request.
struct NativeRun {
    chain: Arc<Chain>,
    runtime: Runtime,
    store: Store,
    _dir: tempfile::TempDir,
    now: u64,
}
impl NativeRun {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().canonicalize().unwrap().join("proof")).unwrap();
        let chain = Arc::new(Chain::new(native_selection().config));
        Self {
            runtime: Runtime::from_rpc(chain.clone()),
            chain,
            store,
            _dir: dir,
            now: wire::now(),
        }
    }
    /// One deployment of `draft` against `server`, with a client of the pinned authority.
    fn deploy(
        &self,
        server: &wire::Server,
        draft: &super::GeneratedPolicy,
        request: &SetupRequest,
        signer: &Key,
    ) -> crate::host::error::Result<workflow::Outcome> {
        let mut client = OwnerClient::with_authority(
            &authority(&server.url),
            "http://localhost:5173",
            &account(11),
        )
        .unwrap();
        client.authenticate(&key(), self.now).unwrap();
        let now = self.now;
        client.deploy_native(
            &self.runtime,
            OwnerCapabilities {
                store: &self.store,
                rpc: self.chain.as_ref(),
                signer,
                clock: &|| Ok(now),
            },
            draft,
            request,
        )
    }
    fn sends(&self) -> usize {
        self.chain
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.as_str() == "sendTransaction")
            .count()
    }
}
/// The server of a Native draft for a new wallet, with `server` as the key that it names.
fn native_plan(server: &str) -> wire::Plan {
    let mut plan = wire::Plan::new(&account(11));
    plan.native_new_wallet(server);
    plan
}
fn native_draft(plan: &wire::Plan) -> super::GeneratedPolicy {
    serde_json::from_value(plan.policy.clone()).unwrap()
}
fn native_request(id: &str) -> SetupRequest {
    SetupRequest {
        network: "stellar:testnet".into(),
        owner: account(11),
        agent: account(12),
        server: account(13),
        request_id: id.into(),
        fee_per_operation: 100,
        asset: None,
        funding: Some(200_000_000),
    }
}
fn registrations(server: &wire::Server) -> usize {
    server.state.lock().unwrap().registrations.len()
}

/// The deployment of a Native draft, as the app does it: the server names the roles, one owner
/// transaction creates and funds the agent's wallet account, and the registration binds the
/// draft to that account. The outcome selects the bound draft for activation. The same request
/// on the same server reads the bound draft back and signs nothing.
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn a_native_draft_deploys_with_one_setup_that_binds_it_to_the_new_account() {
    let run = NativeRun::new();
    let plan = native_plan(&account(13));
    let draft = native_draft(&plan);
    let server = wire::Server::new(plan);
    let request = native_request("deploy-native-001");
    let signer = key();
    let outcome = run
        .deploy(&server, &draft, &request, &signer)
        .map_err(|e| e.message)
        .unwrap();
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    assert_eq!(run.sends(), 1);
    let created = run.chain.created.lock().unwrap().clone().unwrap().address;
    let registered = server.state.lock().unwrap().registrations.clone();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0]["policyId"], draft.id.as_str());
    assert_eq!(registered[0]["configuration"]["wallet"], created.as_str());
    assert_eq!(outcome.state, "installed");
    assert_eq!(outcome.request_id, "deploy-native-001");
    let c = &outcome.selection.config;
    assert_eq!(c.wallet, created);
    assert_eq!(c.route, crate::WalletRoute::Native);
    assert_eq!(
        (c.owner.as_str(), c.agent.as_str(), c.server.as_str()),
        (
            account(11).as_str(),
            account(12).as_str(),
            account(13).as_str()
        )
    );
    let bound = &outcome.selection.policy;
    assert_eq!(
        (bound.id.as_str(), bound.code.as_str()),
        (draft.id.as_str(), draft.code.as_str())
    );
    assert_eq!(bound.runtime.instance_binding.template, None);
    assert_eq!(bound.runtime.instance_binding.wallet, created);
    assert_eq!(outcome.receipts.len(), 1);
    assert_eq!(outcome.receipts[0].action, "native_setup");
    assert_eq!(
        outcome.transactions,
        [outcome.receipts[0].transaction_hash.clone()]
    );
    // The outcome is the selection that activation reads.
    let read: workflow::Outcome =
        serde_json::from_slice(&serde_json::to_vec(&outcome).unwrap()).unwrap();
    read.selection.validate().unwrap();
    // The same request on the same server: the server answers that the draft is installed, the
    // journal gives the setup's receipt back, and nothing is signed, sent or registered.
    let again = run
        .deploy(&server, &draft, &request, &signer)
        .map_err(|e| e.message)
        .unwrap();
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
    assert_eq!(run.sends(), 1);
    assert_eq!(registrations(&server), 1);
    assert_eq!(again.selection.config.wallet, created);
    assert_eq!(again.transactions, outcome.transactions);
    // The same request ID never carries its setup into another draft.
    let mut other = draft.clone();
    other.id = "another-native-draft".into();
    let refused = run.deploy(&server, &other, &request, &signer).unwrap_err();
    assert_eq!(refused.code, 3);
    assert_eq!(
        refused.message,
        "This request ID already deployed another draft; use a new request ID"
    );
    assert_eq!(registrations(&server), 1);
    // A draft that names its account already is activated, not deployed.
    let bound = native_draft(&{
        let mut plan = native_plan(&account(13));
        plan.policy = crate::test_support::server::native_bound(&plan.policy, &created);
        plan
    });
    assert_eq!(
        run.deploy(
            &server,
            &bound,
            &native_request("deploy-native-002"),
            &signer
        )
        .unwrap_err()
        .code,
        2
    );
    assert_eq!(signer.calls.load(Ordering::SeqCst), 1);
}

/// Nothing is signed for a server other than the pinned authority, for roles that the server
/// names otherwise, for a draft that changed on the server after the owner's review, or under a
/// request ID whose setup another workflow started.
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn a_native_deployment_signs_nothing_for_another_server_a_changed_draft_or_a_foreign_setup() {
    let run = NativeRun::new();
    let signer = key();
    // A server key other than the client's pinned authority, before any request.
    let plan = native_plan(&account(14));
    let draft = native_draft(&plan);
    let server = wire::Server::new(plan);
    let mut request = native_request("deploy-native-101");
    request.server = account(14);
    let refused = run.deploy(&server, &draft, &request, &signer).unwrap_err();
    assert_eq!(refused.code, 3, "{}", refused.message);
    assert_eq!(
        refused.message,
        "Native deployment server differs from independently configured authority"
    );
    assert_eq!(server.calls("/api/native/deploy/prepare"), 0);
    // The pinned authority, but the server names another server key for the account.
    let refused = run
        .deploy(
            &server,
            &draft,
            &native_request("deploy-native-102"),
            &signer,
        )
        .unwrap_err();
    assert_eq!(refused.code, 3, "{}", refused.message);
    assert!(refused.message.starts_with("The server named other roles"));
    // A draft that changed on the server after the review: no preparation.
    let mut plan = native_plan(&account(13));
    plan.change_draft = Some(|policy| policy["revision"] = json!(2));
    let draft = native_draft(&plan);
    let server = wire::Server::new(plan);
    let refused = run
        .deploy(
            &server,
            &draft,
            &native_request("deploy-native-103"),
            &signer,
        )
        .unwrap_err();
    assert_eq!(refused.code, 5);
    assert!(
        refused
            .message
            .starts_with("The draft on the server differs")
    );
    assert_eq!(server.calls("/api/native/deploy/prepare"), 0);
    // A setup in another asset than the draft's: the draft holds XLM, the setup a trustline.
    // An issued draft with a setup in XLM is refused the same way.
    let server = wire::Server::new(native_plan(&account(13)));
    let mut request = native_request("deploy-native-104");
    request.asset = Some(crate::owner::Trustline {
        code: "USDC".into(),
        issuer: account(15),
    });
    let mut issued = native_plan(&account(13));
    issued.policy = wire::fixture()["policy"].clone();
    crate::test_support::server::native_new_wallet_keeping_asset(&mut issued.policy);
    for (draft, request) in [
        (native_draft(&native_plan(&account(13))), request),
        (native_draft(&issued), native_request("deploy-native-105")),
    ] {
        let refused = run.deploy(&server, &draft, &request, &signer).unwrap_err();
        assert_eq!(refused.code, 2, "{}", refused.message);
        assert_eq!(
            refused.message,
            "The setup's asset differs from the draft's asset; nothing was signed"
        );
    }
    assert_eq!(server.calls("/api/native/deploy/prepare"), 0);
    // A request ID whose setup a plain wallet setup made: the deployment does not adopt it.
    let setup = native_request("setup-shared-0001");
    workflow::configure_native(&run.runtime, &run.store, &setup, &key(), &|| Ok(run.now)).unwrap();
    let sent = run.sends();
    let server = wire::Server::new(native_plan(&account(13)));
    let refused = run
        .deploy(
            &server,
            &native_draft(&native_plan(&account(13))),
            &setup,
            &signer,
        )
        .unwrap_err();
    assert_eq!(
        refused.message,
        "This request ID belongs to another wallet setup; use a new request ID"
    );
    assert_eq!(registrations(&server), 0);
    assert_eq!(run.sends(), sent);
    assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
}

/// A lost registration reply is uncertain, and the same request then reads the binding back. A
/// journal setup that never signed is not completed once the server holds the draft bound. The
/// bound draft must name the account and the fee bound of this deployment.
#[test]
#[cfg_attr(not(feature = "e2e"), ignore = "end-to-end: run with --features e2e")]
fn a_native_deployment_resumes_without_a_second_setup_and_checks_what_the_server_bound() {
    let signer = key();
    // The registration's reply is lost after the server recorded it.
    let run = NativeRun::new();
    let mut plan = native_plan(&account(13));
    plan.lose_registration = true;
    let draft = native_draft(&plan);
    let server = wire::Server::new(plan);
    let request = native_request("deploy-native-201");
    let lost = run.deploy(&server, &draft, &request, &signer).unwrap_err();
    assert_eq!(lost.code, 5, "{}", lost.message);
    assert!(
        lost.message.contains("registration of it is unknown"),
        "{}",
        lost.message
    );
    assert_eq!((signer.calls.load(Ordering::SeqCst), run.sends()), (1, 1));
    let resumed = run
        .deploy(&server, &draft, &request, &signer)
        .map_err(|e| e.message)
        .unwrap();
    assert_eq!((signer.calls.load(Ordering::SeqCst), run.sends()), (1, 1));
    assert_eq!(registrations(&server), 1);
    assert_eq!(resumed.receipts.len(), 1);
    // A setup that stopped before its signature, while the app bound the draft to an account:
    // the deployment signs and sends nothing.
    let run = NativeRun::new();
    let plan = native_plan(&account(13));
    let draft = native_draft(&plan);
    let server = wire::Server::new(plan);
    let request = native_request("deploy-native-202");
    let failing = Key {
        calls: AtomicUsize::new(0),
        bad: true,
        before: None,
    };
    assert!(run.deploy(&server, &draft, &request, &failing).is_err());
    let unsigned: Value = run.store.load(&request.request_id).unwrap().unwrap();
    assert!(unsigned["signedXdr"].is_null());
    server.state.lock().unwrap().registrations.push(json!({
        "policyId": draft.id,
        "configuration": {"wallet": account(16), "agent": account(12), "network": "stellar:testnet"},
    }));
    let sent = run.sends();
    let calls = key();
    let _ = run.deploy(&server, &draft, &request, &calls);
    assert_eq!(calls.calls.load(Ordering::SeqCst), 0);
    assert_eq!(run.sends(), sent);
    // The preparation names another account than the one that the draft is bound to.
    let run = NativeRun::new();
    let mut plan = native_plan(&account(13));
    plan.prepare_wallet = Some(account(16));
    let draft = native_draft(&plan);
    let server = wire::Server::new(plan);
    let request = native_request("deploy-native-203");
    run.deploy(&server, &draft, &request, &key())
        .map_err(|e| e.message)
        .unwrap();
    let refused = run.deploy(&server, &draft, &request, &key()).unwrap_err();
    assert_eq!(refused.code, 5);
    assert!(
        refused
            .message
            .starts_with("The server bound the draft to another"),
        "{}",
        refused.message
    );
    // The bound draft names another fee bound than the registered account.
    let run = NativeRun::new();
    let mut plan = native_plan(&account(13));
    plan.change_bound =
        Some(|policy| policy["runtime"]["instanceBinding"]["maxFeeUnits"] = json!(1_000_000));
    let draft = native_draft(&plan);
    let server = wire::Server::new(plan);
    let refused = run
        .deploy(
            &server,
            &draft,
            &native_request("deploy-native-204"),
            &key(),
        )
        .unwrap_err();
    assert_eq!(refused.code, 5);
    assert!(
        refused
            .message
            .starts_with("The server bound the draft to another"),
        "{}",
        refused.message
    );
}
