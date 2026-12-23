use super::*;
use crate::{self as stellar, test_support};
use serde_json::{Value, json};
use std::sync::Mutex;
use stellar_xdr::{
    ContractDataDurability, LedgerKey, OperationBody, ScVal, SorobanCredentials,
    TransactionEnvelope,
};

struct Preflight {
    passphrase: &'static str,
    reply: Value,
}

impl stellar::rpc::Rpc for Preflight {
    fn call(&self, method: &str, _: Value) -> stellar::Result<Value> {
        match method {
            "getNetwork" => Ok(json!({"passphrase": self.passphrase})),
            "simulateTransaction" => Ok(self.reply.clone()),
            _ => panic!("unexpected preflight RPC: {method}"),
        }
    }
}

fn simulate(prepared: &stellar::PreparedOperation, resources: &str) -> stellar::PreparedOperation {
    let TransactionEnvelope::Tx(envelope) = stellar::read(&prepared.transaction_xdr).unwrap()
    else {
        unreachable!();
    };
    let OperationBody::InvokeHostFunction(invoke) = &envelope.tx.operations[0].body else {
        unreachable!();
    };
    let rpc = Preflight {
        passphrase: stellar::passphrase(&prepared.config.network).unwrap(),
        reply: json!({
            "transactionData": resources,
            "minResourceFee": "0",
            "results": [{
                "xdr": stellar::xdr(&ScVal::Void).unwrap(),
                "auth": [stellar::xdr(&invoke.auth[0]).unwrap()],
            }]
        }),
    };
    stellar::rpc::simulate(&rpc, prepared).unwrap()
}

fn signed_payment(network: &str) -> stellar::SignedOperation {
    let sample = test_support::policy_signed().prepared;
    let mut config = test_support::request_config(stellar::WalletRoute::PolicyWallet, false);
    config.network = network.into();
    config.asset = stellar::sac_address(network, &stellar::asset_xdr(&config).unwrap()).unwrap();
    config.source_digest = stellar::policy::installed_source_digest(
        stellar::PolicyTier::Simple,
        &config.module_digest,
        &config.asset,
        &[],
        &config.policy_source,
    )
    .unwrap();
    config.max_fee_stroops = sample.config.max_fee_stroops;
    let mut state = sample.state;
    state.module_digest = config.module_digest;
    state.source_hash = config.source_hash;
    state.owner.clone_from(&config.owner);
    state.agent.clone_from(&config.agent);
    state.server.clone_from(&config.server);
    state.policy_instance = config.policy_instance;
    let policy_state = state.policy_state.as_mut().unwrap();
    policy_state.params = config.params.clone();
    policy_state.rules = config.rules.clone();
    policy_state.source_hash = config.source_hash;
    policy_state.custom.clear();
    let request = stellar::request::transfer(&config, &state, [8; 32], &config.owner, 10).unwrap();
    let time = sample.created_at;
    let terms = stellar::ExecutionTerms {
        sender: Some(state.source.address.clone()),
        ..Default::default()
    };
    let prepared =
        stellar::prepare_with(&config, &request, &terms, &state, time, sample.expires_at).unwrap();
    let resources = sample.simulation_data.as_deref().unwrap();
    let prepared = simulate(&prepared, resources);
    let prepared = stellar::authorize_server(&prepared, &[3; 32], time, None).unwrap();
    let prepared = simulate(&prepared, resources);
    let signature = stellar::sign(&prepared, &[2; 32], time).unwrap();
    let signed = stellar::authorize(&prepared, &[signature], time).unwrap();
    test_support::policy_sealed(&signed)
}

struct Ledger {
    passphrase: &'static str,
    hashes: [String; 2],
    original: Value,
    sealed: Value,
    events: Value,
    replay: Option<Value>,
    expected_replay: LedgerKey,
    calls: Mutex<Vec<String>>,
}

impl rpc::Rpc for Ledger {
    fn call(&self, method: &str, params: Value) -> stellar::Result<Value> {
        self.calls.lock().unwrap().push(method.into());
        match method {
            "getNetwork" => Ok(json!({"passphrase": self.passphrase})),
            "getLatestLedger" => {
                Ok(json!({"sequence": 501, "closeTime": self.sealed["latestLedgerCloseTime"]}))
            }
            "getTransaction" if params["hash"] == self.hashes[0] => Ok(self.original.clone()),
            "getTransaction" if params["hash"] == self.hashes[1] => Ok(self.sealed.clone()),
            "getEvents" => Ok(self.events.clone()),
            "getLedgerEntries" => {
                let [key] = params["keys"].as_array().unwrap().as_slice() else {
                    panic!("expected the exact temporary replay key");
                };
                assert_eq!(
                    stellar::read::<LedgerKey>(key.as_str().unwrap()).unwrap(),
                    self.expected_replay
                );
                self.replay
                    .clone()
                    .ok_or_else(|| "Wallet replay read unavailable".into())
            }
            _ => panic!("unexpected RPC: {method} {params}"),
        }
    }
}

impl Ledger {
    fn new(payment: &SignedOperation) -> Self {
        let TransactionEnvelope::Tx(envelope) =
            stellar::read(&payment.prepared.transaction_xdr).unwrap()
        else {
            unreachable!();
        };
        let OperationBody::InvokeHostFunction(invoke) = &envelope.tx.operations[0].body else {
            unreachable!();
        };
        let SorobanCredentials::Address(credentials) = &invoke.auth[0].credentials else {
            unreachable!();
        };
        let expiry = payment.prepared.expires_at;
        let bound = |ledger: u64, status| {
            json!({
                "status": status, "oldestLedger": payment.prepared.state.ledger,
                "latestLedger": ledger, "latestLedgerCloseTime": expiry.to_string()
            })
        };
        Self {
            passphrase: stellar::passphrase(&payment.prepared.config.network).unwrap(),
            hashes: [
                stellar::hex(&payment.prepared.transaction_hash),
                stellar::hex(&payment.transaction_hash),
            ],
            original: bound(500, "NOT_FOUND"),
            sealed: bound(501, "FAILED"),
            events: json!({"events": [], "cursor": format!("{}-0", 500u64 << 32)}),
            replay: Some(json!({"entries": [], "latestLedger": "501"})),
            expected_replay: LedgerKey::ContractData(stellar_xdr::LedgerKeyContractData {
                contract: credentials.address.clone(),
                key: ScVal::LedgerKeyNonce(stellar_xdr::ScNonceKey {
                    nonce: credentials.nonce,
                }),
                durability: ContractDataDurability::Temporary,
            }),
            calls: Mutex::new(vec![]),
        }
    }

    #[cfg(test)]
    fn proves(self, payment: &SignedOperation, use_signed: bool) -> (bool, Vec<String>) {
        use crate::host::vendors::RuntimeProvider;
        let network = &payment.prepared.config.network;
        let prepared = Prepared(packet(network, &payment.prepared).unwrap());
        let signed = Signed(packet(network, payment).unwrap());
        let ledger = std::sync::Arc::new(self);
        let provider = Provider::from_rpc_inner(network, ledger.clone());
        let lapsed = provider
            .reservation_lapsed(&prepared, use_signed.then_some(&signed), None)
            .unwrap();
        let calls = ledger.calls.lock().unwrap().clone();
        (lapsed, calls)
    }
}

#[derive(Default)]
pub(crate) struct ReservationReplay(Mutex<Option<Ledger>>);

impl ReservationReplay {
    pub(crate) fn call(&self, method: &str, params: &Value) -> Option<Result<Value>> {
        let mut ledger = self.0.lock().unwrap();
        match method {
            "allowitReplay_reservation" => Some((|| {
                let network = params
                    .as_str()
                    .ok_or_else(|| Error::config("Expected a fixture network"))?;
                checked(stellar::passphrase(network))?;
                let payment = signed_payment(network);
                let mut replay = Ledger::new(&payment);
                replay.replay = None;
                *ledger = Some(replay);
                Ok(json!({
                    "prepared": {"rail": crate::plugin::ID, "packet": payment.prepared},
                    "signed": {"rail": crate::plugin::ID, "packet": payment},
                }))
            })()),
            "allowitReplay_setReservationLapse" => Some((|| {
                let replay = ledger
                    .as_mut()
                    .ok_or_else(|| Error::config("Initialize the reservation replay first"))?;
                replay.replay =
                    (params == true).then(|| json!({"entries": [], "latestLedger": "501"}));
                Ok(Value::Null)
            })()),
            _ => ledger
                .as_ref()
                .map(|replay| checked(rpc::Rpc::call(replay, method, params.clone()))),
        }
    }
}

#[cfg(test)]
#[test]
fn stellar_lapse_keeps_reservation_without_post_expiry_wallet_read() {
    for network in ["stellar:testnet", "stellar:pubnet"] {
        let payment = signed_payment(network);
        for replay in [
            None,
            Some(json!({"entries": [], "latestLedger": 499})),
            Some(json!({"entries": [{}], "latestLedger": 501})),
            Some(json!({"latestLedger": 501})),
        ] {
            let mut ledger = Ledger::new(&payment);
            ledger.replay = replay;
            assert!(!ledger.proves(&payment, true).0);
        }
        assert!(Ledger::new(&payment).proves(&payment, true).0);
    }
}

#[cfg(test)]
#[test]
fn the_distinct_sealed_hash_and_its_later_expiry_ledger_are_required() {
    let payment = signed_payment("stellar:testnet");
    assert_ne!(payment.transaction_hash, payment.prepared.transaction_hash);
    for (status, time) in [
        ("SUCCESS", payment.prepared.expires_at),
        ("FAILED", payment.prepared.expires_at - 1),
        ("PENDING", payment.prepared.expires_at),
    ] {
        let mut ledger = Ledger::new(&payment);
        ledger.sealed["status"] = json!(status);
        ledger.sealed["latestLedgerCloseTime"] = json!(time);
        assert_eq!(
            ledger.proves(&payment, true),
            (
                false,
                vec![
                    "getNetwork".into(),
                    "getTransaction".into(),
                    "getTransaction".into()
                ]
            )
        );
    }
    let mut ledger = Ledger::new(&payment);
    ledger.replay = Some(json!({"entries": [], "latestLedger": 500}));
    assert!(!ledger.proves(&payment, true).0);
    let mut ledger = Ledger::new(&payment);
    ledger.replay = Some(json!({"entries": [], "latestLedger": 500}));
    let (lapsed, calls) = ledger.proves(&payment, false);
    assert!(lapsed);
    assert_eq!(
        calls,
        [
            "getNetwork",
            "getTransaction",
            "getEvents",
            "getLedgerEntries"
        ]
    );
}

#[cfg(test)]
#[test]
fn a_wrong_network_or_incomplete_or_matching_events_keep_the_hold() {
    let payment = signed_payment("stellar:testnet");
    let mut ledger = Ledger::new(&payment);
    ledger.passphrase = stellar::passphrase("stellar:pubnet").unwrap();
    assert_eq!(
        ledger.proves(&payment, true),
        (false, vec!["getNetwork".into()])
    );
    for events in [
        json!({"events": [], "cursor": format!("{}-0", 499u64 << 32)}),
        json!({"events": [{}]}),
    ] {
        let mut ledger = Ledger::new(&payment);
        ledger.events = events;
        let (lapsed, calls) = ledger.proves(&payment, true);
        assert!(!lapsed);
        assert!(calls.iter().any(|method| method == "getEvents"));
        assert!(!calls.iter().any(|method| method == "getLedgerEntries"));
        assert!(calls.len() <= 35);
    }
    let mut ledger = Ledger::new(&payment);
    ledger.original["latestLedgerCloseTime"] = json!(payment.prepared.expires_at - 1);
    assert!(!ledger.proves(&payment, true).0);
}
