//! The owner's steps without a server, on the ledger replay of the test support: every send
//! and every read reaches that ledger alone, so no test here has a server to ask.
use super::*;
use crate::test_support::{owner::native_selection, replay::WalletReplay, sign_digest};
use std::cell::{Cell, RefCell};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const OWNER: [u8; 32] = [11; 32];
const NOW: u64 = 86_401;

/// The owner's key. It counts its signatures.
struct Key(String, AtomicUsize);
impl OwnerSigner for Key {
    fn account(&self) -> &str {
        &self.0
    }
    fn sign_hash(&self, digest: &[u8; 32]) -> native::Result<[u8; 64]> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(sign_digest(OWNER, digest))
    }
}
/// A wallet account, its ledger, the owner's store and the owner's key.
struct Fixture {
    selection: OwnerPolicy,
    ledger: Arc<WalletReplay>,
    _dir: tempfile::TempDir,
    store: Store,
    key: Key,
    now: Cell<u64>,
    /// Each statement that the workflow asked the owner to confirm.
    asked: RefCell<Vec<String>>,
    /// The owner declines the next confirmations.
    declines: Cell<bool>,
}
fn fixture() -> Fixture {
    let selection = native_selection();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("owner")).unwrap();
    Fixture {
        ledger: Arc::new(WalletReplay::new(
            selection.config.clone(),
            Box::new(|digest| Ok(sign_digest(OWNER, digest))),
        )),
        key: Key(selection.config.owner.clone(), AtomicUsize::new(0)),
        selection,
        _dir: dir,
        store,
        now: Cell::new(NOW),
        asked: RefCell::new(vec![]),
        declines: Cell::new(false),
    }
}
impl Fixture {
    fn signatures(&self) -> usize {
        self.key.1.load(Ordering::SeqCst)
    }
    /// Run `action` under `id` on the endpoint `rpc`, with the clock `clock`.
    fn run_on(
        &self,
        rpc: Arc<dyn rpc::Rpc>,
        clock: &dyn Fn() -> Result<u64>,
        id: &str,
        action: StepAction,
        max_fee: u32,
    ) -> Result<Outcome> {
        wallet_step(
            StepCapabilities {
                store: &self.store,
                rpc,
                signer: &self.key,
                clock,
                poll: Poll {
                    attempts: 1,
                    interval: std::time::Duration::ZERO,
                },
                confirm: &|statement| {
                    self.asked.borrow_mut().push(statement.to_owned());
                    if self.declines.get() {
                        return Err(Error::usage("The owner declined"));
                    }
                    Ok(())
                },
            },
            &self.selection,
            id,
            action,
            max_fee,
        )
    }
    fn run(&self, id: &str, action: StepAction) -> Result<Outcome> {
        self.run_on(
            self.ledger.clone(),
            &|| Ok(self.now.get()),
            id,
            action,
            100_000,
        )
    }
    fn agent_signs(&self) -> bool {
        self.ledger.wallet().is_some_and(|w| {
            w.signers
                .iter()
                .any(|s| s.key == self.selection.config.agent)
        })
    }
    fn record(&self, id: &str) -> Record {
        self.store.load(id).unwrap().unwrap()
    }
}
fn everything() -> StepAction {
    StepAction::Withdraw { units: None }
}
/// The operations of a sent transaction, after the check that the owner's account is its source.
fn operations(f: &Fixture, signed: &str) -> Vec<stellar_xdr::Operation> {
    let stellar_xdr::TransactionEnvelope::Tx(envelope) = native::read(signed).unwrap() else {
        panic!("a v1 transaction")
    };
    assert_eq!(
        envelope.tx.source_account,
        stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256(
            native::account_key(&f.selection.config.owner).unwrap()
        ))
    );
    envelope.tx.operations.to_vec()
}

/// The pause flag that the owner's verification reads from the ledger.
fn verified_paused(f: &Fixture) -> bool {
    crate::provider::params_update::verify(
        f.ledger.as_ref(),
        &f.selection.policy.id,
        &f.selection.config,
    )
    .unwrap()
    .state
    .paused
}

/// TASK-1157: the owner stops the wallet and takes the funds back with no server. Each action
/// is one owner signature and one transaction on the ledger, and an action whose result the
/// ledger already shows signs and sends nothing.
#[test]
fn the_owner_stops_a_wallet_and_takes_the_funds_back_with_no_server() {
    let f = fixture();
    assert!(f.agent_signs());
    assert!(!verified_paused(&f));
    let paused = f.run("stop-0001", StepAction::Pause).unwrap();
    assert_eq!(paused.state, "paused");
    assert_eq!(paused.transactions.len(), 1);
    assert_eq!(paused.receipts[0].action, "pause");
    assert_eq!(paused.receipts[0].status, OperationStatus::Confirmed);
    assert_eq!(paused.receipts[0].ledger, 121);
    assert!(!f.agent_signs(), "the ledger holds no agent signer");
    assert_eq!((f.signatures(), f.ledger.sent().len()), (1, 1));
    // The owner reads the pause back from the ledger, with no server: the verification states
    // the pause flag of a wallet account.
    assert!(verified_paused(&f));
    // The outcome selects the same installation, so the next command reads it.
    assert_eq!(paused.selection.config, f.selection.config);
    // The same request ID reads the retained result, and a new pause finds the wallet paused.
    assert_eq!(
        f.run("stop-0001", StepAction::Pause).unwrap().transactions,
        paused.transactions
    );
    let again = f.run("stop-0002", StepAction::Pause).unwrap();
    assert_eq!(again.state, "paused");
    assert!(again.transactions.is_empty() && again.receipts.is_empty());
    assert_eq!((f.signatures(), f.ledger.sent().len()), (1, 1));

    // Every unit of the installed asset returns to the owner in one payment from the wallet.
    // The account stays, with its XLM reserve.
    let before = f.ledger.issued().unwrap();
    let reserve = f.ledger.balance();
    let returned = f.run("stop-0003", everything()).unwrap();
    assert_eq!(returned.state, "returned");
    assert_eq!(returned.receipts.len(), 1);
    assert_eq!(returned.receipts[0].action, "withdraw");
    let sent = f.ledger.sent();
    let [payment] = operations(&f, &sent[1].signed).try_into().unwrap();
    let stellar_xdr::OperationBody::Payment(payment) = payment.body else {
        panic!("a return is one payment")
    };
    assert_eq!(
        payment.destination,
        stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256(
            native::account_key(&f.selection.config.owner).unwrap()
        ))
    );
    assert_eq!(
        payment.asset,
        native::asset_xdr(&f.selection.config).unwrap()
    );
    assert_eq!((payment.amount, f.ledger.issued()), (before, Some(0)));
    assert_eq!(f.ledger.balance(), reserve);
    assert!(f.ledger.wallet().is_some());
    // Nothing more returns: no signature.
    let nothing = f.run("stop-0004", everything()).unwrap();
    assert!(nothing.transactions.is_empty());
    assert_eq!((f.signatures(), f.ledger.sent().len()), (2, 2));

    // The owner resumes the wallet, and a resume of an active wallet signs nothing.
    let resumed = f.run("stop-0005", StepAction::Resume).unwrap();
    assert_eq!(
        (resumed.state.as_str(), resumed.receipts[0].action.as_str()),
        ("active", "resume")
    );
    assert!(f.agent_signs());
    assert!(
        f.run("stop-0006", StepAction::Resume)
            .unwrap()
            .transactions
            .is_empty()
    );

    // The close merges the account away. After it nothing is left to pause, return or close,
    // and a resume or a stated amount is refused.
    let closed = f.run("stop-0007", StepAction::Close).unwrap();
    assert_eq!(
        (closed.state.as_str(), closed.receipts[0].action.as_str()),
        ("closed", "close")
    );
    assert!(f.ledger.wallet().is_none());
    let signed = f.signatures();
    for (id, action) in [
        ("stop-0008", StepAction::Close),
        ("stop-0009", StepAction::Pause),
        ("stop-0010", everything()),
    ] {
        assert!(f.run(id, action).unwrap().transactions.is_empty(), "{id}");
    }
    for (id, action) in [
        ("stop-0011", StepAction::Resume),
        (
            "stop-0012",
            StepAction::of(crate::host::owner::WalletStepAction::Withdraw { amount: Some("1") })
                .unwrap(),
        ),
    ] {
        let refused = f.run(id, action).unwrap_err();
        assert_eq!(
            refused.message,
            "The wallet account is closed: it takes no owner step"
        );
    }
    assert_eq!((f.signatures(), f.ledger.sent().len()), (signed, 4));
}

/// A return of a stated amount is one payment of that amount to the owner.
#[test]
fn a_return_of_a_stated_amount_is_one_payment_of_that_amount() {
    let f = fixture();
    let action = StepAction::of(crate::host::owner::WalletStepAction::Withdraw {
        amount: Some("2.5"),
    })
    .unwrap();
    assert_eq!(
        action,
        StepAction::Withdraw {
            units: Some(25_000_000)
        }
    );
    let before = f.ledger.issued().unwrap();
    let out = f.run("return-0001", action.clone()).unwrap();
    assert_eq!(out.receipts.len(), 1);
    assert_eq!(f.ledger.issued(), Some(before - 25_000_000));
    // The same request reads its result and pays nothing again.
    f.run("return-0001", action).unwrap();
    assert_eq!((f.signatures(), f.ledger.sent().len()), (1, 1));
    // An amount that is no decimal amount is refused before any request.
    assert!(
        StepAction::of(crate::host::owner::WalletStepAction::Withdraw { amount: Some("0") })
            .is_err()
    );
}

/// A run that stops after the signature keeps the signed step. The next run sends exactly those
/// bytes and asks for no second signature.
#[test]
fn a_run_that_stopped_after_its_signature_sends_the_same_bytes() {
    let f = fixture();
    // The clock fails once the step is signed and retained: the run ends before its send.
    let stopped = f
        .run_on(
            f.ledger.clone(),
            &|| {
                if f.signatures() == 0 {
                    Ok(NOW)
                } else {
                    Err(Error::config("the run stops here"))
                }
            },
            "stop-0001",
            StepAction::Pause,
            100_000,
        )
        .unwrap_err();
    assert_eq!(stopped.message, "the run stops here");
    let retained = f.record("stop-0001");
    let signed = retained.steps[0].signed_xdr.clone().unwrap();
    assert!(!retained.steps[0].submitted && f.ledger.sent().is_empty());
    let out = f.run("stop-0001", StepAction::Pause).unwrap();
    assert_eq!(out.transactions.len(), 1);
    assert_eq!(f.signatures(), 1);
    assert_eq!(f.ledger.sent()[0].signed, signed);
    // A reply that is lost after the network took the step ends the same way: the lookup
    // finds the receipt of the retained bytes.
    f.ledger.lose_next_reply();
    let resumed = f.run("stop-0002", StepAction::Resume).unwrap();
    assert_eq!(resumed.receipts[0].action, "resume");
    assert_eq!((f.signatures(), f.ledger.sent().len()), (2, 2));
}

/// A step that the endpoint rejects stays retained: the endpoint took the bytes, and its
/// rejection is no proof that the network never applies them. The next run sends the same bytes
/// and asks for no second signature.
#[test]
fn a_rejected_step_stays_retained_and_the_same_bytes_go_out_again() {
    let f = fixture();
    f.ledger.reject_next();
    let refused = f.run("stop-0001", StepAction::Pause).unwrap_err();
    assert!(
        refused.message.starts_with("Stellar rejected transaction ")
            && refused
                .message
                .ends_with("The signed step stays retained: run the same request ID again."),
        "{}",
        refused.message
    );
    let retained = f.record("stop-0001");
    assert!(retained.steps[0].submitted);
    let signed = retained.steps[0].signed_xdr.clone().unwrap();
    assert!(f.agent_signs());
    let out = f.run("stop-0001", StepAction::Pause).unwrap();
    assert_eq!(out.transactions.len(), 1);
    assert_eq!((f.signatures(), f.ledger.sent().len()), (1, 1));
    assert_eq!(f.ledger.sent()[0].signed, signed);
    assert!(!f.agent_signs());
    // The owner confirmed the one transaction once.
    assert_eq!(f.asked.borrow().len(), 1);
}

/// The owner confirms each transaction in the rail's words before the key signs it: the
/// network, the wallet, the key that gains or loses authority, the amount and the recipient. A
/// declined transaction is not signed and leaves no step. An action whose result the ledger
/// already shows asks nothing.
#[test]
fn the_owner_confirms_each_transaction_in_the_rails_words_before_the_key_signs() {
    let f = fixture();
    let c = f.selection.config.clone();
    let wallet = format!("the wallet account {} on {}", c.wallet, c.network);
    f.declines.set(true);
    let declined = f.run("stop-0001", StepAction::Pause).unwrap_err();
    assert_eq!(declined.message, "The owner declined");
    assert_eq!((f.signatures(), f.ledger.sent().len()), (0, 0));
    assert!(f.store.load::<Record>("stop-0001").unwrap().is_none());
    f.declines.set(false);
    f.run("stop-0001", StepAction::Pause).unwrap();
    f.run("stop-0002", StepAction::Pause).unwrap();
    f.run("stop-0003", everything()).unwrap();
    f.run(
        "stop-0004",
        StepAction::Withdraw {
            units: Some(25_000_000),
        },
    )
    .unwrap_err();
    f.run("stop-0005", StepAction::Resume).unwrap();
    f.run("stop-0006", StepAction::Close).unwrap();
    let asked = f.asked.borrow();
    assert_eq!(
        *asked,
        [
            // The declined pause and the pause.
            format!(
                "Pause {wallet}: remove its agent signer {}. The agent can no longer pay from it.",
                c.agent
            ),
            format!(
                "Pause {wallet}: remove its agent signer {}. The agent can no longer pay from it.",
                c.agent
            ),
            format!(
                "Return every spendable unit of {} from {wallet} to its owner {}.",
                c.asset_symbol, c.owner
            ),
            // The wallet holds nothing now: the ledger refuses this payment after the owner
            // confirmed and signed it.
            format!(
                "Return 2.5 {} from {wallet} to its owner {}.",
                c.asset_symbol, c.owner
            ),
            format!(
                "Resume {wallet}: add the agent {} as a signer. That key can pay from the wallet again, together with the server {}.",
                c.agent, c.server
            ),
            format!(
                "Close {wallet}: return what it holds to its owner {}, remove its signers and merge the account into the owner's account.",
                c.owner
            ),
        ]
    );
    assert_eq!(decimal(25_000_000), "2.5");
    assert_eq!(decimal(10_000_000), "1");
    assert_eq!(decimal(1), "0.0000001");
}

/// A retained step must be a transaction of its record's action. The owner's signed bytes of
/// another action, placed in the record, are refused and not sent.
#[test]
fn a_retained_step_of_another_action_is_refused_and_not_sent() {
    let f = fixture();
    let stops = |f: &Fixture, id: &str, action: StepAction| {
        let before = f.signatures();
        f.run_on(
            f.ledger.clone(),
            &|| {
                if f.signatures() > before {
                    Err(Error::config("the run stops here"))
                } else {
                    Ok(NOW)
                }
            },
            id,
            action,
            100_000,
        )
        .unwrap_err()
    };
    // Two runs that stop after their signature: a pause and a return.
    stops(&f, "stop-0001", StepAction::Pause);
    stops(&f, "stop-0002", everything());
    let mut pause = f.record("stop-0001");
    let other = f.record("stop-0002");
    assert_eq!(other.steps[0].packet.action, "withdraw");
    pause.steps = other.steps;
    f.store.save("stop-0001", &pause).unwrap();
    let refused = f.run("stop-0001", StepAction::Pause).unwrap_err();
    assert_eq!(
        refused.message,
        "The owner transaction is no transaction of this owner action"
    );
    assert!(f.ledger.sent().is_empty());
}

/// An endpoint that takes no transaction: every send is lost before the network.
struct Deaf(Arc<WalletReplay>);
impl rpc::Rpc for Deaf {
    fn call(&self, method: &str, params: Value) -> native::Result<Value> {
        if method == "sendTransaction" {
            return Err("no route to the network".into());
        }
        self.0.call(method, params)
    }
}

/// A step whose send got no answer is possibly sent. The client sends the same bytes again
/// while they can apply. Past their time bound it signs nothing else until the network proves
/// that they never applied; a step that never left the client needs no such proof.
#[test]
fn a_possibly_sent_step_is_replaced_only_on_the_proof_that_it_lapsed() {
    let f = fixture();
    let deaf: Arc<dyn rpc::Rpc> = Arc::new(Deaf(f.ledger.clone()));
    let clock = || Ok(f.now.get());
    let run = |rpc: &Arc<dyn rpc::Rpc>| {
        f.run_on(rpc.clone(), &clock, "stop-0001", StepAction::Pause, 100_000)
    };
    let unknown = run(&deaf).unwrap_err();
    assert_eq!(unknown.code, 5, "{}", unknown.message);
    let retained = f.record("stop-0001");
    assert!(retained.steps[0].submitted);
    let first = retained.steps[0].packet.transaction_hash.clone();
    // The same bytes go out again; nothing new is signed.
    run(&deaf).unwrap_err();
    assert_eq!(f.signatures(), 1);
    assert_eq!(
        f.record("stop-0001").steps[0].packet.transaction_hash,
        first
    );
    // Past the time bound, without the network's proof: the step stays, and nothing is signed.
    f.now.set(NOW + 301);
    let ledger: Arc<dyn rpc::Rpc> = f.ledger.clone();
    let pending = run(&ledger).unwrap_err();
    assert_eq!(pending.code, 5);
    assert!(pending.message.contains("does not yet prove"));
    assert_eq!((f.signatures(), f.ledger.sent().len()), (1, 0));
    // A ledger closed after the bound, and its history holds no such transaction: the step
    // lapsed. The run drops it, builds a new one and sends it.
    f.ledger.close_at(NOW + 302);
    let out = run(&ledger).unwrap();
    assert_eq!(out.transactions.len(), 1);
    assert_ne!(out.transactions[0], first);
    assert_eq!((f.signatures(), f.ledger.sent().len()), (2, 1));
    assert!(!f.agent_signs());

    // A step that never left the client and passed its bound is dropped without a proof.
    let g = fixture();
    g.run_on(
        g.ledger.clone(),
        &|| {
            if g.signatures() == 0 {
                Ok(NOW)
            } else {
                Err(Error::config("the run stops here"))
            }
        },
        "stop-0001",
        StepAction::Pause,
        100_000,
    )
    .unwrap_err();
    g.now.set(NOW + 301);
    let out = g.run("stop-0001", StepAction::Pause).unwrap();
    assert_eq!(out.transactions.len(), 1);
    assert_eq!((g.signatures(), g.ledger.sent().len()), (2, 1));
}

/// An endpoint that must not be asked.
struct Unasked;
impl rpc::Rpc for Unasked {
    fn call(&self, method: &str, _: Value) -> native::Result<Value> {
        panic!("{method} reached the endpoint")
    }
}

/// What the owner did not select is refused before any signature: another key, another action
/// under a used request ID, a fee above the owner's limit, and the close of a contract wallet.
#[test]
fn a_step_outside_the_owners_selection_is_refused_before_any_signature() {
    let f = fixture();
    let clock = || Ok(NOW);
    let unasked: Arc<dyn rpc::Rpc> = Arc::new(Unasked);
    // Another key than the owner's.
    let other = Key(crate::test_support::owner::account(12), AtomicUsize::new(0));
    let refused = wallet_step(
        StepCapabilities {
            store: &f.store,
            rpc: unasked.clone(),
            signer: &other,
            clock: &clock,
            poll: Poll::default(),
            confirm: &|statement| panic!("asked the owner: {statement}"),
        },
        &f.selection,
        "stop-0001",
        StepAction::Pause,
        100_000,
    )
    .unwrap_err();
    assert_eq!(
        refused.message,
        "The owner key differs from the owner of this policy"
    );
    // An invalid request ID and a fee limit below one operation.
    for (id, fee) in [("no", 100_000), ("stop-0001", 99)] {
        assert!(
            f.run_on(unasked.clone(), &clock, id, StepAction::Pause, fee)
                .is_err()
        );
    }
    // A contract wallet does not close.
    let contract = crate::test_support::owner::selection();
    let refused = wallet_step(
        StepCapabilities {
            store: &f.store,
            rpc: unasked,
            signer: &f.key,
            clock: &clock,
            poll: Poll::default(),
            confirm: &|statement| panic!("asked the owner: {statement}"),
        },
        &contract,
        "stop-0001",
        StepAction::Close,
        100_000,
    )
    .unwrap_err();
    assert_eq!(
        refused.message,
        "A contract wallet does not close: pause it and return its funds"
    );
    assert_eq!(f.signatures(), 0);
    assert!(f.store.load::<Record>("stop-0001").unwrap().is_none());

    // The close of a wallet account is five operations: a fee limit below their fee signs
    // nothing and retains nothing.
    let low = f
        .run_on(
            f.ledger.clone(),
            &clock,
            "stop-0002",
            StepAction::Close,
            300,
        )
        .unwrap_err();
    assert!(low.message.contains("fee limit"), "{}", low.message);
    assert_eq!((f.signatures(), f.ledger.sent().len()), (0, 0));
    // A used request ID keeps its action.
    f.run("stop-0003", StepAction::Pause).unwrap();
    let other = f.run("stop-0003", StepAction::Resume).unwrap_err();
    assert_eq!(
        other.message,
        "Owner request ID already binds another workflow"
    );
    assert!(!f.agent_signs());
}

/// The status command reads the receipt of a step that this client sent, as it reads every
/// retained owner workflow.
#[test]
fn the_owner_status_reads_the_receipt_of_a_step_without_a_server() {
    let f = fixture();
    let out = f.run("stop-0001", StepAction::Pause).unwrap();
    let runtime = crate::provider::runtime::Runtime::from_rpc(f.ledger.clone());
    let read = status(&f.store, &runtime, "stop-0001", "stellar:testnet").unwrap();
    assert_eq!(read["completed"], true);
    assert_eq!(read["transactions"][0]["action"], "pause");
    assert_eq!(read["transactions"][0]["status"], "confirmed");
    assert_eq!(
        read["transactions"][0]["transactionHash"],
        out.transactions[0]
    );
}

/// The ledger of one contract wallet: its stored pause flag and deployment version, what it
/// holds of its asset and of XLM, and the owner calls that a test sends. It simulates an owner
/// call as the network does, with the owner's authorization as the transaction source, and
/// applies a sent `set_pause` or `recover` to the wallet.
struct ContractLedger {
    base: crate::test_support::owner::OwnerLedger,
    state: std::sync::Mutex<Contract>,
}
struct Contract {
    paused: bool,
    version: u32,
    asset: i128,
    xlm: i128,
    ledger: u32,
    /// Each sent call: its function, its arguments, its hash and its signed envelope.
    sent: Vec<(String, Vec<stellar_xdr::ScVal>, String, String)>,
    /// The endpoint's balance reads lag: they give the balances of the wallet's first ledger.
    stale: bool,
}
impl ContractLedger {
    fn new(config: WalletConfig) -> Self {
        Self {
            base: crate::test_support::owner::OwnerLedger::new(config),
            state: std::sync::Mutex::new(Contract {
                paused: false,
                version: 1,
                asset: 50_000_000,
                xlm: 20_000_000,
                ledger: 120,
                sent: vec![],
                stale: false,
            }),
        }
    }
    fn call_of(envelope: &str) -> (stellar_xdr::Transaction, stellar_xdr::InvokeContractArgs) {
        let stellar_xdr::TransactionEnvelope::Tx(envelope) = native::read(envelope).unwrap() else {
            panic!("a v1 transaction")
        };
        let stellar_xdr::OperationBody::InvokeHostFunction(op) = &envelope.tx.operations[0].body
        else {
            panic!("a contract call")
        };
        let stellar_xdr::HostFunction::InvokeContract(call) = op.host_function.clone() else {
            panic!("a contract call")
        };
        (envelope.tx, call)
    }
}
impl rpc::Rpc for ContractLedger {
    fn call(&self, method: &str, params: Value) -> native::Result<Value> {
        use crate::test_support::owner::{addr, enc, money};
        use stellar_xdr as x;
        let c = &self.base.config;
        let mut state = self.state.lock().unwrap();
        match method {
            "getLatestLedger" => Ok(json!({"sequence":state.ledger})),
            "getLedgerEntries" => {
                let key: x::LedgerKey = native::read(params["keys"][0].as_str().unwrap())?;
                match key {
                    // The wallet's code is not on this model ledger: no lapsed code.
                    x::LedgerKey::ContractCode(_) => {
                        Ok(json!({"latestLedger":state.ledger,"entries":[]}))
                    }
                    x::LedgerKey::ContractData(data)
                        if data.key == x::ScVal::LedgerKeyContractInstance =>
                    {
                        let stored = native::packed::encode(&native::packed::Configuration {
                            layout: native::packed::LAYOUT,
                            paused: state.paused,
                            deployment_version: state.version,
                            owner: c.owner.clone(),
                            agent: c.agent.clone(),
                            server: c.server.clone(),
                            asset: c.asset.clone(),
                            source_hash: c.source_hash,
                            gas_cap: i128::from(c.max_fee_stroops),
                            rules: c.rules.clone(),
                            params: native::installed_params(c),
                        })?;
                        let entry = x::LedgerEntryData::ContractData(x::ContractDataEntry {
                            ext: x::ExtensionPoint::V0,
                            contract: addr(&c.wallet),
                            key: x::ScVal::LedgerKeyContractInstance,
                            durability: x::ContractDataDurability::Persistent,
                            val: x::ScVal::ContractInstance(x::ScContractInstance {
                                executable: x::ContractExecutable::Wasm(x::Hash(c.module_digest)),
                                storage: Some(
                                    vec![x::ScMapEntry {
                                        key: native::value_symbol("c")?,
                                        val: x::ScVal::Bytes(stored.try_into().unwrap()),
                                    }]
                                    .try_into()
                                    .unwrap(),
                                ),
                            }),
                        });
                        Ok(
                            json!({"latestLedger":state.ledger,"entries":[{"xdr":enc(&entry),"liveUntilLedgerSeq":100_000}]}),
                        )
                    }
                    // The lifetimes of the instance and the code, dated at this ledger's head.
                    x::LedgerKey::ConfigSetting(_) => {
                        let mut reply = self.base.call(method, params, &[])?;
                        reply["latestLedger"] = json!(state.ledger);
                        Ok(reply)
                    }
                    _ => self.base.call(method, params, &[]),
                }
            }
            "simulateTransaction" => {
                let (_, call) = Self::call_of(params["transaction"].as_str().unwrap());
                if call.function_name.0.as_slice() == b"balance" {
                    let held = match (state.stale, call.contract_address == addr(&c.asset)) {
                        (true, true) => 50_000_000,
                        (true, false) => 20_000_000,
                        (false, true) => state.asset,
                        (false, false) => state.xlm,
                    };
                    return Ok(json!({"results":[{"xdr":enc(&money(held))}]}));
                }
                // The contract requires its owner, who is the transaction source.
                let auth = x::SorobanAuthorizationEntry {
                    credentials: x::SorobanCredentials::SourceAccount,
                    root_invocation: x::SorobanAuthorizedInvocation {
                        function: x::SorobanAuthorizedFunction::ContractFn(call),
                        sub_invocations: Default::default(),
                    },
                };
                let data = x::SorobanTransactionData {
                    ext: x::SorobanTransactionDataExt::V0,
                    resources: x::SorobanResources {
                        footprint: Default::default(),
                        instructions: 100_000,
                        disk_read_bytes: 100,
                        write_bytes: 100,
                    },
                    resource_fee: 1000,
                };
                Ok(
                    json!({"minResourceFee":"1000","transactionData":enc(&data),"results":[{"xdr":enc(&x::ScVal::Void),"auth":[enc(&auth)]}]}),
                )
            }
            "sendTransaction" => {
                let signed = params["transaction"].as_str().unwrap();
                let hash = rpc::signed_transaction_hash(&c.network, signed)?;
                let stellar_xdr::TransactionEnvelope::Tx(envelope) = native::read(signed)? else {
                    panic!("a v1 transaction")
                };
                native::signing::verify_digest(
                    &c.owner,
                    &hash,
                    envelope.signatures[0].signature.as_slice(),
                )?;
                let (tx, call) = Self::call_of(signed);
                assert_eq!(call.contract_address, addr(&c.wallet));
                let args = call.args.to_vec();
                let function = String::from_utf8(call.function_name.0.to_vec()).unwrap();
                match (function.as_str(), args.as_slice()) {
                    ("set_pause", [x::ScVal::Bool(paused), x::ScVal::U32(version)]) => {
                        assert_eq!(*version, state.version + 1);
                        state.paused = *paused;
                        state.version = *version;
                    }
                    ("recover", [x::ScVal::Address(token), x::ScVal::Address(to), amount]) => {
                        assert_eq!(*to, addr(&c.owner));
                        let amount = rpc::wide(amount)?;
                        let held = if *token == addr(&c.asset) {
                            &mut state.asset
                        } else {
                            &mut state.xlm
                        };
                        assert!(amount > 0 && amount <= *held);
                        *held -= amount;
                    }
                    other => panic!("unexpected owner call {other:?}"),
                }
                self.base.source.lock().unwrap().sequence = tx.seq_num.0;
                state.ledger += 1;
                state
                    .sent
                    .push((function, args, native::hex(&hash), signed.into()));
                Ok(json!({"status":"PENDING","hash":native::hex(&hash)}))
            }
            "getTransaction" => Ok(
                match state
                    .sent
                    .iter()
                    .position(|sent| params["hash"] == sent.2.as_str())
                {
                    Some(index) => {
                        let mut reply = crate::test_support::owner::receipt(&state.sent[index].3);
                        reply["ledger"] = json!(121 + index);
                        reply["latestLedger"] = json!(state.ledger);
                        reply["oldestLedger"] = json!(1);
                        reply
                    }
                    None => {
                        json!({"status":"NOT_FOUND","latestLedger":state.ledger,"oldestLedger":1})
                    }
                },
            ),
            _ => {
                drop(state);
                self.base.call(method, params, &[])
            }
        }
    }
}

/// TASK-1157: the owner of a contract wallet (Simple, Standard or Custom) stops it and takes
/// the funds back with no server. The pause is one `set_pause` call at the wallet's next
/// deployment version. The return is one `recover` call for each balance: the installed asset,
/// then the XLM that the wallet holds for its gas. The owner is the recipient of each.
#[test]
fn the_owner_stops_a_contract_wallet_and_takes_the_funds_back_with_no_server() {
    let selection = crate::test_support::owner::selection();
    assert_eq!(selection.config.route, WalletRoute::PolicyWallet);
    let ledger = Arc::new(ContractLedger::new(selection.config.clone()));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().canonicalize().unwrap().join("owner")).unwrap();
    let key = Key(selection.config.owner.clone(), AtomicUsize::new(0));
    let asked = RefCell::new(Vec::<String>::new());
    let run = |id: &str, action: StepAction| {
        wallet_step(
            StepCapabilities {
                store: &store,
                rpc: ledger.clone(),
                signer: &key,
                clock: &|| Ok(NOW),
                poll: Poll {
                    attempts: 1,
                    interval: std::time::Duration::ZERO,
                },
                confirm: &|statement| {
                    asked.borrow_mut().push(statement.to_owned());
                    Ok(())
                },
            },
            &selection,
            id,
            action,
            100_000,
        )
    };
    let sent = || {
        let state = ledger.state.lock().unwrap();
        state
            .sent
            .iter()
            .map(|(function, ..)| function.clone())
            .collect::<Vec<_>>()
    };
    let paused = run("stop-0001", StepAction::Pause).unwrap();
    assert_eq!(paused.state, "paused");
    assert_eq!(paused.receipts[0].action, "set_pause");
    {
        let state = ledger.state.lock().unwrap();
        assert!(state.paused && state.version == 2);
        assert_eq!(
            state.sent[0].1,
            [stellar_xdr::ScVal::Bool(true), stellar_xdr::ScVal::U32(2)]
        );
    }
    // The retained call sets the pause flag: it is a transaction of the pause and none of the
    // resume, which is the same function with the other flag.
    {
        let record: Record = store.load("stop-0001").unwrap().unwrap();
        let call = packet(&record.steps[0].packet).unwrap();
        of_this_action(&record, &StepAction::Pause, &call).unwrap();
        assert_eq!(
            of_this_action(&record, &StepAction::Resume, &call)
                .unwrap_err()
                .message,
            "The owner transaction is no transaction of this owner action"
        );
    }
    // A paused wallet takes no second pause: nothing is signed.
    assert!(
        run("stop-0002", StepAction::Pause)
            .unwrap()
            .transactions
            .is_empty()
    );
    assert_eq!(key.1.load(Ordering::SeqCst), 1);
    // Both balances return to the owner, the asset first.
    let returned = run("stop-0003", everything()).unwrap();
    assert_eq!(returned.state, "returned");
    assert_eq!(returned.receipts.len(), 2);
    assert_eq!(sent(), ["set_pause", "recover", "recover"]);
    {
        let state = ledger.state.lock().unwrap();
        assert_eq!((state.asset, state.xlm), (0, 0));
        let asset = crate::test_support::owner::addr(&selection.config.asset);
        assert_eq!(
            state.sent[1].1[0],
            stellar_xdr::ScVal::Address(asset.clone())
        );
        assert_ne!(state.sent[2].1[0], stellar_xdr::ScVal::Address(asset));
    }
    // Nothing is left to return, and the same request reads its two receipts.
    assert!(
        run("stop-0004", everything())
            .unwrap()
            .transactions
            .is_empty()
    );
    assert_eq!(
        run("stop-0003", everything()).unwrap().transactions,
        returned.transactions
    );
    assert_eq!(key.1.load(Ordering::SeqCst), 3);
    // The owner resumes the wallet at the next deployment version.
    let resumed = run("stop-0005", StepAction::Resume).unwrap();
    assert_eq!(resumed.state, "active");
    {
        let state = ledger.state.lock().unwrap();
        assert!(!state.paused && state.version == 3);
        assert_eq!(state.sent.len(), 4);
    }
    // The owner confirmed each of the four transactions in the rail's words.
    let c = &selection.config;
    let wallet = format!("the contract wallet {} on {}", c.wallet, c.network);
    assert_eq!(
        *asked.borrow(),
        [
            format!("Pause {wallet}: the wallet refuses its agent's payments while it is paused."),
            format!(
                "Return every unit of {} that {wallet} holds to its owner {}.",
                c.asset_symbol, c.owner
            ),
            format!(
                "Return every unit of XLM that {wallet} holds to its owner {}.",
                c.owner
            ),
            format!("Resume {wallet}: the agent that the wallet holds can pay again."),
        ]
    );
    // An endpoint whose balance reads lag still shows the first balances. One request returns
    // each token once: the owner signs no second return of a token for a balance that is gone.
    {
        let mut state = ledger.state.lock().unwrap();
        (state.asset, state.xlm, state.stale) = (50_000_000, 20_000_000, true);
    }
    let lagging = run("stop-0006", everything()).unwrap();
    assert_eq!(lagging.receipts.len(), 2);
    assert_eq!(key.1.load(Ordering::SeqCst), 6);
    assert_eq!(
        run("stop-0006", everything()).unwrap().transactions,
        lagging.transactions
    );
    assert_eq!(key.1.load(Ordering::SeqCst), 6);
    let state = ledger.state.lock().unwrap();
    assert_eq!((state.asset, state.xlm, state.sent.len()), (0, 0, 6));
}
