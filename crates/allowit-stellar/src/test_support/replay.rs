//! A ledger in this process, for tests that prepare, sign and send owner steps without a network.
//! It holds the wallet account of one installation, its owner's account and the transactions
//! that a test sends, and it applies each sent transaction to the accounts as the network
//! would: a pause removes the agent signer, a return moves the balance and a close removes the
//! account. A later read shows the result, so a test follows an owner action from its
//! preparation to what the ledger shows after it. The wallet holds XLM and, when its installed
//! asset is an issued asset, a trustline of that asset. The model is not the network: it checks
//! the owner's signature and the sequence number of a transaction, and no fee, reserve or time
//! bound.
use super::owner::{OwnerLedger, account_entry, enc, receipt};
use crate as native;
use native::rpc;
use serde_json::{Value, json};
use std::sync::Mutex;
use stellar_xdr as x;

/// One transaction that the replay applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// The transaction hash, in hex.
    pub hash: String,
    /// The signed envelope.
    pub signed: String,
    /// The ledger that included it.
    pub ledger: u32,
}
#[derive(Clone)]
struct State {
    owner: native::AccountState,
    /// The wallet account, or `None` once its owner closed it.
    wallet: Option<native::AccountState>,
    /// The wallet account's balance, in stroops.
    balance: i64,
    /// The wallet's balance of its issued asset, or `None` without a trustline of it.
    issued: Option<i64>,
    ledger: u32,
    sent: Vec<Sent>,
    /// The close time that a lookup of an unknown transaction states for the latest ledger.
    close_time: Option<u64>,
    lose_reply: bool,
    reject: bool,
}
/// The ledger of one wallet account. See the module text.
pub struct WalletReplay {
    base: OwnerLedger,
    owner: OwnerKey,
    state: Mutex<State>,
    reservation: crate::provider::server::reservation_tests::ReservationReplay,
}
/// The signature of a transaction hash with the key of the wallet's owner.
pub type OwnerKey = Box<dyn Fn(&[u8; 32]) -> native::Result<[u8; 64]> + Send + Sync>;
impl WalletReplay {
    /// The ledger of the wallet account of `config`, active, with 100 XLM and, for an issued
    /// asset, 7 units of it. `owner` signs with the key of the wallet's owner, for
    /// [`Self::sign_owner_step`].
    pub fn new(config: native::WalletConfig, owner: OwnerKey) -> Self {
        assert_eq!(
            config.route,
            native::WalletRoute::Native,
            "a wallet account"
        );
        let state = State {
            owner: super::owner::fresh(&config.owner),
            wallet: Some(super::owner::configured_source(&config)),
            balance: 1_000_000_000,
            issued: config.asset_issuer.is_some().then_some(70_000_000),
            ledger: 120,
            sent: vec![],
            close_time: None,
            lose_reply: false,
            reject: false,
        };
        Self {
            base: OwnerLedger::new(config),
            owner,
            state: Mutex::new(state),
            reservation: Default::default(),
        }
    }
    /// The ledger of the keypair wallet of the plugin's public profile fixture. The owner of
    /// that fixture wallet is the key of the fixture entropy `[7; 32]`.
    pub fn of_public_profile() -> Self {
        let profile: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/provider/stellar-public-profile.json"
        ))
        .expect("public profile fixture");
        let config: native::WalletConfig =
            serde_json::from_value(profile["config"].clone()).expect("fixture config");
        let key = native::signing::LocalSigner::from_entropy(&[7; 32]).expect("fixture key");
        assert_eq!(key.account(), config.owner, "the fixture owner's key");
        Self::new(
            config,
            Box::new(move |digest| {
                key.sign_digest(digest)?
                    .try_into()
                    .map_err(|_| "Invalid signature size".into())
            }),
        )
    }
    pub fn config(&self) -> &native::WalletConfig {
        &self.base.config
    }
    /// Every transaction that the replay applied, oldest first.
    pub fn sent(&self) -> Vec<Sent> {
        self.state.lock().unwrap().sent.clone()
    }
    /// The wallet account as the ledger holds it, or `None` once it is closed.
    pub fn wallet(&self) -> Option<native::AccountState> {
        self.state.lock().unwrap().wallet.clone()
    }
    /// The wallet account's balance, in stroops.
    pub fn balance(&self) -> i64 {
        self.state.lock().unwrap().balance
    }
    /// The wallet's balance of its issued asset, in base units, or `None` without a trustline.
    pub fn issued(&self) -> Option<i64> {
        self.state.lock().unwrap().issued
    }
    /// The next send is applied, and its reply is lost.
    pub fn lose_next_reply(&self) {
        self.state.lock().unwrap().lose_reply = true;
    }
    /// The next send is rejected, and nothing of it is applied.
    pub fn reject_next(&self) {
        self.state.lock().unwrap().reject = true;
    }
    /// The close time of the latest ledger, as a lookup of an unknown transaction states it.
    pub fn close_at(&self, time: u64) {
        self.state.lock().unwrap().close_time = Some(time);
    }
    /// The unsigned owner step `payload` with the owner's signature: what the owner's wallet
    /// returns for it. The replay signs any unsigned transaction of the owner's account: the
    /// signature is checked under the key of the transaction's source.
    pub fn sign_owner_step(&self, payload: &str) -> native::Result<String> {
        let network = &self.base.config.network;
        let digest = rpc::signed_transaction_hash(network, payload)?;
        native::admin::with_source_signature(network, payload, &(self.owner)(&digest)?)
    }
    /// The entry of an account in a reply of the ledger `ledger`: with `holdings`, the wallet's
    /// balance and whether it holds a trustline, whose reserve the account pays.
    fn account_reply(
        &self,
        ledger: u32,
        state: &native::AccountState,
        holdings: Option<(i64, bool)>,
    ) -> Value {
        let mut reply = account_entry(state);
        reply["latestLedger"] = json!(ledger);
        if let Some((balance, trustline)) = holdings {
            let x::LedgerEntryData::Account(mut account) =
                native::read(reply["entries"][0]["xdr"].as_str().unwrap()).unwrap()
            else {
                unreachable!("an account entry")
            };
            account.balance = balance;
            account.num_sub_entries += u32::from(trustline);
            reply["entries"][0]["xdr"] = json!(enc(&x::LedgerEntryData::Account(account)));
        }
        reply
    }
    /// Apply the signed transaction as the network would, or refuse it.
    fn send(&self, signed: &str) -> native::Result<Value> {
        let c = &self.base.config;
        let hash = rpc::signed_transaction_hash(&c.network, signed)?;
        let id = native::hex(&hash);
        let mut ledger = self.state.lock().unwrap();
        if ledger.sent.iter().any(|sent| sent.hash == id) {
            return Ok(json!({"status":"DUPLICATE","hash":id}));
        }
        let rejected = || Ok(json!({"status":"ERROR","hash":id,"errorResultXdr":Value::Null}));
        if std::mem::take(&mut ledger.reject) {
            return rejected();
        }
        // The transaction applies as a whole or not at all: its operations change a copy, which
        // replaces the ledger's state only when every one of them applied.
        let mut state = ledger.clone();
        let x::TransactionEnvelope::Tx(envelope) = native::read(signed)? else {
            return rejected();
        };
        let owner = x::MuxedAccount::Ed25519(x::Uint256(native::account_key(&c.owner)?));
        let wallet = x::MuxedAccount::Ed25519(x::Uint256(native::account_key(&c.wallet)?));
        let [signature] = envelope.signatures.as_slice() else {
            return rejected();
        };
        if envelope.tx.source_account != owner
            || envelope.tx.seq_num.0 != state.owner.sequence + 1
            || native::signing::verify_digest(&c.owner, &hash, signature.signature.as_slice())
                .is_err()
        {
            return rejected();
        }
        for operation in envelope.tx.operations.iter() {
            let on_wallet = operation.source_account.as_ref() == Some(&wallet);
            match &operation.body {
                x::OperationBody::SetOptions(options) if on_wallet => {
                    let Some(account) = state.wallet.as_mut() else {
                        return rejected();
                    };
                    if let Some(x::Signer {
                        key: x::SignerKey::Ed25519(key),
                        weight,
                    }) = &options.signer
                    {
                        let key = native::account_for_public_key(&key.0);
                        account.signers.retain(|signer| signer.key != key);
                        if *weight > 0 {
                            account.signers.push(native::AccountSigner {
                                key,
                                weight: *weight,
                            });
                        }
                    }
                    for (value, field) in [
                        (options.master_weight, &mut account.master_weight),
                        (options.low_threshold, &mut account.low_threshold),
                        (options.med_threshold, &mut account.medium_threshold),
                        (options.high_threshold, &mut account.high_threshold),
                    ] {
                        if let Some(value) = value {
                            *field = value;
                        }
                    }
                }
                x::OperationBody::Payment(payment) => {
                    let native = payment.asset == x::Asset::Native;
                    let held = if native {
                        Some(&mut state.balance)
                    } else {
                        state.issued.as_mut()
                    };
                    match held {
                        Some(held) if on_wallet && payment.amount <= *held => {
                            *held -= payment.amount;
                        }
                        Some(held) if !on_wallet && payment.destination == wallet => {
                            *held += payment.amount;
                        }
                        _ if on_wallet => return rejected(),
                        _ => {}
                    }
                }
                // The wallet removes the trustline of its asset before it closes.
                x::OperationBody::ChangeTrust(trust) if on_wallet && trust.limit == 0 => {
                    if state.issued.take().is_some_and(|held| held > 0) {
                        return rejected();
                    }
                }
                x::OperationBody::AccountMerge(_) if on_wallet => {
                    state.wallet = None;
                    state.balance = 0;
                }
                _ => {}
            }
        }
        state.owner.sequence += 1;
        state.ledger += 1;
        let included = state.ledger;
        state.sent.push(Sent {
            hash: id.clone(),
            signed: signed.into(),
            ledger: included,
        });
        let lost = std::mem::take(&mut state.lose_reply);
        *ledger = state;
        if lost {
            return Err("lost native reply".into());
        }
        Ok(json!({"status":"PENDING","hash":id}))
    }
}
impl rpc::Rpc for WalletReplay {
    fn call(&self, method: &str, params: Value) -> native::Result<Value> {
        let c = &self.base.config;
        match method {
            "getLatestLedger" => Ok(json!({"sequence":self.state.lock().unwrap().ledger})),
            "sendTransaction" => self.send(params["transaction"].as_str().unwrap_or_default()),
            "getTransaction" => {
                let state = self.state.lock().unwrap();
                let found = state
                    .sent
                    .iter()
                    .find(|sent| params["hash"] == sent.hash.as_str());
                Ok(match found {
                    Some(sent) => {
                        let mut reply = receipt(&sent.signed);
                        reply["ledger"] = json!(sent.ledger);
                        reply["latestLedger"] = json!(state.ledger);
                        reply["oldestLedger"] = json!(1);
                        reply
                    }
                    None => {
                        // The network states the close time of its latest ledger in every
                        // lookup. A ledger whose close time the test did not set closed at 0:
                        // after no time bound.
                        json!({"status":"NOT_FOUND","latestLedger":state.ledger,"oldestLedger":1,
                            "latestLedgerCloseTime": state.close_time.unwrap_or(0).to_string()})
                    }
                })
            }
            "getLedgerEntries" => {
                let key = params["keys"][0]
                    .as_str()
                    .and_then(|key| native::read::<x::LedgerKey>(key).ok());
                if let Some(x::LedgerKey::Account(key)) = key {
                    let x::PublicKey::PublicKeyTypeEd25519(key) = key.account_id.0;
                    let address = native::account_for_public_key(&key.0);
                    let state = self.state.lock().unwrap();
                    if address == c.owner {
                        return Ok(self.account_reply(state.ledger, &state.owner, None));
                    }
                    if address == c.wallet {
                        return Ok(match &state.wallet {
                            Some(wallet) => self.account_reply(
                                state.ledger,
                                wallet,
                                Some((state.balance, state.issued.is_some())),
                            ),
                            None => json!({"latestLedger":state.ledger,"entries":[]}),
                        });
                    }
                    return self.base.call(method, params, &[]);
                }
                if let Some(x::LedgerKey::Trustline(key)) = key {
                    let state = self.state.lock().unwrap();
                    let Some(balance) = state.issued.filter(|_| state.wallet.is_some()) else {
                        return Ok(json!({"latestLedger":state.ledger,"entries":[]}));
                    };
                    let line = x::LedgerEntryData::Trustline(x::TrustLineEntry {
                        account_id: key.account_id,
                        asset: key.asset,
                        balance,
                        limit: i64::MAX,
                        flags: 1,
                        ext: x::TrustLineEntryExt::V0,
                    });
                    return Ok(json!({"entries":[{"xdr":enc(&line)}]}));
                }
                self.base.call(method, params, &[])
            }
            _ => self.base.call(method, params, &[]),
        }
    }
}
/// The replay as the plugin's offline chain. It also answers the test method of the plugin
/// contract that signs an owner step as the wallet's owner.
impl crate::host::runtime::Transport for WalletReplay {
    fn call(&self, method: &str, params: Value) -> crate::host::error::Result<Value> {
        if let Some(reply) = self.reservation.call(method, &params) {
            return reply;
        }
        if method == crate::host::plugin::REPLAY_SIGN_OWNER_STEP {
            return self
                .sign_owner_step(params["payload"].as_str().unwrap_or_default())
                .map(|signed| json!({"payload":signed}))
                .map_err(crate::provider::failure);
        }
        rpc::Rpc::call(self, method, params).map_err(crate::provider::failure)
    }
}
