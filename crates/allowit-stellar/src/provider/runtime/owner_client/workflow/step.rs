//! The owner's steps on an installed wallet that need no server: pause, resume, a return of funds
//! and the close of a wallet account. The owner's own client builds each transaction from the
//! owner's document and the owner's RPC endpoint, with the builders that the server's preparation
//! uses ([`RuntimeProvider::prepare_owner`]). It states what the transaction does and asks the
//! owner's confirmation, the owner's key signs it, and the client sends it to the network and
//! reads its receipt there. Nothing here asks the Allowit server, so the owner ends the agent's
//! payments and takes the funds back while that server does not answer.
//!
//! Only a signed transaction is retained: a run that stopped before the signature left nothing,
//! and the next run builds the transaction again from the ledger. A retained transaction is the
//! owner's signed bytes of this action. A run sends those bytes again, and signs no other
//! transaction in their place, until their receipt ends them, or they are past their send cutoff
//! and either never left this client or the network proves that they never applied. A send that
//! the network rejected keeps its bytes: the endpoint's word that it dropped them is no proof.
use super::*;
use crate::host::runtime::OwnerAction as Prepare;
use crate::host::vendors::RuntimeProvider;
use crate::provider::{runtime::Poll, server};

/// The code of an owner step that the ledger included and failed.
const OWNER_TRANSACTION_FAILED: &str = "owner_transaction_failed";
/// The rail's code of a return from a wallet that holds nothing to return.
const NOTHING_TO_RETURN: &str = "nothing_to_return";

/// What the caller lends to an owner step: its store, its RPC endpoint, the owner's key, its
/// clock, how long a run waits for the network's receipt, and the owner's confirmation of each
/// transaction before the key signs it. No key or store leaves the caller.
#[derive(Clone)]
pub(crate) struct StepCapabilities<'a> {
    pub store: &'a Store,
    pub rpc: std::sync::Arc<dyn rpc::Rpc>,
    pub signer: &'a dyn OwnerSigner,
    pub clock: &'a dyn Fn() -> Result<u64>,
    pub poll: Poll,
    pub confirm: &'a dyn Fn(&str) -> Result<()>,
}

/// One owner action on an installed wallet, as the workflow record keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum StepAction {
    Pause,
    Resume,
    /// A return of `units` base units of the installed asset to the owner. Without them, every
    /// spendable amount returns.
    Withdraw {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        units: Option<i128>,
    },
    Close,
}
impl StepAction {
    /// The action of Core's request, with the amount of a return in base units.
    pub(crate) fn of(action: crate::host::owner::WalletStepAction<'_>) -> Result<Self> {
        use crate::host::owner::WalletStepAction as A;
        Ok(match action {
            A::Pause => Self::Pause,
            A::Resume => Self::Resume,
            A::Withdraw { amount } => Self::Withdraw {
                units: amount.map(amount_units).transpose()?,
            },
            A::Close => Self::Close,
        })
    }
    /// The state of the outcome: what the ledger shows of the wallet once the action is done.
    pub(super) fn state(&self) -> &'static str {
        match self {
            Self::Pause => "paused",
            Self::Resume => "active",
            Self::Withdraw { .. } => "returned",
            Self::Close => "closed",
        }
    }
    /// Whether `name` is the rail's name of a transaction of this action on a wallet of `route`:
    /// a classic transaction of a wallet account, or one call of a contract wallet.
    fn names(&self, route: &WalletRoute, name: &str) -> bool {
        let expected = match (route, self) {
            (WalletRoute::Native, Self::Pause) => "pause",
            (WalletRoute::Native, Self::Resume) => "resume",
            (WalletRoute::Native, Self::Withdraw { .. }) => "withdraw",
            (WalletRoute::Native, Self::Close) => "close",
            (WalletRoute::PolicyWallet, Self::Pause | Self::Resume) => "set_pause",
            (WalletRoute::PolicyWallet, Self::Withdraw { .. }) => "recover",
            _ => return false,
        };
        name == expected
    }
}

/// A rail error with its own text. The workflows of a server-prepared step hide the text of a
/// failed check; a step that this client builds from the ledger tells its owner what the ledger
/// or the endpoint answered.
fn read<T>(value: native::Result<T>) -> Result<T> {
    value.map_err(crate::provider::failure)
}

/// Base units of a Stellar asset as decimal text: every asset has seven decimals.
fn decimal(units: i128) -> String {
    let text = format!("{}.{:07}", units / 10_000_000, units % 10_000_000);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// The check of a transaction of this record's action, fresh or retained: the rail names it as
/// a transaction of the action, a `set_pause` call of a contract wallet sets the flag that the
/// action asks, and the transaction declares a fee within the record's fee limit.
fn of_this_action(record: &Record, action: &StepAction, unsigned: &OwnerTransaction) -> Result<()> {
    let route = &record.selection.config.route;
    let other = || Error::config("The owner transaction is no transaction of this owner action");
    if !action.names(route, &unsigned.action) {
        return Err(other());
    }
    let flag = match action {
        StepAction::Pause => Some(true),
        StepAction::Resume => Some(false),
        _ => None,
    };
    if let (WalletRoute::PolicyWallet, Some(flag)) = (route, flag)
        && first_argument(&unsigned.transaction_xdr)? != stellar_xdr::ScVal::Bool(flag)
    {
        return Err(other());
    }
    let fee = server::declared_fee(&unsigned.transaction_xdr)?;
    if fee > record.max_fee_stroops {
        return Err(Error::usage(format!(
            "The fee limit is below the fee of {fee} stroops of this owner step"
        )));
    }
    Ok(())
}

/// The unsigned transaction and the signed bytes of a retained step, after the checks of every
/// retained signed owner transaction: the bytes are the unsigned transaction with exactly one
/// signature, that signature is the owner's over the transaction's hash, and the transaction is
/// one of this record's action within its fee limit.
fn retained(
    record: &Record,
    action: &StepAction,
    step: &RetainedStep,
) -> Result<(OwnerTransaction, String)> {
    let c = &record.selection.config;
    let (Some(signed), Some(signature)) = (&step.signed_xdr, &step.signature) else {
        return Err(Error::config("Retained owner signature is incomplete"));
    };
    let unsigned = packet(&step.packet)?;
    if crate::host::routing::normalize(&unsigned.network)?
        != crate::host::routing::normalize(&c.network)?
    {
        return Err(Error::config(
            "Retained owner step belongs to another network",
        ));
    }
    let hash = read(owner_intent::validate_signed_owner_transaction(
        &unsigned, signed,
    ))?;
    read(native::signing::verify_digest(&c.owner, &hash, signature))?;
    of_this_action(record, action, &unsigned)?;
    Ok((unsigned, signed.clone()))
}

/// Whether the ledger shows the wallet as paused: a wallet account without its agent signer, or
/// a contract wallet whose stored pause flag is set.
fn paused(rpc: &dyn rpc::Rpc, c: &WalletConfig, now: u64) -> Result<bool> {
    if c.route == WalletRoute::Native {
        return Ok(read(
            read(rpc::get_account(rpc, &c.wallet))?.wallet_status(&c.owner, &c.agent, &c.server),
        )? == native::owner::WalletStatus::Paused);
    }
    read(
        native::admin::OwnerAdmin {
            rpc,
            config: c,
            now,
        }
        .paused(),
    )
}

/// Whether the owner's endpoint holds no account for the wallet now, on the wallet's own
/// network. The owner's client keeps no ledger at which it knows the wallet, so this is not the
/// dated read of [`RuntimeProvider::wallet_closed`]: it is the absence that a preparation on the
/// same endpoint would meet, and the client signs and sends nothing on it.
fn account_gone(provider: &server::Provider, rpc: &dyn rpc::Rpc, c: &WalletConfig) -> Result<bool> {
    // An account that is absent from another network says nothing.
    provider.current_height()?;
    Ok(rpc::find_account(rpc, &c.wallet)
        .map_err(crate::provider::failure)?
        .is_none())
}

/// The first argument of the one contract call of an owner transaction of a contract wallet.
fn first_argument(transaction_xdr: &str) -> Result<stellar_xdr::ScVal> {
    use stellar_xdr::{HostFunction, OperationBody, TransactionEnvelope};
    let unknown = || Error::config("The owner transaction is no call of a contract wallet");
    let TransactionEnvelope::Tx(envelope) =
        read(native::read::<TransactionEnvelope>(transaction_xdr))?
    else {
        return Err(unknown());
    };
    let [operation] = envelope.tx.operations.as_slice() else {
        return Err(unknown());
    };
    let OperationBody::InvokeHostFunction(invoke) = &operation.body else {
        return Err(unknown());
    };
    let HostFunction::InvokeContract(call) = &invoke.host_function else {
        return Err(unknown());
    };
    call.args.first().cloned().ok_or_else(unknown)
}

/// The token that a retained `recover` call of a contract wallet returns: its first argument.
fn recovered_token(step: &RetainedStep) -> Result<String> {
    match first_argument(&step.packet.transaction_xdr)? {
        stellar_xdr::ScVal::Address(token) => read(native::address_text(&token)),
        _ => Err(Error::config(
            "Retained owner step is no return of a contract wallet",
        )),
    }
}

/// One transaction that the action still needs: the rail's packet and what it does, in words
/// for the owner's confirmation.
struct Planned {
    packet: crate::host::runtime::OwnerPacket,
    statement: String,
}

/// The transaction that the action still needs, by the record and by what the ledger shows now.
/// `None`: the action is done, and nothing more is signed. An action of one transaction is done
/// once the ledger confirmed that transaction; before it, the ledger says whether its result is
/// already there. A return of everything from a wallet account is one payment of the installed
/// asset. From a contract wallet it is one call for each token that the wallet holds, the
/// installed asset and then XLM, and no token is returned twice under one request ID, whatever
/// balance a later read shows.
fn plan(
    provider: &server::Provider,
    rpc: &dyn rpc::Rpc,
    record: &Record,
    action: &StepAction,
    installation: &crate::host::runtime::Installation,
    now: u64,
) -> Result<Option<Planned>> {
    let c = &record.selection.config;
    let fee = u64::from(record.max_fee_stroops);
    let account = c.route == WalletRoute::Native;
    let wallet = if account {
        format!("the wallet account {} on {}", c.wallet, c.network)
    } else {
        format!("the contract wallet {} on {}", c.wallet, c.network)
    };
    let everything = matches!(action, StepAction::Withdraw { units: None });
    if !record.steps.is_empty() && (account || !everything) {
        return Ok(None);
    }
    // A wallet account that its owner closed is gone: its agent cannot pay and it holds nothing.
    // A contract wallet never closes.
    if account && account_gone(provider, rpc, c)? {
        return match action {
            StepAction::Pause | StepAction::Close | StepAction::Withdraw { units: None } => {
                Ok(None)
            }
            StepAction::Resume | StepAction::Withdraw { .. } => Err(Error::usage(
                "The wallet account is closed: it takes no owner step",
            )),
        };
    }
    let prepare = |step: Prepare| provider.prepare_owner(installation, step, fee, now);
    // A return is done when the wallet holds nothing of the token to return.
    let held = |prepared: Result<crate::host::runtime::OwnerPacket>| match prepared {
        Ok(packet) => Ok(Some(packet)),
        Err(refused) if provider.problem(&refused).code == NOTHING_TO_RETURN => Ok(None),
        Err(refused) => Err(refused),
    };
    let planned = |packet, statement| Ok(Some(Planned { packet, statement }));
    match action {
        StepAction::Pause => {
            if paused(rpc, c, now)? {
                return Ok(None);
            }
            let effect = if account {
                format!(
                    "remove its agent signer {}. The agent can no longer pay from it.",
                    c.agent
                )
            } else {
                "the wallet refuses its agent's payments while it is paused.".to_owned()
            };
            planned(
                prepare(Prepare::SetPause { paused: true })?,
                format!("Pause {wallet}: {effect}"),
            )
        }
        StepAction::Resume => {
            if !paused(rpc, c, now)? {
                return Ok(None);
            }
            let effect = if account {
                format!(
                    "add the agent {} as a signer. That key can pay from the wallet again, together with the server {}.",
                    c.agent, c.server
                )
            } else {
                "the agent that the wallet holds can pay again.".to_owned()
            };
            planned(
                prepare(Prepare::SetPause { paused: false })?,
                format!("Resume {wallet}: {effect}"),
            )
        }
        StepAction::Withdraw { units: Some(units) } => planned(
            prepare(Prepare::Recover {
                units: Some(*units),
                recipient: None,
            })?,
            format!(
                "Return {} {} from {wallet} to its owner {}.",
                decimal(*units),
                c.asset_symbol,
                c.owner
            ),
        ),
        // Every spendable unit returns to the owner and the account stays. The rail's return
        // without a recipient closes the account, so this one names the owner.
        StepAction::Withdraw { units: None } if account => {
            let Some(packet) = held(prepare(Prepare::Recover {
                units: None,
                recipient: Some(c.owner.clone()),
            }))?
            else {
                return Ok(None);
            };
            planned(
                packet,
                format!(
                    "Return every spendable unit of {} from {wallet} to its owner {}.",
                    c.asset_symbol, c.owner
                ),
            )
        }
        StepAction::Withdraw { units: None } => {
            let xlm = read(native::sac_address(&c.network, &stellar_xdr::Asset::Native))?;
            let mut tokens = vec![(&c.asset, c.asset_symbol.as_str())];
            if c.asset != xlm {
                tokens.push((&xlm, "XLM"));
            }
            let returned = record
                .steps
                .iter()
                .map(recovered_token)
                .collect::<Result<Vec<_>>>()?;
            for (token, symbol) in tokens {
                if returned.contains(token) {
                    continue;
                }
                if let Some(packet) = held(provider.prepare_recovery(installation, token, now))? {
                    return planned(
                        packet,
                        format!(
                            "Return every unit of {symbol} that {wallet} holds to its owner {}.",
                            c.owner
                        ),
                    );
                }
            }
            Ok(None)
        }
        StepAction::Close => planned(
            provider.prepare_close(installation, fee, now)?,
            format!(
                "Close {wallet}: return what it holds to its owner {}, remove its signers and merge the account into the owner's account.",
                c.owner
            ),
        ),
    }
}

/// The receipt of the signed step with hash `hash`, once the ledger included it, read from the
/// owner's RPC endpoint and checked against the step.
fn receipt_of(
    rpc: &dyn rpc::Rpc,
    c: &WalletConfig,
    hash: &[u8; 32],
    signed: &str,
) -> Result<Option<rpc::VerifiedReceipt>> {
    let Some(receipt) = rpc::receipt_by_hash(rpc, &c.network, hash).map_err(|cause| {
        Error::uncertain(format!(
            "The lookup of the signed owner step got no usable answer ({cause}). The step stays retained: run the same request ID again."
        ))
    })?
    else {
        return Ok(None);
    };
    read(rpc::validate_receipt(&receipt, &c.network, hash))?;
    if receipt.envelope_xdr != signed {
        return Err(Error::config(
            "The receipt's envelope differs from the signed owner step",
        ));
    }
    Ok(Some(receipt))
}

/// The refusal of a step that the ledger included and failed. Its receipt stays retained.
fn failed(step: &RetainedStep) -> Error {
    Error::coded(
        OWNER_TRANSACTION_FAILED,
        format!(
            "The network included the owner step {} and failed it. Nothing changed on the wallet. Its receipt is retained: use a new request ID for a new step.",
            step.packet.transaction_hash
        ),
    )
}

/// Run one owner action on the installed wallet of `selection` without the server, under the
/// request ID `id`: see the module text. `max_fee` bounds the declared fee of each transaction,
/// in stroops. The outcome selects the same installation and lists the transactions that the
/// ledger confirmed; it lists none when the ledger already showed the result. The caller gives
/// the store of this request alone: the SDK opens it under its lock for each call.
pub(crate) fn wallet_step(
    capabilities: StepCapabilities<'_>,
    selection: &OwnerPolicy,
    id: &str,
    action: StepAction,
    max_fee: u32,
) -> Result<Outcome> {
    let StepCapabilities {
        store,
        rpc: endpoint,
        signer,
        clock,
        poll,
        confirm,
    } = capabilities;
    let rpc = endpoint.as_ref();
    if !crate::host::request::request_id_valid(id) || max_fee < 100 {
        return Err(Error::usage("Select a valid owner request ID and fee"));
    }
    if signer.account() != selection.config.owner {
        return Err(Error::config(
            "The owner key differs from the owner of this policy",
        ));
    }
    selection.validate()?;
    // A contract wallet does not close: it is refused before any read or signature.
    if action == StepAction::Close && selection.config.route != WalletRoute::Native {
        return Err(Error::unsupported(
            "A contract wallet does not close: pause it and return its funds",
        ));
    }
    let work = Work::WalletStep {
        action: action.clone(),
    };
    let identity = workflow_identity(selection, &work, max_fee)?;
    let mut record = match store.load::<Record>(id)? {
        // The saved content must still have the identity that it was saved under.
        Some(saved)
            if saved.version == 1
                && saved.request_id == id
                && saved.intent_hash == identity
                && workflow_identity(&saved.selection, &saved.work, saved.max_fee_stroops)?
                    == identity =>
        {
            saved
        }
        Some(_) => {
            return Err(Error::config(
                "Owner request ID already binds another workflow",
            ));
        }
        // No server takes part, so the record names none.
        None => Record {
            version: 1,
            request_id: id.into(),
            backend: String::new(),
            origin: String::new(),
            intent_hash: identity,
            selection: selection.clone(),
            work,
            max_fee_stroops: max_fee,
            steps: vec![],
            complete: false,
        },
    };
    let c = record.selection.config.clone();
    for step in &record.steps {
        let (unsigned, signed) = retained(&record, &action, step)?;
        if let Some(receipt) = &step.receipt {
            read(rpc::validate_receipt(
                receipt,
                &c.network,
                &unsigned.transaction_hash,
            ))?;
            if receipt.envelope_xdr != signed {
                return Err(Error::config(
                    "Owner receipt differs from its exact signed packet",
                ));
            }
            if receipt.status != OperationStatus::Confirmed {
                return Err(failed(step));
            }
        }
    }
    network(rpc, &c.network)?;
    let provider = server::Provider::from_rpc(&c.network, endpoint.clone());
    let installation = server::owner_installation(&c, &record.selection.policy.id)?;
    // Each round resolves the open step, or builds, signs and retains the next one. An action
    // needs at most two transactions; further rounds serve a step that lapsed and is built
    // again.
    for _ in 0..8 {
        if record.complete {
            break;
        }
        if let Some(index) = record.steps.iter().rposition(|s| s.receipt.is_none()) {
            let (unsigned, signed) = retained(&record, &action, &record.steps[index])?;
            let hash = unsigned.transaction_hash;
            let settle = |record: &mut Record, receipt: rpc::VerifiedReceipt| -> Result<()> {
                let confirmed = receipt.status == OperationStatus::Confirmed;
                record.steps[index].receipt = Some(receipt);
                store.save(id, record)?;
                if confirmed {
                    Ok(())
                } else {
                    Err(failed(&record.steps[index]))
                }
            };
            // A lookup first: an earlier run can have sent the step.
            if let Some(receipt) = receipt_of(rpc, &c, &hash, &signed)? {
                settle(&mut record, receipt)?;
                continue;
            }
            let sent_before = record.steps[index].submitted;
            let owner_signed =
                provider.read_owner_signed(&server::owner_packet(&unsigned)?, signed.as_bytes())?;
            let now = clock()?;
            // The rail's checks before a send. A refusal here sends nothing.
            if let Err(refused) =
                provider.validate_owner_signed(&owner_signed, Some(&installation), now)
            {
                // The refusal of a step at or past its send cutoff is final: this client never
                // sends the step again.
                let expired = refused.api_code.as_deref()
                    == Some(crate::host::runtime::OWNER_TRANSACTION_EXPIRED);
                if !sent_before {
                    // No run ever sent the step: it never left this client and is dropped. A
                    // new step is built from the ledger, in this run when the dropped one was
                    // past its cutoff, and in the next run otherwise.
                    record.steps.remove(index);
                    store.save(id, &record)?;
                    if expired {
                        continue;
                    }
                    return Err(refused);
                }
                if !expired {
                    return Err(refused);
                }
                // A possibly sent step is dropped only on the network's proof that it can no
                // longer apply.
                let since = record.steps[index].prepared_ledger.unwrap_or(0);
                if !provider.owner_step_lapsed(&owner_signed, since)? {
                    return Err(Error::uncertain(
                        "The signed owner step is past its time bound, and the network does not yet prove that it never applied. Nothing else was signed: run the same request ID again.",
                    ));
                }
                record.steps.remove(index);
                store.save(id, &record)?;
                continue;
            }
            // Retained as sent before it leaves this client, so a lost reply never frees it.
            record.steps[index].submitted = true;
            store.save(id, &record)?;
            allowit_core::client::progress::report(
                "Sending the signed owner transaction to the network",
            );
            // An error of the send leaves the bytes retained as possibly sent: the endpoint
            // took them, and its rejection does not prove that the network will never apply
            // them. The same request ID sends them again or, past their cutoff, asks the
            // network's proof.
            provider
                .broadcast_owner(&owner_signed, Some(&installation), now)
                .map_err(|mut refused| {
                    refused.message = format!(
                        "{}. The signed step stays retained: run the same request ID again.",
                        refused.message.trim_end_matches('.')
                    );
                    refused
                })?;
            allowit_core::client::progress::report("Waiting for the network to confirm");
            let mut settled = false;
            for attempt in 0..poll.attempts.max(1) {
                if attempt > 0 {
                    std::thread::sleep(poll.interval);
                }
                if let Some(receipt) = receipt_of(rpc, &c, &hash, &signed)? {
                    settle(&mut record, receipt)?;
                    settled = true;
                    break;
                }
            }
            if !settled {
                return Err(Error::uncertain(
                    "The network holds no result of the signed owner step yet. The step stays retained: run the same request ID again.",
                ));
            }
            continue;
        }
        let now = clock()?;
        // The next transaction is built from the ledger after the last one. An endpoint that
        // has not reached that ledger would show the wallet as it was before.
        let ledger = provider.current_height()?;
        let last = record
            .steps
            .iter()
            .filter_map(|s| s.receipt.as_ref())
            .map(|r| u64::from(r.ledger))
            .max();
        if last.is_some_and(|last| ledger < last) {
            return Err(Error::uncertain(
                "The RPC endpoint has not reached the ledger of the last owner step. Nothing else was signed: run the same request ID again.",
            ));
        }
        allowit_core::client::progress::report("Reading the wallet from the network");
        let Some(planned) = plan(&provider, rpc, &record, &action, &installation, now)? else {
            record.complete = true;
            store.save(id, &record)?;
            break;
        };
        let source = read(rpc::get_account(rpc, &c.owner))?;
        let unsigned = server::owner_transaction(&planned.packet)?;
        of_this_action(&record, &action, &unsigned)?;
        // The owner confirms what this transaction does before the key signs it.
        confirm(&planned.statement)?;
        // The owner's key signs the hash of the transaction that this client built. The
        // signature is checked under the owner's key and under the transaction's source, so
        // the source is the owner's account.
        let signature = read(signer.sign_hash(&unsigned.transaction_hash))?;
        read(native::signing::verify_digest(
            &c.owner,
            &unsigned.transaction_hash,
            &signature,
        ))?;
        let signed = read(native::admin::with_source_signature(
            &c.network,
            &unsigned.transaction_xdr,
            &signature,
        ))?;
        record.steps.push(RetainedStep {
            packet: Step {
                network: unsigned.network.clone(),
                action: unsigned.action.clone(),
                transaction_xdr: unsigned.transaction_xdr.clone(),
                transaction_hash: native::hex(&unsigned.transaction_hash),
                expires_at: unsigned.expires_at,
                _explorer: None,
            },
            source,
            wallet: None,
            validated_at: now,
            extend_to: None,
            signed_xdr: Some(signed),
            signature: Some(signature.to_vec()),
            submitted: false,
            receipt: None,
            prepared_ledger: Some(ledger),
        });
        store.save(id, &record)?;
    }
    if !record.complete {
        return Err(Error::uncertain(
            "The owner action retains an unfinished step; run the same request ID again",
        ));
    }
    Ok(Outcome {
        request_id: id.into(),
        state: action.state().into(),
        selection: record.selection.clone(),
        transactions: record
            .steps
            .iter()
            .map(|s| s.packet.transaction_hash.clone())
            .collect(),
        receipts: record.steps.iter().filter_map(OwnerReceipt::of).collect(),
    })
}

#[cfg(test)]
mod tests;
