//! The owner's steps on an installed wallet that need no server: pause, resume, a return of funds
//! and the close of a wallet account. The owner's own client builds each step from the owner's
//! document and the owner's RPC endpoint, with the builders that the server's preparation uses
//! ([`RuntimeProvider::prepare_owner`]), the owner's key signs it, and the client sends it to the
//! network and reads its receipt there. Nothing here asks the Allowit server, so the owner ends
//! the agent's payments and takes the funds back while that server does not answer.
//!
//! The step is built from the owner's own inputs in this process and signed here, so no other
//! party chooses its bytes. Only a signed step is retained: a run that stopped before the
//! signature left nothing, and the next run builds the step again from the ledger. A retained
//! step is the owner's signed transaction; a run sends it again, never another one, until its
//! receipt ends it or the network proves that it can no longer apply.
use super::*;
use crate::host::runtime::OwnerAction as Prepare;
use crate::host::vendors::RuntimeProvider;
use crate::provider::{runtime::Poll, server};

/// The code of an owner step that the ledger included and failed.
const OWNER_TRANSACTION_FAILED: &str = "owner_transaction_failed";
/// The rail's code of a return from a wallet that holds nothing to return.
const NOTHING_TO_RETURN: &str = "nothing_to_return";
/// The most transactions of one owner action. A return of everything from a contract wallet of
/// another asset than XLM takes two: the asset, then the XLM that the wallet holds for its gas.
const MAX_STEPS: usize = 4;

/// What the caller lends to an owner step: its store, its RPC endpoint, the owner's key, its
/// clock and how long a run waits for the network's receipt. No key or store leaves the caller.
#[derive(Clone)]
pub struct StepCapabilities<'a> {
    pub store: &'a Store,
    pub rpc: std::sync::Arc<dyn rpc::Rpc>,
    pub signer: &'a dyn OwnerSigner,
    pub clock: &'a dyn Fn() -> Result<u64>,
    pub poll: Poll,
}

/// One owner action on an installed wallet, as the workflow record keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum StepAction {
    Pause,
    Resume,
    /// A return of `units` base units of the installed asset, stated as `amount`, to the owner.
    /// Without an amount, every spendable amount returns.
    Withdraw {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        amount: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        units: Option<i128>,
    },
    Close,
}
impl StepAction {
    /// The action of Core's request, with the amount of a return in base units.
    pub fn of(action: crate::host::owner::WalletStepAction<'_>) -> Result<Self> {
        use crate::host::owner::WalletStepAction as A;
        Ok(match action {
            A::Pause => Self::Pause,
            A::Resume => Self::Resume,
            A::Withdraw { amount: None } => Self::Withdraw {
                amount: None,
                units: None,
            },
            A::Withdraw {
                amount: Some(amount),
            } => Self::Withdraw {
                units: Some(amount_units(amount)?),
                amount: Some(amount.into()),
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
}

/// A rail error with its own text. The workflows of a server-prepared step hide the text of a
/// failed check; a step that this client builds from the ledger tells its owner what the ledger
/// or the endpoint answered.
fn read<T>(value: native::Result<T>) -> Result<T> {
    value.map_err(crate::provider::failure)
}

/// The unsigned transaction and the signed bytes of a retained step, after the checks of every
/// retained signed owner transaction: the bytes are the unsigned transaction with exactly one
/// signature, and that signature is the owner's over the transaction's hash.
fn retained(c: &WalletConfig, step: &RetainedStep) -> Result<(OwnerTransaction, String)> {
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

/// The next transaction of an owner action.
enum Next {
    /// One owner step on the wallet.
    Step(Prepare),
    /// The close of a wallet account.
    Close,
}

/// The transaction that the action still needs, by the record and by what the ledger shows now.
/// `None`: the action is done, and nothing more is signed. An action of one transaction is done
/// once the ledger confirmed that transaction; before it, the ledger says whether its result is
/// already there. A return of everything asks the ledger after each transaction.
fn remaining(
    provider: &server::Provider,
    rpc: &dyn rpc::Rpc,
    record: &Record,
    action: &StepAction,
    installation: &crate::host::runtime::Installation,
    now: u64,
) -> Result<Option<Next>> {
    let c = &record.selection.config;
    let everything = matches!(action, StepAction::Withdraw { units: None, .. });
    if !everything && !record.steps.is_empty() {
        return Ok(None);
    }
    // A wallet account that its owner closed is gone: its agent cannot pay and it holds nothing.
    // A contract wallet never closes.
    if provider.wallet_closed(installation)? {
        return match action {
            StepAction::Pause | StepAction::Close | StepAction::Withdraw { units: None, .. } => {
                Ok(None)
            }
            StepAction::Resume | StepAction::Withdraw { .. } => Err(Error::usage(
                "The wallet account is closed: it takes no owner step",
            )),
        };
    }
    Ok(match action {
        StepAction::Pause => {
            (!paused(rpc, c, now)?).then_some(Next::Step(Prepare::SetPause { paused: true }))
        }
        StepAction::Resume => {
            paused(rpc, c, now)?.then_some(Next::Step(Prepare::SetPause { paused: false }))
        }
        StepAction::Withdraw {
            units: Some(units), ..
        } => Some(Next::Step(Prepare::Recover {
            units: Some(*units),
            recipient: None,
        })),
        // Every spendable amount returns to the owner and the wallet stays. A wallet account
        // names the owner as the recipient: without one, the rail's return closes the account.
        StepAction::Withdraw { units: None, .. } => Some(Next::Step(Prepare::Recover {
            units: None,
            recipient: (c.route == WalletRoute::Native).then(|| c.owner.clone()),
        })),
        StepAction::Close => Some(Next::Close),
    })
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
/// ledger confirmed; it lists none when the ledger already showed the result.
pub fn wallet_step(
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
        let (unsigned, signed) = retained(&c, step)?;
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
    // Each round resolves the open step, or builds, signs and retains the next one. One more
    // round finds that nothing is left.
    for _ in 0..=2 * MAX_STEPS {
        if record.complete {
            break;
        }
        if let Some(index) = record.steps.iter().rposition(|s| s.receipt.is_none()) {
            let (unsigned, signed) = retained(&c, &record.steps[index])?;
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
            // Retained as sent before it leaves this client, so a lost reply never frees it.
            record.steps[index].submitted = true;
            store.save(id, &record)?;
            allowit_core::client::progress::report(
                "Sending the signed owner transaction to the network",
            );
            if let Err(refused) = provider.broadcast_owner(&owner_signed, Some(&installation), now)
            {
                // An error means that nothing of this send is pending. The rail's refusal of a
                // step at or past its send cutoff is final: this client never sends the step
                // again.
                let expired = refused.api_code.as_deref()
                    == Some(crate::host::runtime::OWNER_TRANSACTION_EXPIRED);
                if !sent_before {
                    // No earlier send exists either: the step never left this client and is
                    // dropped. A new step is built from the ledger, in this run when the
                    // dropped one was past its cutoff, and in the next run otherwise.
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
        let Some(next) = remaining(&provider, rpc, &record, &action, &installation, now)? else {
            record.complete = true;
            store.save(id, &record)?;
            break;
        };
        if record.steps.len() >= MAX_STEPS {
            return Err(Error::config(
                "The return of funds needs more transactions than one owner action sends. Run it again under a new request ID.",
            ));
        }
        let source = read(rpc::get_account(rpc, &c.owner))?;
        allowit_core::client::progress::report("Building the owner transaction from the network");
        let prepared = match next {
            Next::Close => provider.prepare_close(&installation, u64::from(max_fee), now),
            Next::Step(prepare) => {
                provider.prepare_owner(&installation, prepare, u64::from(max_fee), now)
            }
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            // A return of everything is done when the wallet holds nothing more to return.
            Err(refused)
                if matches!(action, StepAction::Withdraw { units: None, .. })
                    && provider.problem(&refused).code == NOTHING_TO_RETURN =>
            {
                record.complete = true;
                store.save(id, &record)?;
                break;
            }
            Err(refused) => return Err(refused),
        };
        let unsigned = server::owner_transaction(&prepared)?;
        let fee = server::declared_fee(&unsigned.transaction_xdr)?;
        if fee > max_fee {
            return Err(Error::usage(format!(
                "The fee limit is below the fee of {fee} stroops of this owner step"
            )));
        }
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
