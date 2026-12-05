//! One pass of an owner-signed step that a server sends, and this rail's journal of the step.
//!
//! The rail owns the order of a pass and the record that it writes; the caller owns the store
//! behind the journal and lets one pass at a time run a step (Core's
//! `RuntimeProvider::run_owner_step`). The record is this rail's own: the caller keeps its bytes
//! and reads none of them.
//!
//! A pass keeps Core's rules. Only the step's receipt, or the sequence proof that it never
//! applied and cannot ([`rpc::owner_step_end`]), ends a step that possibly left. The record says
//! "possibly sent" before the bytes leave. At its time bound a step that possibly left is closed
//! and never sent again. A lookup that fails sends nothing.
//!
//! The order of a pass:
//!
//! 1. The record is read, or started as "not sent". It binds the signed bytes and the whole
//!    installation: a record of other bytes or of another installation is refused.
//! 2. A step that possibly left is closed when the clock has reached its time bound, before any
//!    lookup, and looked up. Its receipt ends it. The clock is read again after the lookup.
//! 3. A closed step without a receipt asks the sequence proof. It lapsed; or its number is used,
//!    which the record keeps, and a later lookup that holds no record of it ends it without a
//!    result; or nothing is proven yet.
//! 4. A step that the network accepted waits for its receipt and is not sent again.
//! 5. A step that never left, or whose send was uncertain, is checked and sent. The record takes
//!    "possibly sent" before the send, and the send's answer after it.
use super::*;
use crate::host::vendors::RuntimeProvider;
use rpc::owner_observation::LifetimeEntries;

/// This rail's figure for "soon": seven days of ledgers at five seconds each.
pub(super) const SOON_LEDGERS: u32 = 7 * 17_280;
const RECORD_VERSION: u8 = 1;

/// What the record says of the step's sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Progress {
    /// The step never left, or the network did not take it and nothing of it is pending.
    NotSent,
    /// The step possibly left: a send began, and its outcome is not known.
    PossiblySent,
    /// The network accepted the step.
    Accepted,
    /// The network holds the step's receipt.
    Settled,
    /// The sequence proof showed that the step never applied and cannot.
    Lapsed,
    /// The step's number is used and no record of the step answered: it can no longer apply,
    /// and its result was not read.
    Ended,
}
/// This rail's record of one owner-signed step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StepRecord {
    version: u8,
    /// The SHA-256 of the signed step's packet: the record is of these bytes alone.
    step: String,
    /// The SHA-256 of the whole installation that the step acts on, or none for a step that
    /// leaves before its wallet is installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installation: Option<String>,
    sent: Progress,
    /// The step reached its time bound after it possibly left: it is never sent again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    closed: bool,
    /// The ledger of the read that showed the step's sequence number used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    used_at: Option<u32>,
}
impl StepRecord {
    fn possibly_sent(&self) -> bool {
        matches!(self.sent, Progress::PossiblySent | Progress::Accepted)
    }
}

/// The notice of a wallet whose instance or code passes its lifetime within
/// [`SOON_LEDGERS`] of the read's ledger. Both entries are live at that ledger.
pub(super) fn expiry_warning(entries: &LifetimeEntries) -> Vec<Warning> {
    if !(entries.instance_live && entries.code_live) {
        return Vec::new();
    }
    let until = entries.instance_live_until.min(entries.code_live_until);
    let left = until.saturating_sub(entries.ledger);
    if left >= SOON_LEDGERS {
        return Vec::new();
    }
    vec![Warning {
        code: WALLET_EXPIRES_SOON.into(),
        message: format!(
            "The wallet's contract or its code passes its lifetime on the network in {left} ledgers, at ledger {until}: about {} days. Extend the wallet's lifetime before then.",
            left / 17_280
        ),
        details: Some(serde_json::json!({
            "ledger": entries.ledger,
            "liveUntilLedger": until,
            "ledgersLeft": left,
        })),
    }]
}

/// The clock of a check or a send in a pass that began at `started` with the caller's `now`:
/// the second after `now` plus the whole seconds that the pass has taken. `now` names a whole
/// second that the caller read before the pass.
fn later(now: u64, started: std::time::Instant) -> u64 {
    now.saturating_add(1)
        .saturating_add(started.elapsed().as_secs())
}
fn save(journal: &mut dyn OwnerStepJournal, record: &StepRecord) -> Result<()> {
    journal.save(
        &serde_json::to_vec(record)
            .map_err(|_| Error::config("Cannot encode the owner step record"))?,
    )
}
fn pass(state: OwnerStepState) -> OwnerStepPass {
    OwnerStepPass {
        state,
        warnings: Vec::new(),
    }
}

impl Provider {
    pub(super) fn owner_pass(
        &self,
        journal: &mut dyn OwnerStepJournal,
        p: &OwnerSigned,
        on: Option<&Installation>,
        now: u64,
    ) -> Result<OwnerStepPass> {
        // The pass's time counts from its first statement.
        let started = std::time::Instant::now();
        let clock = || later(now, started);
        self.network(p.network())?;
        let data: OwnerSignedData = decode_packet(&p.0)?;
        let step = native::hex(&native::hash(p.bytes()));
        let installation = on.map(|i| native::hex(&native::hash(i.native_document())));
        let mut record = match journal.load()? {
            Some(bytes) => {
                let held: StepRecord = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::config("The owner step record is not this rail's"))?;
                if held.version != RECORD_VERSION {
                    return Err(Error::config(
                        "The owner step record has another version than this rail writes",
                    ));
                }
                if held.step != step {
                    return Err(Error::config(
                        "The owner step record binds other signed bytes",
                    ));
                }
                if held.installation != installation {
                    return Err(Error::config(
                        "The owner step record binds another installation",
                    ));
                }
                held
            }
            None => StepRecord {
                version: RECORD_VERSION,
                step,
                installation,
                sent: Progress::NotSent,
                closed: false,
                used_at: None,
            },
        };
        let expires_at = data.original.expires_at;
        if record.sent == Progress::Lapsed {
            return Ok(pass(OwnerStepState::Lapsed));
        }
        // A step that ended without a result is looked up once more in every pass: a receipt
        // that answers late is its result.
        if matches!(record.sent, Progress::Settled | Progress::Ended) {
            return match self.observe_owner(p)? {
                Some(receipt) => {
                    if record.sent != Progress::Settled {
                        record.sent = Progress::Settled;
                        save(journal, &record)?;
                    }
                    Ok(pass(OwnerStepState::Settled(receipt)))
                }
                None if record.sent == Progress::Ended => Ok(pass(OwnerStepState::Ended)),
                None => Err(Error::uncertain(
                    "The network did not give the receipt of a settled owner step; read again",
                )),
            };
        }
        if record.possibly_sent() {
            // The time bound is final for a step that possibly left: it closes when the clock
            // has reached the bound, before the lookup and again after it, also after a lookup
            // that failed.
            let close = |record: &mut StepRecord, journal: &mut dyn OwnerStepJournal| {
                if !record.closed && clock() >= expires_at {
                    record.closed = true;
                    save(journal, record)?;
                }
                Ok::<(), Error>(())
            };
            close(&mut record, journal)?;
            let receipt = self.observe_owner(p);
            close(&mut record, journal)?;
            if let Some(receipt) = receipt? {
                record.sent = Progress::Settled;
                save(journal, &record)?;
                return Ok(pass(OwnerStepState::Settled(receipt)));
            }
            if record.closed {
                return self.closed_step(journal, &mut record, &data);
            }
            // An accepted step waits for its receipt. On this network a lookup does not tell a
            // pending transaction from one that the network never accepted.
            if record.sent == Progress::Accepted {
                return Ok(pass(OwnerStepState::Pending));
            }
        }
        // The step never left, or its send was uncertain and no record of it answers: the same
        // signed bytes go out after the checks, and the network applies them at most once.
        let possibly_sent = record.possibly_sent();
        let entries = match self.checked_at_send(&data, on, clock()) {
            Ok(entries) => entries,
            Err(refused)
                if possibly_sent
                    && refused.api_code.as_deref() == Some(OWNER_TRANSACTION_EXPIRED) =>
            {
                record.closed = true;
                save(journal, &record)?;
                return Ok(pass(OwnerStepState::Pending));
            }
            // A step that never left keeps "not sent": the refusal of the time bound is final
            // for it, and any other refusal is of this pass.
            Err(refused) => return Err(refused),
        };
        let warnings = entries.as_ref().map(expiry_warning).unwrap_or_default();
        if !possibly_sent {
            // Recorded as possibly sent before the bytes leave.
            record.sent = Progress::PossiblySent;
            save(journal, &record)?;
        }
        match self.send_owner(&data) {
            Ok(Status::Submitted) => record.sent = Progress::Accepted,
            // The network did not take the step now and holds no record of it.
            Ok(Status::Prepared) if !possibly_sent => record.sent = Progress::NotSent,
            // Uncertain, or not taken after an earlier uncertain send: possibly sent.
            Ok(_) => {}
            // The network rejected this send, and nothing of it is pending. A step that never
            // left before is not sent; an earlier uncertain send stays possibly sent.
            Err(rejected) => {
                if !possibly_sent {
                    record.sent = Progress::NotSent;
                    save(journal, &record)?;
                } else if clock() >= expires_at {
                    record.closed = true;
                    save(journal, &record)?;
                }
                return Err(rejected);
            }
        }
        // The send took time too.
        if record.sent != Progress::NotSent && clock() >= expires_at {
            record.closed = true;
        }
        save(journal, &record)?;
        Ok(OwnerStepPass {
            state: if record.sent == Progress::NotSent {
                OwnerStepState::NotSent
            } else {
                OwnerStepState::Pending
            },
            warnings,
        })
    }

    /// A step that possibly left, is past its time bound and has no receipt: the sequence proof
    /// ends it as lapsed; a used number is kept, and a later lookup without a record of the
    /// step ends it without a result; anything else leaves it pending.
    fn closed_step(
        &self,
        journal: &mut dyn OwnerStepJournal,
        record: &mut StepRecord,
        data: &OwnerSignedData,
    ) -> Result<OwnerStepPass> {
        // What an endpoint of another network holds or lacks ends nothing.
        self.transport_network()?;
        let end = rpc::owner_step_end(self.rpc(), &data.original, record.used_at)
            .map_err(uncertain_read)?;
        Ok(pass(match end {
            rpc::StepEnd::Lapsed => {
                record.sent = Progress::Lapsed;
                save(journal, record)?;
                OwnerStepState::Lapsed
            }
            rpc::StepEnd::Ended => {
                record.sent = Progress::Ended;
                save(journal, record)?;
                OwnerStepState::Ended
            }
            rpc::StepEnd::NumberUsed { ledger } => {
                // The latest ledger at which the number was seen used: a lookup at or after it
                // decides.
                if record.used_at.is_none_or(|held| ledger > held) {
                    record.used_at = Some(ledger);
                    save(journal, record)?;
                }
                OwnerStepState::Pending
            }
            rpc::StepEnd::Open => OwnerStepState::Pending,
        }))
    }
}
