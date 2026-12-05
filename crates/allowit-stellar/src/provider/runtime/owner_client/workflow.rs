//! Retained owner workflows. A session identifies the owner; only checked native intent can request a signature.
mod step;
use super::*;
use allowit_core::client::store::Store;
use native::owner_intent::{self, ExpectedOwnerIntent, OwnerAction, OwnerLimits, OwnerTransaction};
use native::{OperationStatus, WalletConfig, WalletRoute, rpc};
pub(crate) use step::{StepAction, StepCapabilities, wallet_step};

/// The server's code for a Native draft whose wallet account the owner's setup creates first.
const WALLET_SETUP_REQUIRED: &str = "wallet_setup_required";
/// The draft that a Native deployment's request ID deploys. The setup of that request binds its
/// roles and amount; this record binds the draft, so the same request ID never carries a setup
/// into another draft.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NativeDeployment {
    draft: String,
}
/// The journal key of the [`NativeDeployment`] of `request_id`, apart from its setup's record.
fn native_deployment_key(request_id: &str) -> String {
    format!(
        "native-deployment-{}",
        &native::hex(&native::hash(request_id.as_bytes()))[..32]
    )
}

/// Caller-owned capabilities. They do not transfer keys or storage authority to the SDK.
#[derive(Clone, Copy)]
pub struct OwnerCapabilities<'a> {
    pub store: &'a Store,
    pub rpc: &'a dyn rpc::Rpc,
    pub signer: &'a dyn OwnerSigner,
    pub clock: &'a dyn Fn() -> Result<u64>,
}

/// Public policy and the complete installation selected by the caller, independent of a prepared packet.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnerPolicy {
    pub policy: GeneratedPolicy,
    pub config: WalletConfig,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Outcome {
    pub request_id: String,
    pub state: String,
    pub selection: OwnerPolicy,
    pub transactions: Vec<String>,
    /// The verified receipt of each transaction in `transactions`, in the same order. It is
    /// display data: a later command that reads this document as its selection ignores it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipts: Vec<OwnerReceipt>,
}
/// What the ledger holds for one owner transaction: its action, hash, status and ledger, with
/// the explorer link of the transaction when the network has an explorer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnerReceipt {
    pub action: String,
    pub transaction_hash: String,
    pub status: OperationStatus,
    pub ledger: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explorer: Option<String>,
}
impl OwnerReceipt {
    /// The receipt of a retained step, once this client verified it against the ledger.
    fn of(step: &RetainedStep) -> Option<Self> {
        let receipt = step.receipt.as_ref()?;
        Some(Self {
            action: step.packet.action.clone(),
            transaction_hash: step.packet.transaction_hash.clone(),
            status: receipt.status.clone(),
            ledger: receipt.ledger,
            explorer: crate::provider::server_owner::explorer_link(
                &step.packet.network,
                "tx",
                &step.packet.transaction_hash,
            ),
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum Work {
    /// One owner transaction that creates the wallet and funds it: `units` of the installed
    /// asset and `fee_asset_units` of XLM. The server uploads the code before.
    Deploy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        amount: Option<String>,
        units: i128,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fee_asset_amount: Option<String>,
        fee_asset_units: i128,
    },
    Fund {
        amount: String,
        units: i128,
    },
    /// A params update over the configuration revision that `update` expects.
    UpdateParams {
        update: crate::host::runtime::ParamsUpdate,
    },
    /// One owner action on the installed wallet that this client builds, signs and sends
    /// itself ([`step::wallet_step`]). No server prepares or sends its transactions.
    WalletStep {
        action: StepAction,
    },
}
/// The selection after a confirmed params update: the same policy and wallet with the new
/// params in the installation and in the portable binding.
fn updated_selection(
    selection: &OwnerPolicy,
    update: &crate::host::runtime::ParamsUpdate,
) -> Result<OwnerPolicy> {
    let mut next = selection.clone();
    next.config = crate::provider::params_update::updated_config(&selection.config, update)?;
    let portable = &mut next.policy.runtime.instance_binding.portable;
    portable.params = next.config.params.clone();
    portable.params_hash = crate::host::authoring::canonical_digest(&portable.params)?;
    next.validate()?;
    Ok(next)
}
/// The selection after an owner update of a keypair wallet's policy: the same account, roles
/// and source with the new params. The module identity of a keypair wallet names its params,
/// so it changes with them, and the owner approves the new source binding.
fn updated_keypair_selection(
    selection: &OwnerPolicy,
    update: &crate::host::runtime::ParamsUpdate,
) -> Result<OwnerPolicy> {
    let mut next = selection.clone();
    let portable = &mut next.policy.runtime.instance_binding.portable;
    let tier = match portable.tier.as_str() {
        "simple" => native::PolicyTier::Simple,
        "standard" => native::PolicyTier::Common,
        "custom" => native::PolicyTier::Custom,
        _ => return Err(Error::config("Invalid portable policy tier")),
    };
    next.config.params =
        crate::provider::params_update::next_keypair_params(&selection.config, tier, update)?;
    portable.params = next.config.params.clone();
    portable.params_hash = crate::host::authoring::canonical_digest(&portable.params)?;
    let identity = crate::host::authoring::portable_identity(
        &portable.language,
        &portable.tier,
        &portable.rules,
        &portable.source_hash,
        &portable.params_hash,
    )?;
    next.config.module_digest = checked(native::unhex(&identity))?;
    next.policy.runtime.instance_binding.module_digest = identity;
    next.validate()?;
    Ok(next)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Step {
    network: String,
    action: String,
    #[serde(rename = "payload")]
    transaction_xdr: String,
    transaction_hash: String,
    expires_at: u64,
    // Server explorer links are display-only and are never persisted or trusted.
    #[serde(default, skip_serializing)]
    #[serde(rename = "explorer")]
    _explorer: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RetainedStep {
    packet: Step,
    source: native::AccountState,
    /// The keypair wallet account as the caller read it, for an owner action on that account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wallet: Option<native::AccountState>,
    validated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    extend_to: Option<u32>,
    signed_xdr: Option<String>,
    signature: Option<Vec<u8>>,
    submitted: bool,
    receipt: Option<rpc::VerifiedReceipt>,
    /// The RPC's latest ledger when this client prepared the step, for a step that it sends
    /// itself: the history from that ledger on can prove that the step never applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prepared_ledger: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    version: u8,
    request_id: String,
    backend: String,
    origin: String,
    intent_hash: String,
    selection: OwnerPolicy,
    work: Work,
    max_fee_stroops: u32,
    steps: Vec<RetainedStep>,
    complete: bool,
}

fn checked<T>(value: native::Result<T>) -> Result<T> {
    value.map_err(|error| {
        // A missing account keeps the message and the code of its role: the owner funds an
        // address, sets up a new wallet, or the operator configures the sending account. Any
        // other failure stays one validation failure.
        if rpc::missing_account_code(&error).is_some() {
            crate::provider::failure(error)
        } else {
            Error::config("Native owner intent or chain observation failed validation")
        }
    })
}
/// The identity of a workflow: its selection, its work and its fee ceiling.
fn workflow_identity(selection: &OwnerPolicy, work: &Work, max_fee: u32) -> Result<String> {
    intent_hash(&json!({"selection":selection,"work":work,"maxFeeStroops":max_fee}))
}
fn intent_hash(value: &impl Serialize) -> Result<String> {
    serde_json_canonicalizer::to_vec(value)
        .map(|b| allowit_core::digest(&b))
        .map_err(|_| Error::config("Cannot encode owner workflow identity"))
}
pub fn wallet_salt(instance: &[u8; 32]) -> [u8; 32] {
    native::admin::wallet_salt(instance)
}

impl OwnerPolicy {
    pub fn validate(&self) -> Result<()> {
        let c = &self.config;
        let p = &self.policy;
        let b = &p.runtime.instance_binding;
        roles(&c.owner, &c.agent, &c.server)?;
        checked(native::validate_config(c))?;
        let target = if b.template == Some(true) {
            Target::NewWallet
        } else {
            Target::Installation(b.deployment_id.clone())
        };
        let request = GenerateRequest {
            prompt: p.original_intent.clone(),
            network: p.network.clone(),
            profile: p.runtime.wallet.profile.clone(),
            target,
            wallet_kind: None,
        };
        validate_generated(p, &request, &p.network, &p.runtime.wallet.kind)?;
        if c.network != p.network
            || c.policy_instance != checked(native::unhex(&b.policy_instance))?
            || c.policy_source != p.code
            || native::hex(&c.source_hash) != p.source_hash
            || c.asset != b.asset
            || c.asset_symbol != b.asset_symbol
            || c.asset_issuer != b.asset_issuer
            || c.max_fee_stroops != b.max_fee_stroops
            || c.params != b.portable.params
            || c.tier != b.tier
            || (c.route == WalletRoute::Native
                && (c.wallet != b.wallet || native::hex(&c.module_digest) != b.module_digest))
            || (c.route == WalletRoute::Native
                && (c.source_digest != [0; 32]
                    || (!c.rules.is_empty() && c.rules != b.portable.rules)))
            || !b.portable.unresolved.is_empty()
        {
            return Err(Error::config(
                "Public owner selection differs from its source, params or native binding",
            ));
        }
        Ok(())
    }
}
fn roles(owner: &str, agent: &str, server: &str) -> Result<()> {
    for key in [owner, agent, server] {
        checked(native::account_key(key))?;
    }
    if owner == agent || owner == server || agent == server {
        return Err(Error::usage(
            "Owner, agent and server must be distinct G accounts",
        ));
    }
    Ok(())
}
/// Derive every constructor field from the reviewed public draft and reviewed executable.
/// A host compilation report is not a Wasm identity or publication proof.
pub fn deployment_policy(
    policy: GeneratedPolicy,
    owner: &str,
    agent: &str,
    server: &str,
    wasm: &[u8],
) -> Result<OwnerPolicy> {
    roles(owner, agent, server)?;
    let request = GenerateRequest {
        prompt: policy.original_intent.clone(),
        network: policy.network.clone(),
        profile: policy.runtime.wallet.profile.clone(),
        target: Target::NewWallet,
        wallet_kind: None,
    };
    validate_generated(&policy, &request, &policy.network, "contract-wallet")?;
    let b = &policy.runtime.instance_binding;
    if !b.portable.unresolved.is_empty() {
        return Err(Error::usage(
            "Supply unresolved owner params before deployment",
        ));
    }
    let instance = checked(native::unhex(&b.policy_instance))?;
    let tier = b
        .tier
        .ok_or_else(|| Error::usage("Select the wallet tier"))?;
    let module = checked(native::admin::check_wallet_code(wasm))?;
    let rules = checked(native::policy::tier_rules(tier, &policy.code))?;
    let config = WalletConfig {
        network: policy.network.clone(),
        policy_instance: instance,
        wallet: checked(native::admin::wallet_address(
            &policy.network,
            owner,
            &wallet_salt(&instance),
        ))?,
        owner: owner.into(),
        agent: agent.into(),
        server: server.into(),
        route: WalletRoute::PolicyWallet,
        tier: Some(tier),
        language: native::PolicyLanguage::Portable,
        rules: rules.clone(),
        params: b.portable.params.clone(),
        source_digest: checked(native::policy::installed_source_digest(
            tier,
            &module,
            &b.asset,
            &rules,
            &policy.code,
        ))?,
        asset: b.asset.clone(),
        asset_symbol: b.asset_symbol.clone(),
        asset_issuer: b.asset_issuer.clone(),
        policy_source: policy.code.clone(),
        source_hash: native::hash(policy.code.as_bytes()),
        module_digest: module,
        max_fee_stroops: b.max_fee_stroops,
    };
    checked(native::validate_config(&config))?;
    Ok(OwnerPolicy { policy, config })
}
/// Bind a generated classic policy to explicit operator-provisioned native custody roles.
pub fn native_policy(
    policy: GeneratedPolicy,
    owner: &str,
    agent: &str,
    server: &str,
) -> Result<OwnerPolicy> {
    roles(owner, agent, server)?;
    let b = &policy.runtime.instance_binding;
    if b.template == Some(true) {
        return Err(Error::usage(
            "This Native draft has no wallet account yet. Deploy it first: the deployment creates and funds the account and binds the draft to it",
        ));
    }
    let request = GenerateRequest {
        prompt: policy.original_intent.clone(),
        network: policy.network.clone(),
        profile: policy.runtime.wallet.profile.clone(),
        target: Target::Installation(b.deployment_id.clone()),
        wallet_kind: None,
    };
    validate_generated(&policy, &request, &policy.network, "owner-wallet")?;
    let config = WalletConfig {
        network: policy.network.clone(),
        policy_instance: checked(native::unhex(&b.policy_instance))?,
        wallet: b.wallet.clone(),
        owner: owner.into(),
        agent: agent.into(),
        server: server.into(),
        route: WalletRoute::Native,
        tier: None,
        language: native::PolicyLanguage::Portable,
        rules: Vec::new(),
        params: b.portable.params.clone(),
        source_digest: [0; 32],
        asset: b.asset.clone(),
        asset_symbol: b.asset_symbol.clone(),
        asset_issuer: b.asset_issuer.clone(),
        policy_source: policy.code.clone(),
        source_hash: native::hash(policy.code.as_bytes()),
        module_digest: checked(native::unhex(&b.module_digest))?,
        max_fee_stroops: b.max_fee_stroops,
    };
    checked(native::validate_config(&config))?;
    Ok(OwnerPolicy { policy, config })
}
/// Convert a positive decimal asset amount to exact seven-decimal base units without floating point.
pub fn amount_units(amount: &str) -> Result<i128> {
    let (whole, fraction) = amount.split_once('.').unwrap_or((amount, ""));
    if whole.is_empty()
        || whole.len() > 32
        || fraction.len() > 7
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err(Error::usage(
            "Enter a positive amount with at most seven decimal places",
        ));
    }
    let units = whole
        .parse::<i128>()
        .ok()
        .and_then(|v| v.checked_mul(10_000_000))
        .and_then(|v| {
            fraction
                .parse::<i128>()
                .ok()
                .or(Some(0))
                .and_then(|f| f.checked_mul(10_i128.pow(7 - fraction.len() as u32)))
                .and_then(|f| v.checked_add(f))
        })
        .filter(|v| *v > 0);
    units.ok_or_else(|| Error::usage("Asset amount exceeds the supported positive range"))
}
pub(crate) fn network(rpc: &dyn rpc::Rpc, selected: &str) -> Result<()> {
    if checked(rpc.call("getNetwork", json!({})))?["passphrase"]
        != checked(native::passphrase(selected))?
    {
        return Err(Error::config(
            "Owner RPC network differs from the selected policy",
        ));
    }
    Ok(())
}
fn expected(record: &Record, step: &RetainedStep) -> Result<ExpectedOwnerIntent> {
    let c = &record.selection.config;
    let action = match (&record.work, step.packet.action.as_str()) {
        // The owner signs no upload: the server uploads the code with its own account.
        (
            Work::Deploy {
                units,
                fee_asset_units,
                ..
            },
            "create_wallet",
        ) => OwnerAction::CreateWallet {
            config: Box::new(c.clone()),
            salt: wallet_salt(&c.policy_instance),
            funding: checked(native::admin::creation_funding(c, *units, *fee_asset_units))?,
        },
        (Work::Fund { units, .. }, "fund") if c.route == WalletRoute::Native => {
            OwnerAction::Wallet {
                owner_state: step.source.clone(),
                wallet_state: step.wallet.clone().ok_or_else(|| {
                    Error::config("Retained wallet funding has no independently read wallet")
                })?,
                agent: c.agent.clone(),
                engine: c.server.clone(),
                action: native::owner::WalletAction::Fund {
                    units: i64::try_from(*units)
                        .map_err(|_| Error::usage("The amount exceeds the native range"))?,
                },
                asset_symbol: c.asset_symbol.clone(),
                asset_issuer: c.asset_issuer.clone(),
            }
        }
        (Work::Fund { units, .. }, "fund") => OwnerAction::Fund {
            asset: c.asset.clone(),
            from: c.owner.clone(),
            to: c.wallet.clone(),
            amount: *units,
        },
        (Work::UpdateParams { update }, crate::provider::params_update::ACTION) => {
            OwnerAction::UpdatePolicy {
                wallet: c.wallet.clone(),
                deployment: Box::new(crate::provider::params_update::deployment(c, update)?),
                version: crate::provider::params_update::next_version(
                    update.expected_revision.ok_or_else(|| {
                        Error::config("Retained params update names no configuration revision")
                    })?,
                )?
                .0,
            }
        }
        (_, "extend") => OwnerAction::Extend {
            wallet: c.wallet.clone(),
            wasm_hash: c.module_digest,
            extend_to: step.extend_to.ok_or_else(|| {
                Error::config("Retained lifetime extension has no independently selected target")
            })?,
        },
        _ => {
            return Err(Error::config(
                "Prepared owner action differs from the retained caller intent",
            ));
        }
    };
    Ok(ExpectedOwnerIntent {
        limits: OwnerLimits {
            network: c.network.clone(),
            owner: c.owner.clone(),
            next_sequence: step
                .source
                .sequence
                .checked_add(1)
                .ok_or_else(|| Error::config("Owner sequence overflow"))?,
            max_fee_stroops: record.max_fee_stroops,
            valid_until: step
                .validated_at
                .checked_add(300)
                .ok_or_else(|| Error::config("Owner validity overflow"))?,
        },
        action,
    })
}
fn packet(step: &Step) -> Result<OwnerTransaction> {
    Ok(OwnerTransaction {
        network: step.network.clone(),
        action: step.action.clone(),
        transaction_xdr: step.transaction_xdr.clone(),
        transaction_hash: checked(native::unhex(&step.transaction_hash))?,
        expires_at: step.expires_at,
    })
}
fn verify_retained(record: &Record, step: &RetainedStep) -> Result<()> {
    let (Some(signed), Some(signature)) = (&step.signed_xdr, &step.signature) else {
        return Err(Error::config("Retained owner signature is incomplete"));
    };
    let signature: [u8; 64] = signature
        .clone()
        .try_into()
        .map_err(|_| Error::config("Invalid retained owner signature"))?;
    let proof = checked(owner_intent::validate_owner_transaction(
        &packet(&step.packet)?,
        &expected(record, step)?,
        step.validated_at,
    ))?;
    let exact = checked(proof.sign_with(step.validated_at, |_| Ok(signature)))?;
    if exact != *signed {
        return Err(Error::config("Retained signed owner bytes changed"));
    }
    Ok(())
}
impl OwnerClient {
    /// Create and fund the wallet with one owner signature, retaining the packet and the
    /// signature before submission. `amount` is the installed asset and `fee_asset_amount` the
    /// XLM from which the wallet repays network fees, as decimal text.
    pub fn deploy(
        &self,
        capabilities: OwnerCapabilities<'_>,
        selection: &OwnerPolicy,
        request_id: &str,
        amount: Option<&str>,
        fee_asset_amount: Option<&str>,
        max_fee_stroops: u32,
    ) -> Result<Outcome> {
        let units = |amount: Option<&str>| amount.map_or(Ok(0), amount_units);
        let work = Work::Deploy {
            amount: amount.map(str::to_owned),
            units: units(amount)?,
            fee_asset_amount: fee_asset_amount.map(str::to_owned),
            fee_asset_units: units(fee_asset_amount)?,
        };
        // The funding is checked against the installation before the server is asked.
        if let Work::Deploy {
            units,
            fee_asset_units,
            ..
        } = &work
        {
            checked(native::admin::creation_funding(
                &selection.config,
                *units,
                *fee_asset_units,
            ))?;
        }
        self.run_owner(capabilities, selection, request_id, work, max_fee_stroops)
    }
    pub fn fund(
        &self,
        capabilities: OwnerCapabilities<'_>,
        selection: &OwnerPolicy,
        request_id: &str,
        amount: &str,
        max_fee_stroops: u32,
    ) -> Result<Outcome> {
        self.run_owner(
            capabilities,
            selection,
            request_id,
            Work::Fund {
                amount: amount.into(),
                units: amount_units(amount)?,
            },
            max_fee_stroops,
        )
    }
    /// Change installed params with one owner signature. The packet is reconstructed from the
    /// owner's document and RPC: the installed roles, source binding and code with the new
    /// params at the next configuration revision. A resumed request keeps the revision that
    /// its first run read, so the saved signed step stays the only one.
    pub fn update_params(
        &self,
        capabilities: OwnerCapabilities<'_>,
        selection: &OwnerPolicy,
        request_id: &str,
        update: &crate::host::runtime::ParamsUpdate,
        max_fee_stroops: u32,
    ) -> Result<Outcome> {
        use crate::provider::params_update;
        if !crate::host::request::request_id_valid(request_id) {
            return Err(Error::usage("Select a valid owner request ID"));
        }
        // The update must be valid for this installation before anything is read or saved.
        if update.policy_id != selection.policy.id {
            return Err(Error::config(
                "The params update names another policy than this installation",
            ));
        }
        if selection.config.route == WalletRoute::Native {
            return self.update_keypair_params(capabilities, selection, request_id, update);
        }
        params_update::next_params(&selection.config, update)?;
        let saved = capabilities
            .store
            .load::<Value>(request_id)?
            .and_then(|value| serde_json::from_value::<Record>(value).ok())
            .and_then(|record| match record.work {
                Work::UpdateParams { update: saved }
                    if saved.policy_id == update.policy_id
                        && saved.changes == update.changes
                        && update
                            .expected_revision
                            .is_none_or(|expected| saved.expected_revision == Some(expected)) =>
                {
                    Some(Work::UpdateParams { update: saved })
                }
                _ => None,
            });
        let work = match saved {
            Some(work) => work,
            None => {
                network(capabilities.rpc, &selection.config.network)?;
                let installed =
                    params_update::installed(capabilities.rpc, &selection.config, update)?;
                Work::UpdateParams {
                    update: crate::host::runtime::ParamsUpdate {
                        expected_revision: Some(installed.revision),
                        ..update.clone()
                    },
                }
            }
        };
        self.run_owner(capabilities, selection, request_id, work, max_fee_stroops)
    }
    /// Change the params of a keypair wallet's policy with one owner signature and no ledger
    /// step. The account holds no params: the server enforces them, so the owner approves the
    /// new source binding, as at activation. The message is built here from the owner's own
    /// document and the changes; the server's message must equal it before the owner signs.
    /// The request ID then exports the updated installation, as an activation ID does.
    fn update_keypair_params(
        &self,
        capabilities: OwnerCapabilities<'_>,
        selection: &OwnerPolicy,
        id: &str,
        update: &crate::host::runtime::ParamsUpdate,
    ) -> Result<Outcome> {
        let OwnerCapabilities {
            store,
            rpc,
            signer,
            clock,
        } = capabilities;
        if signer.account() != self.session.owner()
            || selection.config.owner != self.session.owner()
        {
            return Err(Error::usage(
                "Select the policy of this owner for the update",
            ));
        }
        selection.validate()?;
        let updated = updated_keypair_selection(selection, update)?;
        let payload = approval_payload(&updated)?;
        let message = super::super::consent::message(&payload)?;
        let identity = intent_hash(&json!({"selection":updated,"message":message}))?;
        let mut record = match store.load::<Activation>(id)? {
            Some(saved)
                if saved.backend == self.session.backend()
                    && saved.origin == self.session.origin()
                    && saved.identity == identity =>
            {
                saved
            }
            Some(_) => {
                return Err(Error::config(
                    "Owner request ID already binds another workflow",
                ));
            }
            None => Activation {
                backend: self.session.backend().to_owned(),
                origin: self.session.origin().to_owned(),
                identity,
                signature: None,
                completed: false,
            },
        };
        store.save(id, &record)?;
        let outcome = |selection: OwnerPolicy| Outcome {
            request_id: id.into(),
            state: "updated".into(),
            selection,
            transactions: vec![],
            receipts: vec![],
        };
        if record.completed {
            return Ok(outcome(updated));
        }
        network(rpc, &selection.config.network)?;
        // The owner is the account's administrator: only then does its signature approve.
        let account = checked(rpc::get_wallet_account(rpc, &selection.config.wallet))?;
        checked(account.wallet_status(
            &selection.config.owner,
            &selection.config.agent,
            &selection.config.server,
        ))?;
        checked(account.validate_signer_quorum(&[self.session.owner()], account.high_threshold))?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Consent {
            payload: Value,
            message: String,
            method: String,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Prepared {
            policy_id: String,
            approval: Option<Consent>,
        }
        // The server prepares the approval of exactly the locally selected update, or nothing
        // is signed.
        let prepare = || -> Result<()> {
            allowit_core::client::progress::report(
                "Preparing the source approval with the Allowit server",
            );
            let prepared: Prepared = self.session.owner_request(
                Method::Post,
                "/api/native/owner/prepare",
                Some(&json!({"policyId":selection.policy.id,
                    "action":crate::provider::params_update::ACTION,
                    "params":update.changes,
                    "expectedRevision":update.expected_revision})),
                clock()?,
                false,
            )?;
            let consent = prepared.approval.ok_or_else(|| {
                Error::config("The server prepared no source approval for this keypair wallet")
            })?;
            if prepared.policy_id != selection.policy.id
                || consent.payload != payload
                || consent.message != message
                || consent.method != "sep53"
            {
                return Err(Error::config(
                    "Source consent differs from the exact locally selected update",
                ));
            }
            Ok(())
        };
        let digest = native::signing::signed_message_digest(&message);
        // A retained signature means that an earlier run may already have settled the update:
        // its submission is resumed first, and the server is asked to prepare again only when
        // it no longer holds that approval.
        let resumed = record.signature.is_some();
        if !resumed {
            prepare()?;
            let signature = signer
                .sign_hash(&digest)
                .map_err(|_| Error::config("Owner source signer failed"))?;
            checked(native::signing::verify_digest(
                self.session.owner(),
                &digest,
                &signature,
            ))?;
            record.signature = Some(native::DetachedSignature {
                signer: self.session.owner().to_owned(),
                signature: signature.to_vec(),
            });
            store.save(id, &record)?;
        }
        let signature = record
            .signature
            .as_ref()
            .filter(|signature| signature.signer == self.session.owner())
            .ok_or_else(|| Error::config("Retained source-consent signer differs"))?;
        checked(native::signing::verify_digest(
            self.session.owner(),
            &digest,
            &signature.signature,
        ))?;
        let submit = || -> Result<Value> {
            self.session.owner_request(
                Method::Post,
                "/api/native/owner/submit",
                Some(&json!({"policyId":selection.policy.id,"payload":message,"sourceApproval":[signature]})),
                clock()?,
                true,
            )
        };
        let response = match submit() {
            // The server holds no such approval any more, or the approval expired, and none
            // settled: prepare the same update again and submit the retained signature for it.
            Err(error) if resumed && approval_gone(&error) => {
                prepare()?;
                submit()
            }
            result => result,
        }
        .map_err(submit_refusal)?;
        if response["status"] != "confirmed"
            || response["action"] != crate::provider::params_update::ACTION
        {
            return Err(Error::uncertain(
                "The source approval has no confirmed result; retain the workflow",
            ));
        }
        record.completed = true;
        store.save(id, &record)?;
        Ok(outcome(updated))
    }
    fn run_owner(
        &self,
        capabilities: OwnerCapabilities<'_>,
        selection: &OwnerPolicy,
        id: &str,
        work: Work,
        max_fee: u32,
    ) -> Result<Outcome> {
        let OwnerCapabilities {
            store,
            rpc,
            signer,
            clock,
        } = capabilities;
        if !crate::host::request::request_id_valid(id)
            || max_fee < 100
            // A keypair wallet takes funding here. Its owner creates it with the wallet setup.
            || !(selection.config.route == WalletRoute::PolicyWallet
                || (selection.config.route == WalletRoute::Native
                    && matches!(work, Work::Fund { .. })))
            || signer.account() != self.session.owner()
            || selection.config.owner != self.session.owner()
        {
            return Err(Error::usage(
                "Select a valid owner request, fee and policy wallet binding",
            ));
        }
        selection.validate()?;
        let identity = workflow_identity(selection, &work, max_fee)?;
        let mut record = match store.load::<Record>(id)? {
            Some(saved)
                if saved.version == 1
                    && saved.request_id == id
                    && saved.backend == self.session.backend()
                    && saved.origin == self.session.origin()
                    // The saved content must still have the identity it was saved under: a record
                    // whose work or selection was edited does not resume.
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
            None => Record {
                version: 1,
                request_id: id.into(),
                backend: self.session.backend().to_owned(),
                origin: self.session.origin().to_owned(),
                intent_hash: identity,
                selection: selection.clone(),
                work,
                max_fee_stroops: max_fee,
                steps: vec![],
                complete: false,
            },
        };
        let selection = &record.selection.clone();
        for step in &record.steps {
            if step.signed_xdr.is_some() {
                verify_retained(&record, step)?;
            }
            if let Some(receipt) = &step.receipt {
                let hash = checked(native::unhex(&step.packet.transaction_hash))?;
                checked(rpc::validate_receipt(
                    receipt,
                    &selection.config.network,
                    &hash,
                ))?;
                if receipt.status == OperationStatus::Failed {
                    return Err(Error::api(
                        409,
                        "The original owner transaction failed; retain its receipt",
                    ));
                }
            }
        }
        store.save(id, &record)?;
        network(rpc, &selection.config.network)?;
        for _ in 0..4 {
            if record.complete {
                break;
            }
            if record.steps.last().is_none_or(|s| s.receipt.is_some()) {
                if record.steps.last().is_some_and(|s| {
                    matches!(
                        s.packet.action.as_str(),
                        "fund" | crate::provider::params_update::ACTION
                    )
                }) {
                    record.complete = true;
                    store.save(id, &record)?;
                    break;
                }
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct Prepared {
                    policy_id: String,
                    step: Option<Step>,
                    #[serde(default)]
                    warnings: Value,
                }
                let (path, body) = match &record.work {
                    Work::Deploy {
                        amount,
                        fee_asset_amount,
                        ..
                    } => {
                        let mut body =
                            json!({"policyId":selection.policy.id,"agent":selection.config.agent});
                        if let Some(amount) = amount {
                            body["amount"] = json!(amount);
                        }
                        if let Some(amount) = fee_asset_amount {
                            body["feeAssetAmount"] = json!(amount);
                        }
                        ("/api/native/deploy/prepare", body)
                    }
                    Work::Fund { amount, .. } => (
                        "/api/native/owner/prepare",
                        json!({"policyId":selection.policy.id,"action":"fund","amount":amount}),
                    ),
                    Work::UpdateParams { update, .. } => (
                        "/api/native/owner/prepare",
                        json!({"policyId":selection.policy.id,
                            "action":crate::provider::params_update::ACTION,
                            "params":update.changes,
                            "expectedRevision":update.expected_revision}),
                    ),
                    // The server prepares no step of this work: its own workflow builds them.
                    Work::WalletStep { .. } => {
                        return Err(Error::config(
                            "Owner request ID already binds another workflow",
                        ));
                    }
                };
                allowit_core::client::progress::report(
                    "Preparing the owner transaction with the Allowit server",
                );
                let response: Prepared = self
                    .session
                    .owner_request(Method::Post, path, Some(&body), clock()?, true)
                    .map_err(prepare_refusal)?;
                if response.policy_id != selection.policy.id {
                    return Err(Error::config("Owner preparation selected another policy"));
                }
                report_warnings(&response.warnings);
                let Some(step) = response.step else {
                    if !matches!(record.work, Work::Deploy { .. }) {
                        return Err(Error::uncertain(
                            "Owner preparation omitted its transaction",
                        ));
                    }
                    self.verify_binding(selection, rpc)?;
                    record.complete = true;
                    store.save(id, &record)?;
                    break;
                };
                if record
                    .steps
                    .iter()
                    .any(|saved| saved.packet.action == step.action)
                {
                    return Err(Error::config(
                        "Deployment preparation repeated an already retained action",
                    ));
                }
                let source = checked(rpc::get_owner_account(rpc, self.session.owner()))?;
                if selection.config.route == WalletRoute::Native {
                    // The owner's account is not the wallet: its own key must pay alone, as
                    // the wallet setup requires. A policy wallet owner is its master key only.
                    checked(native::owner::check_owner_source(&source))?;
                } else {
                    checked(source.validate_owner_only())?;
                }
                let extend_to = if step.action == "extend" {
                    let live = checked(rpc::wallet_lifetime(
                        rpc,
                        &selection.config.network,
                        &selection.config.wallet,
                        &selection.config.module_digest,
                    ))?;
                    if !checked(live.needs_renewal())? {
                        return Err(Error::config(
                            "Current wallet lifetime does not require renewal",
                        ));
                    }
                    Some(checked(live.extend_to())?)
                } else {
                    None
                };
                let wallet = if selection.config.route == WalletRoute::Native {
                    Some(checked(rpc::get_wallet_account(
                        rpc,
                        &selection.config.wallet,
                    ))?)
                } else {
                    None
                };
                let retained = RetainedStep {
                    extend_to,
                    wallet,
                    packet: step,
                    source,
                    validated_at: clock()?,
                    signed_xdr: None,
                    signature: None,
                    submitted: false,
                    receipt: None,
                    prepared_ledger: None,
                };
                checked(owner_intent::validate_owner_transaction(
                    &packet(&retained.packet)?,
                    &expected(&record, &retained)?,
                    retained.validated_at,
                ))?;
                record.steps.push(retained);
                store.save(id, &record)?;
            }
            let index = record.steps.len() - 1;
            if record.steps[index].signed_xdr.is_none() {
                let step = &record.steps[index];
                let current = checked(rpc::get_owner_account(rpc, self.session.owner()))?;
                if current != step.source {
                    return Err(Error::config(
                        "Owner account changed before signing; retain the original intent",
                    ));
                }
                if let Some(target) = step.extend_to {
                    let live = checked(rpc::wallet_lifetime(
                        rpc,
                        &selection.config.network,
                        &selection.config.wallet,
                        &selection.config.module_digest,
                    ))?;
                    if checked(live.extend_to())? != target || !checked(live.needs_renewal())? {
                        return Err(Error::config(
                            "Wallet lifetime changed before signing. Retain the original extension intent.",
                        ));
                    }
                }
                if !matches!(record.work, Work::Deploy { .. }) {
                    self.verify_binding(selection, rpc)?;
                }
                let now = clock()?;
                if now < step.validated_at {
                    return Err(Error::config("Clock moved backwards before owner signing"));
                }
                let proof = checked(owner_intent::validate_owner_transaction(
                    &packet(&step.packet)?,
                    &expected(&record, step)?,
                    now,
                ))?;
                let mut signature = None;
                let signed = checked(proof.sign_with(clock()?, |digest| {
                    let result = signer.sign_hash(digest)?;
                    signature = Some(result.to_vec());
                    Ok(result)
                }))?;
                record.steps[index].signed_xdr = Some(signed);
                record.steps[index].signature = signature;
                store.save(id, &record)?;
            }
            verify_retained(&record, &record.steps[index])?;
            if !matches!(record.work, Work::Deploy { .. }) && !record.steps[index].submitted {
                self.verify_binding(selection, rpc)?;
            }
            let hash = checked(native::unhex(&record.steps[index].packet.transaction_hash))?;
            let observed =
                rpc::receipt_by_hash(rpc, &selection.config.network, &hash).map_err(|_| {
                    Error::uncertain(
                        "The original owner receipt is unavailable; retain this workflow ID",
                    )
                })?;
            if let Some(receipt) = &observed {
                checked(rpc::validate_receipt(
                    receipt,
                    &selection.config.network,
                    &hash,
                ))?;
                if receipt.status != OperationStatus::Confirmed {
                    record.steps[index].receipt = observed;
                    store.save(id, &record)?;
                    return Err(Error::api(
                        409,
                        "The original owner transaction failed; retain its receipt",
                    ));
                }
            } else if record.steps[index].submitted {
                let current = checked(rpc::get_owner_account(rpc, self.session.owner()))?;
                if clock()? >= record.steps[index].packet.expires_at
                    || current.sequence != record.steps[index].source.sequence
                {
                    return Err(Error::uncertain(
                        "The original owner transaction remains unresolved; no replacement was signed",
                    ));
                }
            }
            if clock()? < record.steps[index].validated_at
                || (observed.is_none() && clock()? >= record.steps[index].packet.expires_at)
            {
                return Err(Error::uncertain(
                    "Owner packet is no longer current; retain its original identity",
                ));
            }
            record.steps[index].submitted = true;
            store.save(id, &record)?;
            let signed = record.steps[index]
                .signed_xdr
                .as_ref()
                .expect("retained signed owner packet");
            allowit_core::client::progress::report(
                "Submitting the signed owner transaction and waiting for the network",
            );
            let response: Value = self
                .session
                .owner_request(
                    Method::Post,
                    "/api/native/owner/submit",
                    Some(&json!({"policyId":selection.policy.id,"payload":signed})),
                    clock()?,
                    true,
                )
                .map_err(|refused| {
                    // A refusal can carry the notices too, as the answer of a pending step.
                    report_warnings(refusal_warnings(&refused));
                    submit_refusal(refused)
                })?;
            report_warnings(&response["warnings"]);
            if response["transactionHash"] != native::hex(&hash)
                || response["status"] != "confirmed"
            {
                return Err(Error::uncertain(
                    "Owner submission has no matching confirmed receipt; retain the workflow",
                ));
            }
            allowit_core::client::progress::report("Reading the owner receipt from the network");
            let receipt = checked(rpc::receipt_by_hash(rpc, &selection.config.network, &hash))?
                .ok_or_else(|| {
                    Error::uncertain("Owner receipt is not yet independently available")
                })?;
            checked(rpc::validate_receipt(
                &receipt,
                &selection.config.network,
                &hash,
            ))?;
            if receipt.status != OperationStatus::Confirmed
                || record.steps[index].signed_xdr.as_deref() != Some(&receipt.envelope_xdr)
            {
                return Err(Error::api(
                    409,
                    "The original owner transaction failed or its receipt envelope differs",
                ));
            }
            record.steps[index].receipt = Some(receipt);
            store.save(id, &record)?;
        }
        for step in &record.steps {
            verify_retained(&record, step)?;
            if let Some(receipt) = &step.receipt {
                let hash = checked(native::unhex(&step.packet.transaction_hash))?;
                checked(rpc::validate_receipt(
                    receipt,
                    &selection.config.network,
                    &hash,
                ))?;
                if step.signed_xdr.as_deref() != Some(&receipt.envelope_xdr)
                    || receipt.status != OperationStatus::Confirmed
                {
                    return Err(Error::config(
                        "Owner receipt differs from its exact signed packet",
                    ));
                }
            }
        }
        if !record.complete {
            return Err(Error::uncertain(
                "Owner flow retains an unfinished step; resume the same request ID",
            ));
        }
        if matches!(record.work, Work::Deploy { .. }) {
            self.verify_binding(selection, rpc)?;
        }
        // The wallet now holds the updated params: the outcome selects that installation.
        let selection = match &record.work {
            Work::UpdateParams { update, .. } => {
                let updated = updated_selection(selection, update)?;
                self.verify_binding(&updated, rpc)?;
                updated
            }
            _ => selection.clone(),
        };
        Ok(Outcome {
            request_id: id.into(),
            state: match record.work {
                Work::Deploy { .. } => "installed",
                Work::Fund { .. } => "funded",
                Work::UpdateParams { .. } => "updated",
                Work::WalletStep { ref action } => action.state(),
            }
            .into(),
            selection,
            transactions: record
                .steps
                .iter()
                .map(|s| s.packet.transaction_hash.clone())
                .collect(),
            receipts: record.steps.iter().filter_map(OwnerReceipt::of).collect(),
        })
    }
    /// Ask the server to register a wallet account that the owner's setup created. The server
    /// reads the account from the ledger and registers it only with the exact roles of
    /// `configuration`, for this owner session. With `draft`, the registration binds the owner's
    /// Native draft of that id to the account. A repeated registration changes nothing.
    pub fn register_native(
        &self,
        configuration: &Value,
        draft: Option<&str>,
        now: u64,
    ) -> Result<Value> {
        let mut body = json!({ "configuration": configuration });
        if let Some(id) = draft {
            body["policyId"] = json!(id);
        }
        self.session.owner_request(
            Method::Post,
            "/api/native/register",
            Some(&body),
            now,
            false,
        )
    }
    /// The owner's draft `id` as the server holds it now, read from the owner's workspace.
    fn current_draft(&self, id: &str, now: u64) -> Result<GeneratedPolicy> {
        #[derive(Deserialize)]
        struct Workspace {
            policies: Vec<Box<serde_json::value::RawValue>>,
        }
        #[derive(Deserialize)]
        struct Identity {
            id: String,
        }
        let workspace: Workspace =
            self.session
                .owner_request(Method::Get, "/api/micro/policies", None, now, false)?;
        let mut found = None;
        for raw in workspace.policies {
            let identity: Identity = serde_json::from_str(raw.get()).map_err(|_| {
                Error::uncertain("The workspace returned an invalid policy identity")
            })?;
            if identity.id == id {
                if found.is_some() {
                    return Err(Error::uncertain(
                        "The workspace returned a duplicate policy",
                    ));
                }
                found = Some(
                    serde_json::from_str::<GeneratedPolicy>(raw.get()).map_err(|_| {
                        Error::uncertain("The workspace returned invalid portable policy fields")
                    })?,
                );
            }
        }
        found.ok_or_else(|| Error::uncertain("The workspace no longer holds this draft"))
    }
    /// Deploy the owner's Native draft for a new wallet account, as the app deploys it. The
    /// server checks the draft and names the roles of the account. One owner transaction creates
    /// the account with those roles and funds it (`request`, [`configure_native`]); the server
    /// registers the account from the ledger and binds the draft to it. The outcome selects the
    /// bound draft, which keeps the reviewed source, params and conversation, for activation.
    ///
    /// Before anything is signed, the server's current draft must be the reviewed one, and the
    /// server must be this client's pinned authority. Resume with the same request ID: a setup
    /// that the journal holds is completed, never made again, and a draft that a registration
    /// already bound is read back without a signature. A request ID binds one draft, and a
    /// setup that another workflow started under it is refused.
    pub fn deploy_native(
        &self,
        runtime: &crate::provider::runtime::Runtime,
        capabilities: OwnerCapabilities<'_>,
        draft: &GeneratedPolicy,
        request: &crate::provider::runtime::owner::SetupRequest,
    ) -> Result<Outcome> {
        let OwnerCapabilities {
            store,
            rpc,
            signer,
            clock,
        } = capabilities;
        request.validate()?;
        roles(&request.owner, &request.agent, &request.server)?;
        if signer.account() != self.session.owner() || request.owner != self.session.owner() {
            return Err(Error::config(
                "Native deployment owner differs from this owner session",
            ));
        }
        // The server that co-signs the account is this client's pinned authority.
        let authority = self.authority.as_ref().ok_or_else(|| {
            Error::config("Native deployment requires independently configured server authority")
        })?;
        if authority.origin() != self.session.backend()
            || authority.network() != crate::host::routing::normalize(&request.network)?
            || authority.public_key() != request.server
        {
            return Err(Error::config(
                "Native deployment server differs from independently configured authority",
            ));
        }
        let b = &draft.runtime.instance_binding;
        if b.template != Some(true) {
            return Err(Error::usage(
                "This Native draft already names its wallet account: activate it",
            ));
        }
        validate_generated(draft, &request_of(draft), &draft.network, "owner-wallet").map_err(
            |_| Error::usage("Select an unchanged Native draft for a new wallet account"),
        )?;
        if crate::host::routing::normalize(&draft.network)?
            != crate::host::routing::normalize(&request.network)?
        {
            return Err(Error::config(
                "The draft is for another network than the selected rail",
            ));
        }
        if !b.portable.unresolved.is_empty() {
            return Err(Error::usage(
                "Supply unresolved owner params before deployment",
            ));
        }
        // The account holds the draft's asset, which the server checks when it binds the draft:
        // the setup adds the trustline of the draft's issued asset, and none for XLM.
        if request
            .asset
            .as_ref()
            .map(|t| (t.code.as_str(), t.issuer.as_str()))
            != b.asset_issuer
                .as_deref()
                .map(|issuer| (b.asset_symbol.as_str(), issuer))
        {
            return Err(Error::usage(
                "The setup's asset differs from the draft's asset; nothing was signed",
            ));
        }
        // The request ID binds this draft. A setup under it that no deployment of this draft
        // started belongs to another workflow.
        let marker = native_deployment_key(&request.request_id);
        match store.load::<NativeDeployment>(&marker)? {
            Some(saved) if saved.draft != draft.id => {
                return Err(Error::config(
                    "This request ID already deployed another draft; use a new request ID",
                ));
            }
            Some(_) => {}
            None if store
                .load::<NativeSetupRecord>(&request.request_id)?
                .is_some() =>
            {
                return Err(Error::config(
                    "This request ID belongs to another wallet setup; use a new request ID",
                ));
            }
            None => store.save(
                &marker,
                &NativeDeployment {
                    draft: draft.id.clone(),
                },
            )?,
        }
        let reviewed = |p: &GeneratedPolicy| {
            let b = &p.runtime.instance_binding;
            serde_json::to_value((
                (&p.id, p.revision, &p.network, &p.original_intent, &p.code),
                (&p.source_hash, &p.token, &p.mint, &p.runtime.wallet.kind),
                (
                    &p.runtime.wallet.profile,
                    &b.policy_instance,
                    &b.module_digest,
                ),
                (&b.asset, &b.asset_symbol, &b.asset_issuer, &b.portable),
            ))
            .map_err(|_| Error::config("Cannot compare the reviewed draft"))
        };
        let changed = || {
            Error::uncertain(
                "The draft on the server differs from the reviewed draft; review the current draft",
            )
        };
        // The server's draft is the reviewed one before anything is signed.
        if reviewed(&self.current_draft(&draft.id, clock()?)?)? != reviewed(draft)? {
            return Err(changed());
        }
        let prepared: Result<Value> = self.session.owner_request(
            Method::Post,
            "/api/native/deploy/prepare",
            Some(&json!({"policyId": draft.id, "agent": request.agent})),
            clock()?,
            false,
        );
        // The account of this deployment, its setup's receipt and the fee bound that its
        // registration named.
        struct Made {
            wallet: String,
            receipt: Option<(String, u32)>,
            max_fee: Option<u64>,
        }
        let made = match prepared {
            // The draft names no account yet: the server names the roles of the one to create.
            Err(error) if error.api_code.as_deref() == Some(WALLET_SETUP_REQUIRED) => {
                let details = error.details.clone().unwrap_or_default();
                if details["policyId"] != draft.id.as_str()
                    || details["owner"] != request.owner.as_str()
                    || details["agent"] != request.agent.as_str()
                    || details["server"] != request.server.as_str()
                {
                    return Err(Error::config(
                        "The server named other roles for the wallet account of this draft; nothing was signed",
                    ));
                }
                let configured = configure_native(runtime, store, request, signer, clock)?;
                let wallet = configured["wallet"].as_str().unwrap_or_default().to_owned();
                allowit_core::client::progress::report(
                    "Registering the wallet account and binding the draft to it",
                );
                let registered = self
                    .register_native(&configured["configuration"], Some(&draft.id), clock()?)
                    .map_err(|error| match error.status {
                        // The server answered: its refusal stands, and nothing was bound.
                        Some(status) => {
                            let mut refused = Error::api(
                                status,
                                format!(
                                    "The wallet account {wallet} is set up on the ledger, but the server did not bind the draft to it: {}. Run the same deployment again",
                                    error.message
                                ),
                            );
                            refused.api_code = error.api_code;
                            refused
                        }
                        // No answer: the server may have bound the draft.
                        None => Error::uncertain(format!(
                            "The wallet account {wallet} is set up on the ledger, and the server's registration of it is unknown. Run the same deployment again"
                        )),
                    })?;
                if registered["registered"] != true
                    || registered["policyId"] != draft.id.as_str()
                    || registered["wallet"] != wallet.as_str()
                {
                    return Err(Error::uncertain(
                        "The server did not bind the draft to the new wallet account; run the same deployment again",
                    ));
                }
                Made {
                    receipt: configured["transactionHash"]
                        .as_str()
                        .zip(configured["ledger"].as_u64())
                        .and_then(|(hash, ledger)| {
                            Some((hash.to_owned(), u32::try_from(ledger).ok()?))
                        }),
                    max_fee: configured["configuration"]["maxFeeStroops"].as_u64(),
                    wallet,
                }
            }
            Err(error) => return Err(error),
            // An earlier run bound the draft. Its setup's receipt is read back from the journal
            // when the setup completed there; nothing is signed or sent.
            Ok(reply) => {
                let wallet = reply["wallet"].as_str().unwrap_or_default().to_owned();
                if reply["policyId"] != draft.id.as_str()
                    || reply["installed"] != true
                    || reply["walletKind"] != "native"
                    || reply["installation"]["agent"] != request.agent.as_str()
                    || reply["installation"]["wallet"] != wallet.as_str()
                    || wallet.is_empty()
                {
                    return Err(Error::uncertain(
                        "The deployment reply differs from this draft and agent",
                    ));
                }
                let identity = intent_hash(&setup_identity(request))?;
                let receipt = store
                    .load::<NativeSetupRecord>(&request.request_id)?
                    .filter(|record| record.identity == identity && record.setup.wallet == wallet)
                    .and_then(|record| {
                        let receipt = record.receipt?;
                        (receipt.status == OperationStatus::Confirmed)
                            .then_some((record.setup.transaction_hash, receipt.ledger))
                    });
                Made {
                    wallet,
                    receipt,
                    max_fee: None,
                }
            }
        };
        let bound = self.current_draft(&draft.id, clock()?)?;
        if reviewed(&bound)? != reviewed(draft)? {
            return Err(changed());
        }
        let selection = native_policy(bound, &request.owner, &request.agent, &request.server)?;
        // The bound draft names the account of this deployment, with the fee bound that its
        // registration named.
        if selection.config.wallet != made.wallet
            || made
                .max_fee
                .is_some_and(|fee| fee != u64::from(selection.config.max_fee_stroops))
        {
            return Err(Error::uncertain(
                "The server bound the draft to another wallet account or fee bound than this deployment registered",
            ));
        }
        self.verify_binding(&selection, rpc)?;
        let receipt = made.receipt.map(|(hash, ledger)| OwnerReceipt {
            explorer: crate::provider::server_owner::explorer_link(&request.network, "tx", &hash),
            action: "native_setup".into(),
            transaction_hash: hash,
            status: OperationStatus::Confirmed,
            ledger,
        });
        Ok(Outcome {
            request_id: request.request_id.clone(),
            state: "installed".into(),
            selection,
            transactions: receipt.iter().map(|r| r.transaction_hash.clone()).collect(),
            receipts: receipt.into_iter().collect(),
        })
    }
    pub fn verify_binding(&self, selection: &OwnerPolicy, rpc: &dyn rpc::Rpc) -> Result<()> {
        selection.validate()?;
        let c = &selection.config;
        let authority = self.authority.as_ref().ok_or_else(|| {
            Error::config("Owner action requires independently configured server authority")
        })?;
        if authority.origin() != self.session.backend()
            || authority.network() != crate::host::routing::normalize(&c.network)?
            || authority.public_key() != c.server
        {
            return Err(Error::config(
                "Owner selection differs from configured server authority",
            ));
        }
        checked(native::validate_config(c))?;
        network(rpc, &c.network)?;
        if c.owner != self.session.owner() {
            return Err(Error::config(
                "Policy owner differs from this owner session",
            ));
        }
        if c.route == WalletRoute::Native {
            // The owner acts on its wallet also while it is paused: the account holds the exact
            // roles, with or without the agent signer. An agent's own admission stays strict.
            let account = checked(rpc::get_wallet_account(rpc, &c.wallet))?;
            if account.address != c.wallet {
                return Err(Error::config(
                    "Native account differs from the selected wallet",
                ));
            }
            checked(account.wallet_status(&c.owner, &c.agent, &c.server))?;
            return Ok(());
        }
        let live = checked(rpc::trusted_state_for_discovery(rpc, c, None))?;
        if live.paused
            || live.state.owner != c.owner
            || live.state.agent != c.agent
            || live.state.server != c.server
            || live.state.policy_instance != c.policy_instance
            || live.state.module_digest != c.module_digest
            || live.state.policy_state.as_ref().is_none_or(|s| {
                s.params != native::installed_params(c)
                    || s.rules != c.rules
                    || s.source_hash != c.source_hash
            })
        {
            return Err(Error::config(
                "Current native authority or policy binding differs from the selected installation",
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Activation {
    backend: String,
    origin: String,
    identity: String,
    signature: Option<native::DetachedSignature>,
    completed: bool,
}
fn approval_payload(selection: &OwnerPolicy) -> Result<Value> {
    let c = &selection.config;
    let p = &selection.policy;
    let d = &p.runtime.instance_binding.portable;
    super::super::consent::payload(
        &p.id,
        p.revision,
        c,
        &p.source_hash,
        "",
        &native::hex(&c.module_digest),
        super::super::consent::Portable {
            language: &d.language,
            tier: &d.tier,
            rules: &d.rules,
            params: &d.params,
            params_hash: &d.params_hash,
        },
    )
}
impl OwnerClient {
    /// Check the exact source consent and current native authority before requesting a source signature.
    /// Policy-wallet confirmation requests no source signature; deployment and funding remain separate gates.
    pub fn activate(
        &self,
        capabilities: OwnerCapabilities<'_>,
        selection: &OwnerPolicy,
        id: &str,
    ) -> Result<Outcome> {
        let OwnerCapabilities {
            store,
            rpc,
            signer,
            clock,
        } = capabilities;
        if !crate::host::request::request_id_valid(id)
            || signer.account() != self.session.owner()
            || selection.config.owner != self.session.owner()
            || !selection
                .policy
                .runtime
                .instance_binding
                .portable
                .unresolved
                .is_empty()
        {
            return Err(Error::usage(
                "Select a complete owner policy and activation request ID",
            ));
        }
        self.verify_binding(selection, rpc)?;
        let payload = approval_payload(selection)?;
        let message = super::super::consent::message(&payload)?;
        let identity = intent_hash(&json!({"selection":selection,"message":message}))?;
        let mut record = match store.load::<Activation>(id)? {
            Some(saved)
                if saved.backend == self.session.backend()
                    && saved.origin == self.session.origin()
                    && saved.identity == identity =>
            {
                saved
            }
            Some(_) => {
                return Err(Error::config(
                    "Activation request ID already binds another intent",
                ));
            }
            None => Activation {
                backend: self.session.backend().to_owned(),
                origin: self.session.origin().to_owned(),
                identity,
                signature: None,
                completed: false,
            },
        };
        store.save(id, &record)?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Consent {
            required: bool,
            payload: Value,
            message: String,
            method: String,
        }
        let consent: Consent = self.session.owner_request(
            Method::Post,
            "/api/native/approval",
            Some(&json!({"policyId":selection.policy.id})),
            clock()?,
            false,
        )?;
        if consent.payload != payload
            || consent.message != message
            || consent.method != "sep53"
            || (selection.config.route == WalletRoute::PolicyWallet && consent.required)
        {
            return Err(Error::config(
                "Source consent differs from the exact locally selected policy",
            ));
        }
        if selection.config.route == WalletRoute::Native && record.signature.is_none() {
            let account = checked(rpc::get_wallet_account(rpc, &selection.config.wallet))?;
            // The owner approves a source as the account's administrator, also while paused.
            checked(account.wallet_status(
                &selection.config.owner,
                &selection.config.agent,
                &selection.config.server,
            ))?;
            checked(
                account.validate_signer_quorum(&[self.session.owner()], account.high_threshold),
            )?;
            let digest = native::signing::signed_message_digest(&message);
            let signature = signer
                .sign_hash(&digest)
                .map_err(|_| Error::config("Owner source signer failed"))?;
            checked(native::signing::verify_digest(
                self.session.owner(),
                &digest,
                &signature,
            ))?;
            record.signature = Some(native::DetachedSignature {
                signer: self.session.owner().to_owned(),
                signature: signature.to_vec(),
            });
            store.save(id, &record)?;
        }
        if let Some(signature) = &record.signature {
            let digest = native::signing::signed_message_digest(&message);
            if signature.signer != self.session.owner() {
                return Err(Error::config("Retained source-consent signer differs"));
            }
            checked(native::signing::verify_digest(
                self.session.owner(),
                &digest,
                &signature.signature,
            ))?;
        }
        let response:Value=self.session.owner_request(Method::Post,"/api/micro/allocation/confirm",Some(&json!({"id":selection.policy.id,"revision":selection.policy.revision,"requestId":id,"sourceApproval":record.signature.iter().collect::<Vec<_>>()})),clock()?,true).map_err(activation_refusal)?;
        if response["active"] != true {
            return Err(Error::uncertain(
                "Activation has not returned a verified active result",
            ));
        }
        self.verify_binding(selection, rpc)?;
        record.completed = true;
        store.save(id, &record)?;
        Ok(Outcome {
            request_id: id.into(),
            state: "active".into(),
            selection: selection.clone(),
            transactions: vec![],
            receipts: vec![],
        })
    }
    /// Export a public JSON projection after strict native validation.
    pub fn export(
        &self,
        store: &Store,
        selection: &OwnerPolicy,
        rpc: &dyn rpc::Rpc,
        activation_id: &str,
        now: u64,
    ) -> Result<Value> {
        let raw = self.export_raw(store, selection, rpc, activation_id, now)?;
        serde_json::from_str(raw.get()).map_err(|_| Error::config("Invalid public descriptor"))
    }
    /// Export only the exact current public installation after the retained activation completed.
    pub fn export_raw(
        &self,
        store: &Store,
        selection: &OwnerPolicy,
        rpc: &dyn rpc::Rpc,
        activation_id: &str,
        now: u64,
    ) -> Result<Box<serde_json::value::RawValue>> {
        let saved: Value = store
            .load(activation_id)?
            .ok_or_else(|| Error::config("Complete the retained owner activation before export"))?;
        let unbound = || Error::config("Export activation does not bind this exact policy");
        let message = super::super::consent::message(&approval_payload(selection)?)?;
        let activation = if saved.get("selection").is_some() {
            // A completed owner-signed params update of an active policy wallet selects the
            // updated installation: its ID exports that installation as the activation did.
            let record: Record = serde_json::from_value(saved).map_err(|_| unbound())?;
            let Work::UpdateParams { update, .. } = &record.work else {
                return Err(unbound());
            };
            if !record.complete
                || record.backend != self.session.backend()
                || record.origin != self.session.origin()
                || selection.config.route != WalletRoute::PolicyWallet
                || intent_hash(&updated_selection(&record.selection, update)?)?
                    != intent_hash(selection)?
            {
                return Err(unbound());
            }
            None
        } else {
            let activation: Activation = serde_json::from_value(saved).map_err(|_| unbound())?;
            if !activation.completed
                || activation.backend != self.session.backend()
                || activation.origin != self.session.origin()
                || activation.identity
                    != intent_hash(&json!({"selection":selection,"message":message}))?
            {
                return Err(unbound());
            }
            Some(activation)
        };
        let consent = activation.as_ref().and_then(|a| a.signature.as_ref());
        self.verify_binding(selection, rpc)?;
        if selection.config.route == WalletRoute::Native {
            let signature=consent.ok_or_else(||Error::config("Native export requires proven owner source consent. Complete source activation on this device."))?;
            if signature.signer != self.session.owner() {
                return Err(Error::config(
                    "Retained source consent belongs to another owner",
                ));
            }
            checked(native::signing::verify_digest(
                &signature.signer,
                &native::signing::signed_message_digest(&message),
                &signature.signature,
            ))?;
            let current = checked(rpc::get_wallet_account(rpc, &selection.config.wallet))?;
            checked(current.validate_authority_signatures(
                &native::signing::signed_message_digest(&message),
                std::slice::from_ref(signature),
            ))?;
        }
        let mut value: Box<serde_json::value::RawValue> = self.session.owner_request(
            Method::Post,
            "/api/native/export",
            Some(&json!({"policyId":selection.policy.id})),
            now,
            false,
        )?;
        let bundle =
            crate::provider::runtime::client::decode_public_bundle(value.get().as_bytes())?;
        let mut selected_config = selection.config.clone();
        if selected_config.route == WalletRoute::Native {
            selected_config.rules = bundle.config.rules.clone();
        }
        if bundle.config != selected_config || bundle.policy_id != selection.policy.id {
            return Err(Error::config(
                "Exported descriptor differs from the selected installation",
            ));
        }
        bundle.verify_optional_import_proof(rpc)?;
        if selection.config.route == WalletRoute::Native {
            let mut public: Value = serde_json::from_str(value.get())
                .map_err(|_| Error::config("Invalid checked public descriptor"))?;
            if public.get("sourceApproval").is_none() {
                public["sourceApproval"] = json!({"revision":selection.policy.revision,"signatures":consent.into_iter().collect::<Vec<_>>()});
                value = serde_json::value::RawValue::from_string(
                    serde_json::to_string(&public)
                        .map_err(|_| Error::config("Cannot encode public source consent"))?,
                )
                .map_err(|_| Error::config("Cannot encode public source consent"))?;
                crate::provider::runtime::client::decode_public_bundle(value.get().as_bytes())?
                    .verify_import_with(rpc)?;
            }
        }
        Ok(value)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NativeSetupRecord {
    identity: String,
    setup: native::owner::NativeSetup,
    source: native::AccountState,
    /// A record of an earlier release names how its key was derived. Nothing reads it.
    #[serde(rename = "derivation", default, skip_serializing)]
    _derivation: Option<String>,
    created_at: u64,
    signed_xdr: Option<String>,
    signature: Option<Vec<u8>>,
    submitted: bool,
    receipt: Option<rpc::VerifiedReceipt>,
}
/// The asset of the signed setup that the store retains under `request_id`, when it retains
/// one: the issued asset, or `None` for XLM. A signed setup keeps its asset, so its resume
/// builds the same request whatever the server's template names now; the resume then checks
/// the retained signed bytes against that request. A request that stopped before its
/// signature retains nothing that the owner signed: its next run takes the asset from the
/// server's template again, as a new request does. A request ID binds its intent, the asset
/// included: when the template names another asset by then, the run is refused as another
/// intent, and the setup for that asset takes a new request ID.
pub fn retained_setup_asset(
    store: &Store,
    request_id: &str,
) -> Result<Option<Option<native::owner::Trustline>>> {
    if !crate::host::request::request_id_valid(request_id) {
        return Err(Error::usage("Invalid Stellar setup request ID"));
    }
    match store.load::<NativeSetupRecord>(request_id)? {
        Some(record) if record.is_signed()? => Ok(Some(record.setup.trustline)),
        _ => Ok(None),
    }
}
impl NativeSetupRecord {
    /// Whether the record holds the setup that the owner signed. A record without its signed
    /// transaction is a request that stopped before its signature, and its next run prepares
    /// another account. A record that lost its signed transaction and still holds the owner's
    /// signature, the mark of a submission or a receipt is damaged: its setup may be on the
    /// ledger, so no run replaces it with another account.
    fn is_signed(&self) -> Result<bool> {
        if self.signed_xdr.is_none()
            && (self.signature.is_some() || self.submitted || self.receipt.is_some())
        {
            return Err(Error::uncertain(
                "The retained Native setup lost its signed transaction; do not replace it",
            ));
        }
        Ok(self.signed_xdr.is_some())
    }
}
/// The server's first record of a wallet: the account, its roles and a policy that admits
/// transfers of the wallet's asset, which is `asset` or XLM. The owner's generated policy
/// replaces it at activation.
pub fn bootstrap_configuration(
    network: &str,
    wallet: &str,
    owner: &str,
    agent: &str,
    server: &str,
    asset: Option<&native::owner::Trustline>,
) -> Result<native::WalletConfig> {
    const SOURCE: &str = "use allowit::prelude::*;\n/// Bootstrap: transfers in the installed asset.\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;\n    allowit::tokens(ctx, &ctx.params[allowit::TOKENS])?;\n    Ok(())\n}\n";
    let (symbol, issuer) = match asset {
        Some(asset) => (asset.code.as_str(), Some(asset.issuer.as_str())),
        None => ("XLM", None),
    };
    let asset = checked(native::sac_address(
        network,
        &checked(native::asset_from_identity(symbol, issuer))?,
    ))?;
    let instance = native::hash(format!(
        "allowit-stellar-native-wallet-v1:{network}:{wallet}"
    ));
    let config: native::WalletConfig = serde_json::from_value(json!({
        "network": network, "policyInstance": instance, "wallet": wallet, "owner": owner,
        "agent": agent, "server": server, "route": "native", "language": "portable",
        "params": {"operations": {"List": [{"Str": "transfer"}]}, "tokens": {"List": [{"Addr": asset}]}},
        "asset": asset, "assetSymbol": symbol, "assetIssuer": issuer, "policySource": SOURCE,
        "sourceHash": native::hash(SOURCE), "moduleDigest": vec![0u8; 32],
        "maxFeeStroops": 100_000,
    }))
    .map_err(|_| Error::config("Cannot describe the new wallet"))?;
    checked(native::validate_config(&config))?;
    Ok(config)
}
/// The result of a wallet setup: the account, its roles and the server's first record of it.
fn configured(
    request: &crate::provider::runtime::owner::SetupRequest,
    wallet: &str,
    transaction: Option<(&str, u32)>,
) -> Result<Value> {
    let configuration = bootstrap_configuration(
        &request.network,
        wallet,
        &request.owner,
        &request.agent,
        &request.server,
        request.asset.as_ref(),
    )?;
    Ok(
        json!({"state":"configured","requestId":request.request_id,"network":request.network,"wallet":wallet,"owner":request.owner,"agent":request.agent,"server":request.server,
        "installation":native::hex(&configuration.policy_instance),"configuration":configuration,
        "signers":{"owner":native::owner::OWNER_WEIGHT,"agent":native::owner::AUTOMATED_WEIGHT,"server":native::owner::AUTOMATED_WEIGHT,"walletKey":0},
        "thresholds":{"low":native::owner::PAYMENT_THRESHOLD,"medium":native::owner::PAYMENT_THRESHOLD,"high":native::owner::OWNER_THRESHOLD},
        "reserveStroops":native::owner::wallet_reserve(request.asset.is_some()).to_string(),
        "transactionHash":transaction.map(|t|t.0),"ledger":transaction.map(|t|t.1)}),
    )
}
/// Prepare the setup of the wallet account `wallet` from the owner's current account.
/// What one setup request binds. A funded setup also binds its amount, and a setup of an issued
/// asset binds that asset; a setup with neither keeps the identity of earlier releases, so
/// their retained requests resume.
fn setup_identity(request: &crate::provider::runtime::owner::SetupRequest) -> Value {
    let mut identity = json!({"network":request.network,"owner":request.owner,"agent":request.agent,"server":request.server,"requestId":request.request_id,"fee":request.fee_per_operation});
    if let Some(funding) = request.funding {
        identity["funding"] = json!(funding.to_string());
    }
    if let Some(asset) = &request.asset {
        identity["asset"] = json!(asset);
    }
    identity
}
/// The XLM starting balance of a setup. A wallet that holds XLM starts with the reserve, the
/// float and the owner's funding on top. A wallet of an issued asset starts with the reserve of
/// its account and trustline and the float: its funding is a payment of the asset. The owner's
/// account sends all of it in the setup transaction.
fn setup_starting_balance(
    request: &crate::provider::runtime::owner::SetupRequest,
) -> Result<Option<i64>> {
    if request.asset.is_some() {
        return Ok(None);
    }
    request
        .funding
        .map(|funding| {
            native::owner::default_starting_balance(false)
                .checked_add(funding)
                .ok_or_else(|| Error::usage("The setup funding amount is out of range"))
        })
        .transpose()
}
/// The funding of a setup in the wallet's issued asset, in base units.
fn setup_asset_funding(request: &crate::provider::runtime::owner::SetupRequest) -> Option<i64> {
    request.asset.as_ref().and(request.funding)
}
fn prepare_setup(
    runtime: &crate::provider::runtime::Runtime,
    request: &crate::provider::runtime::owner::SetupRequest,
    identity: &str,
    wallet: &str,
    now: u64,
) -> Result<NativeSetupRecord> {
    let source = checked(rpc::get_owner_account(runtime.rpc(), &request.owner))?;
    let setup = checked(native::owner::prepare_native_setup(
        &source,
        &native::owner::SetupTerms {
            wallet,
            agent: &request.agent,
            engine: &request.server,
            request_id: &request.request_id,
            network: &request.network,
            fee_per_operation: request.fee_per_operation,
            starting_balance: setup_starting_balance(request)?,
            trustline: request.asset.as_ref(),
            funding: setup_asset_funding(request),
        },
        now,
    ))?;
    Ok(NativeSetupRecord {
        identity: identity.into(),
        setup,
        source,
        _derivation: None,
        created_at: now,
        signed_xdr: None,
        signature: None,
        submitted: false,
        receipt: None,
    })
}
/// The retained signed setup holds the owner's retained signature and one valid signature of
/// the new account's own key, over the exact retained transaction. A resumed setup checks
/// its signed bytes this way, so it never needs the wallet key again.
fn verify_setup_signatures(record: &NativeSetupRecord, signature: &[u8; 64]) -> Result<()> {
    let changed = || Error::config("Retained Native setup bytes changed");
    let signed = record.signed_xdr.as_deref().ok_or_else(changed)?;
    let stellar_xdr::TransactionEnvelope::Tx(envelope) =
        checked(native::read::<stellar_xdr::TransactionEnvelope>(signed))?
    else {
        return Err(changed());
    };
    let hash: [u8; 32] = checked(native::unhex(&record.setup.transaction_hash))?;
    let unsigned = stellar_xdr::TransactionEnvelope::Tx(stellar_xdr::TransactionV1Envelope {
        tx: envelope.tx.clone(),
        signatures: Default::default(),
    });
    let [by_owner, by_wallet] = envelope.signatures.as_slice() else {
        return Err(changed());
    };
    if checked(native::xdr(&unsigned))? != record.setup.transaction_xdr
        || checked(rpc::signed_transaction_hash(&record.setup.network, signed))? != hash
        || by_owner.signature.as_slice() != signature
    {
        return Err(changed());
    }
    // The network matches a signature to its key by the hint: each signature stands under
    // the hint of its own key.
    for (account, decorated) in [
        (&record.setup.owner, by_owner),
        (&record.setup.wallet, by_wallet),
    ] {
        if decorated.hint.0 != checked(native::account_key(account))?[28..] {
            return Err(changed());
        }
        checked(native::signing::verify_digest(
            account,
            &hash,
            decorated.signature.as_slice(),
        ))?;
    }
    Ok(())
}
/// Create one agent's wallet account with one owner-signed transaction, through SDK Runtime.
/// The new account's one-time key is random and lives in this call: it co-signs the creation
/// once. The transaction sets its weight to 0 and makes the owner a signer that reaches every
/// threshold alone, so nothing stores or recovers the key. Original unsigned intent and
/// signed bytes are retained before direct native transmission. The result holds the
/// server's first record of the wallet under `configuration`.
///
/// Once the transaction of a request is signed, a resume reads the retained bytes and needs
/// no key. A request that stopped before its signature names a new account on its next run:
/// nothing was signed for the earlier one.
pub fn configure_native(
    runtime: &crate::provider::runtime::Runtime,
    store: &Store,
    request: &crate::provider::runtime::owner::SetupRequest,
    signer: &dyn OwnerSigner,
    clock: &dyn Fn() -> Result<u64>,
) -> Result<Value> {
    request.validate()?;
    roles(&request.owner, &request.agent, &request.server)?;
    if signer.account() != request.owner {
        return Err(Error::config("Native setup owner signer differs"));
    }
    network(runtime.rpc(), &request.network)?;
    let identity = intent_hash(&setup_identity(request))?;
    let mut made = None;
    let mut record = match store.load::<NativeSetupRecord>(&request.request_id)? {
        Some(record) if record.identity == identity => record,
        Some(_) => {
            return Err(Error::config(
                "Native setup request ID already binds another intent",
            ));
        }
        None => {
            let key = checked(native::owner::WalletKey::random())?;
            let wallet = key.account();
            made = Some(key);
            prepare_setup(runtime, request, &identity, &wallet, clock()?)?
        }
    };
    let unsigned = !record.is_signed()?;
    store.save(&request.request_id, &record)?;
    if unsigned {
        let key = match made.take() {
            Some(key) => key,
            None => {
                // This run resumes a request that stopped before its signature. Its key is
                // gone and nothing was signed for its account: prepare again for a new key.
                let key = checked(native::owner::WalletKey::random())?;
                record = prepare_setup(runtime, request, &identity, &key.account(), clock()?)?;
                store.save(&request.request_id, &record)?;
                key
            }
        };
        let expected = expected_setup(request, &record)?;
        let current = checked(rpc::get_owner_account(runtime.rpc(), &request.owner))?;
        if current != record.source || clock()? < record.created_at {
            return Err(Error::config(
                "Native source or clock changed before setup signing",
            ));
        }
        let proof = checked(owner_intent::validate_native_setup(
            &record.setup,
            &expected,
            clock()?,
        ))?;
        record.signed_xdr = Some(checked(proof.sign_with_wallet_key(
            clock()?,
            |hash| {
                let signature = signer.sign_hash(hash)?;
                record.signature = Some(signature.to_vec());
                Ok(signature)
            },
            &key,
        ))?);
        store.save(&request.request_id, &record)?;
    }
    let wallet = record.setup.wallet.clone();
    let expected = expected_setup(request, &record)?;
    let packet = OwnerTransaction {
        network: record.setup.network.clone(),
        action: "native_setup".into(),
        transaction_xdr: record.setup.transaction_xdr.clone(),
        transaction_hash: checked(native::unhex(&record.setup.transaction_hash))?,
        expires_at: record.setup.expires_at,
    };
    let signature: [u8; 64] = record
        .signature
        .clone()
        .ok_or_else(|| Error::config("Missing retained Native setup signature"))?
        .try_into()
        .map_err(|_| Error::config("Invalid retained Native signature"))?;
    // The whole retained setup is still the exact setup of the caller's intent: its fields and
    // its digest as well as its transaction, as before its signature. The retained signed bytes
    // are that transaction with the owner's and the wallet key's signatures.
    checked(owner_intent::validate_native_setup(
        &record.setup,
        &expected,
        record.created_at,
    ))?;
    verify_setup_signatures(&record, &signature)?;
    if record.receipt.is_none() {
        record.receipt = checked(rpc::receipt_by_hash(
            runtime.rpc(),
            &request.network,
            &packet.transaction_hash,
        ))?;
    }
    if record.receipt.is_none() {
        if clock()? >= record.setup.expires_at {
            return Err(Error::uncertain(
                "Native setup expired without an available original receipt; do not replace it",
            ));
        }
        if record.submitted
            && checked(rpc::get_owner_account(runtime.rpc(), &request.owner))?.sequence
                != record.source.sequence
        {
            return Err(Error::uncertain(
                "Native setup outcome remains unresolved; retain its original hash",
            ));
        }
        record.submitted = true;
        store.save(&request.request_id, &record)?;
        let receipt = runtime
            .send_and_poll(
                &request.network,
                record.signed_xdr.as_ref().unwrap(),
                crate::provider::runtime::Poll::default(),
            )
            .map_err(|_| {
                Error::uncertain(
                    "Native setup outcome is uncertain; resume the original request ID",
                )
            })?;
        record.receipt = Some(receipt);
        store.save(&request.request_id, &record)?;
    }
    let receipt = record.receipt.as_ref().unwrap();
    checked(rpc::validate_receipt(
        receipt,
        &request.network,
        &packet.transaction_hash,
    ))?;
    if receipt.status != OperationStatus::Confirmed
        || record.signed_xdr.as_deref() != Some(&receipt.envelope_xdr)
    {
        return Err(Error::api(
            409,
            "The original Native setup failed or its receipt envelope differs",
        ));
    }
    let account = checked(rpc::get_wallet_account(runtime.rpc(), &wallet))?;
    // The owner can pause the wallet after setup: a paused wallet is still this wallet.
    checked(account.wallet_status(&request.owner, &request.agent, &request.server))?;
    configured(
        request,
        &wallet,
        Some((&record.setup.transaction_hash, receipt.ledger)),
    )
}
/// The caller's own intent for the retained setup: the owner account that the caller read and
/// the roles of the request.
fn expected_setup(
    request: &crate::provider::runtime::owner::SetupRequest,
    record: &NativeSetupRecord,
) -> Result<ExpectedOwnerIntent> {
    Ok(ExpectedOwnerIntent {
        limits: OwnerLimits {
            network: request.network.clone(),
            owner: request.owner.clone(),
            next_sequence: record
                .source
                .sequence
                .checked_add(1)
                .ok_or_else(|| Error::config("Native source sequence overflow"))?,
            max_fee_stroops: record.setup.fee_stroops,
            valid_until: record.setup.expires_at,
        },
        action: OwnerAction::NativeSetup {
            state: record.source.clone(),
            wallet: record.setup.wallet.clone(),
            agent: request.agent.clone(),
            engine: request.server.clone(),
            request_id: request.request_id.clone(),
            fee_per_operation: request.fee_per_operation,
            starting_balance: setup_starting_balance(request)?,
            trustline: request.asset.clone(),
            funding: setup_asset_funding(request),
            created_at: record.created_at,
        },
    })
}

/// Read only original transaction receipts. This path requires neither an owner key nor current source admission.
/// It never signs, prepares a replacement or transmits a transaction.
pub fn status(
    store: &Store,
    runtime: &crate::provider::runtime::Runtime,
    id: &str,
    selected_network: &str,
) -> Result<Value> {
    if !crate::host::request::request_id_valid(id) {
        return Err(Error::usage("Invalid owner workflow request ID"));
    }
    let value: Value = store
        .load(id)?
        .ok_or_else(|| Error::config("No retained owner workflow has this ID"))?;
    let (network_name, packets, completed) = if value.get("selection").is_some() {
        let mut record: Record = serde_json::from_value(value)
            .map_err(|_| Error::config("Invalid retained owner workflow"))?;
        if record.version != 1
            || record.request_id != id
            || record.intent_hash
                != workflow_identity(&record.selection, &record.work, record.max_fee_stroops)?
        {
            return Err(Error::config("Retained owner workflow identity changed"));
        }
        let network_name = record.selection.config.network.clone();
        if crate::host::routing::normalize(&network_name)?
            != crate::host::routing::normalize(selected_network)?
        {
            return Err(Error::config(
                "Owner workflow network differs from selected rail",
            ));
        }
        network(runtime.rpc(), &network_name)?;
        let mut results = vec![];
        for step in &mut record.steps {
            let hash = checked(native::unhex(&step.packet.transaction_hash))?;
            if let (Some(signed), Some(signature)) = (&step.signed_xdr, &step.signature) {
                verify_original_signature(
                    &network_name,
                    &record.selection.config.owner,
                    signed,
                    signature,
                    &hash,
                )?;
            }
            if let Some(receipt) =
                checked(rpc::receipt_by_hash(runtime.rpc(), &network_name, &hash))?
            {
                step.receipt = Some(receipt);
            }
            if let Some(receipt) = &step.receipt {
                checked(rpc::validate_receipt(receipt, &network_name, &hash))?;
                if step.signed_xdr.as_deref() != Some(&receipt.envelope_xdr) {
                    return Err(Error::config("Original owner receipt envelope differs"));
                }
            }
            results.push(json!({"action":step.packet.action,"transactionHash":step.packet.transaction_hash,"status":step.receipt.as_ref().map(|r|&r.status).unwrap_or(&OperationStatus::SubmissionUnknown),"ledger":step.receipt.as_ref().map(|r|r.ledger)}));
        }
        store.save(id, &record)?;
        (network_name, results, record.complete)
    } else {
        let mut record: NativeSetupRecord = serde_json::from_value(value)
            .map_err(|_| Error::config("No native transaction is retained under this ID"))?;
        if record.setup.request_id != id {
            return Err(Error::config("Native setup request ID changed"));
        }
        checked(native::owner::validate_native_setup(&record.setup))?;
        let network_name = record.setup.network.clone();
        if crate::host::routing::normalize(&network_name)?
            != crate::host::routing::normalize(selected_network)?
        {
            return Err(Error::config(
                "Native setup network differs from selected rail",
            ));
        }
        network(runtime.rpc(), &network_name)?;
        let hash = checked(native::unhex(&record.setup.transaction_hash))?;
        if let (Some(signed), Some(signature)) = (&record.signed_xdr, &record.signature) {
            verify_original_signature(
                &network_name,
                &record.setup.owner,
                signed,
                signature,
                &hash,
            )?;
        }
        if let Some(receipt) = checked(rpc::receipt_by_hash(runtime.rpc(), &network_name, &hash))? {
            record.receipt = Some(receipt);
        }
        if let Some(receipt) = &record.receipt {
            checked(rpc::validate_receipt(receipt, &network_name, &hash))?;
            if record.signed_xdr.as_deref() != Some(&receipt.envelope_xdr) {
                return Err(Error::config("Original Native receipt envelope differs"));
            }
        }
        store.save(id, &record)?;
        let confirmed = record
            .receipt
            .as_ref()
            .is_some_and(|r| r.status == OperationStatus::Confirmed);
        let results = vec![
            json!({"action":"native_setup","transactionHash":record.setup.transaction_hash,"status":record.receipt.as_ref().map(|r|&r.status).unwrap_or(&OperationStatus::SubmissionUnknown),"ledger":record.receipt.as_ref().map(|r|r.ledger)}),
        ];
        (network_name, results, confirmed)
    };
    Ok(json!({"requestId":id,"network":network_name,"completed":completed,"transactions":packets}))
}
fn verify_original_signature(
    network: &str,
    owner: &str,
    signed: &str,
    signature: &[u8],
    hash: &[u8; 32],
) -> Result<()> {
    if checked(rpc::signed_transaction_hash(network, signed))? != *hash {
        return Err(Error::config("Original owner transaction hash changed"));
    }
    checked(native::signing::verify_digest(owner, hash, signature))
}

/// The notices about the wallet in a server reply (`warnings`), each as one line for the owner:
/// the rail's own sentence of a risk, such as a wallet that expires soon. A notice refuses
/// nothing, so a reply without readable notices gives none and no step waits on one.
fn warning_lines(warnings: &Value) -> Vec<String> {
    warnings
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|warning| warning["message"].as_str())
        .filter(|message| !message.is_empty())
        .map(|message| format!("Warning: {message}"))
        .collect()
}
/// The notices that a refusal of the server carries in its details, or none.
fn refusal_warnings(refused: &Error) -> &Value {
    refused
        .details
        .as_ref()
        .map_or(&Value::Null, |details| &details["warnings"])
}
/// Report the notices of a server reply to the owner ([`warning_lines`]).
fn report_warnings(warnings: &Value) {
    for line in warning_lines(warnings) {
        allowit_core::client::progress::report(&line);
    }
}
/// Whether the server states that it holds no approval to settle: it has none under this ID
/// (404), or the approval expired. A server error leaves the outcome unknown whatever code it
/// names, so it is no such statement.
fn approval_gone(error: &Error) -> bool {
    error.code != Error::uncertain("").code
        && (error.status == Some(404)
            || error.api_code.as_deref() == Some("owner_transaction_expired"))
}
/// The error of a refused or unanswered owner request that changes state. A typed server answer
/// keeps its code, status, text and details. An answer that leaves the outcome unknown is
/// uncertain and names what to keep (`keep`): no answer and an untyped answer have only
/// `unanswered`; a typed server error, a transaction that the server reports as still pending
/// and one that it ended without a result (it can no longer apply, and the server did not read
/// whether it applied) have the server's text.
fn state_refusal(error: Error, unanswered: &str, keep: &str) -> Error {
    let unknown = error.code == Error::uncertain("").code;
    let kept = |error: Error| {
        let mut kept = Error::uncertain(format!("{} ({keep})", error.message));
        kept.status = error.status;
        kept.api_code = error.api_code;
        kept.details = error.details;
        kept
    };
    match error.api_code.as_deref() {
        None => Error::uncertain(format!("{unanswered}; {keep}")),
        Some("owner_transaction_pending" | "owner_transaction_ended") => kept(error),
        Some(_) if unknown => kept(error),
        // The server states that it sent nothing (`details.retry`), so a retry of the same
        // workflow is safe. The code without that statement is a refusal like any other.
        Some(allowit_core::vendor::owner_session::NETWORK_UNAVAILABLE)
            if error.detail("retry") == Some("same_request_id") =>
        {
            let mut unsent = error;
            unsent.code = crate::provider::NETWORK_UNAVAILABLE;
            unsent
        }
        Some(_) => error,
    }
}
/// The error of a refused or unanswered owner submission ([`state_refusal`]).
fn submit_refusal(error: Error) -> Error {
    state_refusal(
        error,
        "Owner submission is uncertain",
        "resume this exact workflow ID",
    )
}
/// The error of a refused or unanswered owner preparation ([`state_refusal`]): the server's own
/// refusal, such as a 503 `sending_unavailable` and its advice, reaches the owner.
fn prepare_refusal(error: Error) -> Error {
    state_refusal(
        error,
        "Owner preparation is unavailable",
        "retain this workflow ID",
    )
}
/// The error of a refused or unanswered activation ([`state_refusal`]).
fn activation_refusal(error: Error) -> Error {
    state_refusal(
        error,
        "Owner activation is uncertain",
        "retain this activation ID and source consent",
    )
}

#[cfg(test)]
mod submit_refusal_tests {
    use super::*;
    #[test]
    fn a_refused_submission_keeps_the_server_code_and_is_uncertain_only_when_unknown() {
        // No answer or an untyped server error leaves the outcome unknown.
        let unknown = submit_refusal(Error::uncertain("transport"));
        assert_eq!((unknown.code, unknown.api_code.as_deref()), (5, None));
        assert!(unknown.message.contains("resume this exact workflow ID"));
        // The server knows the outcome: the step expired or already settled.
        for code in ["owner_transaction_expired", "owner_transaction_settled"] {
            let typed = submit_refusal(Error::refused(409, code, "The owner transaction expired"));
            assert_eq!((typed.code, typed.status), (4, Some(409)));
            assert_eq!(typed.api_code.as_deref(), Some(code));
            assert!(typed.message.contains("The owner transaction expired"));
        }
        // A transaction that the server ended without a result is uncertain too: the server
        // did not read whether it applied.
        let ended = submit_refusal(Error::refused(
            409,
            "owner_transaction_ended",
            "The owner transaction can no longer apply, and its result was not read",
        ));
        assert_eq!((ended.code, ended.status), (5, Some(409)));
        assert_eq!(ended.api_code.as_deref(), Some("owner_transaction_ended"));
        assert!(ended.message.contains("its result was not read"));
        assert!(ended.message.contains("resume this exact workflow ID"));
        // The notices of a reply reach the owner as the rail wrote them; a reply without
        // readable notices gives none.
        assert_eq!(
            warning_lines(&json!([
                {"code":"wallet_expires_soon","message":"The wallet expires in 3 days","details":{"ledgersLeft":51840}},
                {"code":"other"},
                {"message":""},
                "text",
            ])),
            ["Warning: The wallet expires in 3 days"]
        );
        for none in [Value::Null, json!({}), json!("soon"), json!([])] {
            assert!(warning_lines(&none).is_empty(), "{none}");
        }
        // The answer of a pending step carries its notices in the details of the refusal.
        let mut noticed = Error::refused(409, "owner_transaction_pending", "pending");
        assert!(warning_lines(refusal_warnings(&noticed)).is_empty());
        noticed.details =
            Some(json!({"warnings":[{"code":"wallet_expires_soon","message":"Soon"}]}));
        assert_eq!(warning_lines(refusal_warnings(&noticed)), ["Warning: Soon"]);
        // A pending transaction is a typed answer that stays uncertain.
        let pending = submit_refusal(Error::refused(
            409,
            "owner_transaction_pending",
            "The owner transaction is pending",
        ));
        assert_eq!((pending.code, pending.status), (5, Some(409)));
        assert_eq!(
            pending.api_code.as_deref(),
            Some("owner_transaction_pending")
        );
        assert!(pending.message.contains("The owner transaction is pending"));
        // The server states that it sent nothing: the retry code, not the uncertain code.
        let unavailable = || Error::refused(503, "network_unavailable", "Network unavailable");
        let unsent = submit_refusal(
            unavailable().with_details(serde_json::json!({"retry":"same_request_id"})),
        );
        assert_eq!(unsent.code, crate::provider::NETWORK_UNAVAILABLE);
        assert_eq!(unsent.api_code.as_deref(), Some("network_unavailable"));
        // The same code without that statement, or with another one, is a refusal like any
        // other and never the retry code.
        for other in [
            unavailable(),
            unavailable().with_details(serde_json::json!({"retry":"later"})),
            Error::refused(409, "network_unavailable", "Network unavailable"),
        ] {
            let plain = submit_refusal(other);
            assert_eq!(
                (plain.code, plain.api_code.as_deref()),
                (4, Some("network_unavailable"))
            );
        }
    }
    /// A resumed approval is prepared again only on the server's own statement that it holds
    /// none. A server error that names the same code leaves the outcome unknown.
    #[test]
    fn only_a_decided_answer_states_that_the_approval_is_gone() {
        let expired = Error::refused(409, "owner_transaction_expired", "The approval expired");
        assert!(approval_gone(&expired));
        assert!(approval_gone(&Error::api(404, "Owner request was refused")));
        let mut unknown = Error::refused(503, "owner_transaction_expired", "The approval expired");
        unknown.code = Error::uncertain("").code;
        assert!(!approval_gone(&unknown));
        assert!(!approval_gone(&Error::uncertain("transport")));
        assert!(!approval_gone(&Error::refused(
            409,
            "owner_transaction_settled",
            "Settled"
        )));
    }
    /// TASK-1333: Core gives a typed server error of a state-changing request as an uncertain
    /// error with the server's status, code, text and details. Each state-changing owner request
    /// keeps them and adds what to keep; only an answer without a code has the rail's own text.
    #[test]
    fn a_typed_server_error_stays_uncertain_and_keeps_the_servers_code_and_text() {
        const HELD: &str = "Every sending account of this server is sending an operation. Nothing was prepared. Send the request again in a few seconds.";
        let held = || {
            let mut error = Error::refused(503, "sending_unavailable", HELD)
                .with_details(serde_json::json!({"reason":"held"}));
            error.code = Error::uncertain("").code;
            error
        };
        for (refusal, unanswered, keep) in [
            (
                prepare_refusal as fn(Error) -> Error,
                "Owner preparation is unavailable",
                "retain this workflow ID",
            ),
            (
                submit_refusal,
                "Owner submission is uncertain",
                "resume this exact workflow ID",
            ),
            (
                activation_refusal,
                "Owner activation is uncertain",
                "retain this activation ID and source consent",
            ),
        ] {
            let error = refusal(held());
            assert_eq!((error.code, error.status), (5, Some(503)), "{keep}");
            assert_eq!(error.api_code.as_deref(), Some("sending_unavailable"));
            assert_eq!(
                error.message,
                format!("Allowit returned HTTP 503: {HELD} ({keep})")
            );
            assert_eq!(error.detail("reason"), Some("held"));
            // No answer, and an answer without a code.
            for untyped in [
                Error::uncertain("transport"),
                Error::api(502, "bad gateway"),
            ] {
                let error = refusal(untyped);
                assert_eq!((error.code, error.api_code.as_deref()), (5, None));
                assert_eq!(error.message, format!("{unanswered}; {keep}"));
            }
            // A typed refusal is the server's decision and stays as the server sent it.
            let typed = refusal(Error::refused(409, "revision_changed", "Another revision"));
            assert_eq!((typed.code, typed.status), (4, Some(409)));
            assert_eq!(typed.api_code.as_deref(), Some("revision_changed"));
            assert!(typed.message.ends_with("Another revision"));
            // `network_unavailable` is the retry code only when the server states that it sent
            // nothing. As a server error of unknown outcome it stays uncertain.
            let mut unknown = Error::refused(503, "network_unavailable", "Network unavailable");
            unknown.code = Error::uncertain("").code;
            let unknown = refusal(unknown);
            assert_eq!(unknown.code, 5);
            assert_eq!(unknown.api_code.as_deref(), Some("network_unavailable"));
        }
    }
    #[test]
    fn an_outcome_reports_each_verified_receipt_and_stays_a_selection_document() {
        let hash = "ab".repeat(32);
        let owner = crate::test_support::owner::account(11);
        let mut step = RetainedStep {
            wallet: None,
            packet: Step {
                network: "stellar:testnet".into(),
                action: "deploy_wallet".into(),
                transaction_xdr: String::new(),
                transaction_hash: hash.clone(),
                expires_at: 1,
                _explorer: Some("https://example.invalid/untrusted".into()),
            },
            source: crate::test_support::owner::fresh(&owner),
            validated_at: 1,
            extend_to: None,
            signed_xdr: None,
            signature: None,
            submitted: true,
            receipt: None,
            prepared_ledger: None,
        };
        // A step without a verified receipt reports none.
        assert_eq!(OwnerReceipt::of(&step), None);
        step.receipt = Some(rpc::VerifiedReceipt {
            transaction_hash: [0xab; 32],
            status: OperationStatus::Confirmed,
            ledger: 5_682_550,
            envelope_xdr: String::new(),
            result_xdr: String::new(),
            settles: None,
            closed_at: None,
        });
        let receipt = OwnerReceipt::of(&step).unwrap();
        // The link is this client's own, never the one that the server sent with the step.
        assert_eq!(
            serde_json::to_value(&receipt).unwrap(),
            json!({"action":"deploy_wallet","transactionHash":hash,"status":"confirmed","ledger":5_682_550,
                "explorer":format!("https://stellar.expert/explorer/testnet/tx/{hash}")})
        );
        let mut outcome = Outcome {
            request_id: "deploy-0001".into(),
            state: "installed".into(),
            selection: crate::test_support::owner::selection(),
            transactions: vec![hash],
            receipts: vec![],
        };
        let plain = serde_json::to_value(&outcome).unwrap();
        assert!(plain.get("receipts").is_none());
        outcome.receipts = vec![receipt.clone()];
        let reported = serde_json::to_value(&outcome).unwrap();
        // The next owner command reads either document as its selection.
        for (document, receipts) in [(plain, vec![]), (reported.clone(), vec![receipt])] {
            let read: Outcome = serde_json::from_value(document).unwrap();
            assert_eq!(read.transactions, outcome.transactions);
            assert_eq!(read.receipts, receipts);
        }
        let mut unknown = reported;
        unknown["extra"] = json!(1);
        assert!(serde_json::from_value::<Outcome>(unknown).is_err());
    }
}
