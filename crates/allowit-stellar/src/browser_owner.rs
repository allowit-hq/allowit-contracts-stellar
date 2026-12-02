//! Browser bridge to the native owner-intent verifier. No RPC, signer or broadcast.
//!
//! The page gives three things: the step that the service prepared, what the owner asked for
//! (the intent, from the owner's own input on the page) and what the page itself read from the
//! network (the owner's account and, for a wallet account, that account and the roles of its
//! own setup transaction). The bridge builds the owner action from the intent and those reads.
//! From the step it takes only what the service chooses within the rail's bounds: the creation
//! salt, the server's own key, the gas cap, a deployment version, a lifetime target and the
//! amount of a return. It then validates the step as the native validator does before any
//! signature. A step that differs is refused with a text that names what differs.
use crate::owner::{WalletAction, WalletRoles};
use crate::owner_intent::{ExpectedOwnerIntent, OwnerAction, OwnerLimits, OwnerTransaction};
use crate::{
    AccountState, PolicyLanguage, PolicyParams, PolicyTier, Result, WalletConfig, WalletRoute,
};
use std::cell::RefCell;
use stellar_xdr::{
    Asset, HostFunction, InvokeContractArgs, Operation, OperationBody, ScAddress, ScVal,
    Transaction, TransactionEnvelope,
};

/// SHA-256 of the built engine Wasm of the Standard and of the Simple kind.
/// `scripts/build-contracts.sh` writes the files.
const COMMON_WASM_HASH: &str =
    include_str!("../allowit_common_policy_engine.wasm.sha256").trim_ascii_end();
const SIMPLE_WASM_HASH: &str =
    include_str!("../allowit_simple_policy_engine.wasm.sha256").trim_ascii_end();
const _: () = assert!(COMMON_WASM_HASH.len() == 64 && SIMPLE_WASM_HASH.len() == 64);
const INPUT_BYTES: usize = 512 * 1024;

thread_local! {
    static INPUT: RefCell<[u8; INPUT_BYTES]> = const { RefCell::new([0; INPUT_BYTES]) };
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Step {
    network: String,
    /// The service's label of the step. The intent decides the action; the label only has to
    /// be a label of that action.
    action: String,
    transaction_xdr: String,
    transaction_hash: String,
    expires_at: u64,
}

/// The asset that the wallet holds: its code and, for an issued asset, its issuer.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IntentAsset {
    symbol: String,
    issuer: Option<String>,
}

/// What the owner asked for, from the owner's own input on the page.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Intent {
    action: String,
    owner: String,
    wallet_kind: String,
    /// The exact source and every value of the reviewed policy. For a change of values, the
    /// values after the change.
    source: String,
    params: PolicyParams,
    /// Absent for a wallet that holds XLM.
    #[serde(default)]
    asset: Option<IntentAsset>,
    #[serde(default)]
    wallet: Option<String>,
    /// The identifier of the policy's installation, as the policy's own record names it. The
    /// address of a contract wallet follows from the owner's account and this identifier.
    #[serde(default)]
    installation: Option<String>,
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    amount: Option<String>,
    /// The code hash of the owner's own build of a Custom wallet's code.
    #[serde(default)]
    code_hash: Option<String>,
}

/// The roles of a wallet account, as its own setup transaction on the ledger names them.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Roles {
    agent: String,
    server: String,
}

/// What the page read from the network, not from the service.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Chain {
    owner: AccountState,
    /// The wallet account of a Native wallet.
    #[serde(default)]
    wallet: Option<AccountState>,
    #[serde(default)]
    roles: Option<Roles>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    step: Step,
    intent: Intent,
    chain: Chain,
    now: u64,
}

/// Base units of a decimal amount, read as the service reads the owner's amount: a plain
/// decimal with a point, where zeros after the last decimal place change nothing and zero is an
/// amount. XLM and every issued Stellar asset have seven decimals.
fn units(amount: &str) -> Result<i128> {
    let no_amount = || "The amount of the owner's request is no decimal amount".to_owned();
    let amount = amount.trim().replace('_', "");
    let (whole, fraction) = amount.split_once('.').unwrap_or((&amount, ""));
    if whole.is_empty() && fraction.is_empty()
        || amount.ends_with('.')
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err(no_amount());
    }
    let fraction = fraction.trim_end_matches('0');
    if fraction.len() > 7 {
        return Err(no_amount());
    }
    let out_of_range = || "The amount of the owner's request is out of range".to_owned();
    let whole = if whole.is_empty() {
        0
    } else {
        i128::from(whole.parse::<i64>().map_err(|_| out_of_range())?)
    };
    let fraction_units = i128::from(fraction.parse::<i64>().unwrap_or(0));
    let value = whole * 10_000_000 + fraction_units * 10_i128.pow(7 - fraction.len() as u32);
    if value > i128::from(i64::MAX) {
        return Err(out_of_range());
    }
    Ok(value)
}
/// The amount of a step that moves funds: a transfer of nothing is no funding.
fn funding_units(amount: Option<&str>) -> Result<i128> {
    match units(amount.ok_or("The owner's request names no amount")?)? {
        0 => Err("The amount of the owner's request is zero".into()),
        value => Ok(value),
    }
}
/// A decimal amount of base units, without trailing zeros.
fn decimal(units: i128) -> String {
    let (whole, fraction) = (units / 10_000_000, (units % 10_000_000).unsigned_abs());
    if fraction == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{}", format!("{fraction:07}").trim_end_matches('0'))
    }
}
fn asset_name(asset: &Asset) -> String {
    let code = |bytes: &[u8]| {
        String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_owned()
    };
    match asset {
        Asset::Native => "XLM".into(),
        Asset::CreditAlphanum4(a) => code(&a.asset_code.0),
        Asset::CreditAlphanum12(a) => code(&a.asset_code.0),
    }
}
fn account_of(account: &stellar_xdr::MuxedAccount) -> String {
    match account {
        stellar_xdr::MuxedAccount::Ed25519(key) => crate::account_for_public_key(&key.0),
        stellar_xdr::MuxedAccount::MuxedEd25519(m) => crate::account_for_public_key(&m.ed25519.0),
    }
}
fn address_text(address: &ScAddress) -> String {
    match address {
        ScAddress::Account(stellar_xdr::AccountId(
            stellar_xdr::PublicKey::PublicKeyTypeEd25519(key),
        )) => crate::account_for_public_key(&key.0),
        ScAddress::Contract(id) => stellar_strkey::Contract(id.0.0).to_string(),
        _ => "an address of another kind".into(),
    }
}
fn amount_of(value: &ScVal) -> Option<i128> {
    match value {
        ScVal::I128(parts) => Some((i128::from(parts.hi) << 64) | i128::from(parts.lo)),
        _ => None,
    }
}
/// The field `name` of a contract struct, which is a map with symbol keys.
fn field<'a>(value: &'a ScVal, name: &str) -> Option<&'a ScVal> {
    let ScVal::Map(Some(map)) = value else {
        return None;
    };
    map.0
        .iter()
        .find(
            |entry| matches!(&entry.key, ScVal::Symbol(key) if key.0.as_slice() == name.as_bytes()),
        )
        .map(|entry| &entry.val)
}
/// A role key of a contract struct: the 32 raw bytes of an account key.
fn key_field(value: &ScVal, name: &str) -> Option<String> {
    match field(value, name)? {
        ScVal::Bytes(bytes) => <[u8; 32]>::try_from(bytes.0.as_slice())
            .ok()
            .map(|key| crate::account_for_public_key(&key)),
        _ => None,
    }
}

/// What a transaction does, in the words of a refusal.
fn describe(tx: &Transaction) -> String {
    let parts: Vec<String> = tx
        .operations
        .iter()
        .map(|operation| describe_operation(operation, tx))
        .collect();
    if parts.is_empty() {
        "does nothing".into()
    } else {
        parts.join(", then ")
    }
}
fn describe_operation(operation: &Operation, tx: &Transaction) -> String {
    let source = operation
        .source_account
        .as_ref()
        .map_or_else(|| account_of(&tx.source_account), account_of);
    match &operation.body {
        OperationBody::Payment(payment) => format!(
            "sends {} {} from {source} to {}",
            decimal(i128::from(payment.amount)),
            asset_name(&payment.asset),
            account_of(&payment.destination)
        ),
        OperationBody::SetOptions(options) => match &options.signer {
            Some(signer) => {
                let key = match &signer.key {
                    stellar_xdr::SignerKey::Ed25519(key) => crate::account_for_public_key(&key.0),
                    _ => "a signer of another kind".into(),
                };
                if signer.weight == 0 {
                    format!("removes the signer {key} from {source}")
                } else {
                    format!(
                        "gives the signer {key} the weight {} on {source}",
                        signer.weight
                    )
                }
            }
            None => format!("changes the options of {source}"),
        },
        OperationBody::ChangeTrust(_) => format!("changes a trustline of {source}"),
        OperationBody::AccountMerge(destination) => {
            format!("merges {source} into {}", account_of(destination))
        }
        OperationBody::ExtendFootprintTtl(_) => "extends the lifetime of ledger entries".into(),
        OperationBody::InvokeHostFunction(invoke) => match &invoke.host_function {
            HostFunction::InvokeContract(call) => describe_call(call),
            HostFunction::UploadContractWasm(_) => "uploads contract code".into(),
            _ => "creates a contract".into(),
        },
        _ => "runs an operation that no owner step of this wallet uses".into(),
    }
}
fn describe_call(call: &InvokeContractArgs) -> String {
    let function = String::from_utf8_lossy(call.function_name.0.as_slice()).into_owned();
    let contract = address_text(&call.contract_address);
    let address = |index: usize| match call.args.get(index) {
        Some(ScVal::Address(address)) => address_text(address),
        _ => "an unreadable address".into(),
    };
    let amount = |index: usize| {
        call.args
            .get(index)
            .and_then(amount_of)
            .map_or_else(|| "an unreadable amount".into(), decimal)
    };
    match (function.as_str(), call.args.len()) {
        ("set_pause", 2) => match call.args.first() {
            Some(ScVal::Bool(true)) => format!("pauses the wallet {contract}"),
            _ => format!("resumes the wallet {contract}"),
        },
        ("recover", 3) => format!(
            "sends {} of the token {} from the wallet {contract} to {}",
            amount(2),
            address(0),
            address(1)
        ),
        ("transfer", 3) => format!(
            "moves {} of the token {contract} from {} to {}",
            amount(2),
            address(0),
            address(1)
        ),
        ("deploy", _) => format!("creates a wallet through the contract {contract}"),
        ("deploy_policy", _) => format!("changes the policy of the wallet {contract}"),
        _ => format!("calls `{function}` on the contract {contract}"),
    }
}

/// The one contract call of a step, or a refusal that says what the step does instead.
fn call_of<'a>(tx: &'a Transaction, asked: &str) -> Result<&'a InvokeContractArgs> {
    match tx.operations.as_slice() {
        [
            Operation {
                body: OperationBody::InvokeHostFunction(invoke),
                ..
            },
        ] => match &invoke.host_function {
            HostFunction::InvokeContract(call) => Ok(call),
            _ => Err(other_action(tx, asked)),
        },
        _ => Err(other_action(tx, asked)),
    }
}
fn other_action(tx: &Transaction, asked: &str) -> String {
    format!("The step {}. You asked to {asked}.", describe(tx))
}

/// The first place where two contract structs differ, by the name of its field.
fn struct_difference(exact: &ScVal, actual: &ScVal) -> Option<String> {
    let (ScVal::Map(Some(exact)), ScVal::Map(Some(actual))) = (exact, actual) else {
        return (exact != actual).then(|| "form".into());
    };
    for entry in exact.0.iter() {
        let ScVal::Symbol(key) = &entry.key else {
            continue;
        };
        let name = String::from_utf8_lossy(key.0.as_slice()).into_owned();
        if field(&ScVal::Map(Some(actual.clone())), &name) != Some(&entry.val) {
            return Some(name);
        }
    }
    (exact.0.len() != actual.0.len()).then(|| "fields".into())
}
/// The owner's word for a field of the wallet's configuration.
fn field_word(name: &str) -> &str {
    match name {
        "agent" => "agent key",
        "asset" => "asset",
        "owner" => "owner",
        "params" => "set of values",
        "rules" => "list of rules",
        "source_hash" => "policy source",
        "wasm_hash" => "wallet code",
        other => other,
    }
}

/// The intent's words for a refusal.
fn asked(intent: &Intent, asset: &Asset) -> String {
    let wallet = intent.wallet.as_deref().unwrap_or("this policy's wallet");
    match intent.action.as_str() {
        "create_wallet" => "create the wallet of the policy that you reviewed".into(),
        "extend" => format!("renew the lifetime of the wallet {wallet}"),
        "fund" => format!(
            "fund the wallet {wallet} with {} {}",
            intent.amount.as_deref().unwrap_or("an amount of"),
            asset_name(asset)
        ),
        "update_params" => format!("change the values of the policy of the wallet {wallet}"),
        "pause" => format!("pause the wallet {wallet}"),
        "resume" => format!("resume the wallet {wallet}"),
        "return" => format!(
            "return the funds of the wallet {wallet} to your account {}",
            intent.owner
        ),
        "close" => format!(
            "close the wallet {wallet} and return its funds to your account {}",
            intent.owner
        ),
        other => format!("do `{other}`"),
    }
}

/// The wallet code of the reviewed kind: the rail's own engine build for Simple and Standard,
/// the owner's build for Custom.
fn code_of(intent: &Intent) -> Result<(PolicyTier, [u8; 32])> {
    match intent.wallet_kind.as_str() {
        "simple" => Ok((PolicyTier::Simple, crate::unhex(SIMPLE_WASM_HASH)?)),
        "standard" => Ok((PolicyTier::Common, crate::unhex(COMMON_WASM_HASH)?)),
        "custom" => Ok((
            PolicyTier::Custom,
            match intent.code_hash.as_deref() {
                Some(hash) => crate::unhex(hash)
                    .map_err(|_| "The code hash of your build is no SHA-256 hash".to_owned())?,
                // A step on an installed Custom wallet names no code: the wallet keeps its own.
                None => [0xff; 32],
            },
        )),
        other => Err(format!("`{other}` is no kind of contract wallet")),
    }
}

/// The configuration of the reviewed policy on a contract wallet. `server` and `gas_cap` are
/// the service's own values, read from the step. The rail's bounds of an installed gas cap hold
/// for both steps that set it, the creation and a change of values.
fn installation(
    network: &str,
    intent: &Intent,
    asset: &Asset,
    wallet: &str,
    server: String,
    gas_cap: i128,
) -> Result<WalletConfig> {
    let (tier, wasm_hash) = code_of(intent)?;
    let agent = intent
        .agent
        .clone()
        .ok_or("The owner's request names no agent key")?;
    let asset_contract = crate::sac_address(network, asset)?;
    let rules = crate::policy::tier_rules(tier, &intent.source)?;
    let source_digest = crate::policy::installed_source_digest(
        tier,
        &wasm_hash,
        &asset_contract,
        &rules,
        &intent.source,
    )?;
    Ok(WalletConfig {
        network: network.into(),
        // The instance names the installation for the service. No transaction of the owner
        // carries it: the creation salt, which the step states, gives the wallet its address.
        policy_instance: [0xff; 32],
        wallet: wallet.into(),
        owner: intent.owner.clone(),
        agent,
        server,
        route: WalletRoute::PolicyWallet,
        tier: Some(tier),
        language: PolicyLanguage::Portable,
        rules,
        params: intent.params.clone(),
        source_digest,
        asset: asset_contract,
        asset_symbol: asset_name(asset),
        asset_issuer: intent.asset.as_ref().and_then(|a| a.issuer.clone()),
        policy_source: intent.source.clone(),
        source_hash: crate::hash(intent.source.as_bytes()),
        module_digest: wasm_hash,
        max_fee_stroops: u32::try_from(gas_cap)
            .ok()
            .filter(|fee| (100..=crate::max_fee_ceiling(&WalletRoute::PolicyWallet)).contains(fee))
            .ok_or_else(|| "The step sets a gas cap outside the rail's bounds".to_owned())?,
    })
}

/// The contract wallet of the owner's request: the address that the owner's account creates for
/// the policy's installation. Only the owner's account can create a contract at that address,
/// so a step on it acts on a wallet of the owner, whatever the service names. A wallet of the
/// request that is another address is refused.
fn owned_wallet(network: &str, intent: &Intent) -> Result<(String, [u8; 32])> {
    let installation = intent
        .installation
        .as_deref()
        .ok_or("The owner's request names no installation of the policy, so its wallet cannot be told from another contract")?;
    let instance = crate::unhex::<32>(installation).map_err(|_| {
        "The installation of the owner's request is no installation identifier".to_owned()
    })?;
    let salt = crate::admin::wallet_salt(&instance);
    let wallet = crate::admin::wallet_address(network, &intent.owner, &salt)?;
    if intent.wallet.as_ref().is_some_and(|named| named != &wallet) {
        return Err(format!(
            "The wallet {} of this policy is not the wallet that your account creates for its installation",
            intent.wallet.as_deref().unwrap_or_default()
        ));
    }
    Ok((wallet, salt))
}

/// The owner action of a contract wallet, and what to say when the step is another one.
fn contract_action(
    network: &str,
    intent: &Intent,
    asset: &Asset,
    tx: &Transaction,
) -> Result<OwnerAction> {
    let words = asked(intent, asset);
    let (owned, owned_salt) = owned_wallet(network, intent)?;
    let wallet = || {
        intent
            .wallet
            .clone()
            .ok_or_else(|| "The owner's request names no wallet".to_owned())
    };
    let asset_contract = crate::sac_address(network, asset)?;
    match intent.action.as_str() {
        "create_wallet" => {
            let call = call_of(tx, &words)?;
            let (Some(ScVal::Bytes(salt)), Some(ScVal::Vec(Some(constructor)))) =
                (call.args.get(2), call.args.get(3))
            else {
                return Err(other_action(tx, &words));
            };
            let salt =
                <[u8; 32]>::try_from(salt.0.as_slice()).map_err(|_| other_action(tx, &words))?;
            let config = constructor
                .first()
                .ok_or_else(|| other_action(tx, &words))?;
            let (Some(server), Some(gas_cap)) = (
                key_field(config, "server"),
                field(config, "gas_cap").and_then(amount_of),
            ) else {
                return Err(other_action(tx, &words));
            };
            if intent.wallet_kind == "custom" && intent.code_hash.is_none() {
                return Err("The owner's request names no code hash of your build".into());
            }
            // The creation makes the wallet of this installation, at the address of its salt.
            if salt != owned_salt {
                return Err(format!(
                    "The step creates another wallet than the wallet of this policy's installation. You asked to {words}."
                ));
            }
            let config = installation(network, intent, asset, &owned, server, gas_cap)?;
            let funding = crate::admin::creation_funding(
                &config,
                intent
                    .amount
                    .as_deref()
                    .map(units)
                    .transpose()?
                    .unwrap_or(0),
                0,
            )?;
            Ok(OwnerAction::CreateWallet {
                config: Box::new(config),
                salt,
                funding,
            })
        }
        "update_params" => {
            let call = call_of(tx, &words)?;
            let update = call.args.first().ok_or_else(|| other_action(tx, &words))?;
            let (Some(server), Some(gas_cap), Some(ScVal::U32(version))) = (
                key_field(update, "server"),
                field(update, "gas_cap").and_then(amount_of),
                field(update, "deployment_version"),
            ) else {
                return Err(other_action(tx, &words));
            };
            let wallet = wallet()?;
            let config = installation(network, intent, asset, &wallet, server, gas_cap)?;
            let (deployment, _) = crate::admin::PolicyDeployment::for_source(
                &config,
                &config.policy_source,
                config.params.clone(),
            )?;
            Ok(OwnerAction::UpdatePolicy {
                wallet,
                deployment: Box::new(deployment),
                version: u64::from(*version),
            })
        }
        "pause" | "resume" => {
            let call = call_of(tx, &words)?;
            let Some(ScVal::U32(version)) = call.args.get(1) else {
                return Err(other_action(tx, &words));
            };
            Ok(OwnerAction::SetPause {
                wallet: wallet()?,
                paused: intent.action == "pause",
                version: *version,
            })
        }
        "return" => {
            let call = call_of(tx, &words)?;
            let (Some(ScVal::Address(token)), Some(amount)) =
                (call.args.first(), call.args.get(2).and_then(amount_of))
            else {
                return Err(other_action(tx, &words));
            };
            // A return moves the wallet's asset, or the XLM that a wallet of another asset
            // holds for its gas. The step says which of the two; any other token is refused.
            let token = address_text(token);
            let xlm = crate::sac_address(network, &Asset::Native)?;
            if token != asset_contract && token != xlm {
                return Err(other_action(tx, &words));
            }
            Ok(OwnerAction::Recover {
                wallet: wallet()?,
                token,
                recipient: intent.owner.clone(),
                amount,
            })
        }
        "fund" => Ok(OwnerAction::Fund {
            asset: asset_contract,
            from: intent.owner.clone(),
            to: wallet()?,
            amount: funding_units(intent.amount.as_deref())?,
        }),
        "extend" => {
            let [
                Operation {
                    body: OperationBody::ExtendFootprintTtl(extend),
                    ..
                },
            ] = tx.operations.as_slice()
            else {
                return Err(other_action(tx, &words));
            };
            let (_, wasm_hash) = code_of(intent)?;
            if intent.wallet_kind == "custom" && intent.code_hash.is_none() {
                return Err("The owner's request names no code hash of your build".into());
            }
            // The browser reads no network lifetime target: the step states it, the fee
            // ceiling bounds its rent, and the footprint stays this wallet and its code.
            Ok(OwnerAction::Extend {
                wallet: wallet()?,
                wasm_hash,
                extend_to: extend.extend_to,
            })
        }
        other => Err(format!(
            "A contract wallet has no owner step `{other}` in the browser"
        )),
    }
}

/// The owner action of a wallet account. Its accounts are the page's own reads, and its agent
/// and server are the roles of the wallet's setup transaction.
fn account_action(
    intent: &Intent,
    chain: &Chain,
    tx: &Transaction,
) -> Result<(OwnerAction, WalletAction)> {
    let words = asked(intent, &asset_of(intent)?);
    let wallet = chain
        .wallet
        .clone()
        .ok_or("The page read no wallet account from the network")?;
    let roles = chain
        .roles
        .as_ref()
        .ok_or("The page read no setup transaction of the wallet account")?;
    if Some(&wallet.address) != intent.wallet.as_ref() {
        return Err("The page read another wallet account than the wallet of this policy".into());
    }
    if intent
        .agent
        .as_ref()
        .is_some_and(|agent| agent != &roles.agent)
    {
        return Err(format!(
            "The wallet account was set up for the agent key {}, not for the agent key of this policy",
            roles.agent
        ));
    }
    let payment = |index: usize| match tx.operations.get(index).map(|o| &o.body) {
        Some(OperationBody::Payment(payment)) => Some(payment.amount),
        _ => None,
    };
    let action = match intent.action.as_str() {
        "fund" => WalletAction::Fund {
            units: i64::try_from(funding_units(intent.amount.as_deref())?).map_err(crate::err)?,
        },
        "pause" => WalletAction::Pause,
        "resume" => WalletAction::Resume,
        // Every return goes to the owner. The step states the amount: less than the wallet
        // holds leaves the rest in the owner's own wallet.
        "return" => WalletAction::Withdraw {
            units: match tx.operations.len() {
                1 => payment(0).ok_or_else(|| other_action(tx, &words))?,
                _ => return Err(other_action(tx, &words)),
            },
            recipient: None,
        },
        // A wallet of an issued asset returns that asset and removes its trustline before the
        // merge. The step states the balance that it returns.
        "close" => WalletAction::Close {
            token_balance: if tx
                .operations
                .iter()
                .any(|o| matches!(o.body, OperationBody::ChangeTrust(_)))
            {
                Some(payment(0).unwrap_or(0))
            } else {
                None
            },
        },
        other => {
            return Err(format!(
                "A wallet account has no owner step `{other}` in the browser"
            ));
        }
    };
    Ok((
        OwnerAction::Wallet {
            owner_state: chain.owner.clone(),
            wallet_state: wallet,
            agent: roles.agent.clone(),
            engine: roles.server.clone(),
            action: action.clone(),
            asset_symbol: asset_name(&asset_of(intent)?),
            asset_issuer: intent.asset.as_ref().and_then(|a| a.issuer.clone()),
        },
        action,
    ))
}

fn asset_of(intent: &Intent) -> Result<Asset> {
    match &intent.asset {
        None => Ok(Asset::Native),
        Some(asset) if asset.issuer.is_none() && asset.symbol == "XLM" => Ok(Asset::Native),
        Some(asset) if asset.symbol != "XLM" && asset.issuer.is_some() => {
            crate::asset_from_identity(&asset.symbol, asset.issuer.as_deref())
        }
        Some(_) => Err("The asset of the owner's request is no Stellar asset".into()),
    }
}

/// The service's labels of the step of each action.
fn labels(action: &str) -> &'static [&'static str] {
    match action {
        "create_wallet" => &["create_wallet"],
        "extend" => &["extend"],
        "fund" => &["fund"],
        "update_params" => &["update_params"],
        "pause" => &["pause"],
        "resume" => &["resume"],
        "return" => &["return", "withdraw"],
        "close" => &["close"],
        _ => &[],
    }
}

fn verify(input: Input) -> Result<()> {
    let Input {
        step,
        intent,
        chain,
        now,
    } = input;
    crate::passphrase(&step.network)?;
    crate::account_key(&intent.owner)?;
    let asset = asset_of(&intent)?;
    let words = asked(&intent, &asset);
    if chain.owner.address != intent.owner {
        return Err("The page read another owner account than the signed-in owner".into());
    }
    if !labels(&intent.action).contains(&step.action.as_str()) {
        return Err(format!(
            "The service prepared the step `{}`. You asked to {words}.",
            step.action
        ));
    }
    let TransactionEnvelope::Tx(envelope) = crate::read(&step.transaction_xdr)? else {
        return Err("The step is no unsigned transaction of the owner".into());
    };
    let tx = &envelope.tx;
    let native = intent.wallet_kind == "native";
    let (action, account_step) = if native {
        let (action, step) = account_action(&intent, &chain, tx)?;
        (action, Some(step))
    } else {
        (contract_action(&step.network, &intent, &asset, tx)?, None)
    };
    let limits = OwnerLimits {
        network: step.network.clone(),
        owner: intent.owner.clone(),
        next_sequence: chain
            .owner
            .sequence
            .checked_add(1)
            .ok_or("The owner's sequence number is out of range")?,
        // A creation pays the rent of a new wallet. Every other step of a contract wallet stays
        // within the ceiling of one wallet operation: the service prepares a renewal within the
        // installed fee budget, which that ceiling bounds.
        max_fee_stroops: match &action {
            OwnerAction::CreateWallet { .. } => crate::DEPLOYMENT_MAX_FEE_STROOPS,
            OwnerAction::Wallet { .. } => crate::max_fee_ceiling(&WalletRoute::Native),
            _ => crate::max_fee_ceiling(&WalletRoute::PolicyWallet),
        },
        valid_until: now.checked_add(300).ok_or("The time is out of range")?,
    };
    // What the step does is compared first, so that a refusal names it: another call, another
    // operation, another destination or another amount than the owner asked for.
    if let Some(account_step) = &account_step {
        let OwnerAction::Wallet {
            owner_state,
            wallet_state,
            agent,
            engine,
            ..
        } = &action
        else {
            unreachable!("an account action");
        };
        let count = u32::try_from(tx.operations.len()).map_err(crate::err)?;
        let exact = crate::owner::prepare_wallet_action(
            owner_state,
            wallet_state,
            WalletRoles {
                wallet: &wallet_state.address,
                owner: &intent.owner,
                agent,
                engine,
            },
            account_step,
            &asset,
            &step.network,
            // The fee is the step's own, within the rail's bounds.
            tx.fee
                .checked_div(count.max(1))
                .unwrap_or(0)
                .clamp(100, 100_000),
            step.expires_at.saturating_sub(300),
        )?;
        let TransactionEnvelope::Tx(exact) = crate::read(&exact.transaction_xdr)? else {
            unreachable!("a prepared owner transaction");
        };
        if exact.tx.operations != tx.operations {
            return Err(format!(
                "The step {}. You asked to {words}: that {}.",
                describe(tx),
                describe(&exact.tx)
            ));
        }
    } else if !matches!(action, OwnerAction::Extend { .. }) {
        let exact = crate::owner_intent::exact_host(&limits, &action)?;
        let HostFunction::InvokeContract(exact) = exact else {
            unreachable!("an owner call");
        };
        let call = call_of(tx, &words)?;
        if call != &exact {
            return Err(call_difference(&intent, tx, call, &exact, &words));
        }
    }
    let packet = OwnerTransaction {
        network: step.network,
        action: action.name().into(),
        transaction_xdr: step.transaction_xdr,
        transaction_hash: crate::unhex(&step.transaction_hash)
            .map_err(|_| "The hash of the step is no transaction hash".to_owned())?,
        expires_at: step.expires_at,
    };
    let expected = ExpectedOwnerIntent { limits, action };
    // The complete validation: the envelope, the fee, the sequence number, the time bound, the
    // resources and the authorization of exactly this action.
    crate::owner_intent::validate_owner_transaction(&packet, &expected, now)
        .map(|_| ())
        .map_err(|reason| {
            format!(
                "The step is not the exact transaction of your request to {words}: its fee, sequence number, time bound, resources or authorization differ ({reason})."
            )
        })
}

/// What differs between the call of the step and the exact call of the owner's request.
fn call_difference(
    intent: &Intent,
    tx: &Transaction,
    call: &InvokeContractArgs,
    exact: &InvokeContractArgs,
    words: &str,
) -> String {
    if call.contract_address != exact.contract_address || call.function_name != exact.function_name
    {
        return other_action(tx, words);
    }
    let named = match intent.action.as_str() {
        // The deployer call: owner, wallet code, salt, the constructor struct, the funding.
        "create_wallet" => (0..exact.args.len())
            .find(|index| call.args.get(*index) != exact.args.get(*index))
            .map(|index| match index {
                0 => "owner".into(),
                1 => "wallet code".into(),
                3 => match (exact.args.get(3), call.args.get(3)) {
                    (Some(ScVal::Vec(Some(exact))), Some(ScVal::Vec(Some(actual)))) => exact
                        .first()
                        .zip(actual.first())
                        .and_then(|(exact, actual)| struct_difference(exact, actual))
                        .map_or_else(
                            || "configuration".into(),
                            |name| field_word(&name).to_owned(),
                        ),
                    _ => "configuration".into(),
                },
                4 => "funding".into(),
                _ => "address".into(),
            }),
        "update_params" => exact
            .args
            .first()
            .zip(call.args.first())
            .and_then(|(exact, actual)| struct_difference(exact, actual))
            .map(|name| field_word(&name).to_owned()),
        _ => None,
    };
    match named {
        Some(name) => format!(
            "The step {}, but its {name} is not the one that you reviewed. You asked to {words}.",
            describe(tx)
        ),
        None => other_action(tx, words),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn owner_input() -> *mut u8 {
    INPUT.with(|input| input.borrow_mut().as_mut_ptr())
}

/// Verifies the step of the input against the owner's intent. Returns 0 when the step is the
/// owner's request. Otherwise it writes the refusal text to the input buffer and returns its
/// length in bytes.
#[unsafe(no_mangle)]
pub extern "C" fn owner_verify(len: usize) -> usize {
    INPUT.with(|input| {
        let mut bytes = input.borrow_mut();
        let result = bytes
            .get(..len)
            .ok_or_else(|| "The owner step exceeds the size limit of the browser".to_owned())
            .and_then(|bytes| {
                serde_json::from_slice(bytes)
                    .map_err(|_| "The owner step or the owner's request is incomplete".to_owned())
            })
            .and_then(verify);
        match result {
            Ok(()) => 0,
            Err(reason) => {
                let reason = if reason.is_empty() {
                    "The step differs from your request."
                } else {
                    reason.as_str()
                };
                let text = &reason.as_bytes()[..reason.len().min(4096)];
                bytes[..text.len()].copy_from_slice(text);
                text.len()
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::owner::{
        account, addr, change_step, extend_step, fresh, fund_step, money, symbol, update_step,
    };
    use serde_json::{Value, json};
    use stellar_xdr as x;

    const NOW: u64 = 1_800_000_000;
    const NETWORK: &str = "stellar:testnet";
    const CODE: &str = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;\n    Ok(())\n}\n";
    /// The installation of the policy, as its record names it, and the salt of its wallet.
    const INSTANCE: [u8; 32] = [4; 32];
    fn salt() -> [u8; 32] {
        crate::admin::wallet_salt(&INSTANCE)
    }
    /// The owner's own build of a Custom wallet's code, by its hash.
    const BUILD: [u8; 32] = [9; 32];
    fn owner() -> String {
        account(11)
    }
    fn agent() -> String {
        account(12)
    }
    fn server() -> String {
        account(13)
    }
    /// An account that the owner never named: the destination of a changed step.
    fn other() -> String {
        account(14)
    }
    fn usdc() -> (&'static str, String) {
        ("USDC", account(20))
    }
    fn params(limit: i64) -> Value {
        json!({"payment_limit": {"Int": limit.to_string()}})
    }

    /// One case of the browser tests: the step as the service prepares it, what the owner
    /// asked for and what the page read from the network.
    #[derive(Clone)]
    struct Case {
        name: String,
        step: Value,
        intent: Value,
        chain: Value,
    }
    impl Case {
        fn input(&self) -> Value {
            let s = &self.step;
            json!({
                "step": {"network": s["network"], "action": s["action"], "transactionXdr": s["payload"],
                    "transactionHash": s["transactionHash"], "expiresAt": s["expiresAt"]},
                "intent": self.intent, "chain": self.chain, "now": NOW,
            })
        }
        fn check(&self) -> Result<()> {
            verify(serde_json::from_value(self.input()).map_err(crate::err)?)
        }
        /// The same case with the step that `change` made of the honest one.
        fn changed(&self, name: &str, change: impl FnOnce(&mut x::Transaction)) -> Self {
            let mut case = self.clone();
            case.name = format!("{}: {name}", self.name);
            change_step(&mut case.step, change);
            case
        }
    }

    /// The installation of the reviewed policy on a contract wallet of `kind`, as a service
    /// builds it for an honest step.
    fn contract_config(kind: &str, limit: i64) -> WalletConfig {
        let (tier, wasm_hash) = match kind {
            "simple" => (PolicyTier::Simple, crate::unhex(SIMPLE_WASM_HASH).unwrap()),
            "standard" => (PolicyTier::Common, crate::unhex(COMMON_WASM_HASH).unwrap()),
            _ => (PolicyTier::Custom, BUILD),
        };
        let asset = crate::sac_address(NETWORK, &Asset::Native).unwrap();
        let rules = crate::policy::tier_rules(tier, CODE).unwrap();
        WalletConfig {
            network: NETWORK.into(),
            policy_instance: INSTANCE,
            wallet: crate::admin::wallet_address(NETWORK, &owner(), &salt()).unwrap(),
            owner: owner(),
            agent: agent(),
            server: server(),
            route: WalletRoute::PolicyWallet,
            tier: Some(tier),
            language: PolicyLanguage::Portable,
            source_digest: crate::policy::installed_source_digest(
                tier, &wasm_hash, &asset, &rules, CODE,
            )
            .unwrap(),
            rules,
            params: serde_json::from_value(params(limit)).unwrap(),
            asset,
            asset_symbol: "XLM".into(),
            asset_issuer: None,
            policy_source: CODE.into(),
            source_hash: crate::hash(CODE.as_bytes()),
            module_digest: wasm_hash,
            max_fee_stroops: 5_000_000,
        }
    }
    fn contract_intent(kind: &str, action: &str, limit: i64) -> Value {
        let mut intent = json!({
            "action": action, "owner": owner(), "walletKind": kind, "source": CODE,
            "params": params(limit), "agent": agent(), "installation": crate::hex(&INSTANCE),
        });
        if action != "create_wallet" {
            intent["wallet"] = json!(contract_config(kind, limit).wallet);
        }
        if kind == "custom" && matches!(action, "create_wallet" | "extend") {
            intent["codeHash"] = json!(crate::hex(&BUILD));
        }
        if matches!(action, "create_wallet" | "fund") {
            intent["amount"] = json!("1.5");
        }
        intent
    }
    fn owner_chain() -> Value {
        json!({"owner": fresh(&owner())})
    }
    fn source_auth(
        call: &x::InvokeContractArgs,
        children: Vec<x::SorobanAuthorizedInvocation>,
    ) -> x::SorobanAuthorizationEntry {
        x::SorobanAuthorizationEntry {
            credentials: x::SorobanCredentials::SourceAccount,
            root_invocation: x::SorobanAuthorizedInvocation {
                function: x::SorobanAuthorizedFunction::ContractFn(call.clone()),
                sub_invocations: children.try_into().unwrap(),
            },
        }
    }
    /// A step that calls one contract function with the owner's source authorization.
    fn call_step(
        c: &WalletConfig,
        call: x::InvokeContractArgs,
        children: Vec<x::SorobanAuthorizedInvocation>,
        label: &str,
    ) -> Value {
        let mut step = fund_step(c, 1, NOW);
        step["action"] = json!(label);
        change_step(&mut step, |tx| set_call(tx, call, children));
        step
    }
    fn set_call(
        tx: &mut x::Transaction,
        call: x::InvokeContractArgs,
        children: Vec<x::SorobanAuthorizedInvocation>,
    ) {
        let auth = source_auth(&call, children);
        tx.operations = vec![x::Operation {
            source_account: None,
            body: x::OperationBody::InvokeHostFunction(x::InvokeHostFunctionOp {
                host_function: x::HostFunction::InvokeContract(call),
                auth: vec![auth].try_into().unwrap(),
            }),
        }]
        .try_into()
        .unwrap();
    }
    fn wallet_call(c: &WalletConfig, function: &str, args: Vec<x::ScVal>) -> x::InvokeContractArgs {
        x::InvokeContractArgs {
            contract_address: addr(&c.wallet),
            function_name: symbol(function),
            args: args.try_into().unwrap(),
        }
    }
    /// The creation of the wallet of `c` through the network's deployer, with `units` of its
    /// asset from the owner: the call and the authorization tree of a simulation.
    fn creation(
        c: &WalletConfig,
        units: i128,
    ) -> (x::InvokeContractArgs, Vec<x::SorobanAuthorizedInvocation>) {
        let constructor = crate::admin::PolicyConfig::for_policy(c)
            .unwrap()
            .constructor_args()
            .unwrap();
        // An amount of zero moves nothing: the service's builder states no funding for it.
        let pairs = if units > 0 {
            vec![x::ScVal::Vec(Some(
                vec![x::ScVal::Address(addr(&c.asset)), money(units)]
                    .try_into()
                    .unwrap(),
            ))]
        } else {
            vec![]
        };
        let funding = x::ScVal::Vec(Some(pairs.try_into().unwrap()));
        let bytes = |value: &[u8]| x::ScVal::Bytes(x::ScBytes(value.to_vec().try_into().unwrap()));
        let call = x::InvokeContractArgs {
            contract_address: addr(&crate::admin::deployer_address(NETWORK).unwrap()),
            function_name: symbol("deploy"),
            args: vec![
                x::ScVal::Address(addr(&c.owner)),
                bytes(&c.module_digest),
                bytes(&salt()),
                x::ScVal::Vec(Some(constructor.clone().try_into().unwrap())),
                funding,
            ]
            .try_into()
            .unwrap(),
        };
        let create = x::CreateContractArgsV2 {
            contract_id_preimage: x::ContractIdPreimage::Address(
                x::ContractIdPreimageFromAddress {
                    address: addr(&c.owner),
                    salt: x::Uint256(salt()),
                },
            ),
            executable: x::ContractExecutable::Wasm(x::Hash(c.module_digest)),
            constructor_args: constructor.clone().try_into().unwrap(),
        };
        let mut children = vec![
            x::SorobanAuthorizedInvocation {
                function: x::SorobanAuthorizedFunction::CreateContractV2HostFn(create),
                sub_invocations: vec![x::SorobanAuthorizedInvocation {
                    function: x::SorobanAuthorizedFunction::ContractFn(x::InvokeContractArgs {
                        contract_address: addr(&c.wallet),
                        function_name: symbol("__constructor"),
                        args: constructor.try_into().unwrap(),
                    }),
                    sub_invocations: Default::default(),
                }]
                .try_into()
                .unwrap(),
            },
            x::SorobanAuthorizedInvocation {
                function: x::SorobanAuthorizedFunction::ContractFn(x::InvokeContractArgs {
                    contract_address: addr(&c.asset),
                    function_name: symbol("transfer"),
                    args: vec![
                        x::ScVal::Address(addr(&c.owner)),
                        x::ScVal::Address(addr(&c.wallet)),
                        money(units),
                    ]
                    .try_into()
                    .unwrap(),
                }),
                sub_invocations: Default::default(),
            },
        ];
        if units == 0 {
            children.truncate(1);
        }
        (call, children)
    }
    /// The honest step of `action` on a contract wallet of `kind`.
    fn contract_case(kind: &str, action: &str) -> Case {
        let c = contract_config(kind, 20_000_000);
        let xlm = crate::sac_address(NETWORK, &Asset::Native).unwrap();
        let step = match action {
            "create_wallet" => {
                let (call, children) = creation(&c, 15_000_000);
                call_step(&c, call, children, "create_wallet")
            }
            "fund" => fund_step(&c, 15_000_000, NOW),
            "update_params" => {
                let (deployment, _) =
                    crate::admin::PolicyDeployment::for_source(&c, CODE, c.params.clone()).unwrap();
                update_step(&c, &deployment, 2, NOW)
            }
            "pause" | "resume" => call_step(
                &c,
                wallet_call(
                    &c,
                    "set_pause",
                    vec![x::ScVal::Bool(action == "pause"), x::ScVal::U32(3)],
                ),
                vec![],
                action,
            ),
            "return" => call_step(
                &c,
                wallet_call(
                    &c,
                    "recover",
                    vec![
                        x::ScVal::Address(addr(&xlm)),
                        x::ScVal::Address(addr(&owner())),
                        money(70_000_000),
                    ],
                ),
                vec![],
                "return",
            ),
            "extend" => extend_step(&c, 500_000, NOW),
            _ => panic!("no such action"),
        };
        Case {
            name: format!("{kind} {action}"),
            step,
            intent: contract_intent(kind, action, 20_000_000),
            chain: owner_chain(),
        }
    }

    const WALLET_ACCOUNT: u8 = 15;
    /// The wallet account of a Native wallet as the ledger holds it, active or paused.
    fn wallet_state(paused: bool) -> AccountState {
        let mut state = crate::test_support::wallet_account(
            &account(WALLET_ACCOUNT),
            &owner(),
            &agent(),
            &server(),
            7,
        );
        if paused {
            state.signers.retain(|signer| signer.key != agent());
        }
        state
    }
    fn stellar_asset(asset: Option<(&str, &str)>) -> Asset {
        match asset {
            None => Asset::Native,
            Some((symbol, issuer)) => crate::asset_from_identity(symbol, Some(issuer)).unwrap(),
        }
    }
    /// The honest step of `action` on a wallet account that holds `asset`, built as a service
    /// builds it from its own reads of the two accounts.
    fn account_case(action: &str, asset: Option<(&str, &str)>) -> Case {
        let paused = action == "resume";
        let wallet = wallet_state(paused);
        let step = match action {
            "fund" => WalletAction::Fund { units: 15_000_000 },
            "pause" => WalletAction::Pause,
            "resume" => WalletAction::Resume,
            "return" => WalletAction::Withdraw {
                units: 70_000_000,
                recipient: None,
            },
            "close" => WalletAction::Close {
                token_balance: asset.map(|_| 70_000_000),
            },
            _ => panic!("no such action"),
        };
        let packet = crate::owner::prepare_wallet_action(
            &fresh(&owner()),
            &wallet,
            WalletRoles {
                wallet: &wallet.address,
                owner: &owner(),
                agent: &agent(),
                engine: &server(),
            },
            &step,
            &stellar_asset(asset),
            NETWORK,
            100,
            NOW,
        )
        .unwrap();
        let mut intent = json!({
            "action": action, "owner": owner(), "walletKind": "native", "source": CODE,
            "params": params(20_000_000), "agent": agent(), "wallet": wallet.address,
        });
        if let Some((symbol, issuer)) = asset {
            intent["asset"] = json!({"symbol": symbol, "issuer": issuer});
        }
        if action == "fund" {
            intent["amount"] = json!("1.5");
        }
        Case {
            name: format!("native {action} {}", asset.map_or("XLM", |a| a.0)),
            step: json!({
                // The service labels the return of a stop as `return`.
                "action": action, "network": packet.network,
                "transactionHash": crate::hex(&packet.transaction_hash),
                "payload": packet.transaction_xdr, "expiresAt": packet.expires_at,
            }),
            intent,
            chain: json!({"owner": fresh(&owner()), "wallet": wallet,
                "roles": {"agent": agent(), "server": server()}}),
        }
    }
    fn refusal(case: &Case) -> String {
        match case.check() {
            Ok(()) => panic!("{} verified", case.name),
            Err(reason) => reason,
        }
    }
    /// Every honest case: each action of each kind.
    fn honest() -> Vec<Case> {
        let mut cases = Vec::new();
        for kind in ["simple", "standard", "custom"] {
            for action in [
                "create_wallet",
                "fund",
                "update_params",
                "pause",
                "resume",
                "return",
                "extend",
            ] {
                cases.push(contract_case(kind, action));
            }
        }
        let (code, issuer) = usdc();
        for asset in [None, Some((code, issuer.as_str()))] {
            for action in ["fund", "pause", "resume", "return", "close"] {
                cases.push(account_case(action, asset));
            }
        }
        cases
    }

    #[test]
    fn the_browser_verifier_admits_the_honest_step_of_every_owner_action_of_every_kind() {
        for case in honest() {
            case.check()
                .unwrap_or_else(|reason| panic!("{}: {reason}", case.name));
        }
    }
    /// The amount of the owner's request is read as the service reads it: zeros after the last
    /// decimal place change nothing, and a creation with an amount of zero moves nothing. A
    /// service prepares the same step for each of these texts, so each is admitted.
    #[test]
    fn the_browser_verifier_reads_the_owners_amount_as_the_service_reads_it() {
        for case in [
            contract_case("simple", "create_wallet"),
            contract_case("standard", "fund"),
            account_case("fund", None),
        ] {
            for amount in ["1.5", "1.50", "1.50000000", " 1.5 ", "01.5", "1.5_0"] {
                let mut same = case.clone();
                same.intent["amount"] = json!(amount);
                same.check()
                    .unwrap_or_else(|reason| panic!("{} with {amount:?}: {reason}", case.name));
            }
            for amount in ["1.50000001", "1,5", "1.", ".", "", "1.5 XLM", "-1.5"] {
                let mut none = case.clone();
                none.intent["amount"] = json!(amount);
                assert!(
                    refusal(&none).contains("no decimal amount"),
                    "{} with {amount:?}: {}",
                    case.name,
                    refusal(&none)
                );
            }
        }
        // A creation that funds nothing: the service omits the transfer for an amount of zero
        // and for no amount.
        let c = contract_config("standard", 20_000_000);
        let (call, children) = creation(&c, 0);
        let unfunded = contract_case("standard", "create_wallet")
            .changed("no funding", |tx| set_call(tx, call, children));
        for amount in [Some("0"), Some("0.0"), Some("0.00000000"), None] {
            let mut asked = unfunded.clone();
            match amount {
                Some(amount) => asked.intent["amount"] = json!(amount),
                None => drop(asked.intent.as_object_mut().unwrap().remove("amount")),
            }
            asked
                .check()
                .unwrap_or_else(|reason| panic!("a creation with {amount:?}: {reason}"));
        }
        // A funding step of zero is no funding.
        for mut zero in [
            contract_case("standard", "fund"),
            account_case("fund", None),
        ] {
            zero.intent["amount"] = json!("0");
            assert!(refusal(&zero).contains("is zero"), "{}", refusal(&zero));
        }
    }
    fn payment(tx: &mut x::Transaction, index: usize, change: impl FnOnce(&mut x::PaymentOp)) {
        let mut operations = tx.operations.to_vec();
        let x::OperationBody::Payment(payment) = &mut operations[index].body else {
            panic!("operation {index} is no payment")
        };
        change(payment);
        tx.operations = operations.try_into().unwrap();
    }
    fn muxed(account: &str) -> x::MuxedAccount {
        x::MuxedAccount::Ed25519(x::Uint256(crate::account_key(account).unwrap()))
    }
    /// The signer of the first operation that sets one.
    fn signer(tx: &mut x::Transaction, change: impl FnOnce(&mut x::Signer)) {
        let mut operations = tx.operations.to_vec();
        let options = operations
            .iter_mut()
            .find_map(|operation| match &mut operation.body {
                x::OperationBody::SetOptions(options) => options.signer.as_mut(),
                _ => None,
            })
            .expect("an operation that sets a signer");
        change(options);
        tx.operations = operations.try_into().unwrap();
    }
    /// The step of `from`, under the label of `case`: the service names one action and
    /// prepares another.
    fn relabelled(case: &Case, from: &Case) -> Case {
        let mut changed = case.clone();
        changed.name = format!("{}: the step of {}", case.name, from.name);
        changed.step = from.step.clone();
        changed.step["action"] = case.step["action"].clone();
        changed
    }
    /// Each changed step of a contract wallet with a word of its refusal.
    fn changed_contract_cases(kind: &str) -> Vec<(Case, &'static str)> {
        let c = contract_config(kind, 20_000_000);
        let case = |action: &str| contract_case(kind, action);
        let other_wallet = crate::test_support::contract_address([7; 32]);
        let recreate = |name: &str, edit: fn(&mut WalletConfig), units: i128| {
            let mut changed = c.clone();
            edit(&mut changed);
            let (call, children) = creation(&changed, units);
            case("create_wallet").changed(name, |tx| set_call(tx, call, children))
        };
        let call = |action: &str, name: &str, call: x::InvokeContractArgs| {
            case(action).changed(name, |tx| set_call(tx, call, vec![]))
        };
        let token = |contract: &str, to: &str, units: i128| x::InvokeContractArgs {
            contract_address: addr(contract),
            function_name: symbol("transfer"),
            args: vec![
                x::ScVal::Address(addr(&owner())),
                x::ScVal::Address(addr(to)),
                money(units),
            ]
            .try_into()
            .unwrap(),
        };
        let recover = |token: &str, to: &str| {
            wallet_call(
                &c,
                "recover",
                vec![
                    x::ScVal::Address(addr(token)),
                    x::ScVal::Address(addr(to)),
                    money(70_000_000),
                ],
            )
        };
        let updated = |edit: fn(&mut WalletConfig)| {
            let mut changed = c.clone();
            edit(&mut changed);
            let (deployment, _) =
                crate::admin::PolicyDeployment::for_source(&changed, CODE, changed.params.clone())
                    .unwrap();
            let step = update_step(&changed, &deployment, 2, NOW);
            let mut case = case("update_params");
            case.step = step;
            case
        };
        let xlm = c.asset.clone();
        vec![
            // A creation: another agent, another amount, other values, other code.
            (
                recreate("another agent", |c| c.agent = other(), 15_000_000),
                "its agent key is not",
            ),
            (
                recreate("another amount", |_| {}, 15_000_001),
                "its funding is not",
            ),
            (
                recreate(
                    "other values",
                    |c| c.params = serde_json::from_value(params(90_000_000)).unwrap(),
                    15_000_000,
                ),
                "its set of values is not",
            ),
            (
                {
                    // The creation of the same wallet with other code than the reviewed kind's.
                    let (mut call, mut children) = creation(&c, 15_000_000);
                    let mut args = call.args.to_vec();
                    args[1] = x::ScVal::Bytes(x::ScBytes([3u8; 32].to_vec().try_into().unwrap()));
                    call.args = args.try_into().unwrap();
                    let x::SorobanAuthorizedFunction::CreateContractV2HostFn(create) =
                        &mut children[0].function
                    else {
                        panic!()
                    };
                    create.executable = x::ContractExecutable::Wasm(x::Hash([3; 32]));
                    case("create_wallet").changed("other code", |tx| set_call(tx, call, children))
                },
                "its wallet code is not",
            ),
            // A funding: another destination, another amount, another token.
            (
                call(
                    "fund",
                    "another destination",
                    token(&xlm, &other_wallet, 15_000_000),
                ),
                other_wallet_word(),
            ),
            (
                call("fund", "another amount", token(&xlm, &c.wallet, 15_000_001)),
                "moves 1.5000001 of the token",
            ),
            (
                call(
                    "fund",
                    "another token",
                    token(&other_wallet, &c.wallet, 15_000_000),
                ),
                "moves 1.5 of the token",
            ),
            // A change of values: other values, another agent.
            (
                updated(|c| c.params = serde_json::from_value(params(90_000_000)).unwrap()),
                "its set of values is not",
            ),
            (updated(|c| c.agent = other()), "its agent key is not"),
            // A pause that resumes, a resume that pauses, and each on another contract.
            (
                call(
                    "pause",
                    "a resume",
                    wallet_call(
                        &c,
                        "set_pause",
                        vec![x::ScVal::Bool(false), x::ScVal::U32(3)],
                    ),
                ),
                "resumes the wallet",
            ),
            (
                call(
                    "resume",
                    "a pause",
                    wallet_call(
                        &c,
                        "set_pause",
                        vec![x::ScVal::Bool(true), x::ScVal::U32(3)],
                    ),
                ),
                "pauses the wallet",
            ),
            (
                call("pause", "another contract", {
                    let mut call = wallet_call(
                        &c,
                        "set_pause",
                        vec![x::ScVal::Bool(true), x::ScVal::U32(3)],
                    );
                    call.contract_address = addr(&other_wallet);
                    call
                }),
                other_wallet_word(),
            ),
            // A return to another account, and of a token that the wallet does not hold.
            (
                call("return", "another recipient", recover(&xlm, &other())),
                other_word(),
            ),
            (
                call("return", "another token", recover(&other_wallet, &owner())),
                "of the token",
            ),
            // The step of another action under the label of the one that the owner asked for.
            (
                relabelled(&case("pause"), &case("return")),
                "sends 7 of the token",
            ),
            (
                relabelled(&case("return"), &case("pause")),
                "pauses the wallet",
            ),
            (
                relabelled(&case("resume"), &case("fund")),
                "moves 1.5 of the token",
            ),
            (
                relabelled(&case("fund"), &case("update_params")),
                "changes the policy",
            ),
            (
                relabelled(&case("update_params"), &case("create_wallet")),
                "creates a wallet",
            ),
            (
                relabelled(&case("create_wallet"), &case("fund")),
                "moves 1.5 of the token",
            ),
            (
                relabelled(&case("extend"), &case("pause")),
                "pauses the wallet",
            ),
        ]
    }
    // The words of a refusal that name the account or the contract that the owner never chose.
    fn other_word() -> &'static str {
        Box::leak(other().into_boxed_str())
    }
    fn other_wallet_word() -> &'static str {
        Box::leak(crate::test_support::contract_address([7; 32]).into_boxed_str())
    }
    /// Each changed step of a wallet account with a word of its refusal.
    fn changed_account_cases(asset: Option<(&'static str, &str)>) -> Vec<(Case, &'static str)> {
        let case = |action: &str| account_case(action, asset);
        let mut cases = vec![
            (
                case("fund").changed("another destination", |tx| {
                    payment(tx, 0, |p| p.destination = muxed(&other()))
                }),
                other_word(),
            ),
            (
                case("fund").changed("another amount", |tx| {
                    payment(tx, 0, |p| p.amount = 15_000_001)
                }),
                "sends 1.5000001",
            ),
            (
                case("return").changed("another destination", |tx| {
                    payment(tx, 0, |p| p.destination = muxed(&other()))
                }),
                other_word(),
            ),
            // A pause that removes another signer, and a resume that admits another key: the
            // agent of the wallet's own setup is the only key that a resume restores.
            (
                case("pause").changed("another signer", |tx| {
                    signer(tx, |s| {
                        s.key = x::SignerKey::Ed25519(x::Uint256(
                            crate::account_key(&server()).unwrap(),
                        ))
                    })
                }),
                "removes the signer",
            ),
            (
                case("resume").changed("another key", |tx| {
                    signer(tx, |s| {
                        s.key =
                            x::SignerKey::Ed25519(x::Uint256(crate::account_key(&other()).unwrap()))
                    })
                }),
                other_word(),
            ),
            (
                case("resume").changed("another weight", |tx| signer(tx, |s| s.weight = 3)),
                "the weight 3",
            ),
            // A close that merges the wallet into another account.
            (
                case("close").changed("another destination", |tx| {
                    let mut operations = tx.operations.to_vec();
                    let last = operations.len() - 1;
                    operations[last].body = x::OperationBody::AccountMerge(muxed(&other()));
                    tx.operations = operations.try_into().unwrap();
                }),
                other_word(),
            ),
            // The step of another action under the label of the one that the owner asked for.
            (relabelled(&case("pause"), &case("return")), "sends 7"),
            (relabelled(&case("return"), &case("close")), "merges"),
            (relabelled(&case("fund"), &case("return")), "sends 7"),
            (
                relabelled(&case("close"), &case("pause")),
                "removes the signer",
            ),
        ];
        if asset.is_some() {
            // A close of a wallet of an issued asset that sends its balance to another account.
            cases.push((
                case("close").changed("another recipient of the asset", |tx| {
                    payment(tx, 0, |p| p.destination = muxed(&other()))
                }),
                other_word(),
            ));
        }
        cases
    }

    /// A step that differs from the owner's request in its destination, its amount or its
    /// action is refused, and the refusal says what the step does.
    #[test]
    fn the_browser_verifier_refuses_a_changed_destination_amount_or_action_and_names_it() {
        let (code, issuer) = usdc();
        let issuer: &'static str = Box::leak(issuer.into_boxed_str());
        let mut cases = Vec::new();
        for kind in ["simple", "standard", "custom"] {
            cases.extend(changed_contract_cases(kind));
        }
        for asset in [None, Some((code, issuer))] {
            cases.extend(changed_account_cases(asset));
        }
        assert!(cases.len() > 80, "{} changed steps", cases.len());
        for (case, word) in cases {
            let reason = refusal(&case);
            assert!(reason.contains(word), "{}: {reason}", case.name);
            assert!(reason.contains("You asked to "), "{}: {reason}", case.name);
        }
    }

    /// What the owner's request and the page's reads decide: the agent of the wallet's own
    /// setup, the wallet account, the owner account and the label of the step.
    #[test]
    fn the_browser_verifier_binds_the_roles_the_accounts_and_the_label_to_the_owners_request() {
        let case = account_case("resume", None);
        // The policy names another agent than the wallet's own setup: no step restores it.
        let mut agent = case.clone();
        agent.intent["agent"] = json!(other());
        assert!(refusal(&agent).contains("was set up for the agent key"));
        // The service's step restores the key that the page's policy names, which is not the
        // key of the wallet's setup.
        let mut forged = agent.clone();
        change_step(&mut forged.step, |tx| {
            signer(tx, |s| {
                s.key = x::SignerKey::Ed25519(x::Uint256(crate::account_key(&other()).unwrap()))
            })
        });
        assert!(refusal(&forged).contains("was set up for the agent key"));
        let mut wallet = case.clone();
        wallet.intent["wallet"] = json!(other());
        assert!(refusal(&wallet).contains("another wallet account"));
        let mut owner_account = case.clone();
        owner_account.chain["owner"]["address"] = json!(other());
        assert!(refusal(&owner_account).contains("another owner account"));
        for missing in ["wallet", "roles"] {
            let mut unread = case.clone();
            unread.chain.as_object_mut().unwrap().remove(missing);
            assert!(refusal(&unread).contains("The page read no"), "{missing}");
        }
        // A label of another action, and an action that the browser does not verify.
        let mut label = case.clone();
        label.step["action"] = json!("pause");
        assert!(refusal(&label).contains("prepared the step `pause`"));
        let mut unknown = case.clone();
        unknown.intent["action"] = json!("approve_policy");
        assert!(refusal(&unknown).contains("prepared the step"));
        // The gas cap that a change of values installs is the service's value within the rail's
        // bounds, as at the creation, whose builder makes no other configuration.
        for fee in [99, crate::POLICY_WALLET_MAX_FEE_STROOPS + 1, u32::MAX] {
            let mut c = contract_config("standard", 20_000_000);
            c.max_fee_stroops = fee;
            let (deployment, _) =
                crate::admin::PolicyDeployment::for_source(&c, CODE, c.params.clone()).unwrap();
            let mut update = contract_case("standard", "update_params");
            update.step = update_step(&c, &deployment, 2, NOW);
            assert!(
                refusal(&update).contains("gas cap outside the rail's bounds"),
                "{fee}: {}",
                refusal(&update)
            );
        }
        // A contract wallet is the wallet that the owner's account creates for the policy's
        // installation. A service that names another contract in its reply and in its step
        // gets no signature, and neither does a request without the installation.
        let other_wallet = crate::test_support::contract_address([7; 32]);
        for action in [
            "fund",
            "pause",
            "resume",
            "return",
            "update_params",
            "extend",
        ] {
            let mut foreign = contract_case("standard", action);
            foreign.intent["wallet"] = json!(other_wallet);
            assert!(
                refusal(&foreign).contains("is not the wallet that your account creates"),
                "{action}"
            );
            let mut unnamed = contract_case("standard", action);
            unnamed
                .intent
                .as_object_mut()
                .unwrap()
                .remove("installation");
            assert!(
                refusal(&unnamed).contains("names no installation"),
                "{action}"
            );
        }
        // A funding of a foreign contract that the reply and the step both name.
        let c = contract_config("standard", 20_000_000);
        let mut redirected = contract_case("standard", "fund");
        redirected.intent["wallet"] = json!(other_wallet);
        change_step(&mut redirected.step, |tx| {
            set_call(
                tx,
                x::InvokeContractArgs {
                    contract_address: addr(&c.asset),
                    function_name: symbol("transfer"),
                    args: vec![
                        x::ScVal::Address(addr(&owner())),
                        x::ScVal::Address(addr(&other_wallet)),
                        money(15_000_000),
                    ]
                    .try_into()
                    .unwrap(),
                },
                vec![],
            )
        });
        assert!(refusal(&redirected).contains("is not the wallet that your account creates"));
        // A creation at the address of another installation.
        let mut creation_case = contract_case("standard", "create_wallet");
        creation_case.intent["installation"] = json!(crate::hex(&[5; 32]));
        assert!(
            refusal(&creation_case)
                .contains("creates another wallet than the wallet of this policy's installation")
        );
        // A Custom creation and renewal name the code of the owner's own build.
        for action in ["create_wallet", "extend"] {
            let mut unbuilt = contract_case("custom", action);
            unbuilt.intent.as_object_mut().unwrap().remove("codeHash");
            assert!(refusal(&unbuilt).contains("no code hash"), "{action}");
        }
        // A creation without the amount that the step moves, and a return in a wallet's asset
        // that is not the reviewed one.
        let mut unfunded = contract_case("standard", "create_wallet");
        unfunded.intent.as_object_mut().unwrap().remove("amount");
        assert!(refusal(&unfunded).contains("its funding is not"));
        let (code, issuer) = usdc();
        let mut asset = account_case("return", None);
        asset.intent["asset"] = json!({"symbol": code, "issuer": issuer});
        assert!(refusal(&asset).contains("sends 7 XLM"));
    }

    /// The envelope of an honest action is the owner's too: the fee within the rail's ceiling,
    /// the owner's next sequence number, the time bound and no other operation.
    #[test]
    fn the_browser_verifier_bounds_the_fee_the_sequence_and_the_time_of_every_step() {
        for case in honest() {
            let ceiling = match (
                case.intent["walletKind"].as_str(),
                case.intent["action"].as_str(),
            ) {
                (Some("native"), _) => crate::NATIVE_MAX_FEE_STROOPS,
                (_, Some("create_wallet")) => crate::DEPLOYMENT_MAX_FEE_STROOPS,
                _ => crate::POLICY_WALLET_MAX_FEE_STROOPS,
            };
            for (name, changed) in [
                (
                    "a fee above the ceiling",
                    case.changed("fee", |tx| tx.fee = ceiling + 1),
                ),
                (
                    "another sequence number",
                    case.changed("sequence", |tx| tx.seq_num.0 += 1),
                ),
                (
                    "a memo",
                    case.changed("memo", |tx| tx.memo = x::Memo::Id(1)),
                ),
            ] {
                let reason = refusal(&changed);
                assert!(
                    reason.contains("not the exact transaction"),
                    "{}: {name}: {reason}",
                    case.name
                );
            }
            // A step that is past its time, and one whose time bound is later than the page
            // admits, differ too.
            let mut late = case.clone();
            late.step["expiresAt"] = json!(NOW + 301);
            assert!(
                refusal(&late).contains("not the exact transaction"),
                "{}",
                case.name
            );
            let mut input = case.input();
            input["now"] = json!(NOW + 300);
            assert!(
                verify(serde_json::from_value(input).unwrap()).is_err(),
                "{}",
                case.name
            );
            // The owner's account as the page read it decides the sequence number.
            let mut read = case.clone();
            read.chain["owner"]["sequence"] = json!(40);
            assert!(
                refusal(&read).contains("not the exact transaction"),
                "{}",
                case.name
            );
        }
    }

    /// The bridge answers 0 for a step that verifies, and otherwise the length of the refusal
    /// that it wrote to the input buffer.
    fn bridge(input: &Value) -> (usize, String) {
        let bytes = serde_json::to_vec(input).unwrap();
        let target = owner_input();
        assert!(!target.is_null(), "the bridge gave no input buffer");
        assert!(
            INPUT.with(|input| input.borrow().len()) >= bytes.len(),
            "the input buffer is smaller than the test input"
        );
        // SAFETY: the pointer is the start of the thread's input buffer, checked above to hold
        // at least `bytes.len()` bytes.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), target, bytes.len()) };
        let length = owner_verify(bytes.len());
        let text =
            INPUT.with(|input| String::from_utf8(input.borrow()[..length].to_vec()).unwrap());
        (length, text)
    }
    #[test]
    fn the_browser_bridge_answers_0_only_for_a_step_that_verifies_and_writes_its_refusal() {
        let case = contract_case("standard", "return");
        assert_eq!(bridge(&case.input()), (0, String::new()));
        let c = contract_config("standard", 20_000_000);
        let changed = case.changed("another recipient", |tx| {
            set_call(
                tx,
                wallet_call(
                    &c,
                    "recover",
                    vec![
                        x::ScVal::Address(addr(&c.asset)),
                        x::ScVal::Address(addr(&other())),
                        money(70_000_000),
                    ],
                ),
                vec![],
            )
        });
        let (length, text) = bridge(&changed.input());
        assert_eq!(length, text.len());
        assert_eq!(
            text,
            format!(
                "The step sends 7 of the token {} from the wallet {} to {}. You asked to return the funds of the wallet {} to your account {}.",
                c.asset,
                c.wallet,
                other(),
                c.wallet,
                owner()
            )
        );
        // An input that is no input of the bridge is refused with a text too.
        let (length, text) = bridge(&json!({"step": case.input()["step"]}));
        assert!(length > 0 && text.contains("incomplete"), "{text}");
    }
    /// The public ledger history of the network of the cases, as the signing element reads it.
    const HISTORY: &str = "https://horizon-testnet.stellar.org";
    /// The record of an account in the public ledger history.
    fn account_record(state: &AccountState) -> Value {
        let mut signers: Vec<Value> = state
            .signers
            .iter()
            .map(|s| json!({"key": s.key, "weight": s.weight, "type": "ed25519_public_key"}))
            .collect();
        signers.push(json!({"key": state.address, "weight": state.master_weight, "type": "ed25519_public_key"}));
        json!({
            "account_id": state.address, "sequence": state.sequence.to_string(),
            "thresholds": {"low_threshold": state.low_threshold, "med_threshold": state.medium_threshold,
                "high_threshold": state.high_threshold},
            "signers": signers,
        })
    }
    /// The setup transaction of the wallet account of the cases, signed by the owner and by the
    /// account's own key a day before the cases: the first transaction of the account.
    fn signed_setup() -> String {
        let created = NOW - 86_400;
        let key = crate::owner::WalletKey::from_seed(&[WALLET_ACCOUNT; 32]);
        let mut state = fresh(&owner());
        state.sequence = 6;
        let prepared = crate::owner::prepare_native_setup(
            &state,
            &crate::owner::SetupTerms {
                wallet: &key.account(),
                agent: &agent(),
                engine: &server(),
                request_id: "setup-0001",
                network: NETWORK,
                fee_per_operation: 100,
                starting_balance: None,
                trustline: None,
                funding: None,
            },
            created,
        )
        .unwrap();
        let packet = OwnerTransaction {
            network: prepared.network.clone(),
            action: "native_setup".into(),
            transaction_xdr: prepared.transaction_xdr.clone(),
            transaction_hash: crate::unhex(&prepared.transaction_hash).unwrap(),
            expires_at: prepared.expires_at,
        };
        let expected = ExpectedOwnerIntent {
            limits: OwnerLimits {
                network: NETWORK.into(),
                owner: owner(),
                next_sequence: 7,
                max_fee_stroops: 10_000,
                valid_until: created + 300,
            },
            action: OwnerAction::NativeSetup {
                state,
                wallet: key.account(),
                agent: agent(),
                engine: server(),
                request_id: "setup-0001".into(),
                fee_per_operation: 100,
                starting_balance: None,
                trustline: None,
                funding: None,
                created_at: created,
            },
        };
        crate::owner_intent::validate_owner_transaction(&packet, &expected, created)
            .unwrap()
            .sign_with_wallet_key(
                created,
                |hash| Ok(crate::test_support::sign_digest([11; 32], hash)),
                &key,
            )
            .unwrap()
    }
    /// What the public ledger history answers for the reads of one case, by URL.
    fn reads(case: &Case) -> Value {
        let state = |value: &Value| serde_json::from_value::<AccountState>(value.clone()).unwrap();
        let owner_state = state(&case.chain["owner"]);
        let mut reads = serde_json::Map::new();
        reads.insert(
            format!("{HISTORY}/accounts/{}", owner_state.address),
            account_record(&owner_state),
        );
        if !case.chain["wallet"].is_null() {
            let wallet = state(&case.chain["wallet"]);
            reads.insert(
                format!("{HISTORY}/accounts/{}/transactions?order=asc&limit=1", wallet.address),
                json!({"_embedded": {"records": [{"successful": true, "envelope_xdr": signed_setup()}]}}),
            );
            reads.insert(
                format!("{HISTORY}/accounts/{}", wallet.address),
                account_record(&wallet),
            );
        }
        Value::Object(reads)
    }
    /// The step of a case with the owner's signature, as the owner's wallet returns it.
    fn signed_step(case: &Case) -> String {
        let hash: [u8; 32] = crate::unhex(case.step["transactionHash"].as_str().unwrap()).unwrap();
        crate::admin::with_source_signature(
            NETWORK,
            case.step["payload"].as_str().unwrap(),
            &crate::test_support::sign_digest([11; 32], &hash),
        )
        .unwrap()
    }

    /// The cases of the browser tests of the package and of a host: every honest step and every
    /// changed step above, each with the owner's intent in Core's form, the page's reads of the
    /// ledger and what the public ledger history answers for them. An honest step also holds
    /// its bytes with the owner's signature. `wallet` describes the messages of the owner's
    /// wallet extension, so that a host's test can stand for the wallet without naming it.
    /// `ALLOWIT_UPDATE_VECTORS=1` writes the file; without it the committed file must be current.
    #[test]
    fn the_fixture_of_the_browser_tests_is_current() {
        let (code, issuer) = usdc();
        let issuer: &'static str = Box::leak(issuer.into_boxed_str());
        let mut cases: Vec<(Case, Option<&'static str>)> =
            honest().into_iter().map(|case| (case, None)).collect();
        for kind in ["simple", "standard", "custom"] {
            cases.extend(
                changed_contract_cases(kind)
                    .into_iter()
                    .map(|(case, word)| (case, Some(word))),
            );
        }
        for asset in [None, Some((code, issuer))] {
            cases.extend(
                changed_account_cases(asset)
                    .into_iter()
                    .map(|(case, word)| (case, Some(word))),
            );
        }
        let cases: Vec<Value> = cases
            .into_iter()
            .map(|(case, word)| {
                let i = &case.intent;
                let mut reviewed = json!({"source": i["source"], "params": i["params"]});
                if !i["asset"].is_null() {
                    reviewed["asset"] = i["asset"].clone();
                }
                let mut intent = json!({"action": i["action"], "owner": i["owner"],
                    "walletKind": i["walletKind"], "reviewed": reviewed});
                for key in ["wallet", "installation", "agent", "amount", "codeHash"] {
                    if !i[key].is_null() {
                        intent[key] = i[key].clone();
                    }
                }
                let s = &case.step;
                let mut entry = json!({
                    "name": case.name,
                    "step": {"action": s["action"], "payload": s["payload"],
                        "hash": s["transactionHash"], "expiresAt": s["expiresAt"]},
                    "intent": intent, "chain": case.chain, "reads": reads(&case),
                });
                match word {
                    Some(word) => entry["refusal"] = json!(word),
                    None => entry["signed"] = json!(signed_step(&case)),
                }
                entry
            })
            .collect();
        let fixture = serde_json::to_string_pretty(&json!({
            "about": "Owner steps of the browser verifier's tests. crates/allowit-stellar/src/browser_owner.rs writes this file (ALLOWIT_UPDATE_VECTORS=1). The keys are test keys: account n is the key of the seed of 32 bytes n.",
            "network": NETWORK, "now": NOW,
            "accounts": {"owner": 11, "agent": 12, "server": 13, "other": 14, "wallet": WALLET_ACCOUNT, "issuer": 20},
            "owner": owner(),
            // The messages of the wallet extension: a page posts a request to its own window and the
            // extension posts the answer with the request's id. `sign` is the request that signs a
            // transaction: its payload field, and the fields of its answer.
            "wallet": {
                "request": {"source": "FREIGHTER_EXTERNAL_MSG_REQUEST", "id": "messageId"},
                "response": {"source": "FREIGHTER_EXTERNAL_MSG_RESPONSE", "id": "messagedId"},
                "answers": {
                    "REQUEST_CONNECTION_STATUS": {"isConnected": true},
                    "REQUEST_ALLOWED_STATUS": {"isAllowed": true},
                    "REQUEST_ACCESS": {"publicKey": owner()},
                    "REQUEST_PUBLIC_KEY": {"publicKey": owner()},
                    "REQUEST_NETWORK_DETAILS": {"networkDetails": {"network": "TESTNET", "networkUrl": HISTORY,
                        "networkPassphrase": crate::passphrase(NETWORK).unwrap(), "sorobanRpcUrl": ""}},
                },
                "sign": {"type": "SUBMIT_TRANSACTION", "payload": "transactionXdr",
                    "answer": "signedTransaction", "signer": "signerAddress"},
            },
            "cases": cases,
        }))
        .unwrap()
            + "\n";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../npm/stellar/tests/fixtures/owner-steps.json");
        if std::env::var_os("ALLOWIT_UPDATE_VECTORS").is_some() {
            std::fs::write(&path, &fixture).unwrap();
        }
        assert!(
            std::fs::read_to_string(&path).is_ok_and(|current| current == fixture),
            "npm/stellar/tests/fixtures/owner-steps.json is stale: run this test with ALLOWIT_UPDATE_VECTORS=1"
        );
    }
}
