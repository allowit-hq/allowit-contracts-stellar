//! The Stellar rail plugin. The SDK registers [`PLUGIN`] with one line and reaches every Stellar
//! capability through the core plugin traits. Each method forwards to `provider::*`.
use crate::host::{
    KeyProvider, Signer,
    error::{Error, Result},
    execution::{Capabilities, LimitReport, Outcome, Recovery, Request},
    generation::{GenerateRequest, GeneratedDraft},
    input::{
        Formats,
        asset::{Amount, AssetDisplay, Token},
    },
    profiles::{Description, Profile, ProfileBinding},
    request_proof::Protocol,
    routing::{Family, RailInfo},
    runtime::{
        Installation, Kind, OwnerPacket, Packet, PolicyInstallation, ReceiptInfo, Tier, Transport,
        owner::{Configuration, Custody, FeeBounds, PolicyIdentity, SourceConsent},
    },
    vendors::{OwnerProvider, RuntimeProvider},
};
use crate::provider::{self, execution, server, server_owner};
use allowit_core::vendor::kinds::WalletKind;
use allowit_core::vendor::plugin::{
    Deadlines, ExecutionProvider, Feature, Fixtures, LinkKind, LiveConfig, OwnerRuntime, OwnerStep,
    PaymentRules, ProfileInfo, RailPlugin, ServerHooks, StoreOpener, TestSupport,
};
use serde_json::{Value, value::RawValue};
use std::{sync::Arc, time::Duration};

/// The rail id: store namespaces, element tags and the policy-function namespace.
pub const ID: &str = "stellar";
pub(crate) const FAMILY: Family = Family(ID);

/// The CAIP-2 networks. The second id of each list is a historical spelling.
pub static NETWORKS: &[RailInfo] = &[
    RailInfo {
        id: "stellar:testnet",
        label: "Stellar Testnet",
        aliases: &["stellar-testnet"],
        family: FAMILY,
        testnet: true,
    },
    RailInfo {
        id: "stellar:pubnet",
        label: "Stellar Mainnet",
        aliases: &["stellar:mainnet", "stellar-mainnet"],
        family: FAMILY,
        testnet: false,
    },
];

/// The wallet profiles a server offers. Hosts choose them by custody and tier. Each kind of
/// [`RailPlugin::wallet_kinds`] has a profile here. The policy wallet profile installs two
/// kinds, Standard and Simple: one id, one entry per tier. Its Standard entry stays first, so
/// a host that reads the first entry of an id finds the tier that it found before.
pub static PROFILES: &[ProfileInfo] = &[
    ProfileInfo {
        id: "allowit-native-v1",
        custody: Custody::Owner,
        tier: None,
        label: "Native multisignature account",
    },
    ProfileInfo {
        id: "allowit-policy-wallet-v1",
        custody: Custody::Policy,
        tier: Some(Tier::Standard),
        label: "Policy wallet",
    },
    ProfileInfo {
        id: "allowit-policy-wallet-v1",
        custody: Custody::Policy,
        tier: Some(Tier::Simple),
        label: "Policy wallet",
    },
    ProfileInfo {
        id: "allowit-custom-wallet-v1",
        custody: Custody::Policy,
        tier: Some(Tier::Custom),
        label: "Custom policy wallet",
    },
];

pub struct Plugin;
pub static PLUGIN: Plugin = Plugin;
struct Execution;
static EXECUTION: Execution = Execution;
struct Owner;
static OWNER: Owner = Owner;
struct Hooks;
static HOOKS: Hooks = Hooks;

static TEST_SUPPORT: TestSupport = TestSupport {
    network: "stellar:testnet",
    skips: &[(Feature::Swap, "the Stellar plugin has no swap venue")],
    fixtures,
};

fn network(id: &str) -> Result<&'static RailInfo> {
    NETWORKS
        .iter()
        .find(|n| n.id == id || n.aliases.contains(&id))
        .ok_or_else(|| Error::usage(format!("unknown Stellar network {id}")))
}

impl RailPlugin for Plugin {
    fn id(&self) -> &'static str {
        ID
    }
    fn networks(&self) -> &'static [RailInfo] {
        NETWORKS
    }
    fn capabilities(&self, network: &str) -> Capabilities {
        provider::capabilities(network)
    }
    fn test_support(&self) -> &'static TestSupport {
        &TEST_SUPPORT
    }
    fn formats(&self) -> &'static Formats {
        &provider::formats::FORMATS
    }
    fn tokens(&self, network: &str) -> &'static [Token] {
        provider::tokens_for(network)
    }
    fn native_asset(&self, network: &str) -> Result<AssetDisplay> {
        self::network(network)?;
        Ok(provider::native_display())
    }
    fn asset_display(&self, network: &str, asset: &str) -> Result<AssetDisplay> {
        provider::asset_display(self::network(network)?.id, asset)
    }
    /// Every Stellar network offers the four kinds: a native account and the three policy
    /// wallet tiers.
    fn wallet_kinds(&self, _network: &str) -> Vec<WalletKind> {
        WalletKind::ALL.to_vec()
    }
    fn explorer(&self, network: &str, kind: LinkKind, id: &str) -> Option<String> {
        let kind = match kind {
            LinkKind::Address => "account",
            LinkKind::Transaction => "tx",
            LinkKind::Contract => "contract",
        };
        server_owner::explorer_link(network, kind, id)
    }
    fn deadlines(&self, _network: &str) -> Deadlines {
        Deadlines {
            // An agent request and an owner step are valid for at most one hour of ledgers.
            max_validity_secs: 3_600,
            owner_step_ttl_secs: 300,
            block_time_secs: 5,
        }
    }
    fn keys(&self) -> &'static dyn KeyProvider {
        &provider::KEYS
    }
    fn fund_key(&self, network: &str, address: &str, endpoint: Option<&str>) -> Result<String> {
        provider::fund_key(network, address, endpoint)
    }
    fn decode_profile(
        &self,
        network: &str,
        bytes: &[u8],
    ) -> Result<(Description, Box<dyn ProfileBinding>)> {
        provider::profiles::decode(network, bytes)
    }
    fn generate(
        &self,
        cx: &allowit_core::vendor::plugin::GenerateContext<'_>,
        request: &GenerateRequest,
    ) -> Result<GeneratedDraft> {
        provider::generate(cx.backend, cx.origin, cx.signer, request, &mut || {
            (cx.clock)()
        })
    }
    fn paid_service(
        &self,
    ) -> Option<&'static dyn allowit_core::vendor::paid_service::PaidServiceProvider> {
        Some(&provider::paid_service::PAID_SERVICE)
    }
    fn settlement_service(
        &self,
    ) -> Option<&'static dyn allowit_core::vendor::settlement_service::SettlementProvider> {
        Some(&crate::settlement_service::SERVICE)
    }
    fn custom_wallet_build(
        &self,
    ) -> Option<&'static dyn allowit_core::vendor::custom_build::CustomWalletBuild> {
        Some(&provider::custom_build::CUSTOM_BUILD)
    }
    /// The SEP-53 text-message signature, with which a server signs its own statements.
    fn message_signature(
        &self,
    ) -> Option<&'static dyn allowit_core::vendor::wallet::MessageSignature> {
        Some(&provider::message_signature::MESSAGE_SIGNING)
    }
    /// The price observation of a server policy, [`provider::price`], and the balance that an
    /// address holds of an asset, [`provider::balance`].
    fn policy_functions(
        &self,
    ) -> &'static [(&'static str, allowit_core::vendor::plugin::PolicyFunction)] {
        &[
            (provider::price::FUNCTION, provider::price::price),
            (provider::balance::FUNCTION, provider::balance::balance),
        ]
    }
    fn draft_params(
        &self,
        network: &str,
        document: &serde_json::Value,
    ) -> Result<allowit_core::vendor::plugin::DraftParams> {
        provider::draft_params(self::network(network)?.id, document)
    }
    fn execution(&self) -> &'static dyn ExecutionProvider {
        &EXECUTION
    }
    fn owner(&self) -> &'static dyn OwnerProvider {
        &provider::owner::OWNER
    }
    fn owner_runtime(&self) -> &'static dyn OwnerRuntime {
        &OWNER
    }
    fn connect(&self, network: &str, endpoint: &str) -> Result<Arc<dyn Transport>> {
        self::network(network)?;
        server_owner::connect(endpoint)
    }
    fn runtime(
        &self,
        network: &str,
        transport: Arc<dyn Transport>,
    ) -> Result<Box<dyn RuntimeProvider>> {
        Ok(Box::new(server::Provider::with_transport(
            network, transport,
        )?))
    }
    /// The server's runtime: its sending accounts send each policy wallet operation and code
    /// upload, pay the fee and receive the gas.
    fn sending_runtime(
        &self,
        network: &str,
        transport: Arc<dyn Transport>,
        sender: Arc<dyn crate::host::runtime::SendingAccounts>,
    ) -> Result<Box<dyn RuntimeProvider>> {
        Ok(Box::new(
            server::Provider::with_transport(network, transport)?.with_sender(sender),
        ))
    }
    fn install(&self, installation: PolicyInstallation) -> Result<Installation> {
        server::policy(installation)
    }
    fn restore(&self, kind: Kind, raw: Box<RawValue>) -> Result<Packet> {
        server::restore(kind, raw)
    }
    fn request_proof_protocol(&self) -> Protocol {
        server::request_proof_protocol()
    }
    fn signer_identity(&self, key: &[u8; 32]) -> Result<String> {
        server::signer_identity(key)
    }
    fn request_id(&self, packet: &Packet) -> Result<[u8; 32]> {
        server::request_id(packet)
    }
    fn server(&self) -> &'static dyn ServerHooks {
        &HOOKS
    }
}

impl ExecutionProvider for Execution {
    fn check(
        &self,
        network: &str,
        op: &str,
        to: &str,
        minimum: Option<&Amount>,
        args: bool,
    ) -> Result<()> {
        self::network(network)?;
        provider::request::check(op, to, minimum, args)
    }
    fn build(
        &self,
        profile: &Profile,
        store: StoreOpener<'_>,
        rpc: Option<&str>,
        request: &Request,
    ) -> Result<Value> {
        execution::build(profile, store, rpc, request)
    }
    fn execute(
        &self,
        profile: Profile,
        signer: Arc<dyn Signer>,
        store: StoreOpener<'_>,
        rpc: Option<String>,
        request: &Request,
    ) -> Result<Outcome> {
        execution::execute(profile, signer, store, rpc, request)
    }
    fn status(
        &self,
        profile: Profile,
        signer: Arc<dyn Signer>,
        store: StoreOpener<'_>,
        rpc: Option<String>,
        id: &str,
        wait: Duration,
    ) -> Result<Outcome> {
        execution::status(profile, signer, store, rpc, id, wait)
    }
    fn limits(
        &self,
        profile: Profile,
        signer: Arc<dyn Signer>,
        store: StoreOpener<'_>,
        rpc: Option<String>,
    ) -> Result<Option<Vec<LimitReport>>> {
        execution::limits(profile, signer, store, rpc)
    }
    fn retained(
        &self,
        store: StoreOpener<'_>,
        network: &str,
        wallet: Option<&str>,
        id: &str,
    ) -> Result<Option<Recovery>> {
        execution::retained(store, network, wallet, id)
    }
    fn recover(
        &self,
        original: Recovery,
        signer: Arc<dyn Signer>,
        backend: &str,
        store: StoreOpener<'_>,
        id: &str,
        wait: Duration,
        request: Option<&Request>,
    ) -> Result<Outcome> {
        execution::recover(original, signer, backend, store, id, wait, request)
    }
}

impl OwnerRuntime for Owner {
    fn configuration(&self, network: &str, document: &[u8]) -> Result<Configuration> {
        server_owner::configuration(network, document)
    }
    fn envelope_hash(
        &self,
        network: &str,
        payload: &[u8],
        require_signature: bool,
    ) -> Result<[u8; 32]> {
        server_owner::envelope_hash(network, payload, require_signature)
    }
    fn validate_signed(&self, network: &str, original: &[u8], signed: &[u8]) -> Result<[u8; 32]> {
        server_owner::validate_signed(network, original, signed)
    }
    fn with_policy(&self, c: &Configuration, identity: PolicyIdentity) -> Result<Configuration> {
        server_owner::with_policy(c, identity)
    }
    fn with_params(
        &self,
        c: &Configuration,
        update: &crate::host::runtime::ParamsUpdate,
    ) -> Result<Configuration> {
        server_owner::with_params(c, update)
    }
    fn code_hash(&self, wasm: &[u8]) -> Result<[u8; 32]> {
        server_owner::code_hash(wasm)
    }
    fn fee_bounds(&self) -> FeeBounds {
        server_owner::fee_bounds()
    }
    fn wallet_address(&self, network: &str, owner: &str, instance: &[u8; 32]) -> Result<String> {
        server_owner::wallet_address(network, owner, instance)
    }
    fn custody_encoding(&self, c: Custody) -> Result<Value> {
        server_owner::custody_encoding(c)
    }
    fn tier_encoding(&self, t: Option<Tier>) -> Result<Value> {
        server_owner::tier_encoding(t)
    }
    fn source_consent(&self, input: &SourceConsent<'_, Value>) -> Result<(Value, String)> {
        server_owner::source_consent(input)
    }
    /// The payload is the unsigned base64 transaction envelope; `hash` is its transaction hash.
    fn step(&self, network: &str, packet: &OwnerPacket) -> Result<OwnerStep> {
        let network = self::network(network)?.id;
        if packet.network() != network {
            return Err(Error::config("The owner step belongs to another network"));
        }
        let info = packet.info()?;
        let payload = String::from_utf8(info.signing_payload)
            .map_err(|_| Error::config("Invalid owner transaction encoding"))?;
        let hash = server_owner::envelope_hash(network, payload.as_bytes(), false)?;
        if hash != info.transaction_hash {
            return Err(Error::config("The owner transaction differs from its hash"));
        }
        Ok(OwnerStep {
            explorer: server_owner::explorer_link(network, "tx", &crate::hex(&hash)),
            action: info.action,
            payload,
            hash,
            expires_at: info.expires_at,
        })
    }
}

/// Keys of a network block in the server rail configuration.
const CONFIG_KEYS: &[&str] = &["rpc", "recoveryRpcs", "gasRates", "asset"];

impl ServerHooks for Hooks {
    /// A network block is an object with optional keys: `rpc` (an HTTPS URL), `recoveryRpcs`
    /// (HTTPS URLs), `gasRates` (asset symbol or contract id to a decimal count of asset units
    /// per XLM) and `asset` (the installed asset contract id, set by the engine per receipt).
    fn configure(&self, network: &str, config: &Value) -> Result<()> {
        self::network(network)?;
        let bad = |what: &str| Error::config(format!("Invalid Stellar rail configuration: {what}"));
        let object = config.as_object().ok_or_else(|| bad("not an object"))?;
        if let Some(key) = object.keys().find(|k| !CONFIG_KEYS.contains(&k.as_str())) {
            return Err(bad(&format!("unknown key {key}")));
        }
        let url = |v: &Value| v.as_str().is_some_and(|s| s.starts_with("https://"));
        if object.get("rpc").is_some_and(|v| !url(v)) {
            return Err(bad("rpc must be an HTTPS URL"));
        }
        if object
            .get("recoveryRpcs")
            .is_some_and(|v| !v.as_array().is_some_and(|a| a.iter().all(url)))
        {
            return Err(bad("recoveryRpcs must be HTTPS URLs"));
        }
        if let Some(rates) = object.get("gasRates") {
            let rates = rates.as_object().ok_or_else(|| bad("gasRates"))?;
            if rates.values().any(|v| v.as_str().and_then(rate).is_none()) {
                return Err(bad("gasRates values must be positive decimal strings"));
            }
        }
        Ok(())
    }
    fn profiles(&self) -> &'static [ProfileInfo] {
        PROFILES
    }
    fn payment_rules(&self, network: &str, custody: Custody) -> Result<PaymentRules> {
        self::network(network)?;
        if custody == Custody::Retired {
            return Err(Error::unsupported(
                "A retired wallet has no active payment workflow",
            ));
        }
        Ok(PaymentRules {
            legacy_signed_envelope: custody == Custody::Policy,
            early_receipt_recovery: false,
            reserve_direct_owner_payments: false,
            server_pays_direct_fee: false,
            host_admission_snapshot: false,
            recheck_retained_fee: false,
            require_admitted_signature: false,
            use_installed_descriptor: false,
            recover_expired_receipts: false,
        })
    }
    /// A SEP-53 signature over the sign-in message by the account's ed25519 key.
    fn verify_sign_in(
        &self,
        network: &str,
        address: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        self::network(network)?;
        let message =
            std::str::from_utf8(message).map_err(|_| Error::usage("Invalid sign-in message"))?;
        crate::signing::verify_digest(
            address,
            &crate::signing::signed_message_digest(message),
            signature,
        )
        .map_err(|_| Error::usage("The wallet sign-in signature is invalid"))
    }
    /// The XLM fee in units of the installed asset `config["asset"]`, rounded up, at the rate
    /// that [`ServerHooks::price_fee`] finds for that asset: one lookup ([`asset_rate`]) serves
    /// both hooks, so a listed token without a rate under its contract id takes the rate of its
    /// ticker. The two hooks differ in their range: this one keeps the arithmetic that the
    /// server's admission reads and refuses a fee whose product with the rate does not fit its
    /// signed 128 bits, which `price_fee` can still price.
    fn charged_fee(&self, network: &str, config: &Value, receipt: &ReceiptInfo) -> Result<i128> {
        let asset = config
            .get("asset")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::config("The fee needs the installed asset"))?;
        let fee = i128::try_from(receipt.fee.native_units)
            .map_err(|_| Error::config("The receipt fee is out of range"))?;
        let Some(rate) = asset_rate(network, config, asset)? else {
            return Ok(fee);
        };
        // The arithmetic of this hook stays the one that the server's admission reads today:
        // units = ceil(fee * rate / 10^7), refused when fee * rate does not fit.
        fee.checked_mul(rate)
            .and_then(|v| v.checked_add(9_999_999))
            .map(|v| v / 10_000_000)
            .ok_or_else(|| Error::config("The fee is out of range"))
    }
    /// The XLM fee of `native_units` in the wallet's asset `asset` (its contract id), rounded
    /// up, at the rate of [`asset_rate`], as `charged_fee` finds it. It refuses only a price
    /// that its result cannot hold.
    fn price_fee(
        &self,
        network: &str,
        config: &Value,
        asset: &str,
        native_units: u128,
    ) -> Result<i128> {
        let out_of_range =
            || Error::coded(AMOUNT_OUT_OF_RANGE, "The price of the fee is out of range");
        let price = match asset_rate(network, config, asset)? {
            None => native_units,
            // `rate` has 7 decimals, as XLM does, so units = ceil(fee * rate / 10^7), unsigned
            // until the price, with no intermediate value wider than it, as the repayment of a
            // preparation computes it.
            Some(rate) => crate::mul_div_ceil(
                native_units,
                u128::try_from(rate).map_err(|_| out_of_range())?,
                10_000_000,
            )
            .map_err(|_| out_of_range())?,
        };
        i128::try_from(price).map_err(|_| out_of_range())
    }
}

/// The code of a fee or a price that its type cannot hold.
pub const AMOUNT_OUT_OF_RANGE: &str = "amount_out_of_range";
/// The rate of the wallet's asset `asset` (its contract id) in `config`, scaled by 10^7, for
/// both fee hooks: the rate under the asset's contract id, else, for a token of the network's
/// list, the rate under its ticker. `None` for XLM, the network's own asset, one to one.
fn asset_rate(network: &str, config: &Value, asset: &str) -> Result<Option<i128>> {
    let network = self::network(network)?.id;
    let xlm = crate::sac_address(network, &stellar_xdr::Asset::Native).map_err(Error::config)?;
    if asset == xlm {
        return Ok(None);
    }
    let rates = config.get("gasRates");
    let ticker = || {
        let listed = provider::tokens_for(network)
            .iter()
            .find(|t| provider::token_contract(network, t).as_deref() == Some(asset))?;
        rates?.get(listed.code)
    };
    rates
        .and_then(|rates| rates.get(asset))
        .or_else(ticker)
        .and_then(Value::as_str)
        .and_then(rate)
        .map(Some)
        .ok_or_else(|| {
            Error::config(format!(
                "Configure gasRates to price the XLM fee in {asset}"
            ))
        })
}

/// A positive decimal string with at most 7 fraction digits, scaled by 10^7.
fn rate(text: &str) -> Option<i128> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty()
        || fraction.len() > 7
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let value = format!("{whole}{fraction:0<7}").parse::<i128>().ok()?;
    (value > 0).then_some(value)
}

fn fixtures() -> Fixtures {
    let account = |n: u8| crate::account_for_seed(&[n; 32]);
    let wallet = stellar_strkey::Contract([9; 32]).to_string();
    let mut invalid = account(3);
    invalid.replace_range(55.., if invalid.ends_with('A') { "B" } else { "A" });
    Fixtures {
        account: account(1),
        wallet,
        recipient: account(2),
        invalid_address: invalid,
        token: Token {
            code: "USDC",
            decimals: 7,
            native: false,
            issuer: Some("GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"),
        },
        agent_seed: [7; 32],
        public_profile: include_bytes!("../tests/fixtures/provider/stellar-public-profile.json")
            .to_vec(),
        owner_generation: serde_json::from_str(include_str!(
            "../tests/fixtures/provider/stellar-owner-generation.json"
        ))
        .expect("owner generation fixture"),
        // The ledger of the keypair wallet of `public_profile`, with the test support only.
        #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "test-support")))]
        chain: Some(std::sync::Arc::new(
            crate::test_support::replay::WalletReplay::of_public_profile(),
        )),
        #[cfg(not(all(not(target_arch = "wasm32"), any(test, feature = "test-support"))))]
        chain: None,
        live: Some(LiveConfig {
            env: &["ALLOWIT_LIVE_TESTNET"],
        }),
        wallet_code: provider::custom_build::fixture_wallet_code(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_draft_gives_its_params_and_the_unit_of_its_installed_asset() {
        let draft = (TEST_SUPPORT.fixtures)().owner_generation["policy"].clone();
        let read = PLUGIN.draft_params("stellar:testnet", &draft).unwrap();
        assert_eq!(
            (read.asset.symbol.as_str(), read.asset.decimals),
            ("USDC", 7)
        );
        let param = |key: &str| {
            &read
                .params
                .iter()
                .find(|(name, _)| name == key)
                .unwrap_or_else(|| panic!("{key}"))
                .1
        };
        assert_eq!(param("payment_limit")["Int"], "10000000");
        assert_eq!(param("operations")["List"][0]["Str"], "transfer");
        assert_eq!(read.params.len(), 6);
        // Another network, another document shape and an asset without a unit are errors.
        assert!(PLUGIN.draft_params("stellar:pubnet", &draft).is_err());
        let mut unnamed = draft.clone();
        unnamed.as_object_mut().unwrap().remove("network");
        assert!(PLUGIN.draft_params("stellar:testnet", &unnamed).is_err());
        assert!(PLUGIN.draft_params("stellar:unknown", &draft).is_err());
        assert!(
            PLUGIN
                .draft_params("stellar:testnet", &serde_json::json!({"params": {}}))
                .is_err()
        );
        let mut unlisted = draft.clone();
        let binding = &mut unlisted["runtime"]["instanceBinding"];
        binding["portable"]["asset"]["address"] = crate::account_for_seed(&[9; 32])
            .replacen('G', "C", 1)
            .into();
        binding["assetIssuer"] = serde_json::Value::Null;
        assert!(PLUGIN.draft_params("stellar:testnet", &unlisted).is_err());
    }

    #[test]
    fn a_wallet_profile_gives_its_params_and_the_unit_of_its_installed_asset() {
        let fixtures = (TEST_SUPPORT.fixtures)();
        let profile: serde_json::Value = serde_json::from_slice(&fixtures.public_profile).unwrap();
        let read = PLUGIN.draft_params("stellar:testnet", &profile).unwrap();
        assert_eq!(
            (read.asset.symbol.as_str(), read.asset.native),
            ("XLM", true)
        );
        assert_eq!(read.params.len(), 1);
        assert_eq!(read.params[0].0, "payment_limit");
        assert_eq!(read.params[0].1["Int"], "1000");
        assert!(PLUGIN.draft_params("stellar:pubnet", &profile).is_err());
        // A classic asset that is not listed shows its code through the issuer of the wallet.
        let issuer = crate::account_for_seed(&[5; 32]);
        let asset = crate::asset_from_identity("TEST", Some(&issuer)).unwrap();
        let mut classic = profile.clone();
        classic["config"]["asset"] = crate::sac_address("stellar:testnet", &asset)
            .unwrap()
            .into();
        classic["config"]["assetSymbol"] = "TEST".into();
        classic["config"]["assetIssuer"] = issuer.into();
        let read = PLUGIN.draft_params("stellar:testnet", &classic).unwrap();
        assert_eq!(
            (read.asset.symbol.as_str(), read.asset.decimals),
            ("TEST", 7)
        );
        // An installation names its network only in `config`: the same asset on another
        // network is refused, and a document that names no network is not read.
        let mut installation = serde_json::json!({"config": classic["config"]});
        let read = PLUGIN
            .draft_params("stellar:testnet", &installation)
            .unwrap();
        assert_eq!(read.asset.symbol, "TEST");
        assert!(
            PLUGIN
                .draft_params("stellar:pubnet", &installation)
                .is_err()
        );
        let mut disagreeing = classic.clone();
        disagreeing["config"]["network"] = "stellar:pubnet".into();
        assert!(
            PLUGIN
                .draft_params("stellar:testnet", &disagreeing)
                .is_err()
        );
        assert!(PLUGIN.draft_params("stellar:pubnet", &disagreeing).is_err());
        installation["config"]
            .as_object_mut()
            .unwrap()
            .remove("network");
        assert!(
            PLUGIN
                .draft_params("stellar:testnet", &installation)
                .is_err()
        );
        // A wallet without params omits them; it has no lines and is still a valid document.
        let mut parameterless = profile.clone();
        parameterless["config"]
            .as_object_mut()
            .unwrap()
            .remove("params");
        let read = PLUGIN
            .draft_params("stellar:testnet", &parameterless)
            .unwrap();
        assert!(read.params.is_empty());
        // Without the issuer the contract has no known unit.
        classic["config"]["assetIssuer"] = serde_json::Value::Null;
        assert!(PLUGIN.draft_params("stellar:testnet", &classic).is_err());
        let mut invalid = profile.clone();
        invalid["config"]["params"] = serde_json::json!({"payment_limit": 5});
        assert!(PLUGIN.draft_params("stellar:testnet", &invalid).is_err());
        assert!(
            PLUGIN
                .draft_params("stellar:testnet", &serde_json::json!({"params": {}}))
                .is_err()
        );
    }

    #[test]
    fn assets_show_their_real_unit_and_an_unknown_contract_has_none() {
        for network in ["stellar:testnet", "stellar:pubnet"] {
            let native = PLUGIN.native_asset(network).unwrap();
            assert_eq!(
                (
                    native.symbol.as_str(),
                    native.decimals,
                    native.name.as_str(),
                    native.native
                ),
                ("XLM", 7, "Lumens", true)
            );
            assert_eq!(native.format(50_000_000), "5 XLM");
            assert_eq!(PLUGIN.asset_display(network, "native").unwrap(), native);
            assert_eq!(PLUGIN.asset_display(network, "XLM").unwrap(), native);
            for token in PLUGIN.tokens(network) {
                let contract = provider::token_contract(network, token).unwrap();
                let shown = PLUGIN.asset_display(network, &contract).unwrap();
                assert_eq!(
                    (shown.symbol.as_str(), shown.native),
                    (token.code, token.native)
                );
                assert_eq!(PLUGIN.asset_display(network, token.code).unwrap(), shown);
                if let Some(issuer) = token.issuer {
                    let named = format!("{}:{issuer}", token.code);
                    assert_eq!(PLUGIN.asset_display(network, &named).unwrap(), shown);
                    assert_eq!(shown.name, "USD Coin");
                    assert_eq!(shown.format(2_500_000), "0.25 USDC");
                }
            }
            // Another classic asset shows its own code with the classic seven decimals.
            let issuer = PLUGIN.tokens(network)[1].issuer.unwrap();
            let other = PLUGIN
                .asset_display(network, &format!("EURC:{issuer}"))
                .unwrap();
            assert_eq!(
                (other.symbol.as_str(), other.decimals, other.native),
                ("EURC", 7, false)
            );
            // No placeholder unit: an unlisted contract, a bare unknown code and a bad issuer fail.
            let unknown = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";
            for bad in [
                unknown,
                "EURC",
                "",
                "EURC:not-an-issuer",
                "TOOLONGASSETCODE:x",
            ] {
                assert_eq!(
                    PLUGIN.asset_display(network, bad).unwrap_err().code,
                    2,
                    "{bad}"
                );
            }
        }
        assert!(PLUGIN.native_asset("other:network").is_err());
        assert!(PLUGIN.asset_display("other:network", "XLM").is_err());
    }

    #[test]
    fn every_network_offers_the_four_wallet_kinds_and_profiles_report_theirs() {
        for network in PLUGIN.networks() {
            assert_eq!(PLUGIN.wallet_kinds(network.id), WalletKind::ALL);
        }
        let fixtures: Vec<Value> = serde_json::from_str(include_str!(
            "../tests/fixtures/provider/stellar-portable-descriptors.json"
        ))
        .unwrap();
        let kinds: Vec<_> = fixtures
            .iter()
            .map(|vector| {
                let network = vector["bundle"]["network"].as_str().unwrap();
                let document = serde_json::to_vec(&vector["bundle"]).unwrap();
                PLUGIN.wallet_kind(network, &document).unwrap()
            })
            .collect();
        assert_eq!(kinds, WalletKind::ALL);
        assert!(PLUGIN.wallet_kind("stellar:testnet", b"{}").is_err());
    }

    #[test]
    fn identity_and_networks_follow_the_plugin_contract() {
        assert_eq!(PLUGIN.id(), "stellar");
        assert!(
            PLUGIN
                .networks()
                .iter()
                .all(|n| n.id.starts_with("stellar:"))
        );
        let support = PLUGIN.test_support();
        assert!(network(support.network).unwrap().testnet);
        assert_eq!(
            support.skip(Feature::Swap),
            Some("the Stellar plugin has no swap venue")
        );
        assert_eq!(support.skip(Feature::Transfer), None);
        assert_eq!(network("stellar:mainnet").unwrap().id, "stellar:pubnet");
        assert!(network("other:testnet").is_err());
    }

    #[test]
    fn fixtures_hold_valid_and_invalid_addresses() {
        let f = (PLUGIN.test_support().fixtures)();
        for address in [&f.account, &f.recipient] {
            assert!(crate::signing::canonical_account_key(address).is_ok());
        }
        assert!(crate::signing::canonical_account_key(&f.invalid_address).is_err());
        assert_ne!(f.account, f.recipient);
    }

    /// TASK-1157: the fixtures give shared tests a ledger for owner steps. It holds the keypair
    /// wallet of the public profile fixture, serves the rail's runtime, signs an owner step as
    /// the wallet's owner and shows the result of a step that a test sends.
    #[test]
    fn the_offline_chain_prepares_signs_and_applies_an_owner_step() {
        use crate::host::runtime::{OwnerAction, Status};
        let f = (PLUGIN.test_support().fixtures)();
        let chain = f.chain.expect("the test support gives a chain replay");
        let profile: Value = serde_json::from_slice(&f.public_profile).unwrap();
        let network = PLUGIN.test_support().network;
        let configuration =
            server_owner::configuration(network, profile["config"].to_string().as_bytes()).unwrap();
        let runtime = PLUGIN.runtime(network, chain.clone()).unwrap();
        let config: crate::WalletConfig =
            serde_json::from_value(profile["config"].clone()).unwrap();
        let installation = server::owner_installation(&config, "policy").unwrap();
        // The server's own count of the wallet's operations, which a keypair wallet's read takes.
        let usage = crate::host::runtime::Accounting {
            deployment_version: 1,
            ..Default::default()
        };
        let paused = |runtime: &dyn crate::host::vendors::RuntimeProvider| {
            runtime
                .discover_snapshot(&configuration, Some(&usage))
                .unwrap()
                .paused
        };
        assert!(!paused(runtime.as_ref()));
        let packet = runtime
            .prepare_owner(
                &installation,
                OwnerAction::SetPause { paused: true },
                100_000,
                86_401,
            )
            .unwrap();
        let payload = String::from_utf8(packet.info().unwrap().signing_payload).unwrap();
        let signed = chain
            .call(
                crate::host::plugin::REPLAY_SIGN_OWNER_STEP,
                serde_json::json!({ "payload": payload }),
            )
            .unwrap();
        let signed = runtime
            .read_owner_signed(&packet, signed["payload"].as_str().unwrap().as_bytes())
            .unwrap();
        assert_eq!(
            runtime
                .broadcast_owner(&signed, Some(&installation), 86_402)
                .unwrap(),
            Status::Submitted
        );
        assert!(runtime.observe_owner(&signed).unwrap().is_some());
        assert!(paused(runtime.as_ref()));
        // A payload that is no transaction of the wallet's owner is not signed.
        assert!(
            chain
                .call(
                    crate::host::plugin::REPLAY_SIGN_OWNER_STEP,
                    serde_json::json!({"payload": "AAAA"})
                )
                .is_err()
        );
    }

    #[test]
    fn the_public_profile_fixture_is_an_importable_profile() {
        let f = (PLUGIN.test_support().fixtures)();
        let expected =
            crate::test_support::approval_public_profile(&crate::test_support::portable_approval());
        if std::env::var_os("ALLOWIT_WRITE_FIXTURES").is_some() {
            std::fs::write(
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/provider/stellar-public-profile.json"
                ),
                serde_json::to_vec_pretty(&expected).unwrap(),
            )
            .unwrap();
            return;
        }
        let actual: serde_json::Value = serde_json::from_slice(&f.public_profile).unwrap();
        assert_eq!(actual, expected);
        PLUGIN
            .decode_profile("stellar:testnet", &f.public_profile)
            .unwrap();
    }

    #[test]
    fn explorer_links_name_each_kind() {
        let f = (PLUGIN.test_support().fixtures)();
        assert_eq!(
            PLUGIN.explorer("stellar:testnet", LinkKind::Address, &f.account),
            Some(format!(
                "https://stellar.expert/explorer/testnet/account/{}",
                f.account
            ))
        );
        assert!(
            PLUGIN
                .explorer("stellar:mainnet", LinkKind::Transaction, &"ab".repeat(32))
                .unwrap()
                .starts_with("https://stellar.expert/explorer/public/tx/")
        );
    }

    #[test]
    fn configure_admits_only_known_typed_keys() {
        let hooks = PLUGIN.server();
        hooks
            .configure(
                "stellar:testnet",
                &serde_json::json!({"rpc":"https://rpc.example","gasRates":{"USDC":"0.15"}}),
            )
            .unwrap();
        for bad in [
            serde_json::json!([]),
            serde_json::json!({"rpc":"http://rpc.example"}),
            serde_json::json!({"gasRates":{"USDC":"-1"}}),
            serde_json::json!({"unknown":true}),
        ] {
            assert!(hooks.configure("stellar:testnet", &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn profiles_cover_owner_and_policy_custody() {
        let profiles = PLUGIN.server().profiles();
        assert!(profiles.iter().any(|p| p.custody == Custody::Owner));
        assert!(profiles.iter().any(|p| p.tier == Some(Tier::Custom)));
    }

    /// A host refuses a wallet kind that no profile installs, so the two lists must agree: every
    /// kind that a network advertises has a profile, and every profile installs an advertised
    /// kind.
    #[test]
    fn every_advertised_wallet_kind_has_a_profile_and_every_profile_an_advertised_kind() {
        let profiles = PLUGIN.server().profiles();
        for network in NETWORKS {
            let advertised = PLUGIN.wallet_kinds(network.id);
            for kind in WalletKind::ALL {
                let installs = profiles
                    .iter()
                    .filter(|profile| profile.wallet_kind() == Some(kind))
                    .count();
                assert_eq!(
                    installs,
                    usize::from(advertised.contains(&kind)),
                    "{}: {kind} is advertised {} and has {installs} profiles",
                    network.id,
                    advertised.contains(&kind),
                );
            }
        }
        for profile in profiles {
            // A profile without a kind could never be chosen.
            assert!(profile.wallet_kind().is_some(), "{}", profile.id);
        }
        // The policy wallet profile serves Standard first, then Simple.
        let policy_wallet: Vec<_> = profiles
            .iter()
            .filter(|profile| profile.id == "allowit-policy-wallet-v1")
            .map(|profile| profile.tier)
            .collect();
        assert_eq!(policy_wallet, [Some(Tier::Standard), Some(Tier::Simple)]);
    }

    fn receipt(native_units: u128) -> ReceiptInfo {
        ReceiptInfo {
            transaction_hash: [1; 32],
            status: crate::host::runtime::Status::Confirmed,
            observed_height: 1,
            fee: allowit_core::vendor::runtime::Fee {
                native_units,
                charged_units: 0,
                repaid_native_units: 0,
            },
            debits: Vec::new(),
            settlement_hash: None,
        }
    }

    #[test]
    fn fees_count_in_installed_asset_units() {
        let hooks = PLUGIN.server();
        let tokens = provider::tokens_for("stellar:testnet");
        let xlm = provider::token_contract("stellar:testnet", &tokens[0]).unwrap();
        let usdc = provider::token_contract("stellar:testnet", &tokens[1]).unwrap();
        let config =
            |asset: &str| serde_json::json!({"asset":asset,"gasRates":{usdc.as_str():"0.15"}});
        assert_eq!(
            hooks
                .charged_fee("stellar:testnet", &config(&xlm), &receipt(1_234))
                .unwrap(),
            1_234
        );
        // 1_000 stroops at 0.15 USDC per XLM is 150 USDC units.
        assert_eq!(
            hooks
                .charged_fee("stellar:testnet", &config(&usdc), &receipt(1_000))
                .unwrap(),
            150
        );
        // Rounding is up, so the charge never understates the fee.
        assert_eq!(
            hooks
                .charged_fee("stellar:testnet", &config(&usdc), &receipt(1))
                .unwrap(),
            1
        );
        assert!(
            hooks
                .charged_fee(
                    "stellar:testnet",
                    &serde_json::json!({"asset":usdc}),
                    &receipt(1)
                )
                .is_err()
        );
    }

    /// A fee is priced at the rate of the wallet's asset: the rate under its contract id, else the
    /// ticker rate of a listed token, one lookup for both hooks. XLM is one to one.
    #[test]
    fn a_fee_is_priced_by_the_rate_of_the_wallets_asset() {
        let hooks = PLUGIN.server();
        let network = "stellar:testnet";
        let issued = |code: &str| {
            let issuer = crate::account_for_seed(&[40; 32]);
            crate::sac_address(
                network,
                &crate::asset_from_identity(code, Some(&issuer)).unwrap(),
            )
            .unwrap()
        };
        let foo = issued("FOO");
        let usdc = provider::token_contract(network, &provider::tokens_for(network)[1]).unwrap();
        let xlm = crate::sac_address(network, &stellar_xdr::Asset::Native).unwrap();
        let rates = |key: &str| serde_json::json!({"gasRates": {key: "0.15"}});
        assert_eq!(
            hooks.price_fee(network, &rates(&foo), &foo, 1_000).unwrap(),
            150
        );
        assert_eq!(
            hooks
                .price_fee(network, &rates(&usdc), &usdc, 1_000)
                .unwrap(),
            150
        );
        assert_eq!(
            hooks
                .price_fee(network, &serde_json::json!({}), &xlm, 1_000)
                .unwrap(),
            1_000
        );
        // A price that fits is given, whatever the width of fee times rate: 100 stroops at
        // 10^30 units per XLM are 10^32 units.
        let wide =
            serde_json::json!({"gasRates": {foo.as_str(): "1000000000000000000000000000000"}});
        assert_eq!(
            hooks.price_fee(network, &wide, &foo, 100).unwrap(),
            10_i128.pow(32)
        );
        // The existing receipt hook keeps the rate of a listed token's ticker.
        let ticker = serde_json::json!({"asset": usdc.as_str(), "gasRates": {"USDC": "0.15"}});
        let receipt = crate::host::runtime::ReceiptInfo {
            transaction_hash: [0; 32],
            status: crate::host::runtime::Status::Confirmed,
            observed_height: 1,
            fee: allowit_core::vendor::runtime::Fee {
                native_units: 1_000,
                charged_units: 0,
                repaid_native_units: 0,
            },
            debits: Vec::new(),
            settlement_hash: None,
        };
        assert_eq!(hooks.charged_fee(network, &ticker, &receipt).unwrap(), 150);
        // A rate under the contract id comes before the ticker's.
        let both = serde_json::json!({"asset": usdc.as_str(),
            "gasRates": {"USDC": "0.15", usdc.as_str(): "0.20"}});
        assert_eq!(hooks.charged_fee(network, &both, &receipt).unwrap(), 200);
        // The price is exact for every native fee whose price fits: 2^127 stroops at 0.5.
        let half = serde_json::json!({"gasRates": {usdc.as_str(): "0.5"}});
        assert_eq!(
            hooks.price_fee(network, &half, &usdc, 1 << 127).unwrap(),
            1 << 126
        );
        assert_eq!(
            hooks
                .price_fee(network, &half, &usdc, u128::MAX)
                .unwrap_err()
                .api_code
                .as_deref(),
            Some(AMOUNT_OUT_OF_RANGE)
        );
        // At an extreme rate the receipt hook keeps the server's refusal of today, and the
        // wallet's price is the exact one: 5,000,000 stroops at 10^30 are 5 * 10^36 units.
        let extreme = serde_json::json!({"asset": usdc.as_str(),
            "gasRates": {usdc.as_str(): "1000000000000000000000000000000"}});
        let wide = ReceiptInfo {
            fee: allowit_core::vendor::runtime::Fee {
                native_units: 5_000_000,
                ..receipt.fee
            },
            ..receipt.clone()
        };
        assert!(hooks.charged_fee(network, &extreme, &wide).is_err());
        // A product that fits but whose rounding does not is refused too, as the server's
        // admission reads it.
        let rounding = serde_json::json!({"asset": usdc.as_str(),
            "gasRates": {usdc.as_str(): "3402823669209384634633746.0743176"}});
        assert!(hooks.charged_fee(network, &rounding, &wide).is_err());
        assert_eq!(
            hooks
                .price_fee(network, &extreme, &usdc, 5_000_000)
                .unwrap(),
            5 * 10_i128.pow(36)
        );
        // One lookup for both hooks: a listed token's ticker rate prices it in each, a contract
        // id rate comes first, and the ticker of a token outside the list names no asset.
        let receipt_of = |native_units| ReceiptInfo {
            fee: allowit_core::vendor::runtime::Fee {
                native_units,
                ..receipt.fee
            },
            ..receipt.clone()
        };
        for (config, asset, expected) in [
            (rates("USDC"), &usdc, Some(150)),
            (
                serde_json::json!({"gasRates": {"USDC": "0.15", usdc.as_str(): "0.20"}}),
                &usdc,
                Some(200),
            ),
            (rates("FOO"), &foo, None),
        ] {
            let mut with_asset = config.clone();
            with_asset["asset"] = serde_json::json!(asset);
            assert_eq!(
                hooks.price_fee(network, &config, asset, 1_000).ok(),
                expected,
                "{config}"
            );
            assert_eq!(
                hooks
                    .charged_fee(network, &with_asset, &receipt_of(1_000))
                    .ok(),
                expected,
                "{config}"
            );
        }
    }

    #[test]
    fn sign_in_verifies_a_sep53_signature() {
        let seed = [5; 32];
        let address = crate::account_for_seed(&seed);
        let message = "app.example wants you to sign in with your Stellar Testnet account:";
        let signature =
            crate::test_support::sign_digest(seed, &crate::signing::signed_message_digest(message));
        let hooks = PLUGIN.server();
        hooks
            .verify_sign_in("stellar:testnet", &address, message.as_bytes(), &signature)
            .unwrap();
        assert!(
            hooks
                .verify_sign_in("stellar:testnet", &address, b"another message", &signature)
                .is_err()
        );
    }

    #[test]
    fn owner_steps_carry_the_unsigned_envelope_and_its_hash() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let c = crate::test_support::request_config(crate::WalletRoute::PolicyWallet, true);
        let doc = crate::test_support::owner::fund_step(&c, 10, now);
        // The retained packet holds the hash as bytes; the server reply holds it as hex.
        let mut retained = doc.clone();
        retained["transactionHash"] = serde_json::json!(
            crate::unhex::<32>(doc["transactionHash"].as_str().unwrap()).unwrap()
        );
        let raw = RawValue::from_string(retained.to_string()).unwrap();
        let packet = OwnerPacket(PLUGIN.restore(Kind::Owner, raw).unwrap());
        let step = PLUGIN
            .owner_runtime()
            .step("stellar:testnet", &packet)
            .unwrap();
        assert_eq!(step.action, "fund");
        assert_eq!(step.payload, doc["payload"]);
        assert_eq!(crate::hex(&step.hash), doc["transactionHash"]);
        assert_eq!(step.expires_at, now + 300);
        assert!(step.explorer.unwrap().ends_with(&crate::hex(&step.hash)));
        assert!(
            PLUGIN
                .owner_runtime()
                .step("stellar:pubnet", &packet)
                .is_err()
        );
    }
}
