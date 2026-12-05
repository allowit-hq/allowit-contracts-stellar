//! Independently assembled owner XDR exercises the caller-intent signing boundary.
use allowit_stellar::owner_intent::*;
use allowit_stellar::*;
use ed25519_dalek::{Signer, SigningKey};
use std::cell::Cell;
use stellar_strkey::Contract;
use stellar_xdr as x;

const NOW: u64 = 1_800_000_000;
const OWNER: [u8; 32] = [11; 32];
const SOURCE: &str = "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result { allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?; Ok(()) }";
fn owner() -> String {
    account_for_seed(&OWNER)
}
fn account(n: u8) -> String {
    account_for_seed(&[n; 32])
}
fn muxed(value: &str) -> x::MuxedAccount {
    x::MuxedAccount::Ed25519(x::Uint256(account_key(value).unwrap()))
}
fn symbol(value: &str) -> x::ScSymbol {
    x::ScSymbol(value.try_into().unwrap())
}
fn bytes(value: &[u8]) -> x::ScVal {
    x::ScVal::Bytes(x::ScBytes(value.to_vec().try_into().unwrap()))
}
fn scmap(items: Vec<(&str, x::ScVal)>) -> x::ScVal {
    let mut entries: Vec<_> = items
        .into_iter()
        .map(|(k, val)| x::ScMapEntry {
            key: x::ScVal::Symbol(symbol(k)),
            val,
        })
        .collect();
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    x::ScVal::Map(Some(x::ScMap(entries.try_into().unwrap())))
}
fn amount(value: i128) -> x::ScVal {
    x::ScVal::I128(x::Int128Parts {
        hi: (value >> 64) as i64,
        lo: value as u64,
    })
}
fn hash_tx(network: &str, tx: &x::Transaction) -> [u8; 32] {
    hash(
        xdr(&x::TransactionSignaturePayload {
            network_id: x::Hash(network_id(network).unwrap()),
            tagged_transaction: x::TransactionSignaturePayloadTaggedTransaction::Tx(tx.clone()),
        })
        .and_then(|v| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(v)
                .map_err(|e| e.to_string())
        })
        .unwrap(),
    )
}
fn envelope(packet: &OwnerTransaction) -> x::TransactionV1Envelope {
    let x::TransactionEnvelope::Tx(envelope) = read(&packet.transaction_xdr).unwrap() else {
        panic!("fixture v1")
    };
    envelope
}
fn retain_tx(packet: &mut OwnerTransaction, env: x::TransactionV1Envelope) {
    packet.transaction_hash = hash_tx(&packet.network, &env.tx);
    packet.transaction_xdr = xdr(&x::TransactionEnvelope::Tx(env)).unwrap();
}
fn modify_tx(packet: &mut OwnerTransaction, f: impl FnOnce(&mut x::Transaction)) {
    let mut env = envelope(packet);
    f(&mut env.tx);
    retain_tx(packet, env);
}
fn modify_host(packet: &mut OwnerTransaction, f: impl FnOnce(&mut x::InvokeHostFunctionOp)) {
    modify_tx(packet, |tx| {
        let mut ops = tx.operations.to_vec();
        let x::OperationBody::InvokeHostFunction(host) = &mut ops[0].body else {
            panic!()
        };
        f(host);
        tx.operations = ops.try_into().unwrap();
    });
}
fn limits() -> OwnerLimits {
    OwnerLimits {
        network: "stellar:testnet".into(),
        owner: owner(),
        next_sequence: 42,
        max_fee_stroops: 10_000,
        valid_until: NOW + 300,
    }
}
fn base(
    host: x::HostFunction,
    auth: Vec<x::SorobanAuthorizationEntry>,
    action: &str,
) -> OwnerTransaction {
    let tx = x::Transaction {
        source_account: muxed(&owner()),
        fee: 1100,
        seq_num: x::SequenceNumber(42),
        cond: x::Preconditions::Time(x::TimeBounds {
            min_time: x::TimePoint(0),
            max_time: x::TimePoint(NOW + 300),
        }),
        memo: x::Memo::None,
        operations: vec![x::Operation {
            source_account: None,
            body: x::OperationBody::InvokeHostFunction(x::InvokeHostFunctionOp {
                host_function: host,
                auth: auth.try_into().unwrap(),
            }),
        }]
        .try_into()
        .unwrap(),
        ext: x::TransactionExt::V1(x::SorobanTransactionData {
            ext: x::SorobanTransactionDataExt::V0,
            resources: x::SorobanResources {
                footprint: x::LedgerFootprint::default(),
                instructions: 100_000,
                disk_read_bytes: 100,
                write_bytes: 100,
            },
            resource_fee: 1000,
        }),
    };
    OwnerTransaction {
        network: "stellar:testnet".into(),
        action: action.into(),
        transaction_xdr: xdr(&x::TransactionEnvelope::Tx(x::TransactionV1Envelope {
            tx: tx.clone(),
            signatures: x::VecM::default(),
        }))
        .unwrap(),
        transaction_hash: hash_tx("stellar:testnet", &tx),
        expires_at: NOW + 300,
    }
}
/// This synthetic Wasm declares the required custody layout; no Wasm execution is claimed.
fn wasm() -> Vec<u8> {
    let mut meta = 0u32.to_be_bytes().to_vec();
    for text in [b"allowit_custody_layout".as_slice(), b"5"] {
        meta.extend((text.len() as u32).to_be_bytes());
        meta.extend(text);
        meta.resize(meta.len().div_ceil(4) * 4, 0);
    }
    let mut section = vec![b"contractmetav0".len() as u8];
    section.extend(b"contractmetav0");
    section.extend(meta);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.extend([0, section.len() as u8]);
    wasm.extend(section);
    wasm
}
/// A code upload for the owner to sign. The owner signs none: the server uploads the code.
fn upload() -> OwnerTransaction {
    base(
        x::HostFunction::UploadContractWasm(wasm().try_into().unwrap()),
        vec![],
        "upload_wasm",
    )
}
fn fund() -> (OwnerTransaction, ExpectedOwnerIntent) {
    let asset = sac_address("stellar:testnet", &x::Asset::Native).unwrap();
    let to = Contract([9; 32]).to_string();
    let call = x::InvokeContractArgs {
        contract_address: address(&asset).unwrap(),
        function_name: symbol("transfer"),
        args: vec![
            x::ScVal::Address(address(&owner()).unwrap()),
            x::ScVal::Address(address(&to).unwrap()),
            amount(500),
        ]
        .try_into()
        .unwrap(),
    };
    let auth = x::SorobanAuthorizationEntry {
        credentials: x::SorobanCredentials::SourceAccount,
        root_invocation: x::SorobanAuthorizedInvocation {
            function: x::SorobanAuthorizedFunction::ContractFn(call.clone()),
            sub_invocations: x::VecM::default(),
        },
    };
    (
        base(x::HostFunction::InvokeContract(call), vec![auth], "fund"),
        ExpectedOwnerIntent {
            limits: limits(),
            action: OwnerAction::Fund {
                asset,
                from: owner(),
                to,
                amount: 500,
            },
        },
    )
}
fn config(tier: PolicyTier, salt: &[u8; 32]) -> WalletConfig {
    let asset = sac_address("stellar:testnet", &x::Asset::Native).unwrap();
    let mut c = WalletConfig {
        network: "stellar:testnet".into(),
        policy_instance: [7; 32],
        wallet: admin::wallet_address("stellar:testnet", &owner(), salt).unwrap(),
        owner: owner(),
        agent: account(12),
        server: account(13),
        route: WalletRoute::PolicyWallet,
        tier: Some(tier),
        language: PolicyLanguage::Portable,
        rules: policy::tier_rules(tier, SOURCE).unwrap(),
        params: PolicyParams::default(),
        source_digest: [0; 32],
        asset,
        asset_symbol: "XLM".into(),
        asset_issuer: None,
        policy_source: SOURCE.into(),
        source_hash: hash(SOURCE),
        module_digest: hash(wasm()),
        max_fee_stroops: 10_000,
    };
    c.params
        .0
        .insert("payment_limit".into(), PolicyValue::Int(500));
    c.source_digest =
        policy::installed_source_digest(tier, &c.module_digest, &c.asset, &c.rules, SOURCE)
            .unwrap();
    c
}
/// The fixture network's deployer, which the owner's client pins.
fn deployer() -> String {
    admin::deployer_address("stellar:testnet").unwrap()
}
/// The owner's one creation through the deployer, with one funding transfer.
fn create(tier: PolicyTier) -> (OwnerTransaction, ExpectedOwnerIntent) {
    create_with(tier, |_| {})
}
/// A creation of a wallet whose configuration `edit` changed before the packet was built.
fn create_with(
    tier: PolicyTier,
    edit: impl FnOnce(&mut WalletConfig),
) -> (OwnerTransaction, ExpectedOwnerIntent) {
    let salt = [8; 32];
    let mut c = config(tier, &salt);
    edit(&mut c);
    // `AllowitPolicyConfig`: the agent and server keys raw, the owner's source hash and the
    // gas cap; the fixture's own encoder is the contract's field order.
    let raw_key = |account: &str| bytes(&allowit_stellar::account_key(account).unwrap());
    let constructor = scmap(vec![
        ("agent", raw_key(&c.agent)),
        ("asset", x::ScVal::Address(address(&c.asset).unwrap())),
        ("gas_cap", amount(i128::from(c.max_fee_stroops))),
        ("owner", x::ScVal::Address(address(&c.owner).unwrap())),
        (
            "params",
            scmap(vec![(
                "payment_limit",
                x::ScVal::Vec(Some(
                    vec![x::ScVal::Symbol(symbol("Int")), amount(500)]
                        .try_into()
                        .unwrap(),
                )),
            )]),
        ),
        (
            "rules",
            x::ScVal::Vec(Some(
                c.rules
                    .iter()
                    .map(|rule| {
                        x::ScVal::Vec(Some(
                            vec![x::ScVal::Symbol(symbol(rule))].try_into().unwrap(),
                        ))
                    })
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap(),
            )),
        ),
        ("server", raw_key(&c.server)),
        ("source_hash", bytes(&c.source_hash)),
    ]);
    let funding = vec![(c.asset.clone(), 10_000_000i128)];
    let call = x::InvokeContractArgs {
        contract_address: address(&deployer()).unwrap(),
        function_name: symbol("deploy"),
        args: vec![
            x::ScVal::Address(address(&owner()).unwrap()),
            bytes(&c.module_digest),
            bytes(&salt),
            x::ScVal::Vec(Some(vec![constructor.clone()].try_into().unwrap())),
            x::ScVal::Vec(Some(
                vec![x::ScVal::Vec(Some(
                    vec![
                        x::ScVal::Address(address(&c.asset).unwrap()),
                        amount(10_000_000),
                    ]
                    .try_into()
                    .unwrap(),
                ))]
                .try_into()
                .unwrap(),
            )),
        ]
        .try_into()
        .unwrap(),
    };
    let create = x::CreateContractArgsV2 {
        contract_id_preimage: x::ContractIdPreimage::Address(x::ContractIdPreimageFromAddress {
            address: address(&owner()).unwrap(),
            salt: x::Uint256(salt),
        }),
        executable: x::ContractExecutable::Wasm(x::Hash(c.module_digest)),
        constructor_args: vec![constructor].try_into().unwrap(),
    };
    let constructor_child = x::SorobanAuthorizedInvocation {
        function: x::SorobanAuthorizedFunction::ContractFn(x::InvokeContractArgs {
            contract_address: address(&c.wallet).unwrap(),
            function_name: symbol("__constructor"),
            args: create.constructor_args.clone(),
        }),
        sub_invocations: x::VecM::default(),
    };
    let transfer = x::SorobanAuthorizedInvocation {
        function: x::SorobanAuthorizedFunction::ContractFn(x::InvokeContractArgs {
            contract_address: address(&c.asset).unwrap(),
            function_name: symbol("transfer"),
            args: vec![
                x::ScVal::Address(address(&owner()).unwrap()),
                x::ScVal::Address(address(&c.wallet).unwrap()),
                amount(10_000_000),
            ]
            .try_into()
            .unwrap(),
        }),
        sub_invocations: x::VecM::default(),
    };
    let auth = x::SorobanAuthorizationEntry {
        credentials: x::SorobanCredentials::SourceAccount,
        root_invocation: x::SorobanAuthorizedInvocation {
            function: x::SorobanAuthorizedFunction::ContractFn(call.clone()),
            sub_invocations: vec![
                x::SorobanAuthorizedInvocation {
                    function: x::SorobanAuthorizedFunction::CreateContractV2HostFn(create),
                    sub_invocations: vec![constructor_child].try_into().unwrap(),
                },
                transfer,
            ]
            .try_into()
            .unwrap(),
        },
    };
    (
        base(
            x::HostFunction::InvokeContract(call),
            vec![auth],
            "create_wallet",
        ),
        ExpectedOwnerIntent {
            limits: limits(),
            action: OwnerAction::CreateWallet {
                config: Box::new(c),
                salt,
                funding,
            },
        },
    )
}
fn native() -> (OwnerTransaction, ExpectedOwnerIntent) {
    let state = AccountState {
        address: owner(),
        sequence: 41,
        master_weight: 1,
        low_threshold: 0,
        medium_threshold: 0,
        high_threshold: 0,
        signers: vec![],
    };
    let prepared = owner::prepare_native_setup(
        &state,
        &owner::SetupTerms {
            wallet: &account(15),
            agent: &account(12),
            engine: &account(13),
            request_id: "intent-fixture-001",
            network: "stellar:testnet",
            fee_per_operation: 100,
            starting_balance: None,
            trustline: None,
            funding: None,
        },
        NOW,
    )
    .unwrap();
    (
        OwnerTransaction {
            network: prepared.network,
            action: "native_setup".into(),
            transaction_xdr: prepared.transaction_xdr,
            transaction_hash: unhex(&prepared.transaction_hash).unwrap(),
            expires_at: prepared.expires_at,
        },
        ExpectedOwnerIntent {
            limits: limits(),
            action: OwnerAction::NativeSetup {
                state,
                wallet: account(15),
                starting_balance: None,
                trustline: None,
                funding: None,
                agent: account(12),
                engine: account(13),
                request_id: "intent-fixture-001".into(),
                fee_per_operation: 100,
                created_at: NOW,
            },
        },
    )
}
fn assert_refused(packet: &OwnerTransaction, expected: &ExpectedOwnerIntent, label: &str) {
    let calls = Cell::new(0);
    let result = validate_owner_transaction(packet, expected, NOW).and_then(|proof| {
        proof.sign_with(NOW, |digest| {
            calls.set(calls.get() + 1);
            Ok(SigningKey::from_bytes(&OWNER).sign(digest).to_bytes())
        })
    });
    assert!(result.is_err(), "accepted {label}");
    assert_eq!(calls.get(), 0, "signer called for {label}");
}
#[test]
fn four_owner_intents_sign_only_the_validated_digest_once() {
    for (packet, expected) in [
        fund(),
        create(PolicyTier::Simple),
        create(PolicyTier::Common),
        create(PolicyTier::Custom),
        native(),
    ] {
        let proof = validate_owner_transaction(&packet, &expected, NOW).unwrap();
        // The retained packet describes its own transaction, so it can be restored and
        // signed later; a packet under another action name cannot.
        validate_retained_owner_transaction(&packet).unwrap();
        let mut relabelled = packet.clone();
        relabelled.action = if packet.action == "fund" {
            "pause".into()
        } else {
            "fund".into()
        };
        assert!(validate_retained_owner_transaction(&relabelled).is_err());
        assert_eq!(proof.transaction_hash(), packet.transaction_hash);
        assert_eq!(proof.unsigned_xdr(), packet.transaction_xdr);
        let calls = Cell::new(0);
        let signed = proof
            .sign_with(NOW, |digest| {
                calls.set(calls.get() + 1);
                assert_eq!(digest, &packet.transaction_hash);
                Ok(SigningKey::from_bytes(&OWNER).sign(digest).to_bytes())
            })
            .unwrap();
        assert_eq!(calls.get(), 1);
        let x::TransactionEnvelope::Tx(signed) = read(&signed).unwrap() else {
            panic!()
        };
        assert_eq!(signed.tx, envelope(&packet).tx);
        assert_eq!(signed.signatures.len(), 1);
    }
}
type TxMutation = (&'static str, fn(&mut x::Transaction));
#[test]
fn envelope_metadata_and_nonbusiness_fields_cannot_bypass_consent() {
    let (packet, expected) = fund();
    let mutations: [TxMutation; 10] = [
        ("source", |tx| tx.source_account = muxed(&account(14))),
        ("sequence", |tx| tx.seq_num = x::SequenceNumber(43)),
        ("memo", |tx| tx.memo = x::Memo::Hash(x::Hash([9; 32]))),
        ("missing expiry", |tx| tx.cond = x::Preconditions::None),
        ("minimum time", |tx| {
            tx.cond = x::Preconditions::Time(x::TimeBounds {
                min_time: x::TimePoint(1),
                max_time: x::TimePoint(NOW + 300),
            })
        }),
        ("extra operation", |tx| {
            let mut ops = tx.operations.to_vec();
            ops.push(ops[0].clone());
            tx.operations = ops.try_into().unwrap();
        }),
        ("foreign operation source", |tx| {
            let mut ops = tx.operations.to_vec();
            ops[0].source_account = Some(muxed(&account(14)));
            tx.operations = ops.try_into().unwrap();
        }),
        ("fee ceiling", |tx| tx.fee = 10_001),
        ("fee mismatch", |tx| tx.fee = 1101),
        ("no simulation resources", |tx| {
            tx.ext = x::TransactionExt::V0
        }),
    ];
    for (name, mutation) in mutations {
        let mut changed = packet.clone();
        modify_tx(&mut changed, mutation);
        assert_refused(&changed, &expected, name);
    }
    for mutation in [0, 1, 2, 3, 4, 5] {
        let mut p = packet.clone();
        match mutation {
            0 => p.network = "stellar:mainnet".into(),
            1 => p.action = "upload_wasm".into(),
            2 => p.transaction_hash = [1; 32],
            3 => p.expires_at += 1,
            4 => p.transaction_xdr = "malformed".into(),
            _ => p.transaction_xdr = "A".repeat(2_097_153),
        }
        assert_refused(&p, &expected, "metadata");
    }
    for expiry in [NOW, NOW + 301, u64::MAX] {
        let mut p = packet.clone();
        p.expires_at = expiry;
        modify_tx(&mut p, |tx| {
            tx.cond = x::Preconditions::Time(x::TimeBounds {
                min_time: x::TimePoint(0),
                max_time: x::TimePoint(expiry),
            })
        });
        assert_refused(&p, &expected, "expiry");
    }
    let mut p = packet.clone();
    let mut signed = envelope(&p);
    signed.signatures = vec![x::DecoratedSignature {
        hint: x::SignatureHint([0; 4]),
        signature: x::Signature(vec![0; 64].try_into().unwrap()),
    }]
    .try_into()
    .unwrap();
    retain_tx(&mut p, signed);
    assert_refused(&p, &expected, "already signed");
    let mut p = packet.clone();
    p.transaction_xdr = xdr(&x::TransactionEnvelope::TxFeeBump(
        x::FeeBumpTransactionEnvelope {
            tx: x::FeeBumpTransaction {
                fee_source: muxed(&owner()),
                fee: 1200,
                inner_tx: x::FeeBumpTransactionInnerTx::Tx(envelope(&packet)),
                ext: x::FeeBumpTransactionExt::V0,
            },
            signatures: x::VecM::default(),
        },
    ))
    .unwrap();
    assert_refused(&p, &expected, "fee bump");
    let mut p = packet;
    modify_tx(&mut p, |tx| {
        let x::TransactionExt::V1(data) = &mut tx.ext else {
            panic!()
        };
        data.resource_fee = -1;
    });
    assert_refused(&p, &expected, "negative resource fee");
}
#[test]
fn upload_and_funding_business_values_and_auth_are_exact() {
    // The owner signs no code upload, whatever the intent; the server uploads with its own
    // account.
    for (_, expected) in [fund(), create(PolicyTier::Custom)] {
        assert_refused(&upload(), &expected, "owner upload");
    }
    let (packet, expected) = fund();
    for field in 0..5 {
        let mut p = packet.clone();
        modify_host(&mut p, |host| {
            let x::HostFunction::InvokeContract(call) = &mut host.host_function else {
                panic!()
            };
            match field {
                0 => call.contract_address = address(&Contract([7; 32]).to_string()).unwrap(),
                1 => call.function_name = symbol("approve"),
                _ => {
                    let mut args = call.args.to_vec();
                    args[field - 2] = if field == 4 {
                        amount(501)
                    } else {
                        x::ScVal::Address(address(&account(14)).unwrap())
                    };
                    call.args = args.try_into().unwrap();
                }
            }
            // An internally consistent RPC packet must still be checked against the caller's
            // selected transfer. Auth agreement alone cannot establish owner consent.
            let mut auth = host.auth.to_vec();
            auth[0].root_invocation.function =
                x::SorobanAuthorizedFunction::ContractFn(call.clone());
            host.auth = auth.try_into().unwrap();
        });
        if field == 4 {
            // The compatibility helper signs by source ownership only. This independently
            // reproduces why an SDK must use the new expected-intent boundary instead.
            assert!(
                admin::sign_owner_transaction("stellar:testnet", &p.transaction_xdr, &OWNER)
                    .is_ok()
            );
        }
        assert_refused(&p, &expected, "fund business field");
    }
    for mode in 0..5 {
        let mut p = packet.clone();
        modify_host(&mut p, |host| {
            let mut auth = host.auth.to_vec();
            match mode {
                0 => auth.clear(),
                1 => auth.push(auth[0].clone()),
                2 => {
                    let mut children = auth[0].root_invocation.sub_invocations.to_vec();
                    children.push(auth[0].root_invocation.clone());
                    auth[0].root_invocation.sub_invocations = children.try_into().unwrap();
                }
                3 => {
                    auth[0].credentials =
                        x::SorobanCredentials::Address(x::SorobanAddressCredentials {
                            address: address(&owner()).unwrap(),
                            nonce: 0,
                            signature_expiration_ledger: 100,
                            signature: x::ScVal::Void,
                        })
                }
                _ => {
                    let x::SorobanAuthorizedFunction::ContractFn(call) =
                        &mut auth[0].root_invocation.function
                    else {
                        panic!()
                    };
                    call.function_name = symbol("approve");
                }
            }
            host.auth = auth.try_into().unwrap();
        });
        assert_refused(&p, &expected, "fund auth scope");
    }
}
/// Rebuild the deployer call, its creation child and constructor child from `f`'s changes to
/// the call, so that only the caller-owned intent can refuse the packet.
fn modify_deploy(packet: &mut OwnerTransaction, f: impl FnOnce(&mut Vec<x::ScVal>)) {
    modify_host(packet, |host| {
        let x::HostFunction::InvokeContract(call) = &mut host.host_function else {
            panic!()
        };
        let mut args = call.args.to_vec();
        f(&mut args);
        call.args = args.clone().try_into().unwrap();
        let mut auth = host.auth.to_vec();
        auth[0].root_invocation.function = x::SorobanAuthorizedFunction::ContractFn(call.clone());
        let mut children = auth[0].root_invocation.sub_invocations.to_vec();
        let x::SorobanAuthorizedFunction::CreateContractV2HostFn(create) =
            &mut children[0].function
        else {
            panic!()
        };
        let x::ScVal::Vec(Some(constructor)) = &args[3] else {
            panic!()
        };
        create.constructor_args = constructor.0.to_vec().try_into().unwrap();
        let constructor_args = create.constructor_args.clone();
        let mut grandchildren = children[0].sub_invocations.to_vec();
        let x::SorobanAuthorizedFunction::ContractFn(child) = &mut grandchildren[0].function else {
            panic!()
        };
        child.args = constructor_args;
        children[0].sub_invocations = grandchildren.try_into().unwrap();
        auth[0].root_invocation.sub_invocations = children.try_into().unwrap();
        host.auth = auth.try_into().unwrap();
    });
}
fn replace_constructor_field(packet: &mut OwnerTransaction, key: &str, value: x::ScVal) {
    modify_deploy(packet, |args| {
        let x::ScVal::Vec(Some(constructor)) = &mut args[3] else {
            panic!()
        };
        let mut list = constructor.0.to_vec();
        let x::ScVal::Map(Some(entries)) = &mut list[0] else {
            panic!()
        };
        let mut values = entries.0.to_vec();
        values
            .iter_mut()
            .find(|e| e.key == x::ScVal::Symbol(symbol(key)))
            .unwrap()
            .val = value;
        entries.0 = values.try_into().unwrap();
        *constructor = list.try_into().unwrap();
    });
}
#[test]
fn creation_checks_whole_constructor_target_executable_and_auth_tree() {
    let (packet, expected) = create(PolicyTier::Common);
    validate_owner_transaction(&packet, &expected, NOW).unwrap();
    for role in ["owner", "asset"] {
        let mut p = packet.clone();
        replace_constructor_field(
            &mut p,
            role,
            x::ScVal::Address(address(&account(14)).unwrap()),
        );
        assert_refused(&p, &expected, role);
    }
    for (key, value) in [
        ("agent", bytes(&[99; 32])),
        ("server", bytes(&[99; 32])),
        ("source_hash", bytes(&[99; 32])),
        ("gas_cap", amount(1)),
        ("params", scmap(vec![("payment_limit", amount(501))])),
        (
            "rules",
            x::ScVal::Vec(Some(
                vec![x::ScVal::Symbol(symbol("call_limit"))]
                    .try_into()
                    .unwrap(),
            )),
        ),
    ] {
        let mut p = packet.clone();
        replace_constructor_field(&mut p, key, value);
        assert_refused(&p, &expected, key);
    }
    // The deployer call: its owner, code, salt and funding.
    for (index, value) in [
        (0, x::ScVal::Address(address(&account(14)).unwrap())),
        (1, bytes(&[99; 32])),
        (2, bytes(&[99; 32])),
        (4, x::ScVal::Vec(Some(x::ScVec(x::VecM::default())))),
    ] {
        let mut p = packet.clone();
        modify_deploy(&mut p, |args| args[index] = value);
        assert_refused(&p, &expected, "deployer call");
    }
    for mode in 0..6 {
        let mut p = packet.clone();
        modify_host(&mut p, |host| {
            let mut auth = host.auth.to_vec();
            let mut children = auth[0].root_invocation.sub_invocations.to_vec();
            match mode {
                0 => {
                    let x::HostFunction::InvokeContract(call) = &mut host.host_function else {
                        panic!()
                    };
                    call.contract_address = address(&Contract([99; 32]).to_string()).unwrap();
                    auth[0].root_invocation.function =
                        x::SorobanAuthorizedFunction::ContractFn(call.clone());
                }
                1 => {
                    let x::SorobanAuthorizedFunction::CreateContractV2HostFn(create) =
                        &mut children[0].function
                    else {
                        panic!()
                    };
                    create.executable = x::ContractExecutable::Wasm(x::Hash([99; 32]));
                }
                2 => {
                    auth.clear();
                    children.clear();
                }
                3 => {
                    let x::SorobanAuthorizedFunction::ContractFn(call) = &mut children[1].function
                    else {
                        panic!()
                    };
                    call.contract_address = address(&Contract([99; 32]).to_string()).unwrap();
                }
                4 => children.push(children[1].clone()),
                _ => {
                    let x::SorobanAuthorizedFunction::ContractFn(call) = &mut children[1].function
                    else {
                        panic!()
                    };
                    let mut args = call.args.to_vec();
                    args[2] = amount(10_000_001);
                    call.args = args.try_into().unwrap();
                }
            }
            if let Some(entry) = auth.first_mut() {
                entry.root_invocation.sub_invocations = children.try_into().unwrap();
            }
            host.auth = auth.try_into().unwrap();
        });
        assert_refused(&p, &expected, &format!("create target/auth/code {mode}"));
    }
}
#[test]
fn native_setup_rebuilds_exact_roles_thresholds_and_request_identity() {
    let (packet, expected) = native();
    validate_owner_transaction(&packet, &expected, NOW).unwrap();
    for mode in 0..8 {
        let mut p = packet.clone();
        modify_tx(&mut p, |tx| {
            let mut ops = tx.operations.to_vec();
            // Operations: create the account, add the owner, add the agent, then add the
            // server and set the thresholds and the weight of the account's own key.
            match mode {
                0 | 1 => {
                    let x::OperationBody::SetOptions(options) = &mut ops[1].body else {
                        panic!()
                    };
                    if mode == 0 {
                        options.signer.as_mut().unwrap().weight = 2;
                    } else {
                        options.signer.as_mut().unwrap().key =
                            x::SignerKey::Ed25519(x::Uint256([99; 32]));
                    }
                }
                2 | 3 => {
                    let x::OperationBody::SetOptions(last) = &mut ops[3].body else {
                        panic!()
                    };
                    if mode == 2 {
                        last.high_threshold = Some(2);
                    } else {
                        // The account's own key keeps authority.
                        last.master_weight = Some(1);
                    }
                }
                4 => {
                    let x::OperationBody::CreateAccount(create) = &mut ops[0].body else {
                        panic!()
                    };
                    create.starting_balance += 1;
                }
                5 => {
                    let x::OperationBody::CreateAccount(create) = &mut ops[0].body else {
                        panic!()
                    };
                    create.destination = fixture_account(7);
                }
                6 => ops[2].source_account = None,
                _ => tx.memo = x::Memo::Hash(x::Hash([99; 32])),
            }
            tx.operations = ops.try_into().unwrap();
        });
        assert_refused(&p, &expected, "native exact reconstruction");
    }
    // An owner account whose key cannot pay alone sets up no wallet with one signature.
    let mut changed = expected.clone();
    let OwnerAction::NativeSetup { state, .. } = &mut changed.action else {
        panic!()
    };
    state.medium_threshold = 2;
    assert_refused(&packet, &changed, "native shared owner account");
    let mut changed = expected.clone();
    let OwnerAction::NativeSetup { wallet, .. } = &mut changed.action else {
        panic!()
    };
    *wallet = account(16);
    assert_refused(&packet, &changed, "native other wallet account");
    let mut changed = expected;
    let OwnerAction::NativeSetup {
        fee_per_operation, ..
    } = &mut changed.action
    else {
        panic!()
    };
    *fee_per_operation = u32::MAX;
    assert_refused(&packet, &changed, "native fee overflow");
}
/// A retained setup packet of an earlier release configured the owner's own account with three
/// operations. It stays readable as history, and the Rust owner-intent signer refuses it.
#[test]
fn a_retained_setup_of_an_earlier_release_stays_readable_and_is_never_signed() {
    let (current, expected) = native();
    let mut legacy = current.clone();
    modify_tx(&mut legacy, |tx| {
        let signer = |n: u8| x::Operation {
            source_account: None,
            body: x::OperationBody::SetOptions(x::SetOptionsOp {
                inflation_dest: None,
                clear_flags: None,
                set_flags: None,
                master_weight: None,
                low_threshold: None,
                med_threshold: None,
                high_threshold: None,
                home_domain: None,
                signer: Some(x::Signer {
                    key: x::SignerKey::Ed25519(x::Uint256([n; 32])),
                    weight: 1,
                }),
            }),
        };
        let mut weights = signer(0);
        let x::OperationBody::SetOptions(options) = &mut weights.body else {
            panic!()
        };
        options.signer = None;
        options.master_weight = Some(3);
        options.low_threshold = Some(2);
        options.med_threshold = Some(2);
        options.high_threshold = Some(3);
        tx.operations = vec![signer(12), signer(13), weights].try_into().unwrap();
    });
    allowit_stellar::owner_intent::validate_retained_owner_transaction(&legacy).unwrap();
    allowit_stellar::owner_intent::validate_retained_owner_transaction(&current).unwrap();
    assert_refused(&legacy, &expected, "the setup of an earlier release");
}
/// A setup of an issued asset: the trustline of the new account, then the owner's one payment
/// of that asset, then the signers. The caller's intent names the asset and the amount, so a
/// setup with another amount or asset, or without the payment, is never signed. Retained bytes
/// are a setup only in that order: any other place, source or count of the trustline or the
/// payment is refused as history too.
#[test]
fn a_setup_of_an_issued_asset_is_signed_only_for_its_exact_asset_and_amount() {
    let state = AccountState {
        address: owner(),
        sequence: 41,
        master_weight: 1,
        low_threshold: 0,
        medium_threshold: 0,
        high_threshold: 0,
        signers: vec![],
    };
    let trustline = owner::Trustline {
        code: "USDC".into(),
        issuer: account(21),
    };
    let prepared = owner::prepare_native_setup(
        &state,
        &owner::SetupTerms {
            wallet: &account(15),
            agent: &account(12),
            engine: &account(13),
            request_id: "intent-fixture-001",
            network: "stellar:testnet",
            fee_per_operation: 100,
            starting_balance: None,
            trustline: Some(&trustline),
            funding: Some(100_000),
        },
        NOW,
    )
    .unwrap();
    let packet = OwnerTransaction {
        network: prepared.network.clone(),
        action: "native_setup".into(),
        transaction_xdr: prepared.transaction_xdr.clone(),
        transaction_hash: unhex(&prepared.transaction_hash).unwrap(),
        expires_at: prepared.expires_at,
    };
    let intent = |trustline: Option<owner::Trustline>, funding: Option<i64>| ExpectedOwnerIntent {
        limits: limits(),
        action: OwnerAction::NativeSetup {
            state: state.clone(),
            wallet: account(15),
            starting_balance: None,
            trustline,
            funding,
            agent: account(12),
            engine: account(13),
            request_id: "intent-fixture-001".into(),
            fee_per_operation: 100,
            created_at: NOW,
        },
    };
    validate_owner_transaction(
        &packet,
        &intent(Some(trustline.clone()), Some(100_000)),
        NOW,
    )
    .unwrap();
    validate_retained_owner_transaction(&packet).unwrap();
    let other = owner::Trustline {
        code: "EURC".into(),
        issuer: account(21),
    };
    for (name, expected) in [
        (
            "another amount",
            intent(Some(trustline.clone()), Some(100_001)),
        ),
        ("no funding", intent(Some(trustline.clone()), None)),
        ("another asset", intent(Some(other), Some(100_000))),
        ("no asset", intent(None, None)),
    ] {
        assert_refused(&packet, &expected, name);
    }
    // The order of the retained operations: creation, trustline, payment, three signers.
    let reordered = |f: &dyn Fn(&mut Vec<x::Operation>)| {
        let mut changed = packet.clone();
        modify_tx(&mut changed, |tx| {
            let mut operations = tx.operations.to_vec();
            f(&mut operations);
            tx.operations = operations.try_into().unwrap();
        });
        changed
    };
    for (name, changed) in [
        (
            "the payment before the trustline",
            reordered(&|ops| ops.swap(1, 2)),
        ),
        (
            "the payment after a signer",
            reordered(&|ops| ops.swap(2, 3)),
        ),
        (
            "the trustline after the signers",
            reordered(&|ops| {
                let trust = ops.remove(1);
                ops.push(trust);
            }),
        ),
        (
            "two payments",
            reordered(&|ops| ops.insert(2, ops[2].clone())),
        ),
        (
            "two trustlines",
            reordered(&|ops| ops.insert(1, ops[1].clone())),
        ),
        (
            "a payment without a trustline",
            reordered(&|ops| {
                ops.remove(1);
            }),
        ),
        (
            "a payment from the new account",
            reordered(&|ops| {
                ops[2].source_account = ops[1].source_account.clone();
            }),
        ),
        (
            "a trustline of the owner's account",
            reordered(&|ops| ops[1].source_account = None),
        ),
        (
            "a signer missing",
            reordered(&|ops| {
                ops.pop();
            }),
        ),
        (
            "a payment of XLM",
            reordered(&|ops| {
                let x::OperationBody::Payment(payment) = &mut ops[2].body else {
                    panic!()
                };
                payment.asset = x::Asset::Native;
            }),
        ),
        (
            "a payment of another issued asset",
            reordered(&|ops| {
                let x::OperationBody::Payment(payment) = &mut ops[2].body else {
                    panic!()
                };
                payment.asset = asset_from_identity("EURC", Some(&account(21))).unwrap();
            }),
        ),
        (
            "a payment to the agent",
            reordered(&|ops| {
                let x::OperationBody::Payment(payment) = &mut ops[2].body else {
                    panic!()
                };
                payment.destination = muxed(&account(12));
            }),
        ),
        (
            "a payment of nothing",
            reordered(&|ops| {
                let x::OperationBody::Payment(payment) = &mut ops[2].body else {
                    panic!()
                };
                payment.amount = 0;
            }),
        ),
        (
            "a starting balance below the reserve of the account and its trustline",
            reordered(&|ops| {
                let x::OperationBody::CreateAccount(create) = &mut ops[0].body else {
                    panic!()
                };
                create.starting_balance = owner::wallet_reserve(true) + 99;
            }),
        ),
        (
            "an issued asset with the code XLM",
            reordered(&|ops| {
                let xlm = asset_from_identity("XLM", Some(&account(21))).unwrap();
                let x::Asset::CreditAlphanum4(code) = &xlm else {
                    panic!()
                };
                let x::OperationBody::ChangeTrust(trust) = &mut ops[1].body else {
                    panic!()
                };
                trust.line = x::ChangeTrustAsset::CreditAlphanum4(code.clone());
                let x::OperationBody::Payment(payment) = &mut ops[2].body else {
                    panic!()
                };
                payment.asset = xlm;
            }),
        ),
        ("a fee that no setup bids", {
            let mut changed = packet.clone();
            modify_tx(&mut changed, |tx| tx.fee = 601);
            changed
        }),
        ("no memo", {
            let mut changed = packet.clone();
            modify_tx(&mut changed, |tx| tx.memo = x::Memo::None);
            changed
        }),
        (
            "a starting balance above the most that a setup sends",
            reordered(&|ops| {
                let x::OperationBody::CreateAccount(create) = &mut ops[0].body else {
                    panic!()
                };
                create.starting_balance = owner::MAX_STARTING_BALANCE + 1;
            }),
        ),
        (
            "an agent that pays alone",
            reordered(&|ops| {
                let x::OperationBody::SetOptions(options) = &mut ops[4].body else {
                    panic!()
                };
                options.signer.as_mut().unwrap().weight = 2;
            }),
        ),
        (
            "a home domain in a signer operation",
            reordered(&|ops| {
                let x::OperationBody::SetOptions(options) = &mut ops[5].body else {
                    panic!()
                };
                options.home_domain = Some(x::String32("example.com".try_into().unwrap()));
            }),
        ),
        (
            "a trustline with a lower limit",
            reordered(&|ops| {
                let x::OperationBody::ChangeTrust(trust) = &mut ops[1].body else {
                    panic!()
                };
                trust.limit = 0;
            }),
        ),
        (
            "a trustline of another account",
            reordered(&|ops| ops[1].source_account = Some(muxed(&account(12)))),
        ),
        (
            "a signer of another account",
            reordered(&|ops| ops[3].source_account = Some(muxed(&account(12)))),
        ),
    ] {
        assert!(
            validate_retained_owner_transaction(&changed).is_err(),
            "{name}"
        );
    }
    // No contract call stands for the setup of a wallet account, whatever its function is
    // named. Every other action keeps the reading of a call that is named as the action.
    for action in ["native_setup", "close"] {
        let mut call = packet.clone();
        call.action = action.into();
        modify_tx(&mut call, |tx| {
            tx.operations = vec![x::Operation {
                source_account: None,
                body: x::OperationBody::InvokeHostFunction(x::InvokeHostFunctionOp {
                    host_function: x::HostFunction::InvokeContract(x::InvokeContractArgs {
                        contract_address: x::ScAddress::Contract(x::ContractId(x::Hash([7; 32]))),
                        function_name: symbol(action),
                        args: vec![].try_into().unwrap(),
                    }),
                    auth: vec![].try_into().unwrap(),
                }),
            }]
            .try_into()
            .unwrap();
        });
        assert_eq!(
            validate_retained_owner_transaction(&call).is_err(),
            action == "native_setup",
            "a contract call named {action}"
        );
    }
    // A setup with the trustline alone stays a setup.
    let unfunded = reordered(&|ops| {
        ops.remove(2);
    });
    validate_retained_owner_transaction(&unfunded).unwrap();
}
/// The new account's own key signs its creation once, after the owner. A key of another
/// account never co-signs.
#[test]
fn native_setup_takes_the_owner_signature_and_the_wallet_key_signature() {
    let key = || owner::WalletKey::from_seed(&[21; 32]);
    let state = AccountState {
        address: owner(),
        sequence: 41,
        master_weight: 1,
        low_threshold: 0,
        medium_threshold: 0,
        high_threshold: 0,
        signers: vec![],
    };
    let terms = owner::SetupTerms {
        wallet: &key().account(),
        agent: &account(12),
        engine: &account(13),
        request_id: "intent-fixture-002",
        network: "stellar:testnet",
        fee_per_operation: 100,
        starting_balance: None,
        trustline: None,
        funding: None,
    };
    let prepared = owner::prepare_native_setup(&state, &terms, NOW).unwrap();
    let expected = ExpectedOwnerIntent {
        limits: limits(),
        action: OwnerAction::NativeSetup {
            state,
            wallet: key().account(),
            agent: account(12),
            engine: account(13),
            request_id: "intent-fixture-002".into(),
            fee_per_operation: 100,
            starting_balance: None,
            trustline: None,
            funding: None,
            created_at: NOW,
        },
    };
    let sign = |digest: &[u8; 32]| Ok(SigningKey::from_bytes(&OWNER).sign(digest).to_bytes());
    let signed = validate_native_setup(&prepared, &expected, NOW)
        .unwrap()
        .sign_with_wallet_key(NOW, sign, &key())
        .unwrap();
    let x::TransactionEnvelope::Tx(envelope) = read(&signed).unwrap() else {
        panic!()
    };
    let hash = unhex::<32>(&prepared.transaction_hash).unwrap();
    let [by_owner, by_wallet] = envelope.signatures.as_slice() else {
        panic!("expected the owner signature and the wallet key signature")
    };
    allowit_stellar::signing::verify_digest(&owner(), &hash, by_owner.signature.as_slice())
        .unwrap();
    allowit_stellar::signing::verify_digest(
        &key().account(),
        &hash,
        by_wallet.signature.as_slice(),
    )
    .unwrap();
    let stranger = owner::WalletKey::from_seed(&[7; 32]);
    assert!(
        validate_native_setup(&prepared, &expected, NOW)
            .unwrap()
            .sign_with_wallet_key(NOW, sign, &stranger)
            .is_err()
    );
}
#[test]
fn sealed_proof_rechecks_time_and_verifies_the_returned_owner_signature() {
    let (packet, expected) = fund();
    for wrong in [
        [0; 64],
        SigningKey::from_bytes(&[22; 32])
            .sign(&packet.transaction_hash)
            .to_bytes(),
    ] {
        let calls = Cell::new(0);
        let proof = validate_owner_transaction(&packet, &expected, NOW).unwrap();
        assert!(
            proof
                .sign_with(NOW, |_| {
                    calls.set(calls.get() + 1);
                    Ok(wrong)
                })
                .is_err()
        );
        assert_eq!(calls.get(), 1);
    }
    for time in [NOW - 1, NOW + 300] {
        let calls = Cell::new(0);
        let proof = validate_owner_transaction(&packet, &expected, NOW).unwrap();
        assert!(
            proof
                .sign_with(time, |digest| {
                    calls.set(calls.get() + 1);
                    Ok(SigningKey::from_bytes(&OWNER).sign(digest).to_bytes())
                })
                .is_err()
        );
        assert_eq!(calls.get(), 0);
    }
}

fn assert_validation_refused(result: Result<ValidatedOwnerTransaction>, label: &str) {
    let calls = Cell::new(0);
    let result = result.and_then(|proof| {
        proof.sign_with(NOW, |digest| {
            calls.set(calls.get() + 1);
            Ok(SigningKey::from_bytes(&OWNER).sign(digest).to_bytes())
        })
    });
    assert!(result.is_err(), "accepted {label}");
    assert_eq!(calls.get(), 0, "signer called for {label}");
}
#[test]
fn deployment_and_setup_adapters_validate_all_public_metadata() {
    for (packet, expected) in [create(PolicyTier::Common)] {
        let (wasm_hash, wallet) = match &expected.action {
            OwnerAction::CreateWallet { config, .. } => {
                (config.module_digest, Some(config.wallet.clone()))
            }
            _ => unreachable!(),
        };
        let prepared = admin::PreparedDeployment {
            network: packet.network,
            source: owner(),
            function: packet.action,
            wasm_hash,
            wallet,
            transaction_xdr: packet.transaction_xdr,
            transaction_hash: packet.transaction_hash,
            expires_at: packet.expires_at,
        };
        validate_deployment(&prepared, &expected, NOW).unwrap();
        for mode in 0..8 {
            let mut p = prepared.clone();
            match mode {
                0 => p.source = account(14),
                1 => p.wasm_hash = [99; 32],
                2 => p.wallet = Some(Contract([99; 32]).to_string()),
                3 => p.network = "stellar:mainnet".into(),
                4 => p.function = "fund".into(),
                5 => p.transaction_hash = [99; 32],
                6 => p.expires_at += 1,
                _ => p.transaction_xdr = "malformed".into(),
            }
            assert_validation_refused(
                validate_deployment(&p, &expected, NOW),
                "deployment metadata",
            );
        }
    }
    let (_, expected) = native();
    let OwnerAction::NativeSetup {
        state,
        wallet,
        agent,
        engine,
        request_id,
        fee_per_operation,
        created_at,
        ..
    } = &expected.action
    else {
        unreachable!()
    };
    let prepared = owner::prepare_native_setup(
        state,
        &owner::SetupTerms {
            wallet,
            agent,
            engine,
            request_id,
            network: "stellar:testnet",
            fee_per_operation: *fee_per_operation,
            starting_balance: None,
            trustline: None,
            funding: None,
        },
        *created_at,
    )
    .unwrap();
    validate_native_setup(&prepared, &expected, NOW).unwrap();
    for mode in 0..14 {
        let mut p = prepared.clone();
        match mode {
            0 => p.version = 1,
            1 => p.profile.push('x'),
            2 => p.request_id.push('x'),
            3 => p.network = "stellar:mainnet".into(),
            4 => p.owner = account(14),
            5 => p.agent = account(14),
            6 => p.engine = account(14),
            7 => p.sequence = "43".into(),
            8 => p.fee_stroops += 4,
            9 => p.expires_at += 1,
            10 => p.transaction_hash = hex(&[99; 32]),
            11 => p.intent_digest = hex(&[99; 32]),
            12 => p.transaction_xdr = "malformed".into(),
            _ => p.sequence = format!("0{}", p.sequence),
        }
        assert_validation_refused(
            validate_native_setup(&p, &expected, NOW),
            "native public metadata",
        );
    }
}
fn fixture_account(n: u16) -> x::AccountId {
    let mut key = [33; 32];
    key[30..].copy_from_slice(&n.to_be_bytes());
    x::AccountId(x::PublicKey::PublicKeyTypeEd25519(x::Uint256(key)))
}
#[test]
fn simulation_resources_are_bounded_without_becoming_business_intent() {
    let (packet, expected) = fund();
    let allowed = vec![
        x::LedgerKey::Account(x::LedgerKeyAccount {
            account_id: fixture_account(1),
        }),
        x::LedgerKey::Trustline(x::LedgerKeyTrustLine {
            account_id: fixture_account(2),
            asset: x::TrustLineAsset::CreditAlphanum4(x::AlphaNum4 {
                asset_code: x::AssetCode4(*b"USD\0"),
                issuer: fixture_account(3),
            }),
        }),
        x::LedgerKey::ContractData(x::LedgerKeyContractData {
            contract: address(&Contract([33; 32]).to_string()).unwrap(),
            key: x::ScVal::Symbol(symbol("State")),
            durability: x::ContractDataDurability::Persistent,
        }),
        x::LedgerKey::ContractCode(x::LedgerKeyContractCode {
            hash: x::Hash([33; 32]),
        }),
    ];
    let mut valid = packet.clone();
    modify_tx(&mut valid, |tx| {
        let x::TransactionExt::V1(data) = &mut tx.ext else {
            panic!()
        };
        data.resources.footprint.read_only = allowed.clone().try_into().unwrap();
        data.ext = x::SorobanTransactionDataExt::V1(x::SorobanResourcesExtV0 {
            archived_soroban_entries: x::VecM::default(),
        });
    });
    let proof = validate_owner_transaction(&valid, &expected, NOW).unwrap();
    let signed = proof
        .sign_with(NOW, |digest| {
            Ok(SigningKey::from_bytes(&OWNER).sign(digest).to_bytes())
        })
        .unwrap();
    let x::TransactionEnvelope::Tx(signed) = read(&signed).unwrap() else {
        panic!()
    };
    assert_eq!(signed.tx, envelope(&valid).tx);
    for mode in 0..5 {
        let mut p = valid.clone();
        modify_tx(&mut p, |tx| {
            let x::TransactionExt::V1(data) = &mut tx.ext else {
                panic!()
            };
            match mode {
                0 => {
                    data.resources.footprint.read_write =
                        vec![allowed[0].clone()].try_into().unwrap()
                }
                1 => {
                    data.resources.footprint.read_only = vec![x::LedgerKey::ConfigSetting(
                        x::LedgerKeyConfigSetting::default(),
                    )]
                    .try_into()
                    .unwrap()
                }
                2 => {
                    data.resources.footprint.read_only = vec![x::LedgerKey::Ttl(x::LedgerKeyTtl {
                        key_hash: x::Hash([33; 32]),
                    })]
                    .try_into()
                    .unwrap()
                }
                3 => {
                    data.resources.footprint.read_only = (0..257)
                        .map(|n| {
                            x::LedgerKey::Account(x::LedgerKeyAccount {
                                account_id: fixture_account(n),
                            })
                        })
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap()
                }
                _ => {
                    // An archived entry outside the read-write footprint.
                    let outside = data.resources.footprint.read_write.len() as u32;
                    data.ext = x::SorobanTransactionDataExt::V1(x::SorobanResourcesExtV0 {
                        archived_soroban_entries: vec![outside].try_into().unwrap(),
                    })
                }
            }
        });
        assert_refused(&p, &expected, "resource scope");
    }
    // An archived entry of the read-write footprint restores in the same transaction: a wallet
    // whose entries lapsed returns its funds with one owner signature. Each entry is named once.
    let mut restoring = valid.clone();
    modify_tx(&mut restoring, |tx| {
        let x::TransactionExt::V1(data) = &mut tx.ext else {
            panic!()
        };
        data.resources.footprint.read_write =
            vec![x::LedgerKey::ContractData(x::LedgerKeyContractData {
                contract: address(&Contract([34; 32]).to_string()).unwrap(),
                key: x::ScVal::Symbol(symbol("t")),
                durability: x::ContractDataDurability::Persistent,
            })]
            .try_into()
            .unwrap();
        data.ext = x::SorobanTransactionDataExt::V1(x::SorobanResourcesExtV0 {
            archived_soroban_entries: vec![0].try_into().unwrap(),
        });
    });
    validate_owner_transaction(&restoring, &expected, NOW).unwrap();
    modify_tx(&mut restoring, |tx| {
        let x::TransactionExt::V1(data) = &mut tx.ext else {
            panic!()
        };
        data.ext = x::SorobanTransactionDataExt::V1(x::SorobanResourcesExtV0 {
            archived_soroban_entries: vec![0, 0].try_into().unwrap(),
        });
    });
    assert_refused(&restoring, &expected, "resource scope");
    assert_validation_refused(
        validate_owner_transaction(&packet, &expected, u64::MAX),
        "validity overflow",
    );
}

fn extend() -> (OwnerTransaction, ExpectedOwnerIntent) {
    let (mut packet, _) = fund();
    packet.action = "extend".into();
    let wallet = Contract([9; 32]).to_string();
    let code = hash(wasm());
    modify_tx(&mut packet, |tx| {
        tx.operations = vec![x::Operation {
            source_account: None,
            body: x::OperationBody::ExtendFootprintTtl(x::ExtendFootprintTtlOp {
                ext: x::ExtensionPoint::V0,
                extend_to: 999,
            }),
        }]
        .try_into()
        .unwrap();
        let x::TransactionExt::V1(data) = &mut tx.ext else {
            panic!()
        };
        data.resources.footprint = x::LedgerFootprint {
            read_only: vec![
                x::LedgerKey::ContractData(x::LedgerKeyContractData {
                    contract: address(&wallet).unwrap(),
                    key: x::ScVal::LedgerKeyContractInstance,
                    durability: x::ContractDataDurability::Persistent,
                }),
                x::LedgerKey::ContractCode(x::LedgerKeyContractCode {
                    hash: x::Hash(code),
                }),
            ]
            .try_into()
            .unwrap(),
            read_write: Default::default(),
        };
    });
    (
        packet,
        ExpectedOwnerIntent {
            limits: limits(),
            action: OwnerAction::Extend {
                wallet,
                wasm_hash: code,
                extend_to: 999,
            },
        },
    )
}
#[test]
fn exact_relative_wallet_lifetime_extension_signs_only_the_selected_two_entries() {
    let (packet, expected) = extend();
    let calls = Cell::new(0);
    let proof = validate_owner_transaction(&packet, &expected, NOW).unwrap();
    let signed = proof
        .sign_with(NOW, |digest| {
            calls.set(calls.get() + 1);
            Ok(SigningKey::from_bytes(&OWNER).sign(digest).to_bytes())
        })
        .unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(
        rpc::signed_transaction_hash("stellar:testnet", &signed).unwrap(),
        packet.transaction_hash
    );
}
#[test]
fn lifetime_target_and_footprint_mutations_fail_before_signing() {
    for variant in 0..8 {
        let (mut packet, expected) = extend();
        modify_tx(&mut packet, |tx| {
            match variant {
                0 => {
                    let mut operations = tx.operations.to_vec();
                    let x::OperationBody::ExtendFootprintTtl(op) = &mut operations[0].body else {
                        panic!()
                    };
                    op.extend_to = 1119;
                    tx.operations = operations.try_into().unwrap();
                } // absolute ledger mistaken for relative target
                1 => {
                    let x::TransactionExt::V1(data) = &mut tx.ext else {
                        panic!()
                    };
                    let mut keys = data.resources.footprint.read_only.to_vec();
                    keys[0] = x::LedgerKey::ContractData(x::LedgerKeyContractData {
                        contract: address(&Contract([8; 32]).to_string()).unwrap(),
                        key: x::ScVal::LedgerKeyContractInstance,
                        durability: x::ContractDataDurability::Persistent,
                    });
                    data.resources.footprint.read_only = keys.try_into().unwrap();
                }
                2 => {
                    let x::TransactionExt::V1(data) = &mut tx.ext else {
                        panic!()
                    };
                    let mut keys = data.resources.footprint.read_only.to_vec();
                    keys[1] = x::LedgerKey::ContractCode(x::LedgerKeyContractCode {
                        hash: x::Hash([8; 32]),
                    });
                    data.resources.footprint.read_only = keys.try_into().unwrap();
                }
                3 => {
                    let x::TransactionExt::V1(data) = &mut tx.ext else {
                        panic!()
                    };
                    data.resources.footprint.read_write =
                        vec![data.resources.footprint.read_only[0].clone()]
                            .try_into()
                            .unwrap();
                }
                4 => {
                    let x::TransactionExt::V1(data) = &mut tx.ext else {
                        panic!()
                    };
                    let mut keys = data.resources.footprint.read_only.to_vec();
                    keys.push(x::LedgerKey::Account(x::LedgerKeyAccount {
                        account_id: x::AccountId(x::PublicKey::PublicKeyTypeEd25519(x::Uint256(
                            account_key(&owner()).unwrap(),
                        ))),
                    }));
                    data.resources.footprint.read_only = keys.try_into().unwrap();
                }
                5 => {
                    let mut operations = tx.operations.to_vec();
                    operations[0].source_account = Some(muxed(&owner()));
                    tx.operations = operations.try_into().unwrap();
                }
                6 => tx.memo = x::Memo::Id(1),
                _ => {
                    let x::TransactionExt::V1(data) = &mut tx.ext else {
                        panic!()
                    };
                    data.resource_fee += 1;
                }
            }
        });
        assert_refused(&packet, &expected, &format!("lifetime mutation {variant}"));
    }
}

/// One owner step on a Native wallet, prepared by the rail from the owner's and the wallet's
/// accounts, with the owner's own intent for it.
fn wallet_step(action: owner::WalletAction) -> (OwnerTransaction, ExpectedOwnerIntent) {
    let (owner_account, wallet, agent, server) = (owner(), account(8), account(2), account(3));
    let owner_state = AccountState {
        address: owner_account.clone(),
        sequence: 41,
        master_weight: 1,
        low_threshold: 0,
        medium_threshold: 0,
        high_threshold: 0,
        signers: vec![],
    };
    let signer = |key: &str, weight| AccountSigner {
        key: key.into(),
        weight,
    };
    let wallet_state = AccountState {
        address: wallet.clone(),
        sequence: 7,
        master_weight: 0,
        low_threshold: 2,
        medium_threshold: 2,
        high_threshold: 3,
        signers: vec![
            signer(&agent, 1),
            signer(&server, 1),
            signer(&owner_account, 3),
        ],
    };
    let roles = owner::WalletRoles {
        wallet: &wallet,
        owner: &owner_account,
        agent: &agent,
        engine: &server,
    };
    let packet = owner::prepare_wallet_action(
        &owner_state,
        &wallet_state,
        roles,
        &action,
        &x::Asset::Native,
        "stellar:testnet",
        100,
        NOW,
    )
    .unwrap();
    let expected = ExpectedOwnerIntent {
        limits: limits(),
        action: OwnerAction::Wallet {
            owner_state,
            wallet_state,
            agent,
            engine: server,
            action,
            asset_symbol: "XLM".into(),
            asset_issuer: None,
        },
    };
    (packet, expected)
}

#[test]
fn the_owner_signs_a_native_wallet_step_only_for_its_own_account_and_lifetime() {
    use owner::WalletAction::*;
    for action in [
        Fund { units: 5 },
        Pause,
        Withdraw {
            units: 5,
            recipient: None,
        },
        Close {
            token_balance: None,
        },
    ] {
        let name = action.name();
        let (packet, expected) = wallet_step(action);
        validate_owner_transaction(&packet, &expected, NOW).unwrap();
        // The owner's account state is of another account than the signing owner. The
        // verifier's own check refuses it, before it rebuilds the action, which would also
        // differ.
        let mut other = expected.clone();
        if let OwnerAction::Wallet { owner_state, .. } = &mut other.action {
            owner_state.address = account(9);
        }
        assert_refused(&packet, &other, name);
        assert_eq!(
            validate_owner_transaction(&packet, &other, NOW)
                .err()
                .as_deref(),
            Some("Wallet action source differs from caller intent")
        );
        // The caller's own limit ends one second before the packet, within five minutes.
        let mut tight = expected.clone();
        tight.limits.valid_until = NOW + 299;
        assert_refused(&packet, &tight, name);
        // Five minutes from one second earlier end before the packet, within the caller's limit.
        let mut loose = expected.clone();
        loose.limits.valid_until = NOW + 1_000;
        assert!(validate_owner_transaction(&packet, &loose, NOW - 1).is_err());
    }
    // A close has several operations at 100 stroops each: above an owner's fee limit of 100.
    let (packet, expected) = wallet_step(Close {
        token_balance: None,
    });
    let mut cheap = expected.clone();
    cheap.limits.max_fee_stroops = 100;
    assert_refused(&packet, &cheap, "fee above the owner's limit");
}

#[test]
fn the_owner_never_signs_the_creation_of_a_wallet_that_another_owner_controls() {
    // The packet and the intent agree on a configuration whose owner is not the signer.
    let (packet, expected) = create_with(PolicyTier::Simple, |c| c.owner = account(9));
    assert_refused(&packet, &expected, "another owner");
}

/// One call of the owner on a contract wallet, authorized by the transaction source alone.
fn wallet_call(function: &str, args: Vec<x::ScVal>, action: &str) -> OwnerTransaction {
    let call = x::InvokeContractArgs {
        contract_address: address(&Contract([9; 32]).to_string()).unwrap(),
        function_name: symbol(function),
        args: args.try_into().unwrap(),
    };
    let auth = x::SorobanAuthorizationEntry {
        credentials: x::SorobanCredentials::SourceAccount,
        root_invocation: x::SorobanAuthorizedInvocation {
            function: x::SorobanAuthorizedFunction::ContractFn(call.clone()),
            sub_invocations: x::VecM::default(),
        },
    };
    base(x::HostFunction::InvokeContract(call), vec![auth], action)
}
fn pause_step(paused: bool) -> (OwnerTransaction, ExpectedOwnerIntent) {
    (
        wallet_call(
            "set_pause",
            vec![x::ScVal::Bool(paused), x::ScVal::U32(3)],
            if paused { "pause" } else { "resume" },
        ),
        ExpectedOwnerIntent {
            limits: limits(),
            action: OwnerAction::SetPause {
                wallet: Contract([9; 32]).to_string(),
                paused,
                version: 3,
            },
        },
    )
}
fn recovery_step() -> (OwnerTransaction, ExpectedOwnerIntent) {
    let token = sac_address("stellar:testnet", &x::Asset::Native).unwrap();
    (
        wallet_call(
            "recover",
            vec![
                x::ScVal::Address(address(&token).unwrap()),
                x::ScVal::Address(address(&owner()).unwrap()),
                amount(500),
            ],
            "withdraw",
        ),
        ExpectedOwnerIntent {
            limits: limits(),
            action: OwnerAction::Recover {
                wallet: Contract([9; 32]).to_string(),
                token,
                recipient: owner(),
                amount: 500,
            },
        },
    )
}
/// The owner signs a pause, a resume and a recovery of a contract wallet only as the exact call
/// on the selected wallet: another wallet, function, flag, version, token, recipient or amount
/// is refused, also when the packet's own authorization agrees with its changed call, and so
/// is any other authorization scope.
#[test]
fn a_pause_and_a_recovery_sign_only_the_exact_call_on_the_selected_wallet() {
    for (packet, expected) in [pause_step(true), pause_step(false), recovery_step()] {
        let proof = validate_owner_transaction(&packet, &expected, NOW).unwrap();
        assert_eq!(proof.transaction_hash(), packet.transaction_hash);
        validate_retained_owner_transaction(&packet).unwrap();
        let arguments = envelope(&packet);
        let x::OperationBody::InvokeHostFunction(host) = &arguments.tx.operations[0].body else {
            panic!()
        };
        let x::HostFunction::InvokeContract(call) = &host.host_function else {
            panic!()
        };
        // The contract, the function, then each argument.
        for field in 0..2 + call.args.len() {
            let mut p = packet.clone();
            modify_host(&mut p, |host| {
                let x::HostFunction::InvokeContract(call) = &mut host.host_function else {
                    panic!()
                };
                match field {
                    0 => call.contract_address = address(&Contract([7; 32]).to_string()).unwrap(),
                    1 => call.function_name = symbol("stop"),
                    _ => {
                        let mut args = call.args.to_vec();
                        args[field - 2] = match &args[field - 2] {
                            x::ScVal::Bool(paused) => x::ScVal::Bool(!paused),
                            x::ScVal::U32(version) => x::ScVal::U32(version + 1),
                            x::ScVal::I128(_) => amount(501),
                            // The token, then the recipient.
                            _ if field == 2 => {
                                x::ScVal::Address(address(&Contract([8; 32]).to_string()).unwrap())
                            }
                            _ => x::ScVal::Address(address(&account(14)).unwrap()),
                        };
                        call.args = args.try_into().unwrap();
                    }
                }
                let mut auth = host.auth.to_vec();
                auth[0].root_invocation.function =
                    x::SorobanAuthorizedFunction::ContractFn(call.clone());
                host.auth = auth.try_into().unwrap();
            });
            assert_refused(&p, &expected, &format!("{} field {field}", packet.action));
        }
        for mode in 0..4 {
            let mut p = packet.clone();
            modify_host(&mut p, |host| {
                let mut auth = host.auth.to_vec();
                match mode {
                    0 => auth.clear(),
                    1 => auth.push(auth[0].clone()),
                    2 => {
                        let mut children = auth[0].root_invocation.sub_invocations.to_vec();
                        children.push(auth[0].root_invocation.clone());
                        auth[0].root_invocation.sub_invocations = children.try_into().unwrap();
                    }
                    _ => {
                        auth[0].credentials =
                            x::SorobanCredentials::Address(x::SorobanAddressCredentials {
                                address: address(&owner()).unwrap(),
                                nonce: 0,
                                signature_expiration_ledger: 100,
                                signature: x::ScVal::Void,
                            })
                    }
                }
                host.auth = auth.try_into().unwrap();
            });
            assert_refused(
                &p,
                &expected,
                &format!("{} auth scope {mode}", packet.action),
            );
        }
    }
    // The caller's intent decides: the honest packet of one action is no packet of another.
    let (pause, pausing) = pause_step(true);
    let (resume, resuming) = pause_step(false);
    let (recovery, recovering) = recovery_step();
    assert_refused(&pause, &resuming, "a pause for a resume");
    assert_refused(&resume, &pausing, "a resume for a pause");
    assert_refused(&recovery, &pausing, "a recovery for a pause");
    assert_refused(&pause, &recovering, "a pause for a recovery");
    // A recovery to the wallet itself, of nothing, and a pause at no version are no intent.
    for action in [
        OwnerAction::Recover {
            wallet: Contract([9; 32]).to_string(),
            token: sac_address("stellar:testnet", &x::Asset::Native).unwrap(),
            recipient: Contract([9; 32]).to_string(),
            amount: 500,
        },
        OwnerAction::SetPause {
            wallet: Contract([9; 32]).to_string(),
            paused: true,
            version: 0,
        },
    ] {
        let expected = ExpectedOwnerIntent {
            limits: limits(),
            action,
        };
        assert_refused(&recovery, &expected, "an invalid intent");
        assert_refused(&pause, &expected, "an invalid intent");
    }
}
