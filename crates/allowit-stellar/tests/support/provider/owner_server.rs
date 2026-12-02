//! Independent replay of the current server HTTP contract, not a live generation or build proof.
#![allow(dead_code)]
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../fixtures/provider/stellar-owner-generation.json"
    ))
    .unwrap()
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn date(value: u64) -> String {
    OffsetDateTime::from_unix_timestamp(value as i64)
        .unwrap()
        .format(&Rfc3339)
        .unwrap()
}
pub fn challenge(owner: &str, origin: &str, now: u64) -> Value {
    let nonce = "ab".repeat(32);
    let expiry = date(now + 300);
    let host = origin.split_once("://").unwrap().1;
    json!({"id":nonce,"address":owner,"origin":origin,"expiresAt":expiry,
        "message":format!("{host} wants you to sign in with your wallet account:\n{owner}\n\nSign in to AllowIt. This does not authorize spending or move funds.\n\nURI: {origin}\nVersion: 1\nNonce: {nonce}\nIssued At: {}\nExpiration Time: {expiry}",date(now))})
}
pub struct Plan {
    pub owner: String,
    pub origin: String,
    pub challenge: Value,
    pub discovery: Value,
    pub templates: Value,
    pub installations: Value,
    pub policy: Value,
    pub guest_cookie: String,
    pub rotate_cookie: bool,
    pub lost_generation: bool,
    /// A status and body that the generation route answers instead of a policy.
    pub generation_refusal: Option<(u16, Value)>,
    pub redirect_challenge: Option<String>,
    pub redirect_verify: Option<String>,
    pub owner_prepare: Option<Value>,
    pub owner_next_prepare: Option<Value>,
    /// A status and body that the preparation routes answer instead of a step, one for each of
    /// their first calls in order. A later call gets the prepared step.
    pub prepare_refusals: Vec<(u16, Value)>,
    pub lose_owner_reply: bool,
    pub approval: Option<Value>,
    pub activation: Option<Value>,
    pub export: Option<Value>,
    /// The server key of a Native draft for a new wallet account. The deployment's preparation
    /// answers `wallet_setup_required` with the roles until a registration binds the draft;
    /// the workspace then holds the bound draft.
    pub native_server: Option<String>,
    /// A change that the workspace shows in the bound draft, as a revision that arrived while
    /// the wallet account was registered.
    pub change_bound: Option<fn(&mut Value)>,
    /// A change that the workspace shows in the draft before any registration, as a revision
    /// that arrived after the owner's review.
    pub change_draft: Option<fn(&mut Value)>,
    /// The registration is recorded, and its reply is lost.
    pub lose_registration: bool,
    /// The wallet that the deployment's preparation names for a bound draft, in place of the
    /// registered one.
    pub prepare_wallet: Option<String>,
}
impl Plan {
    /// A Native draft for a new wallet account, with `server` as the server key that the
    /// deployment names.
    pub fn native_new_wallet(&mut self, server: &str) {
        self.discovery["wallets"][0]["profile"] = json!("allowit-native-v1");
        self.discovery["wallets"][0]["kind"] = json!("owner-wallet");
        crate::test_support::server::native_new_wallet(&mut self.policy);
        self.native_server = Some(server.into());
    }
    pub fn new(owner: &str) -> Self {
        let policy = fixture()["policy"].clone();
        let b = &policy["runtime"]["instanceBinding"];
        let origin = "http://localhost:5173".to_owned();
        Self {
            owner: owner.into(),
            origin: origin.clone(),
            challenge: challenge(owner, &origin, now()),
            discovery: json!({"wallets":[{"kind":"contract-wallet","profile":"allowit-policy-wallet-v1","sourceProfiles":["allowit-transfer-v1"],"networks":["stellar:testnet"],"operations":["allowit::transfer"],"capabilities":{"generate":true,"fund":true}}],"operations":[{"function":"allowit::transfer","services":[]}]}),
            templates: json!({"templates":[{"network":"stellar:testnet","profiles":["allowit-policy-wallet-v1"],"asset":b["asset"],"assetSymbol":b["assetSymbol"],"assetIssuer":b["assetIssuer"],"maxFeeUnits":b["maxFeeUnits"]}]}),
            installations: json!({"installations":[]}),
            policy,
            guest_cookie: format!(
                "allowit_session={}; Path=/; HttpOnly; SameSite=Lax",
                "g".repeat(32)
            ),
            rotate_cookie: true,
            lost_generation: false,
            generation_refusal: None,
            redirect_challenge: None,
            redirect_verify: None,
            owner_prepare: None,
            owner_next_prepare: None,
            prepare_refusals: Vec::new(),
            lose_owner_reply: false,
            approval: None,
            activation: None,
            export: None,
            native_server: None,
            change_bound: None,
            change_draft: None,
            lose_registration: false,
            prepare_wallet: None,
        }
    }
}
#[derive(Default)]
pub struct State {
    pub calls: BTreeMap<String, usize>,
    pub generated: Vec<Value>,
    pub owner_submissions: Vec<Value>,
    pub registrations: Vec<Value>,
}
pub struct Server {
    pub url: String,
    pub state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    task: Option<thread::JoinHandle<()>>,
}
fn input(stream: &mut TcpStream) -> (String, BTreeMap<String, String>, Value) {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 16_384);
        let mut b = [0];
        stream.read_exact(&mut b).unwrap();
        bytes.push(b[0]);
    }
    let raw = String::from_utf8(bytes).unwrap();
    let mut lines = raw.lines();
    let path = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();
    let headers: BTreeMap<_, _> = lines
        .filter_map(|v| {
            v.split_once(':')
                .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    let length = headers
        .get("content-length")
        .map_or(0, |s| s.parse::<usize>().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    (
        path,
        headers,
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        },
    )
}
fn reply(stream: &mut TcpStream, status: u16, body: Value, headers: &str) {
    let bytes = serde_json::to_vec(&body).unwrap();
    write!(stream,"HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",bytes.len()).unwrap();
    stream.write_all(&bytes).unwrap();
}
impl Server {
    pub fn new(plan: Plan) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let captured = state.clone();
        let quitting = stop.clone();
        let task = thread::spawn(move || {
            while !quitting.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(s) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                let (path, headers, body) = input(&mut stream);
                *captured
                    .lock()
                    .unwrap()
                    .calls
                    .entry(path.clone())
                    .or_default() += 1;
                assert_eq!(headers.get("origin"), Some(&plan.origin));
                assert!(!headers.contains_key("authorization"));
                let guest = format!("allowit_session={}", "g".repeat(32));
                let owner = format!("allowit_session={}", "s".repeat(32));
                if path == "/api/auth/challenge" {
                    assert_eq!(body, json!({"address":plan.owner}));
                    assert!(!headers.contains_key("cookie"));
                    if let Some(location) = &plan.redirect_challenge {
                        reply(
                            &mut stream,
                            302,
                            json!({}),
                            &format!("Location: {location}\r\n"),
                        );
                        continue;
                    }
                    reply(
                        &mut stream,
                        200,
                        plan.challenge.clone(),
                        &format!("Set-Cookie: {}\r\n", plan.guest_cookie),
                    );
                    continue;
                }
                if path == "/api/auth/verify" {
                    assert_eq!(headers.get("cookie"), Some(&guest));
                    assert_eq!(body["message"], plan.challenge["message"]);
                    assert_eq!(body["id"], plan.challenge["id"]);
                    assert_eq!(body["address"], plan.owner);
                    let mut bytes = b"Stellar Signed Message:\n".to_vec();
                    bytes.extend(body["message"].as_str().unwrap().as_bytes());
                    let digest = Sha256::digest(bytes);
                    let key = crate::account_key(&plan.owner).unwrap();
                    let sig = STANDARD
                        .decode(body["signature"].as_str().unwrap())
                        .unwrap();
                    VerifyingKey::from_bytes(&key)
                        .unwrap()
                        .verify_strict(&digest, &Signature::from_slice(&sig).unwrap())
                        .unwrap();
                    if let Some(location) = &plan.redirect_verify {
                        reply(
                            &mut stream,
                            302,
                            json!({}),
                            &format!("Location: {location}\r\n"),
                        );
                        continue;
                    }
                    let cookie = if plan.rotate_cookie { &owner } else { &guest };
                    reply(
                        &mut stream,
                        200,
                        json!({"session":{"address":plan.owner,"network":"wallet","expiresAt":date(now()+86400)}}),
                        &format!("Set-Cookie: {cookie}; Path=/; HttpOnly; SameSite=Lax\r\n"),
                    );
                    continue;
                }
                assert_eq!(headers.get("cookie"), Some(&owner));
                // The registration of the Native draft `id`, once one bound it.
                let registered = |id: &Value| {
                    captured
                        .lock()
                        .unwrap()
                        .registrations
                        .iter()
                        .find(|r| &r["policyId"] == id)
                        .cloned()
                };
                match path.as_str() {
                    "/api/native/deploy/prepare" if plan.native_server.is_some() => {
                        match registered(&body["policyId"]) {
                            None => reply(
                                &mut stream,
                                409,
                                json!({"error":"Set up the wallet account of your agent.","code":"wallet_setup_required",
                                    "details":{"walletKind":"native","policyId":body["policyId"],"network":"stellar:testnet",
                                        "owner":plan.owner,"agent":body["agent"],"server":plan.native_server}}),
                                "",
                            ),
                            Some(r) => {
                                let c = &r["configuration"];
                                let wallet = plan
                                    .prepare_wallet
                                    .clone()
                                    .map(Value::from)
                                    .unwrap_or_else(|| c["wallet"].clone());
                                reply(
                                    &mut stream,
                                    200,
                                    json!({"policyId":body["policyId"],"installed":true,"approved":false,"walletKind":"native",
                                        "wallet":wallet,"installation":{"wallet":wallet,"agent":c["agent"],"installation":"07".repeat(32)}}),
                                    "",
                                )
                            }
                        }
                    }
                    "/api/native/register" => {
                        captured.lock().unwrap().registrations.push(body.clone());
                        if plan.lose_registration
                            && captured.lock().unwrap().registrations.len() == 1
                        {
                            continue;
                        }
                        let c = &body["configuration"];
                        reply(
                            &mut stream,
                            200,
                            json!({"policyId":body.get("policyId"),"registered":true,"installation":"07".repeat(32),
                                "walletKind":"native","network":c["network"],"wallet":c["wallet"],"agent":c["agent"],"server":c["server"]}),
                            "",
                        )
                    }
                    "/api/micro/policies" => {
                        let mut policy = plan.policy.clone();
                        if let Some(change) = plan.change_draft {
                            change(&mut policy);
                        }
                        if let Some(r) = registered(&policy["id"]) {
                            policy = crate::test_support::server::native_bound(
                                &policy,
                                r["configuration"]["wallet"].as_str().unwrap(),
                            );
                            if let Some(change) = plan.change_bound {
                                change(&mut policy);
                            }
                        }
                        reply(&mut stream, 200, json!({"policies":[policy]}), "")
                    }
                    "/api/native/approval" => reply(
                        &mut stream,
                        200,
                        plan.approval.clone().expect("approval fixture"),
                        "",
                    ),
                    "/api/micro/allocation/confirm" => reply(
                        &mut stream,
                        200,
                        plan.activation.clone().expect("activation fixture"),
                        "",
                    ),
                    "/api/native/export" => reply(
                        &mut stream,
                        200,
                        plan.export.clone().expect("public export fixture"),
                        "",
                    ),
                    "/api/native/owner/prepare" | "/api/native/deploy/prepare" => {
                        let earlier = {
                            let state = captured.lock().unwrap();
                            ["/api/native/owner/prepare", "/api/native/deploy/prepare"]
                                .iter()
                                .map(|route| state.calls.get(*route).copied().unwrap_or(0))
                                .sum::<usize>()
                                - 1
                        };
                        if let Some((status, refusal)) = plan.prepare_refusals.get(earlier) {
                            reply(&mut stream, *status, refusal.clone(), "");
                            continue;
                        }
                        reply(
                            &mut stream,
                            200,
                            if captured.lock().unwrap().owner_submissions.is_empty() {
                                plan.owner_prepare.clone()
                            } else {
                                plan.owner_next_prepare
                                    .clone()
                                    .or_else(|| plan.owner_prepare.clone())
                            }
                            .expect("owner preparation fixture"),
                            "",
                        );
                    }
                    "/api/native/owner/submit" => {
                        let signed = body["payload"].as_str().unwrap();
                        captured
                            .lock()
                            .unwrap()
                            .owner_submissions
                            .push(body.clone());
                        if plan.lose_owner_reply
                            && captured.lock().unwrap().owner_submissions.len() == 1
                        {
                            continue;
                        }
                        let hash =
                            crate::rpc::signed_transaction_hash("stellar:testnet", signed).unwrap();
                        reply(
                            &mut stream,
                            200,
                            json!({"status":"confirmed","transactionHash":crate::hex(&hash)}),
                            "",
                        );
                    }
                    "/api/micro/runtime" => reply(&mut stream, 200, plan.discovery.clone(), ""),
                    // Every caller names the network of its templates request.
                    "/api/native/templates?network=stellar:testnet" => {
                        assert_eq!(body, json!({}));
                        reply(&mut stream, 200, plan.templates.clone(), "")
                    }
                    "/api/native/policies" => {
                        reply(&mut stream, 200, plan.installations.clone(), "")
                    }
                    "/api/micro/generate" => {
                        captured.lock().unwrap().generated.push(body.clone());
                        if plan.lost_generation {
                            continue;
                        }
                        if let Some((status, refusal)) = &plan.generation_refusal {
                            reply(&mut stream, *status, refusal.clone(), "");
                            continue;
                        }
                        let mut policy = plan.policy.clone();
                        policy["originalIntent"] = body["prompt"].clone();
                        reply(
                            &mut stream,
                            200,
                            json!({"selectedId":policy["id"],"policies":[policy]}),
                            "",
                        )
                    }
                    _ => panic!("unexpected owner route {path}"),
                }
            }
        });
        Self {
            url,
            state,
            stop,
            task: Some(task),
        }
    }
    pub fn calls(&self, path: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .calls
            .get(path)
            .copied()
            .unwrap_or(0)
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let result = self.task.take().unwrap().join();
        if !thread::panicking() {
            result.expect("owner protocol fixture server failed");
        }
    }
}
