<div align="center">

# Allowit contracts for Stellar

*Policy wallets that let an AI agent spend on Stellar, within limits the owner sets*

[![Validate contracts](https://img.shields.io/github/actions/workflow/status/allowit-hq/allowit-contracts-stellar/contracts.yml?style=flat-square&label=Validate%20contracts)](https://github.com/allowit-hq/allowit-contracts-stellar/actions/workflows/contracts.yml)
[![Rust 1.98.0](https://img.shields.io/badge/Rust-1.98.0-dea584?style=flat-square&logo=rust&logoColor=white)](rust-toolchain.toml)
[![Soroban SDK 28.0.0](https://img.shields.io/badge/Soroban%20SDK-28.0.0-black?style=flat-square)](Cargo.toml)
[![Stellar CLI 28.1.0](https://img.shields.io/badge/Stellar%20CLI-28.1.0-black?style=flat-square)](https://developers.stellar.org/docs/tools/cli/stellar-cli)

[Overview](#overview) • [Three wallets](#three-policy-wallets) • [Policy source](#write-a-policy) • [Roles](#who-holds-which-key) • [How an operation happens](#how-an-operation-happens) • [Quick start](#quick-start) • [Operate a wallet](#operate-a-wallet) • [Docs](#documentation)

</div>

**Go on. On your terms.** Allowit lets your AI agents spend and invest, within a policy you set. This repository holds the Soroban smart contracts that enforce that policy on Stellar: owner-controlled wallets that move funds only when the agent and an independent server both sign, and only when the owner's policy says yes. It also holds `crates/allowit-stellar`, the off-chain Rust rail crate (`allowit-stellar`) that the SDK engine composes to prepare, authorize and settle transfers through those wallets.

## Architecture

This repository provides native contracts and rail capabilities within the vendor package family.
Vendors own native signing and chain semantics, plus SVG graphics and vendor web components.
SDK engine composes the shared workflows. Core owns common policy rules, types and interfaces.

The Stellar package joins the SDK as a plugin. `allowit_stellar::PLUGIN` implements the Core
`RailPlugin` traits (`vendor::plugin`): execution, owner steps, server hooks and the looped-test
declaration. The default export of `@allowit/stellar/plugin` is the matching TypeScript plugin with
its web components. The SDK registers each with one line. The engine, CLI and app reach Stellar only
through the SDK registry, by network id.

```mermaid
flowchart TB
    UI["[allowit-engine]<br/>npm @allowit/ui<br/>Shared policy web components"]
    Engine["[allowit-sdk]<br/>crate allowit-sdk<br/>All other shared logic"]
    Vendor["[allowit-contracts-stellar]<br/>crate allowit-stellar · allowit-stellar-policy<br/>npm @allowit/stellar<br/>Native contracts · signing · chain semantics<br/>SVG graphics · web components"]
    Core["[allowit-core]<br/>crate + npm @allowit/core<br/>Common types · policy rules · primitives<br/>TypeScript interfaces"]

    UI -->|npm| Vendor
    Engine -->|crate| Vendor
    Vendor -->|crate + npm| Core
```

### On-chain relationships

The three wallets run their own custody and policy checks. The engine parent manages the separate
stateless checker. See [wallet architecture](docs/architecture.md) and
[engine parent](docs/engine-parent.md).

```mermaid
flowchart LR
    W["Simple / Common / Custom<br/>Three separate custody contracts"]
    S["Stellar Asset Contract"]
    R["Swap router"]
    V["SEP-56 vault"]
    P["Engine Parent"]
    E["Wallet Engine<br/>Stateless checker"]

    W -. "Token operations" .-> S
    W -. "Swap" .-> R
    W -. "Redeem, plus deposits for Simple and Common" .-> V
    P -. "Deploys checker and manages its Wasm reference" .-> E
```

### Cargo dependencies

Each contract produces a separate Wasm artifact. Arrows show Cargo dependencies. The off-chain
Stellar crate uses a separate workspace.

```mermaid
flowchart TD
    S["contracts/allowit-simple-policy-engine<br/>allowit-simple-policy-engine"]
    C["contracts/allowit-common-policy-engine<br/>allowit-common-policy-engine"]
    X["contracts/allowit-custom-policy<br/>allowit-custom-policy"]
    P["contracts/allowit-engine-parent<br/>allowit-engine-parent"]
    W["crates/policy-wallet<br/>allowit-policy-wallet"]
    T["crates/protocol<br/>allowit-wallet-protocol"]
    B["crates/policy<br/>allowit-stellar-policy"]
    CORE["allowit-core<br/>portable rules · host primitives"]
    SDK["soroban-sdk"]
    OFF["crates/allowit-stellar<br/>allowit-stellar · off-chain"]
    E["contracts/allowit-wallet-engine<br/>allowit-wallet-engine · standalone checker"]
    S --> W
    S --> T
    C --> W
    C --> T
    X --> W
    X --> T
    X --> B
    W --> T
    T --> B
    W --> B
    B --> CORE
    B --> SDK
    S --> SDK
    C --> SDK
    X --> SDK
    P --> SDK
    W --> SDK
    T --> SDK
    E --> B
    E --> SDK
    OFF --> CORE
```

## Overview

A policy wallet is a Soroban contract that holds one native Stellar asset. The owner decides who may ask it to pay, deposit, swap or redeem, how much, to whom and until when. Every delegated SEP-41 transfer, SEP-56 vault deposit and redeem, and router swap needs two signatures, the agent's and the server's, and passes the wallet's own checks before a single stroop moves. The owner keeps the keys to everything else: pause, reconfigure, recover funds, upgrade the code and make exact passthrough calls.

Three wallet implementations share one custody core (`crates/policy-wallet`) and one owner interface. They differ only in where the policy runs.

> [!NOTE]
> Amounts, limits and usage are tracked in the asset's native base units. Only the asset leaves through transfers, deposits and forward swaps. A reverse swap pays out the other swap token. A swap's other endpoint must be a Stellar Asset Contract, which keeps the `execute` balance reads trusted. Common and Custom can restrict it with `tokens`; Simple relies on the server. Only a reverse swap or an owner `invoke` moves a held swap token. The wallet refuses to pay itself and refuses to pay the asset's issuer, because an issuer payment burns tokens.

## Three policy wallets

| Wallet | Who approves an operation | Where the policy runs |
| --- | --- | --- |
| `AllowitSimplePolicyEngine` | Agent and server | Offchain. The server checks the authored policy before it signs. The contract enforces custody invariants only. |
| `AllowitCommonPolicyEngine` | Agent and server | Onchain, from the standard prefix: the leading canonical rule calls of the authored policy, which the owner approves as `rules`. |
| `AllowitCustomPolicy` | Agent and server | Onchain, compiled. The on-chain part of the authored policy file compiles verbatim into its own contract, on the same custody mixins. A file that the derivation leaves unchanged is its own on-chain part. |

Pick **Simple** when your server already runs the whole policy and you want the lightest contract. Pick **Common** when you want standard limits enforced by the ledger itself. Pick **Custom** when the policy needs logic the canonical rules do not cover.

### The canonical rules

The canonical rules live in the portable `allowit` package in [Allowit core](https://github.com/allowit-hq/allowit-core). Each rule takes one value that the policy reads by key from the owner's `params`, such as `&ctx.params[allowit::DESTINATIONS]`, and returns its passing constraint or an error. The standard contract admits only these nine keys, runs only the rules the owner lists, in that order, and skips a rule whose param is absent. An empty list means no onchain business checks, like Simple.

| Rule and param key | What it does |
| --- | --- |
| `payment_limit` | Limits the gross amount of one operation |
| `lifetime_spending_limit` | Limits cumulative irreversible expenses |
| `daily_spending_limit` | Limits irreversible expenses per UTC day |
| `daily_volume_limit` | Limits gross amounts plus attributable gas per UTC day |
| `call_limit` | Limits the number of successful operations; zero denies all |
| `destinations` | Allows only listed destinations, including vaults and swap routers; an empty list denies all |
| `tokens` | Allows only listed token contracts: the asset and any token a swap trades against it; an empty list denies all |
| `expires_at` | Denies from a Unix timestamp on, and requires each request to expire no later than it |
| `operations` | Allows only listed op names, such as `transfer`, `deposit`, `swap` or `redeem`, and returns the op name for a `match` |

Value types, the standard state keys and error mapping are in [docs/architecture.md](docs/architecture.md).

## Write a policy

Policy source is ordinary synchronous Rust against the same released portable `allowit` package. The offchain server evaluates the file, and `AllowitCustomPolicy` compiles its on-chain part verbatim. A file that the derivation leaves unchanged, as this one, is its own on-chain part.

```rust
use allowit::prelude::*;
/// Let my agent pay our invoices. Limit every payment, limit its total spending and pay only vendors
/// I approve.
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    // "Limit every payment"
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    // "limit its total spending"
    allowit::lifetime_spending_limit(ctx, &ctx.params[allowit::LIFETIME_SPENDING_LIMIT])?;
    // "pay only vendors I approve"
    allowit::destinations(ctx, &ctx.params[allowit::DESTINATIONS])?;
    Ok(())
}
```

- `execute(ctx)` takes only the context. `AllowitContext` is plain data: the backend `env`, the owner's `params`, the current policy `state` and the `request`.
- `params` and `request.args` are key => `AllowitValue` maps. The owner sets params at install and changes them by signed update. The agent supplies args per call.
- Policy reads a param by key: `ctx.params[allowit::DESTINATIONS]` or `ctx.params["destinations"]`. An unset key stops the run with `MissingParam`. `ctx.params.contains(key)` and `ctx.request.args.contains(key)` tell whether a key is set.
- A rule takes the param value, so it may read any key, such as `&ctx.params["vendor_limit"]`.
- Only an error that the policy returns denies. A policy may catch a rule error and continue.
- `allowit::param(ctx, key)` and `allowit::arg(ctx, key)` return the typed value of an owner param or an agent arg. They panic when the key is missing or mistyped. A panic denies the run and discards its writes.
- After approval the wallet and the server run the same standard `allowit::post_flight`. It updates the cumulated figures that the wallet's checks read. A Simple or Common wallet stores no policy state of its own, so its post-flight denies every `allowit::set_state` write, on the server as onchain. A Custom wallet keeps the state entries that its build declares, and the server keeps the state of the part of the source that only it runs ([policy state](docs/custom-policy-kernel.md#policy-state)).

`scripts/policy_source.py` admits policy code through an allowlist, so the same file behaves the same offchain and onchain. The admin binary `allowit-stellar-admin` derives the standard `rules` from the source file. The server uses `allowit = { default-features = false, features = ["std"] }` and builds with `overflow-checks = true`. The full authoring rules are in [docs/architecture.md](docs/architecture.md).

## Who holds which key

A wallet knows three addresses, and they must all be different.

- **Owner.** Creates and funds the wallet with one signature and signs every configuration change. The owner alone can `deploy_policy`, `set_pause`, `stop`, `recover` funds and `invoke` any contract call through the wallet. None of these need the agent or the server.
- **Agent.** The AI agent, or whatever acts for you. It holds an Ed25519 key and no account, and co-signs each delegated operation through `execute`, and nothing else.
- **Server.** An independent signer that co-signs every delegated operation with its own key. It is a second pair of eyes, not a shared checker contract and not an administrator. Its sending account is the transaction source, pays the fee and receives the gas that the wallet repays.

A separate **engine parent** contract can manage the code of a shared rule-checking engine. It holds no custody authority: it cannot touch a wallet's funds, configuration or signers. See [docs/engine-parent.md](docs/engine-parent.md).

> [!TIP]
> No Soroban contract yet? A Native wallet gives each agent its own classic G-address account with plain multisig: owner weight 3, agent and server weight 1, the account's own key weight 0, thresholds 2/2/3. The owner creates it with one signed transaction; agent and server pay only together, and the owner alone pauses, withdraws and closes it. See [docs/admin.md](docs/admin.md#one-wallet-account-per-agent). Classic reserves apply, and custom onchain policy code needs a contract wallet.

## How an operation happens

1. The server prepares an `AllowitExecutionRequest`: a fresh operation id, the wallet's deployment version, an expiry, the typed operation, expense bounds or `Unpriced`, the XLM gas that the wallet repays and its payee, and the per-call `args`. The operation is a `Transfer` (token, to, amount), a `Swap` (router, amount in, minimum out, path, deadline), a `Deposit` (vault, assets, minimum shares) or a `Redeem` (vault, shares, minimum assets). The wallet is always the source, receiver and operator, so no argument names it.
2. The server and then the agent sign the payload of the wallet's own authorization entry for `execute`. The server's sending account simulates the transaction, signs it as the source and sends it.
3. The wallet's `__check_auth` verifies both signatures against the keys it stores and admits only its own `execute`. The wallet then checks everything before it runs the policy: an operation that this wallet runs; the installed asset; well-formed vaults, routers and paths; not paused; deployment version current; not expired; positive amount; recipient is neither the wallet nor the issuer; the gas within the owner's gas cap. The host's authorization nonce makes each signed operation run once. Rules see only the general operation `transfer`, `swap`, `deposit` or `redeem`.
4. The wallet runs its local policy (custody checks only on Simple, the standard prefix on Common, the compiled file on Custom) against the params and the figures that its checks read.
5. The figures are written, then the token transfer, vault deposit or redeem, or router swap runs, and the wallet repays the gas. A deposit grants the vault exactly one `transfer` of the checked amount and checks the returned shares. A swap grants the router exactly one `transfer` of `amount_in` to its pair and checks both token balances. A redeem checks the burned shares and the asset credit against the minimum assets. Everything commits together and one `allowit` event names the operation and its output. If anything fails, nothing moves.

## Quick start

You need:

- [Rust](https://rustup.rs) with `rustup`. `rust-toolchain.toml` pins Rust 1.98.0 and the `wasm32v1-none` target.
- [Stellar CLI](https://developers.stellar.org/docs/tools/cli/stellar-cli) 28.1.0.
- Python 3.12 or later.
- Git and Bash.

```sh
git clone https://github.com/allowit-hq/allowit-contracts-stellar.git
cd allowit-contracts-stellar

python3 scripts/check-policy-bindings.py  # verify the custom policy source binding
scripts/build-contracts.sh                # build the test fixtures and every Wasm
cargo test --workspace --locked           # authorization, custody and portability regressions
```

The build leaves these contracts in `target/wasm32v1-none/release/`, plus two SEP-56 test vaults: the hostile `allowit_sep56_test_vault.wasm` and `allowit_sep56_priced_test_vault.wasm`, a well-behaved vault whose admin sets the share price:

```
allowit_simple_policy_engine.wasm
allowit_common_policy_engine.wasm
allowit_custom_policy.wasm
allowit_deployer.wasm
allowit_wallet_engine.wasm
allowit_engine_parent.wasm
```

The build also writes the SHA-256 of the Common Wasm and of the Simple Wasm to
`crates/allowit-stellar/allowit_common_policy_engine.wasm.sha256` and
`crates/allowit-stellar/allowit_simple_policy_engine.wasm.sha256`. The browser owner verifier
embeds these files and admits only that code for a Standard and a Simple wallet. After a change
of either, commit the files. Then
rebuild the verifier with `sh scripts/build-browser-owner-verifier-image.sh --update`. The
command needs Docker and builds in an image that it pins by its digest, so every host gives the
same bytes; a build outside that image gives other bytes. On a host of another architecture the
image runs under emulation and takes longer. The sources must have LF line endings, which
`.gitattributes` keeps for a new checkout; the command refuses a checkout with CRLF sources. On
Linux the files that `--update` writes belong to root. It also writes the verifier hash to
`verifierHash` in `npm/stellar/src/owner-verifier.ts` and `npm/stellar/dist/owner-verifier.js`.
Without `--update` it compares the build with the committed verifier, as CI does: CI rejects a
stale hash file, verifier or `verifierHash`.

Write a public manifest of source hashes and artifact hashes with `python3 scripts/artifacts.py --output PATH`.

Approved release tags also build, deploy and verify the release on Testnet before publishing its
GitHub Release. See [Testnet releases](docs/testnet-releases.md) for environment configuration,
deployment scope and reruns.

> [!TIP]
> The `AllowitCustomPolicy` sample source is `contracts/allowit-custom-policy/policy/policy.rs`. Its contract compiles that file verbatim as a module, and `build.rs` binds `SOURCE_HASH` to its bytes. No SDK code generation is involved. `scripts/policy-smoke.rs` compiles the sample against the host backend with plain `rustc`. `cargo test` builds and runs it, then compares its outcomes on the shared vectors in `scripts/policy-vectors.rs` with the Soroban backend and the custom, standard and simple Wasm. `STELLAR_BIN` selects the Stellar CLI executable.

The administration tool is one Rust binary. The release scripts need the pinned Python Stellar SDK; keep it in a virtual environment:

```sh
cargo build --locked --release --manifest-path crates/allowit-stellar/Cargo.toml --bin allowit-stellar-admin
python3 -m venv /tmp/allowit-admin
/tmp/allowit-admin/bin/pip install -r scripts/requirements-admin.txt
/tmp/allowit-admin/bin/python -m unittest discover -s scripts/tests -v
```

`scripts/tests/test_*.py` are hermetic. `scripts/tests/e2e_*.py` run the Stellar CLI against a fixture
RPC on loopback and need the built Wasm:
`/tmp/allowit-admin/bin/python -m unittest discover -s scripts/tests -p 'e2e_*.py' -v`.

## Operate a wallet

The owner interface is the same on all three wallets:

```
__constructor(config)                         owner
state()                                       anyone
execute(execution)                            the wallet's own authorization: agent and server
deploy_policy(update)                         owner, plus the new owner if it changes
set_pause(paused, deployment_version)         owner
stop(deployment_version)                      owner
recover(token, recipient, amount)             owner
invoke(contract, function, args, auth)        owner
```

`AllowitPolicyConfig` names the `owner`, the `agent` and `server` keys, the `asset`, the `source_hash` of the owner's whole source, the `gas_cap`, ordered `rules` and `params`. The asset is fixed for the life of the wallet. Everything else changes through `deploy_policy`, which also accepts an optional new Wasm hash. With no new Wasm hash, params change without code redeployment. `deploy_policy`, `set_pause` and `stop` must target exactly the next `deployment_version`. Pause and the kept figures survive every deployment. `stop` pauses the wallet and returns its asset and XLM to the owner in one call.

The owner creates and funds a wallet with one signature through the stateless deployer contract (`contracts/allowit-deployer`). The server uploads the wallet code.

`allowit-stellar-admin` prepares unsigned transactions for `upload`, `deploy-parent`, `deploy-wallet` and `admin`. It simulates, assembles fees and authorization entries, and hands you XDR to review and sign with your own keys. Its `read` action runs a read-only simulation of `state` or `engine`. It never signs, submits or retries. The same binary prepares and verifies classic-account multisig (`inspect`, `verify-admin`, `setup-admin` and the owner actions on a per-agent Native wallet, `verify-agent-wallet` through `close-agent-wallet`) and also never signs or submits. The binary needs no Python environment. Save signed bytes before broadcast and reconcile the original transaction hash after uncertainty.

```sh
crates/allowit-stellar/target/release/allowit-stellar-admin read --network testnet --contract "$WALLET" --source "$OWNER" --method state
```

The step-by-step guide, including params encoding and owner handoffs, is in [docs/admin.md](docs/admin.md). Release packets for mainnet are covered in [docs/mainnet.md](docs/mainnet.md).

## Project structure

```
contracts/
  allowit-simple-policy-engine/  AllowitSimplePolicyEngine contract
  allowit-common-policy-engine/  AllowitCommonPolicyEngine contract
  allowit-custom-policy/         AllowitCustomPolicy contract and sample policy source
  allowit-deployer/              Stateless deployer: the owner's one-signature creation and funding
  allowit-wallet-engine/         Standalone shared rule engine contract
  allowit-engine-parent/         EngineParent contract for the standalone checker
crates/
  allowit-stellar/          Off-chain Stellar SDK; separate Cargo workspace
  protocol/                Shared request, operation, expense and event types
  policy/                  Soroban policy bindings
  policy-wallet/           Custody core, owner operations and policy_wallet! macro
  test-vault/              Hostile SEP-56 vault for tests
  priced-test-vault/       Well-behaved SEP-56 test vault with an admin-set share price
npm/stellar/               @allowit/stellar browser package; source, tests and distribution
scripts/                  Build, policy checks, smoke vectors, administration and release tooling
docs/                     Architecture, engine parent, administration, mainnet
```

## Part of Allowit

- [allowit.xyz](https://allowit.xyz) tells the story and holds the official narrative.
- [allowit-sdk](https://github.com/allowit-hq/allowit-sdk) provides shared execution workflows for CLI and server callers. The CLI owns local keys and terminal interaction.
- [allowit-core](https://github.com/allowit-hq/allowit-core) owns the portable policy library and source gate, plus common host transport and store primitives. Stellar owns native request DTOs and wallet implementation selectors.
- [allowit-contracts-solana](https://github.com/allowit-hq/allowit-contracts-solana) is the Solana sibling.

## Documentation

- [Architecture and authoring](docs/architecture.md): wallets, policy source, rules, configuration, the wallet's own authorization, deposits, swaps, redeems and owner operations.
- [Kernel interface for Custom sources](docs/custom-policy-kernel.md): the two parts of one source, what a compiled source reads, and the figures and state it keeps.
- [Engine parent](docs/engine-parent.md): shared engine state, calls and lifetime.
- [Setup and administration](docs/admin.md): preparing, reviewing and signing wallet transactions.
- [Mainnet preparation](docs/mainnet.md): bounded, unsigned release packets.

## Browser package

[`npm/stellar`](npm/stellar/README.md) holds the `@allowit/stellar` browser package. Its README
documents the exports and the build, test and install commands.

## Contributing

Pull requests run the portable policy checks and the chain-free policy smoke tests. A pull request that changes `crates/allowit-stellar` also runs its format, test and clippy checks. The full Wasm build and `cargo test --workspace --locked` run for pull requests, pushes, scheduled checks and manual runs. Before you open a pull request:

```sh
python3 scripts/check-policy-bindings.py
cargo fmt --all --check
scripts/build-contracts.sh
cargo test --workspace --locked
```

`crates/allowit-stellar` is a separate Cargo workspace. Check it with `--manifest-path`:

```sh
cargo fmt --manifest-path crates/allowit-stellar/Cargo.toml --check
cargo test --locked --manifest-path crates/allowit-stellar/Cargo.toml
cargo clippy --locked --manifest-path crates/allowit-stellar/Cargo.toml --all-targets -- -D warnings
```

`cargo test` runs the hermetic tests: no socket, no network. An end-to-end test binds a local
socket for a fixture RPC or server. It carries `#[cfg_attr(not(feature = "e2e"), ignore = ...)]`,
so the default run lists it as ignored. The `e2e` feature of `crates/allowit-stellar` runs the
whole suite, end-to-end tests included:

```sh
cargo test --locked --manifest-path crates/allowit-stellar/Cargo.toml --features e2e
```

`scripts/no-network.sh` runs a command with IP networking denied: on Linux in a systemd unit that
may create no IP socket (it uses `sudo`), on macOS in the built-in sandbox. CI runs the hermetic
tests through it, so a hermetic test that opens a socket, even on 127.0.0.1, fails:

```sh
cargo test --locked --manifest-path crates/allowit-stellar/Cargo.toml --no-run
scripts/no-network.sh cargo test --locked --offline --manifest-path crates/allowit-stellar/Cargo.toml
```

Mark a new test that needs a socket or the network with the `e2e` attribute.

The contract workspace and `npm/stellar` consume the `allowit-core` release tag `v0.5.0`. `crates/allowit-stellar` consumes `allowit-core` 0.6.0 at the revision in its `Cargo.toml`. Releases of this repository are annotated git tags `vX.Y.Z`: set `version` in `Cargo.toml`, `crates/allowit-stellar/Cargo.toml` and `npm/stellar/package.json`, merge, then tag the merge commit with `git tag -a vX.Y.Z -m vX.Y.Z <commit> && git push origin vX.Y.Z`.

Keep contract code, the `crates/allowit-stellar` rail crate, build and API documentation and release inputs here. [AGENTS.md](AGENTS.md) describes the repository scope.

## License

MIT. See [LICENSE](LICENSE).
