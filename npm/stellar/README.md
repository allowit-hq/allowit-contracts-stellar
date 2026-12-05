# Stellar browser adapter

`@allowit/stellar` supplies native profiles, asset derivation, wallet signing, owner handoffs, receipt validation and explorer links. Consumers supply their authenticated REST transport. The adapter does not own application sessions or presentation layout.

## Rail plugin

`@allowit/stellar/plugin` is the Stellar plugin for the AllowIt SDK registry. Only the SDK registration imports it. Hosts reach it through `<allowit-rail kind network>` and the registry functions, never by name. The default export has the rail `id`, its CAIP-2 `networks`, `validateAddress`, `explorerUrl`, `assets`, the test declaration and the element tags. `define()` registers the elements once; importing the module touches no DOM.

| kind | element | `data` | events |
|---|---|---|---|
| `address` | `allowit-stellar-address` | `{network, address, label?}` | none |
| `explorer-link` | `allowit-stellar-explorer-link` | `{network, kind, id, text?}` | none |
| `amount` | `allowit-stellar-amount` | `{network, asset, units}` | none |
| `wallet-sign-in` | `allowit-stellar-wallet-sign-in` | `{network, message}` | `allowit-signed-in {address, signature}`, `allowit-error` |
| `owner-sign` | `allowit-stellar-owner-sign` | `{network, step, summary, intent, owner?, expected?}` | `allowit-signed {signedPayload, hash}`, `allowit-cancel`, `allowit-error` |
| `owner-answer` | `allowit-stellar-owner-answer` | `{network, owner, message}` | `allowit-signed {signature, answer, snapshot}`, `allowit-cancel`, `allowit-error` |
| `receipt` | `allowit-stellar-receipt` | `{network, receipt}` | none |
| `binding-review` | `allowit-stellar-binding-review` | `{network, installation}` | `allowit-verified {ok, detail}` |

`owner-sign` signs only a transaction whose hash equals the reviewed `step.hash`, only before `step.expiresAt`, and only when the step is what the owner asked for: `intent` is Core's `OwnerIntent`, which the host fills from its page (the owner's own input and the policy record that the page shows) and never from the step. A transaction step without an intent is not signed. See [The check against the owner's intent](#the-check-against-the-owners-intent). `expected` binds an `approve_policy` message step to the policy that the page reviewed. `wallet-sign-in` signs only a CAIP-122 message whose first line names the current site and whose second line is the wallet account. `owner-answer` signs only an owner review answer message of the element's network, with the account `owner`, and shows the fields of that message: the decision question with its score, or the lookup that failed; `signature` is the SEP-53 message signature as base64. The API of the Varial wallet extension (formerly Freighter; its package is still `@stellar/freighter-api`) loads on the first signing click.

`wallet-sign-in` signs only the server's whole sign-in message. Before the wallet opens, the package's full
challenge check (`stellarSignInChallengeTimes`) holds the text: the current site's host, the wallet account, the
sign-in statement, the site's origin, version 1, a nonce and the two times, with no other text. The element gets the
message alone, so the nonce (64 lowercase hexadecimal digits) and the expiry are those of the message's own last
lines. The message must be inside its time: issued no later than five minutes after the browser's clock, not expired,
and valid for five minutes at most. A message with any other text has the code
`sign_in_expired` and the wallet gets no request. The same check runs again when the wallet has connected, and holds
the text to the account that the wallet connected.

The detail of `allowit-error` is `{code, message}`. `code` is a code of Allowit's error catalogue (`errorEntry` of
`@allowit/core`), and the message says what happened and what the owner does next. An element names a code only for a
refusal that this package made itself (`StepRefusal` in `refusal.ts`): `sign_in_expired`, `owner_transaction_expired`,
`review_differs`, `owner_step_differs`, `network_unavailable`, `wallet_signed_other_transaction` and
`wallet_wrong_account`. Any other failure, such as an error of the wallet extension or a verifier that could not be
loaded, has the code of its step: `wallet_signing_failed`, and in `wallet-sign-in` `wallet_unavailable`
for a failure before the wallet connects. `wallet_wrong_account` is named only when the wallet itself names another
account than the owner: its active account, the account that it connected, or a valid account address that its answer
names as the signer. A signed envelope carries key hints and no keys, so an envelope without the owner's signature shows that
this signature is absent and never who else signed. A message names only what its own step did not sign or send: an
earlier step of the same run can have signed.

The plugin also supplies `walletKinds(network)`, `walletKind(document)`, `nativeAsset(network)` and
`assetDisplay(network, asset)`. `walletKind` reads the route and tier of a policy, draft, profile or installation and
returns `native`, `simple`, `standard` or `custom`; the tier `common` is the `standard` kind.
`review` holds the Review and sign link: `fragment`, `parseLink`, `agentPrompt` and `paramLines`.
`parseLink` returns the proposal, which has exactly eight keys, the work prompt, and the values that the chat
collected beside the proposal: `agent`, `amount` and `walletKind`. Each is null when the link does not carry it.
`walletKind` is a kind id; the host checks it against `walletKinds(network)` before it offers that kind.
The owner workflows, `installAndFund` and `updateParams`, are the SDK's: it holds their journal, their recovery of a
signed step whose result is unknown and their typed errors. `ownerChain` supplies what only Stellar can answer:

- `transaction(network, hash)`: the Horizon record of a transaction, `'missing'`, or null when Horizon gives no clear
  answer. Every Horizon read ends after 15 s.
- `expiredRecord(network, hash, signedPayload)`: for a signed step past its time bound, its ledger when it applied, or
  null when it can never apply. The signed bytes decide the time bound. The step never applied only when Horizon has
  read past that bound and holds the failed transaction, or holds none while the source sequence is still below the
  transaction's. Anything else rejects, and the SDK keeps the step.
- `keypairSetup`: `prepare` builds a Native wallet account's setup (below) and returns its step with `complete`, which
  checks the owner's signed bytes and adds the new account's own signature; `read` reads the hash, roles, wallet asset,
  funded amount and time bound of signed setup bytes; `checkAsset` refuses signed setup bytes, and a funding step that the
  server prepared, of another asset than the reviewed one with `asset_mismatch`; `send` sends them to Horizon; `configuration` is the installation document of
  the account. `prepare` and `configuration` take the asset of the wallet, `{symbol, issuer}`; without one it is XLM.
- `approval`: `read` reads the exact approval message of a network, `holds` checks it against the reviewed policy and
  the wallet's own configuration, `step` makes the `approve_policy` step, `walletOwner` reads the account's one signer
  of the owner's weight, and `signedBy` checks an Ed25519 signature over the step's digest.

## The check against the owner's intent

Before the wallet opens, `owner-sign` compares every transaction step with `data.intent` (`ownerStepCheck` in
`src/elements/signing.ts`). A step that differs is not signed: the element shows a text that says what the step does
and what the owner asked for, and emits `allowit-error` with the code `owner_step_differs`. When the network cannot be
read, the code is `network_unavailable`, and the owner tries again. No step is signed without the check. The plugin
states this to hosts as `ownerSignComparesIntent`: a host offers the owner steps of a rail only when its registry entry
states it.

- The setup of a wallet account (`set_up_wallet`) is compared with the setup builder of this package: the owner, the
  agent's key, the asset and the amount. A request that names no agent key is refused, and the bytes are valid until
  the time that the step states, five minutes at most. A payload under this action that is no setup renders "This
  owner step is invalid." and no sign button.
- Every other step goes to the owner verifier (`src/owner-verifier.ts`), the rail's native validator built for the
  browser (`dist/owner-verifier.wasm`, pinned by its hash). It covers `create_wallet`, `extend`, `fund`,
  `update_params`, `pause`, `resume` and `return` of a Simple, Standard or Custom wallet, and `fund`, `pause`,
  `resume`, `return` and `close` of a Native wallet account, on every network of the rail.
- The page reads what the verifier needs from the public ledger history, never from the service: the owner's account
  (its next sequence number) and, for a wallet account, that account and its first transaction, the setup that the
  owner signed. The agent's key and the server's key of a wallet account are those of that setup, so a resume
  restores no other key.
- A contract wallet is the wallet that the owner's account creates for the policy's installation (`intent.installation`):
  the verifier derives its address from the two and refuses a step on any other contract, also when the service names
  that contract in its reply. Only the owner's account can create a contract at the derived address.
- The verifier builds the owner's action from the intent and those reads and requires the exact transaction: the
  contract, the function and each argument of a contract call, or each operation of a wallet account's step, with
  the owner's next sequence number, a fee within the rail's ceiling of the action and a time bound of at most five
  minutes. Wallet code is the rail's own build for Simple and Standard, and the owner's build (`codeHash`) for Custom.
- The step states only what the service chooses within those bounds: the creation salt, the server's own key, the
  gas cap (within the rail's bounds of an installed gas cap, at the creation and at a change of values), a deployment
  version, a lifetime target and the amount of a return. A return goes to the owner's account only, in the wallet's
  asset or in the XLM that a contract wallet holds for its gas.

What the check does not establish:

- The intent is the host's statement. The check compares the step with it and cannot tell where the host took a
  value from. A host that takes the policy, the agent's key, the installation or the code hash of a Custom build from
  a service's reply gives that service the same word in the comparison.
- The server's key of a contract wallet is the service's own value at the creation and at a change of values, and
  the amount of a return is the step's: the check does not read the wallet's balance or whether it is paused.
- The check reads no contract state. A funding step is the exact transfer to the derived address; it does not show
  that the wallet exists there. Only the owner's account can create a contract at that address.
- The fee is bounded by the ceiling of the action: 200 XLM for a creation, 1 XLM for every other step of a contract
  wallet, 0.1 XLM for a step of a wallet account. The entries that a contract call reads, writes or restores are
  the step's, within the validator's bounds of their kinds and count.
- A creation needs the rail's deployer of the network.

`tests/fixtures/owner-steps.json` holds every honest step and steps with a changed destination, amount or action;
`crates/allowit-stellar/src/browser_owner.rs` writes it (`ALLOWIT_UPDATE_VECTORS=1`). The package ships it for a
host's own browser tests of the real element: each case holds the step, the owner's intent, what the public ledger
history answers for the element's reads (`reads`, by URL) and, for an honest step, its bytes with the owner's
signature (`signed`); `wallet` describes the messages of the wallet extension, so a host's test stands for the wallet
with this data and names no rail.

### Native wallet

A Native policy needs the wallet account of its agent: a new classic account, one for each agent. The SDK's
`installAndFund` deploys it without a server step. The service answers the deployment of such a draft with
`wallet_setup_required` and the roles `{owner, agent, server}`. The workflow then, with these hooks:

1. Builds the setup from the owner's own sequence (`prepareNativeSetup` in `native-wallet.ts`): one transaction that creates the account with
   its starting balance, adds the owner signer (weight 3), the agent signer (1) and the server signer (1), sets the
   thresholds 2, 2 and 3 and gives the account's own key weight 0. The starting balance is the reserve of the account
   (2.5 XLM), 0.5 XLM for the fees of the owner's own steps and the owner's funding amount. A wallet holds one asset.
   The policy that the owner reviewed names it, and the server's template of the network decides it at the draft. For
   an issued asset, such as USDC, the same transaction adds the account's trustline after the creation, and the
   owner's account then pays the funding amount in that asset; the starting balance is 3.0 XLM of reserve, for the
   account and its trustline, and the 0.5 XLM. The setup works on every network of the rail. The issuer's flags hold
   for the wallet's asset: an issuer that authorizes each trustline itself makes a funded setup fail as a whole, and
   an issuer with clawback can take the asset back. On the ledger the agent and the server together reach the payment
   threshold, so the 0.5 XLM above the reserve pays the network fees of the wallet's operations; only the owner can
   close the account, which returns its XLM. The element says exactly that.
   Before it builds the setup, the step reads the owner's account and refuses a setup that the account cannot pay
   for, before any signature. An owner address without an account is `owner_account_unfunded`; the message names the
   address to fund. An account that cannot send the starting balance and the fee of the setup above its own reserve, or
   the funding in an issued asset, is `owner_balance_low`; the message gives both amounts and says to add the asset or
   to lower the funding. So is an owner account that the issuer has not authorized to send the asset. An account
   record without a field that the check needs, or with a balance list of another form than Horizon's, is a failed
   read, not a refusal.
2. Has the host's `sign` sign it as the step `set_up_wallet`. The account's own key is random, lives in `complete` only
   and signs the creation once beside the owner. The `owner-sign` element reads the step from its bytes: it shows the
   wallet account, the agent, the asset with its issuer and the funding, and it refuses any transaction that is not
   exactly this setup. The reader builds the setup of what it read again with the one setup builder and takes the
   bytes only when the transaction is the same: its hash covers every byte that the owner signs. `read` reads only
   bytes that also carry the owner's and the new account's signatures over that hash on the named network, each
   under the hint of its key.
3. Saves the signed bytes in the host's journal under `<key>:wallet-setup` and sends them with `send`. They stay saved
   until the service has registered the wallet, so a run that stops in between names the same account again and signs
   no second setup. A result that is unknown is settled first: done when Horizon holds it as successful, sent again
   while its time bound lasts, and replaced only when Horizon holds it as failed or has read past its time bound
   without it.
4. Registers the account for the policy (`native/register` with the installation document and the `policyId`).
5. Asks for the owner's approval of the policy (`native/approval`) and has `sign` sign it as the step `approve_policy`:
   a message, never a transaction. The payload is the base64 UTF-8 text of the message, and the hash its SEP-53 digest.
   The element signs only the exact approval message of its network, shows the wallet account and the hashes of the
   source and the values, and compares them with `data.expected` when the host passes `{policyId, wallet, sourceHash,
   paramsHash}`. The host passes `reviewed: {source, params}`, and `rules` and `tier` when it shows them: the policy that the owner reviewed. It also
   passes `asset: {symbol, issuer}` when the policy pays in another asset than XLM. The
   workflow signs only an approval that states exactly that policy and the wallet account's own configuration (its
   network, route, the reviewed asset and fee ceiling). The server's digests `irHash` and `moduleDigest` and the name of its
   installation, `policyInstance`, are left to the server; a Native wallet enforces none of them. It keeps the signature only when the owner's account
   made it, and confirms the approval with `micro/allocation/confirm`.

So a Native deployment takes two owner signatures: the setup, which also funds the wallet, and the approval. No
funding step follows. The SDK's `updateParams` on a Native wallet is one `approve_policy` signature and no transaction: the
account holds no values, so the service answers the change with the approval message of the new values. The host
passes `installed: {wallet, source, rules, params, tier, asset}`, the policy that the owner reviewed; `asset` is
`{symbol, issuer}` for a wallet of an issued asset and may be left out for a wallet that holds XLM. The workflow signs
only an approval of that policy with the changed params replaced, checked as for the deployment's approval; any
other field or value is refused before a signature.

## Build and test

The package exports JavaScript modules and TypeScript declarations. StrKey decoding, asset contract IDs and network passphrases come from `@stellar/stellar-sdk`. `test:browser` reads the Common Wasm that `scripts/build-contracts.sh` builds. Run these commands from `npm/stellar/`:

```sh
pnpm install --frozen-lockfile --ignore-scripts
pnpm run build:browser
pnpm run test:browser
pnpm --config.ignore-scripts=true pack --dry-run --json
pnpm --config.ignore-scripts=true pack
```

The build regenerates `dist/` from `src/`. Keep the distribution with its source so consumers can install the package with lifecycle scripts disabled. pnpm installs the package from a release tag with a path selector: `github:allowit-hq/allowit-contracts-stellar#vX.Y.Z&path:/npm/stellar`. Signing retains original signed bytes before broadcast, and recovery observes the original transaction.

`customerKeyFromEntropy` encodes caller-supplied entropy. The caller generates entropy and retains the secret. `stellarSignInChallengeTimes` binds the native message and returns its dates. `connectStellarWallet` requires the caller's timestamp-admission capability. The capability must return `true` for admitted dates. HTTP-session freshness rules remain with the consumer.

`adkParamLines` labels draft params with the Core registry and shows amounts in XLM.

Portable bundle encoders require a consumer admission callback. The consumer checks authoring metadata and unresolved inputs. The adapter checks native wire types, selected policy identity, hashes and signatures. A missing callback rejects the export.
