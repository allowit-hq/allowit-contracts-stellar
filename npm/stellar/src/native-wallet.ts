/**
 * The Native wallet of an agent: a new classic account, one for each agent. The owner creates and funds it with one
 * signed transaction. The wallet holds one asset: XLM, or an issued asset whose trustline the same transaction adds.
 * That transaction also sets its signers: the owner alone reaches every threshold, and the agent
 * key and the server pay from it only together. The account's own key is random, signs the creation once and then
 * has weight 0. The agent holds a key and no account.
 *
 * This module builds the setup from the owner's own sequence, reads and sends the signed bytes, and returns the
 * installation document that the server registers. The SDK's owner workflow keeps the signed setup and decides when to
 * send it again or replace it. The server takes no part in the setup.
 */
import {Account, Asset, Keypair, Memo, Operation, StrKey, TransactionBuilder, xdr, type Transaction} from '@stellar/stellar-sdk/base';
import {sha256} from '@noble/hashes/sha256';
import type {ReviewedPolicy, WalletAsset} from '@allowit/core';
import {canonicalNetwork, networkPassphrase} from './networks.js';
import {horizonOrigin} from './chain-record.js';
import {stellarAssetContract} from './stellar-asset.js';
import {refusal} from './refusal.js';

/** The action of the owner step that creates the agent's wallet account. */
export const SET_UP_WALLET = 'set_up_wallet';
/**
 * The action of the owner step that approves the policy of a wallet account. It signs a message and moves nothing.
 * Its payload is the base64 text of the message, as UTF-8, and its hash is the SEP-53 digest of the message.
 */
export const APPROVE_POLICY = 'approve_policy';
/** The typed refusal of a deployment whose policy needs the wallet account of its agent. `details` names the roles. */
export const WALLET_SETUP_REQUIRED = 'wallet_setup_required';
/** The weight of the owner signer: every threshold, alone. */
export const OWNER_WEIGHT = 3;
/** The weight of the agent signer and of the server signer. */
export const AUTOMATED_WEIGHT = 1;
/** The low and medium thresholds: the agent and the server together. */
export const PAYMENT_THRESHOLD = 2;
/** The high threshold: the owner alone. */
export const OWNER_THRESHOLD = 3;
const BASE_RESERVE = 5_000_000n;
/** What the network locks in a wallet account that holds XLM, in stroops: the account and its three signers. */
export const WALLET_RESERVE = 5n * BASE_RESERVE;
/** What the network locks for the trustline of a wallet that holds an issued asset, in stroops. */
export const TRUSTLINE_RESERVE = BASE_RESERVE;
/** The XLM that a new wallet holds above its reserve and its funding, in stroops. It pays the fees of the owner's own steps. */
export const WALLET_FEE_FLOAT = 5_000_000n;
/** The most that one setup funds, in base units of the wallet's asset. */
const MAX_FUNDING = 1_000_000_000_000_000n;
/** The limit of a wallet's trustline: the most that the network holds on one line. */
const TRUSTLINE_LIMIT = '922337203685.4775807';
/** The policy source of a wallet account before its owner approves a policy: transfers in the installed asset. */
const BOOTSTRAP_SOURCE = 'use allowit::prelude::*;\n/// Bootstrap: transfers in the installed asset.\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::operations(ctx, &ctx.params[allowit::OPERATIONS])?;\n    allowit::tokens(ctx, &ctx.params[allowit::TOKENS])?;\n    Ok(())\n}\n';

const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const digest = (text: string) => sha256(new TextEncoder().encode(text));
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * True when `payload` is a transaction envelope of the current form. An envelope of the earlier form has the same
 * transaction hash for the same content, so the hash alone does not tell the two apart; a setup is never one.
 */
function currentEnvelope(payload: string): boolean {
  try {
    return 'v1' in xdr.TransactionEnvelope.fromXDR(payload, 'base64');
  } catch {
    return false;
  }
}

/**
 * The asset that a wallet holds, by its code and its issuer: Core's `WalletAsset`, under the name of this rail's
 * wallet. XLM has no issuer. A policy names its asset this way, and the server's template of a network decides it.
 * This module validates it as a Stellar asset and converts it.
 */
export type NativeWalletAsset = WalletAsset;
/**
 * The issued asset of `asset`, or null for XLM and for no asset. Any other value is refused, and so is an issued
 * asset with the code XLM: every amount of it would read as XLM.
 */
function issuedAsset(asset: NativeWalletAsset | null | undefined): Asset | null {
  if (asset === undefined || asset === null) return null;
  if (!object(asset) || typeof asset.symbol !== 'string' || !/^[A-Za-z0-9]{1,12}$/.test(asset.symbol)
    || (asset.symbol === 'XLM') !== (asset.issuer === null) || (asset.issuer !== null && (typeof asset.issuer !== 'string' || !StrKey.isValidEd25519PublicKey(asset.issuer))))
    throw new Error('The wallet asset is invalid.');
  return asset.issuer === null ? null : new Asset(asset.symbol, asset.issuer);
}
/** The asset of a wallet as its code and issuer. */
const assetOf = (issued: Asset | null): NativeWalletAsset => issued ? {symbol: issued.getCode(), issuer: issued.getIssuer() ?? null} : {symbol: 'XLM', issuer: null};

/** Base units of a decimal amount with at most seven decimals, or null. XLM and every issued asset have seven. */
function stroops(amount: string): bigint | null {
  const match = /^([0-9]{1,12})(?:\.([0-9]{1,7}))?$/.exec(amount);
  return match ? BigInt(match[1]) * 10_000_000n + BigInt((match[2] ?? '').padEnd(7, '0')) : null;
}
/** Decimal text of base units as a person writes it: no trailing zeros. */
const plainDecimal = (units: bigint): string => `${units / 10_000_000n}${units % 10_000_000n ? `.${(units % 10_000_000n).toString().padStart(7, '0').replace(/0+$/, '')}` : ''}`;
/** Decimal text of base units, as an operation amount takes it. */
function decimal(units: bigint): string {
  return `${units / 10_000_000n}.${(units % 10_000_000n).toString().padStart(7, '0')}`;
}

function roles(owner: string, wallet: string, agent: string, server: string): void {
  for (const [name, address] of [['owner', owner], ['wallet', wallet], ['agent', agent], ['server', server]] as const)
    if (!StrKey.isValidEd25519PublicKey(address)) throw new Error(`The ${name} account is invalid.`);
  if (new Set([owner, wallet, agent, server]).size !== 4) throw new Error('The owner, the wallet, the agent and the server must be four accounts.');
}

/**
 * The XLM that a new wallet starts with, in stroops. A wallet that holds XLM starts with its reserve, its fee float and
 * the owner's funding. A wallet that holds an issued asset (`issued`) starts with its reserve, the reserve of its
 * trustline and its fee float: its funding is a payment of that asset.
 */
export function walletStartingBalance(funding: bigint, issued = false): bigint {
  if (funding < 0n || funding > MAX_FUNDING) throw new Error('The funding amount is out of range.');
  return issued ? WALLET_RESERVE + TRUSTLINE_RESERVE + WALLET_FEE_FLOAT : WALLET_RESERVE + WALLET_FEE_FLOAT + funding;
}

/**
 * The installation document of a wallet account, as the server registers it. It is the document of the rail's own
 * setup: the same identity, the bootstrap source and the wallet's asset, which is `asset` or XLM. The server reads the
 * roles from the ledger and refuses a document that the account does not match.
 */
export function nativeWalletConfiguration(network: string, wallet: string, owner: string, agent: string, server: string, asset?: NativeWalletAsset | null | undefined): Record<string, unknown> {
  const id = canonicalNetwork(network);
  if (!id) throw new Error('Select a supported Stellar network.');
  roles(owner, wallet, agent, server);
  const facts = walletFacts(id, wallet, asset);
  return {
    network: id, policyInstance: Array.from(facts.policyInstance), wallet, owner, agent, server,
    route: 'native', language: 'portable',
    params: {operations: {List: [{Str: 'transfer'}]}, tokens: {List: [{Addr: facts.asset}]}},
    asset: facts.asset, assetSymbol: facts.assetSymbol, assetIssuer: facts.assetIssuer, policySource: BOOTSTRAP_SOURCE,
    sourceHash: Array.from(digest(BOOTSTRAP_SOURCE)), moduleDigest: Array.from(new Uint8Array(32)), maxFeeStroops: facts.maxFeeStroops,
  };
}

/** What a wallet account's configuration states of itself: its policy instance, its asset and its fee ceiling. */
function walletFacts(network: string, wallet: string, asset?: NativeWalletAsset | null | undefined) {
  const {symbol, issuer} = assetOf(issuedAsset(asset));
  return {
    policyInstance: digest(`allowit-stellar-native-wallet-v1:${network}:${wallet}`),
    asset: stellarAssetContract(symbol, issuer, networkPassphrase(network)), assetSymbol: symbol, assetIssuer: issuer, maxFeeStroops: 100_000,
  };
}

/**
 * The terms of one wallet setup. `sequence` is the owner's current account sequence, and `expiresAt` a Unix time.
 * `funding` is in base units of the wallet's asset, which is `asset` or XLM.
 */
export interface NativeSetupTerms {network: string; owner: string; sequence: string; wallet: string; agent: string; server: string; funding: bigint; requestId: string; expiresAt: number;
  asset?: NativeWalletAsset | null | undefined}

/**
 * The setup transaction of a wallet account. Its operations are one atomic unit: the creation with the starting
 * balance, the owner signer, the agent signer, and last the server signer with the thresholds and weight 0 for the
 * account's own key. A wallet that holds an issued asset adds its trustline after the creation, and the owner's
 * account then pays the funding in that asset. The owner's account is the source and pays the fee.
 */
export function nativeSetupTransaction(terms: NativeSetupTerms): Transaction {
  if (!/^[A-Za-z0-9._:-]{8,100}$/.test(terms.requestId)) throw new Error('The setup request identity is invalid.');
  return buildSetup(terms, Memo.hash(hex(digest(terms.requestId))));
}
/**
 * The one builder of a setup transaction, for its terms and its memo. `nativeSetupTransaction` builds a new setup
 * with it, and `nativeSetupOf` builds the setup of given bytes again with it: bytes are a setup only when this
 * builder makes exactly them.
 */
function buildSetup({network, owner, sequence, wallet, agent, server, funding, expiresAt, asset}: Omit<NativeSetupTerms, 'requestId'>, memo: Memo, fee = '100'): Transaction {
  const issued = issuedAsset(asset);
  roles(owner, wallet, agent, server);
  if (!/^[0-9]{1,19}$/.test(sequence)) throw new Error('The owner account sequence is invalid.');
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= 0) throw new Error('The setup time bound is invalid.');
  const signer = (ed25519PublicKey: string, weight: number) => ({ed25519PublicKey, weight});
  const builder = new TransactionBuilder(new Account(owner, sequence), {
    fee, networkPassphrase: networkPassphrase(network), timebounds: {minTime: 0, maxTime: expiresAt}, memo,
  })
    .addOperation(Operation.createAccount({destination: wallet, startingBalance: decimal(walletStartingBalance(funding, issued !== null))}));
  if (issued) {
    builder.addOperation(Operation.changeTrust({source: wallet, asset: issued, limit: TRUSTLINE_LIMIT}));
    // The owner's account, the transaction source, pays the asset once the trustline exists.
    if (funding > 0n) builder.addOperation(Operation.payment({destination: wallet, asset: issued, amount: decimal(funding)}));
  }
  return builder
    .addOperation(Operation.setOptions({source: wallet, signer: signer(owner, OWNER_WEIGHT)}))
    .addOperation(Operation.setOptions({source: wallet, signer: signer(agent, AUTOMATED_WEIGHT)}))
    .addOperation(Operation.setOptions({
      source: wallet, masterWeight: 0, lowThreshold: PAYMENT_THRESHOLD, medThreshold: PAYMENT_THRESHOLD, highThreshold: OWNER_THRESHOLD,
      signer: signer(server, AUTOMATED_WEIGHT),
    }))
    .build();
}

/**
 * What a setup transaction does, read from its bytes: the wallet account that it creates, its roles, its XLM starting
 * balance, the asset that it holds and the funding in that asset. Null for any other transaction. The bytes are a
 * setup only when the setup builder makes exactly them from what was read: the same operations in the same encoding,
 * the same fee, sequence, memo and time bound, and nothing else. So a transaction that lacks an operation, adds
 * another, names another signer weight, threshold, source, destination, asset or balance, bids another fee or
 * carries another condition or extension is no setup. `recorded` reads a setup that the ledger holds: another host of
 * the rail builds the same setup with the fee that its owner chose, so the builder then takes the fee of the bytes,
 * the same for each operation and no less than the network's base fee.
 */
export interface NativeSetupFacts {owner: string; wallet: string; agent: string; server: string;
  /** The XLM that the owner's account sends at the creation, in stroops. */
  startingBalance: bigint;
  /** The asset that the wallet holds. */
  asset: NativeWalletAsset;
  /** The owner's funding for the agent's payments, in base units of `asset`. */
  funding: bigint}
export function nativeSetupOf(payload: string, network: string, recorded = false): NativeSetupFacts | null {
  let tx: Transaction;
  try {
    const parsed = TransactionBuilder.fromXDR(payload, networkPassphrase(network));
    if ('innerTransaction' in parsed || !currentEnvelope(payload)) return null;
    tx = parsed;
  } catch {
    return null;
  }
  const [create, ...after] = tx.operations;
  if (create?.type !== 'createAccount' || create.source !== undefined) return null;
  const wallet = create.destination, starting = stroops(create.startingBalance);
  if (starting === null) return null;
  // A wallet of an issued asset: the new account's trustline, with the full limit, and then at most one payment of
  // that asset from the owner's account, the transaction source, to the new account.
  let issued: Asset | null = null, funding: bigint | null = null;
  const trust = after[0];
  if (trust?.type === 'changeTrust') {
    if (trust.source !== wallet || !(trust.line instanceof Asset) || trust.line.isNative() || trust.line.getCode() === 'XLM' || trust.limit !== TRUSTLINE_LIMIT) return null;
    issued = trust.line;
    after.shift();
    const pay = after[0];
    if (pay?.type === 'payment') {
      funding = stroops(pay.amount);
      if (pay.source !== undefined || pay.destination !== wallet || !pay.asset.equals(issued) || funding === null || funding <= 0n || funding > MAX_FUNDING) return null;
      after.shift();
    }
    if (starting !== walletStartingBalance(0n, true)) return null;
  } else if (starting < walletStartingBalance(0n) || starting > walletStartingBalance(MAX_FUNDING)) return null;
  const [first, second, last, ...rest] = after;
  if (rest.length) return null;
  const plain = (op: typeof first, weight: number): string | null => {
    if (op?.type !== 'setOptions' || op.source !== wallet || !op.signer || !('ed25519PublicKey' in op.signer) || op.signer.weight !== weight) return null;
    const other = [op.masterWeight, op.lowThreshold, op.medThreshold, op.highThreshold, op.inflationDest, op.clearFlags, op.setFlags, op.homeDomain];
    const key = op.signer.ed25519PublicKey;
    return typeof key === 'string' && other.every(value => value === undefined) ? key : null;
  };
  const owner = plain(first, OWNER_WEIGHT), agent = plain(second, AUTOMATED_WEIGHT);
  if (owner === null || agent === null || tx.source !== owner) return null;
  if (last?.type !== 'setOptions' || last.source !== wallet || !last.signer || !('ed25519PublicKey' in last.signer) || last.signer.weight !== AUTOMATED_WEIGHT
    || last.masterWeight !== 0 || last.lowThreshold !== PAYMENT_THRESHOLD || last.medThreshold !== PAYMENT_THRESHOLD || last.highThreshold !== OWNER_THRESHOLD
    || [last.inflationDest, last.clearFlags, last.setFlags, last.homeDomain].some(value => value !== undefined)) return null;
  const server = last.signer.ed25519PublicKey;
  if (typeof server !== 'string') return null;
  const facts: NativeSetupFacts = {owner, wallet, agent, server, startingBalance: starting, asset: assetOf(issued), funding: issued ? funding ?? 0n : starting - walletStartingBalance(0n)};
  // The builder makes the setup of these facts again, with the memo, the sequence and the time bound of the bytes.
  // Only the same transaction is a setup: its hash covers every byte that the owner signs.
  try {
    const sequence = BigInt(tx.sequence) - 1n, expiresAt = Number(tx.timeBounds?.maxTime);
    if (sequence < 0n || tx.memo.type !== 'hash') return null;
    const paid = BigInt(tx.fee), count = BigInt(tx.operations.length);
    if (recorded && (paid % count !== 0n || paid / count < 100n)) return null;
    const rebuilt = buildSetup({network, owner, sequence: sequence.toString(), wallet, agent, server, funding: facts.funding, expiresAt, asset: facts.asset}, tx.memo,
      recorded ? (paid / count).toString() : '100');
    return hex(rebuilt.hash()) === hex(tx.hash()) ? facts : null;
  } catch {
    return null;
  }
}

/** The time bound of a transaction of this network, a Unix time: the ledger applies its bytes until then. Null without one. */
export function validUntilOf(payload: string, network: string): number | null {
  try {
    const tx = TransactionBuilder.fromXDR(payload, networkPassphrase(network));
    const until = 'innerTransaction' in tx ? NaN : Number(tx.timeBounds?.maxTime);
    return Number.isSafeInteger(until) && until > 0 ? until : null;
  } catch {
    return null;
  }
}

/** The problem type of Horizon's answer for a resource that it does not hold. */
const HORIZON_NOT_FOUND = 'https://stellar.org/horizon-errors/not_found';
/** Base units of an amount that Horizon reports, or null for another value. */
const reported = (value: unknown): bigint | null => typeof value === 'string' ? stroops(value) : null;
/**
 * What an account can send now of XLM, in stroops: its XLM above its own reserve and what it offers for sale. Null
 * when the account record lacks a field that the reserve and the liabilities need: a partial record could refuse an
 * owner who can pay, or pass one who cannot, so the caller stops as for a failed read.
 */
export function spendableXlm(account: Record<string, unknown>): bigint | null {
  const lines = balanceLines(account);
  const native = lines?.filter(entry => entry.asset_type === 'native');
  const count = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : null;
  if (!native || native.length !== 1) return null;
  const balance = reported(native[0].balance), selling = reported(native[0].selling_liabilities);
  const subentries = count(account.subentry_count), sponsoring = count(account.num_sponsoring), sponsored = count(account.num_sponsored);
  if (balance === null || selling === null || subentries === null || sponsoring === null || sponsored === null) return null;
  // An account cannot have more sponsored entries than it has entries: such a record establishes nothing.
  const entries = 2n + subentries + sponsoring - sponsored;
  if (entries < 0n) return null;
  const spendable = balance - selling - entries * BASE_RESERVE;
  return spendable > 0n ? spendable : 0n;
}
/**
 * The balance lines of an account record, or null when the list is not one that Horizon gives: each entry is an
 * object with its asset type, and a line of an issued asset names its code and its issuer.
 */
function balanceLines(account: Record<string, unknown>): Record<string, unknown>[] | null {
  if (!Array.isArray(account.balances) || !account.balances.every(object)) return null;
  const lines = account.balances as Record<string, unknown>[];
  const issued = (entry: Record<string, unknown>) => entry.asset_type === 'credit_alphanum4' || entry.asset_type === 'credit_alphanum12';
  return lines.every(entry => typeof entry.asset_type === 'string' && (!issued(entry) || (typeof entry.asset_code === 'string' && typeof entry.asset_issuer === 'string'))) ? lines : null;
}
/**
 * What an account can send now of an issued asset, in base units: its balance less what it offers for sale, and 0
 * without a trustline. `frozen` when the issuer has not authorized the account to send the asset: a line that may
 * only maintain its liabilities sends nothing either. Null when the balance list is malformed, when it holds more
 * than one line of the asset, or when the line lacks its balance, its liabilities or its authorization.
 */
function spendableAsset(account: Record<string, unknown>, asset: Asset): bigint | 'frozen' | null {
  const held = balanceLines(account)?.filter(entry => entry.asset_type === asset.getAssetType() && entry.asset_code === asset.getCode() && entry.asset_issuer === asset.getIssuer());
  if (!held || held.length > 1) return null;
  if (!held.length) return 0n;
  const balance = reported(held[0].balance), selling = reported(held[0].selling_liabilities);
  if (balance === null || selling === null || typeof held[0].is_authorized !== 'boolean') return null;
  if (!held[0].is_authorized) return 'frozen';
  return balance > selling ? balance - selling : 0n;
}

/** The roles and funding of a Native wallet account's setup. */
export interface NativeSetupInput {
  network: string;
  /** The owner's account. It pays for the setup and signs it. */
  owner: string;
  /** The agent's public key. */
  agent: string;
  /** The server's signer account. */
  server: string;
  /** The amount of the wallet's asset that the wallet holds for the agent's payments, as decimal text with at most seven decimals. */
  amount: string;
  /** The asset that the wallet holds, from the policy that the owner reviewed. Without one the wallet holds XLM. */
  asset?: NativeWalletAsset | null | undefined;
  fetch?: typeof fetch;
}
/** A setup prepared for the owner's signature. */
export interface PreparedNativeSetup {
  /** The account that the setup creates. */
  wallet: string;
  /** The step that the owner's wallet signs: the exact setup transaction. */
  step: {action: string; payload: string; hash: string; expiresAt: number};
  /**
   * Checks that `ownerSigned` is this transaction with the owner's one signature, and adds the new account's own
   * signature. Returns the signed bytes to send. The account's key lives in this object only and is never stored.
   */
  complete(ownerSigned: string): string;
}

/** True when a decorated signature is `account`'s signature over `digest`, with the hint that the network matches to that key. */
function signs(account: string, digest: ReturnType<Transaction['hash']>, decorated: Transaction['signatures'][number]): boolean {
  const key = Keypair.fromPublicKey(account);
  return hex(decorated.hint.value) === hex(key.signatureHint()) && key.verify(digest, decorated.signature.value);
}

/**
 * Prepares the setup of the wallet account of an agent: one transaction from the owner's own sequence. The account's
 * own key is random; it signs the creation once, beside the owner, in `complete`.
 *
 * It first reads the owner's account, and refuses before any signature a setup that the account cannot pay for. An
 * owner address without an account on the network is `owner_account_unfunded`. An account that cannot send the XLM
 * that the wallet starts with and the fee of the setup, or the funding in an issued asset, is `owner_balance_low`.
 * Each refusal is a `StepRefusal` with that code, and its message says what the owner does next.
 */
export async function prepareNativeSetup({network, owner, agent, server, amount, asset, fetch: send = fetch}: NativeSetupInput): Promise<PreparedNativeSetup> {
  const id = canonicalNetwork(network), base = horizonOrigin(network);
  if (!id || !base) throw new Error('Select a supported Stellar network.');
  const funding = stroops(amount);
  if (funding === null) throw new Error(`Enter an amount of ${assetOf(issuedAsset(asset)).symbol} with at most seven decimals.`);
  const passphrase = networkPassphrase(id);
  const issued = issuedAsset(asset);
  const read = await send(`${base}/accounts/${owner}`, {headers: {Accept: 'application/json'}, signal: AbortSignal.timeout(15_000)}).catch(() => null);
  // The network holds no account for an address that never received funds: Horizon answers 404 with its own
  // not_found problem type. Any other 404, such as a proxy's, is a failed read.
  if (read?.status === 404) {
    const problem: unknown = await read.json().catch(() => null);
    if (object(problem) && problem.status === 404 && problem.type === HORIZON_NOT_FOUND)
      throw refusal('owner_account_unfunded', `The network holds no account for the owner address. Send XLM to ${owner} to create the account, then set up the wallet again.`);
    throw new Error('The owner account could not be read from the network.');
  }
  const account: unknown = read?.ok ? await read.json().catch(() => null) : null;
  if (!object(account) || account.account_id !== owner || typeof account.sequence !== 'string' || !/^[0-9]{1,19}$/.test(account.sequence))
    throw new Error('The owner account could not be read from the network.');
  // The setup key is random and lives in this object only. Nothing stores, derives or recovers it.
  const setupKey = Keypair.random(), wallet = setupKey.publicKey();
  const requestId = `wallet-${hex(setupKey.rawPublicKey()).slice(0, 32)}`;
  const tx = nativeSetupTransaction({network: id, owner, sequence: account.sequence, wallet, agent, server, funding, requestId, expiresAt: Math.floor(Date.now() / 1000) + 300, asset});
  const hash = hex(tx.hash()), expiresAt = Number(tx.timeBounds?.maxTime);
  // The owner's account pays what the wallet starts with and the fee of this transaction, and keeps its own reserve.
  // A record without every field that the check needs establishes nothing: the setup stops as a failed read.
  const unread = () => new Error('The balance of the owner account could not be read from the network.');
  const spendable = spendableXlm(account), starting = walletStartingBalance(funding, issued !== null), fee = BigInt(tx.fee), needed = starting + fee;
  if (spendable === null) throw unread();
  if (spendable < needed) {
    const parts = issued
      ? `${plainDecimal(WALLET_RESERVE + TRUSTLINE_RESERVE)} XLM that the network locks in the wallet and its ${issued.getCode()} trustline, ${plainDecimal(WALLET_FEE_FLOAT)} XLM for network fees and ${plainDecimal(fee)} XLM of setup fee`
      : `${plainDecimal(funding)} XLM of funding, ${plainDecimal(WALLET_RESERVE)} XLM that the network locks in the wallet, ${plainDecimal(WALLET_FEE_FLOAT)} XLM for the fees of your own steps and ${plainDecimal(fee)} XLM of setup fee`;
    throw refusal('owner_balance_low', `The owner account can spend ${plainDecimal(spendable)} XLM above its own reserve, and this setup needs ${plainDecimal(needed)} XLM: ${parts}. Add XLM to the owner account${issued ? '' : ' or lower the funding'}, then set up the wallet again.`);
  }
  // The owner's account also pays the funding of a wallet of an issued asset. The issuer of an asset pays it without a balance.
  if (issued && funding > 0n && issued.getIssuer() !== owner) {
    const held = spendableAsset(account, issued);
    if (held === null) throw unread();
    if (held === 'frozen')
      throw refusal('owner_balance_low', `The issuer of ${issued.getCode()} has not authorized the owner account to send it, so the owner account cannot fund this wallet. Ask the issuer to authorize the account, or set up the wallet with funding 0 and fund it from another account.`);
    if (held < funding)
      throw refusal('owner_balance_low', `The owner account can send ${plainDecimal(held)} ${issued.getCode()}, and this setup funds the wallet with ${plainDecimal(funding)} ${issued.getCode()}. Add ${issued.getCode()} to the owner account or lower the funding, then set up the wallet again.`);
  }
  return {
    wallet,
    step: {action: SET_UP_WALLET, payload: tx.toXDR(), hash, expiresAt},
    complete(ownerSigned: string): string {
      const signed = TransactionBuilder.fromXDR(ownerSigned, passphrase);
      if ('innerTransaction' in signed || !currentEnvelope(ownerSigned) || hex(signed.hash()) !== hash)
        throw refusal('wallet_signed_other_transaction', 'The wallet returned another transaction, or another envelope form, than this setup. Sign the setup again.');
      if (signed.signatures.length !== 1)
        throw refusal('wallet_signing_failed', `The wallet returned the setup with ${signed.signatures.length} signatures, and it takes the owner account's one signature. Sign the setup again.`);
      // The one signature must be the owner's: the transaction hash leaves signatures out, so another key's signature
      // would pass the check above and the network would refuse the setup. The bytes show that the owner's signature
      // is absent; they do not show who signed.
      if (!signs(owner, signed.hash(), signed.signatures[0]))
        throw refusal('wallet_signing_failed', 'The signature that the wallet returned is not the owner account\'s signature of this setup. Select the owner account in the wallet and sign again.');
      signed.sign(setupKey);
      return signed.toXDR();
    },
  };
}

/**
 * What differs between the setup that `payload` is and the wallet account that the owner asked for: a text for the
 * owner, or null when the setup is the owner's request. `payload` is a setup of this network; a caller checks that
 * first. The owner's account pays the setup, the agent's key becomes the wallet's agent signer, and the wallet holds
 * `asset` and starts with `amount` of it for the agent's payments.
 */
export function nativeSetupDifference(setup: NativeSetupFacts, asked: {owner: string; agent: string | undefined; amount?: string | undefined; asset?: NativeWalletAsset | null | undefined}): string | null {
  const wanted = assetOf(issuedAsset(asked.asset));
  if (setup.owner !== asked.owner) return `The step sets the wallet account up from the account ${setup.owner}, not from your account ${asked.owner}.`;
  // The agent's key can pay with the server: a setup is compared only with an agent key that the owner reviewed.
  if (asked.agent === undefined) return `The step sets the wallet account up for the agent key ${setup.agent}. This page named no agent key that you reviewed.`;
  if (setup.agent !== asked.agent) return `The step sets the wallet account up for the agent key ${setup.agent}. You asked for the agent key ${asked.agent}.`;
  if (setup.asset.symbol !== wanted.symbol || setup.asset.issuer !== wanted.issuer) return `The step sets up a wallet account that holds ${assetLabel(setup.asset)}. You asked for ${assetLabel(wanted)}.`;
  const amount = asked.amount === undefined ? 0n : stroops(asked.amount);
  if (amount === null || setup.funding !== amount) return `The step funds the wallet account with ${plainDecimal(setup.funding)} ${setup.asset.symbol}. You asked for ${asked.amount ?? '0'} ${wanted.symbol}.`;
  return null;
}

/**
 * What signed setup bytes are: their hash, their roles, the asset of their wallet, the amount of that asset that they
 * fund it with, as decimal text, and their own time bound. Null for bytes that are no setup of this network. The
 * signed bytes decide; saved metadata is unsigned. `recorded` reads a setup of the ledger history with the fee that it
 * paid (`nativeSetupOf`).
 */
export function signedNativeSetupOf(signedPayload: string, network: string, recorded = false): {hash: string; owner: string; wallet: string; agent: string; server: string; validUntil: number; asset: NativeWalletAsset; amount: string} | null {
  const id = canonicalNetwork(network);
  const setup = id ? nativeSetupOf(signedPayload, id, recorded) : null;
  if (!id || !setup) return null;
  try {
    const tx = TransactionBuilder.fromXDR(signedPayload, networkPassphrase(id));
    if ('innerTransaction' in tx) return null;
    const validUntil = Number(tx.timeBounds?.maxTime);
    if (!Number.isSafeInteger(validUntil) || validUntil <= 0) return null;
    // Signed setup bytes carry exactly two signatures over their hash on this network: the owner's and the new
    // account's own. Bytes without them, or signed for another network, are no signed setup of this network.
    const digest = tx.hash(), signedBy = (account: string) => tx.signatures.filter(s => signs(account, digest, s)).length === 1;
    if (tx.signatures.length !== 2 || !signedBy(setup.owner) || !signedBy(setup.wallet)) return null;
    return {hash: hex(tx.hash()), owner: setup.owner, wallet: setup.wallet, agent: setup.agent, server: setup.server, validUntil, asset: setup.asset, amount: plainDecimal(setup.funding)};
  } catch {
    return null;
  }
}

/**
 * The asset of the funding step of a Native wallet, as the server builds it: an unsigned envelope of the current form,
 * no memo, and one payment from the transaction's own account. Null for any other payload.
 */
function nativeFundingAssetOf(payload: string, network: string): Asset | null {
  const id = canonicalNetwork(network);
  if (!id || !currentEnvelope(payload)) return null;
  try {
    const tx = TransactionBuilder.fromXDR(payload, networkPassphrase(id));
    if ('innerTransaction' in tx || tx.signatures.length !== 0 || tx.memo.type !== 'none' || tx.operations.length !== 1) return null;
    const [op] = tx.operations;
    return op.type === 'payment' && op.source === undefined ? op.asset : null;
  } catch {
    return null;
  }
}
/** An asset as an owner reads it: its code, and its issuer for an issued asset. */
const assetLabel = (asset: NativeWalletAsset) => asset.issuer === null ? asset.symbol : `${asset.symbol} of ${asset.issuer}`;

/**
 * Checks the asset of a Native wallet's bytes against `asset`, the asset of the reviewed policy, or XLM without one:
 * Core's `keypairSetup.checkAsset`. `payload` is signed setup bytes, which must set up a wallet of that asset, or the
 * funding step that the server prepared, which must pay the wallet in it, in the encoding that the rail builds. Throws
 * an error whose `code` is `asset_mismatch` otherwise, for a payload that is neither, and when `asset` is no Stellar
 * asset. The check is of the asset only. It signs and sends nothing, and its texts say nothing of the steps before it:
 * the SDK also calls it on a setup that the owner has just signed.
 */
export function checkNativeAsset(payload: string, network: string, asset?: NativeWalletAsset | null | undefined): void {
  const refused = (message: string) => refusal('asset_mismatch', message);
  let issued: Asset | null;
  try {
    issued = issuedAsset(asset);
  } catch {
    throw refused('The asset of the reviewed policy is not a Stellar asset. This check sent nothing; a saved setup stays saved.');
  }
  const expected = assetOf(issued);
  const setup = signedNativeSetupOf(payload, network);
  if (setup) {
    if (setup.asset.symbol !== expected.symbol || setup.asset.issuer !== expected.issuer)
      throw refused(`The signed wallet setup is for ${assetLabel(setup.asset)}, and the reviewed policy pays in ${assetLabel(expected)}. It stays saved; resume the policy of that setup.`);
    return;
  }
  const funding = nativeFundingAssetOf(payload, network);
  if (!funding) throw refused('These bytes are neither a signed wallet setup nor a wallet funding step of this network, so their asset cannot be read. This check sent nothing; a saved setup stays saved.');
  const builds = issued ?? Asset.native();
  if (!funding.equals(builds) || funding.getAssetType() !== builds.getAssetType())
    throw refused(`The funding step pays in ${assetLabel(assetOf(funding.isNative() ? null : funding))}, and the reviewed policy pays in ${assetLabel(expected)}. This funding step is unsigned; do not sign it.`);
}

/** Sends signed setup bytes to Horizon. The ledger of the successful transaction, or null without a certain answer. */
export async function sendNativeSetup(network: string, signedPayload: string, hash: string, send: typeof fetch = fetch): Promise<number | null> {
  const base = horizonOrigin(network);
  if (!base) return null;
  const sent = await send(`${base}/transactions`, {
    method: 'POST', headers: {Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded'},
    body: `tx=${encodeURIComponent(signedPayload)}`, signal: AbortSignal.timeout(60_000),
  }).catch(() => null);
  const record: unknown = sent?.ok ? await sent.json().catch(() => null) : null;
  return object(record) && record.hash === hash && record.successful === true && Number.isSafeInteger(record.ledger) ? record.ledger as number : null;
}

/** The SEP-53 digest of a wallet message, as lowercase hexadecimal. */
export function messageDigest(message: string): string {
  return hex(digest(`Stellar Signed Message:\n${message}`));
}

/** Canonical text of a JSON value: object keys in code-unit order at every level. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (object(value)) return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  return JSON.stringify(value) ?? 'null';
}

const APPROVAL_TITLE = 'AllowIt Native policy approval v1';
/** What a policy approval message approves: the policy and its revision, the wallet account, the source and the values. */
export interface PolicyApproval {policyId: string; revision: number; network: string; wallet: string; source: string; sourceHash: string; paramsHash: string;
  /** Every value that the owner approves, by param. */
  params: Record<string, unknown>;
  /** The ordered rules of the policy, as the message states them. */
  rules: unknown;
  /** Every field of the message, as the owner's wallet signs it. */
  fields: Record<string, unknown>}
/**
 * Reads the exact text of a policy approval of `network`: its title line, then the canonical JSON of the approval.
 * Any other text is null: another title, a text that is not the canonical form of its own content, another
 * network or route, or a source or values whose hash differs from the hash that the message states.
 */
export function policyApproval(message: unknown, network: string): PolicyApproval | null {
  const id = canonicalNetwork(network);
  if (typeof message !== 'string' || !id || message.length > 262_144) return null;
  const at = message.indexOf('\n');
  if (at < 0 || message.slice(0, at) !== APPROVAL_TITLE) return null;
  const text = message.slice(at + 1);
  let value: unknown;
  try {value = JSON.parse(text);} catch {return null;}
  if (!object(value) || canonical(value) !== text) return null;
  const {policyId, revision, wallet, source, sourceHash, paramsHash, params, rules} = value;
  if (value.version !== 1 || value.route !== 'native' || value.network !== id || typeof policyId !== 'string' || !policyId || policyId.length > 128
    || !Number.isSafeInteger(revision) || (revision as number) <= 0 || typeof wallet !== 'string' || !StrKey.isValidEd25519PublicKey(wallet)
    || typeof source !== 'string' || typeof sourceHash !== 'string' || hex(digest(source)) !== sourceHash
    || typeof paramsHash !== 'string' || !object(params) || hex(digest(canonical(params))) !== paramsHash) return null;
  return {policyId, revision: revision as number, network: id, wallet, source, sourceHash, paramsHash, params, rules, fields: value};
}

/**
 * The policy that the owner reviewed before an approval is Core's `ReviewedPolicy`: its exact source and every value,
 * its ordered rules and its tier when the host states them, and the asset that it pays in, which is XLM without one.
 */
export type {ReviewedPolicy};
/**
 * The fields of an approval that the server derives for its own records: its digests of the source and the name of
 * its installation. A Native wallet enforces none of them.
 */
const SERVER_FIELDS = new Set(['irHash', 'moduleDigest', 'policyInstance']);
/**
 * Whether a policy approval of `wallet` is exactly what the owner reviewed. Every field that the wallet signs is
 * checked: the policy and its revision come from the service; the source, rules, values and tier must be the
 * reviewed ones; the network, wallet, route, asset and fee ceiling must be the wallet account's own configuration,
 * as its setup made it for the asset of the reviewed policy. The server's digests of the source and the name of its
 * installation are left to the server. Any other field, or any other value, is refused, and so is a reviewed policy
 * whose asset is no asset.
 */
export function nativeApprovalHolds(approval: PolicyApproval, wallet: string, reviewed: ReviewedPolicy): boolean {
  let own: ReturnType<typeof walletFacts>;
  try {
    own = walletFacts(approval.network, wallet, reviewed.asset);
  } catch {
    return false;
  }
  const expected: Record<string, unknown> = {
    version: 1, policyId: approval.policyId, revision: approval.revision, network: approval.network, wallet, route: 'native',
    asset: own.asset, assetSymbol: own.assetSymbol, assetIssuer: own.assetIssuer, maxFeeStroops: own.maxFeeStroops,
    source: reviewed.source, sourceHash: hex(digest(reviewed.source)), params: reviewed.params,
    rules: reviewed.rules === undefined ? approval.fields.rules : reviewed.rules,
    paramsHash: hex(digest(canonical(reviewed.params))), language: approval.fields.language,
    tier: reviewed.tier === undefined ? approval.fields.tier : reviewed.tier,
  };
  const keys = Object.keys(approval.fields).filter(key => !SERVER_FIELDS.has(key));
  // Only the fields of `expected` itself count: a name that every object inherits is no field of an approval.
  return keys.length === Object.keys(expected).length && keys.every(key => Object.hasOwn(expected, key) && canonical(approval.fields[key]) === canonical(expected[key]))
    && typeof approval.fields.language === 'string' && /^[a-z0-9-]{1,64}$/.test(approval.fields.language);
}
/** The step that asks the owner's wallet to approve a policy. It signs the message and moves nothing. */
export function approvalStep(message: string, now = Date.now()): {action: string; payload: string; hash: string; expiresAt: number} {
  const bytes = new TextEncoder().encode(message);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return {action: APPROVE_POLICY, payload: btoa(binary), hash: messageDigest(message), expiresAt: Math.floor(now / 1000) + 300};
}
/** The message of an approval step, or null when the payload is no UTF-8 text or differs from the step's hash. */
export function approvalMessage(step: {payload: string; hash: string}): string | null {
  try {
    const message = new TextDecoder('utf-8', {fatal: true}).decode(Uint8Array.from(atob(step.payload), c => c.charCodeAt(0)));
    return messageDigest(message) === step.hash ? message : null;
  } catch {
    return null;
  }
}
