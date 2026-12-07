/**
 * The check of an owner step against what the owner asked for, before the wallet opens.
 *
 * The page gives the step that the service prepared and the owner's intent (Core's `OwnerIntent`, from the owner's own
 * input). This module reads the owner's account, and for a wallet account that account and its own setup transaction,
 * from the public ledger history, never from the service. The verifier (the rail's native validator, built for the
 * browser) then builds the owner's action from the intent and those reads and compares the step with it. A step that
 * differs is refused with the code `owner_step_differs` and a text that says what the step does.
 */
import type {OwnerIntent, OwnerIntentAction, WalletKindId} from '@allowit/core';
import {horizonGet} from './chain-record.js';
import {signedNativeSetupOf} from './native-wallet.js';

/** The fields of the owner step that the verifier reads. `network` is the canonical network id of the page. */
export interface VerifierStep {
  network: string;
  action: string;
  transactionXdr: string;
  transactionHash: string;
  expiresAt: number;
}
/** An account as the ledger holds it. `sequence` is decimal text: a sequence number exceeds a JavaScript number. */
export interface AccountFacts {
  address: string;
  sequence: string;
  masterWeight: number;
  lowThreshold: number;
  mediumThreshold: number;
  highThreshold: number;
  signers: {key: string; weight: number}[];
}
/** What the page read from the network for one step. */
export interface ChainFacts {
  owner: AccountFacts;
  /** The wallet account of a Native wallet. */
  wallet?: AccountFacts;
  /** The roles of a Native wallet, as its own setup transaction names them. */
  roles?: {agent: string; server: string};
}

/** The refusal of a step that differs from the owner's request, or that the page cannot compare with it. */
export class OwnerStepRefused extends Error {
  constructor(message: string, readonly code: 'owner_step_differs' | 'network_unavailable' = 'owner_step_differs') {
    super(message);
    this.name = 'OwnerStepRefused';
  }
}

const ACTIONS: readonly OwnerIntentAction[] = ['create_wallet', 'extend', 'fund', 'update_params', 'pause', 'resume', 'return', 'close'];
const KINDS: readonly WalletKindId[] = ['native', 'simple', 'standard', 'custom'];
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 1_048_576;
const optionalText = (v: unknown): v is string | undefined => v === undefined || text(v);

/**
 * The owner's intent of host data, copied once: the element verifies and signs for this copy, whatever the host does
 * to its object later. Null for data that is no intent.
 */
export function ownerIntentOf(value: unknown): OwnerIntent | null {
  if (!object(value) || !object(value.reviewed)) return null;
  const {action, owner, walletKind, wallet, installation, agent, amount, codeHash} = value, {source, params, asset} = value.reviewed;
  if (!ACTIONS.includes(action as OwnerIntentAction) || !KINDS.includes(walletKind as WalletKindId) || !text(owner) || typeof source !== 'string'
    || !object(params) || !optionalText(wallet) || !optionalText(installation) || !optionalText(agent) || !optionalText(amount) || !optionalText(codeHash)) return null;
  if (asset !== undefined && asset !== null && !(object(asset) && text(asset.symbol) && (asset.issuer === null || text(asset.issuer)))) return null;
  let values: OwnerIntent['reviewed']['params'];
  try {
    values = JSON.parse(JSON.stringify(params)) as OwnerIntent['reviewed']['params'];
  } catch {
    return null;
  }
  return {
    action: action as OwnerIntentAction, owner, walletKind: walletKind as WalletKindId,
    reviewed: {source, params: values, ...(object(asset) ? {asset: {symbol: asset.symbol as string, issuer: asset.issuer as string | null}} : {})},
    ...(wallet === undefined ? {} : {wallet}), ...(installation === undefined ? {} : {installation}), ...(agent === undefined ? {} : {agent}),
    ...(amount === undefined ? {} : {amount}), ...(codeHash === undefined ? {} : {codeHash}),
  };
}

const unread = (what: string) => new OwnerStepRefused(`${what} could not be read from the network, so this step cannot be compared with your request and was not signed. Try again.`, 'network_unavailable');

/** An account of the public ledger history, or a refusal: an account that cannot be read proves nothing. */
async function account(network: string, address: string, what: string, send: typeof fetch): Promise<AccountFacts> {
  const response = await horizonGet(network, `/accounts/${address}`, send);
  const body: unknown = response?.ok ? await response.json().catch(() => null) : null;
  if (!object(body) || body.account_id !== address || typeof body.sequence !== 'string' || !/^[0-9]{1,19}$/.test(body.sequence)
    || !object(body.thresholds) || !Array.isArray(body.signers)) throw unread(what);
  const weight = (v: unknown) => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 255 ? v as number : null;
  const low = weight(body.thresholds.low_threshold), medium = weight(body.thresholds.med_threshold), high = weight(body.thresholds.high_threshold);
  const signers: {key: string; weight: number}[] = [];
  let master: number | null = null;
  for (const signer of body.signers) {
    const signerWeight = object(signer) ? weight(signer.weight) : null;
    if (!object(signer) || typeof signer.key !== 'string' || signerWeight === null) throw unread(what);
    // The account's own key is its master key. Every other signer is listed as the ledger names it: the verifier
    // refuses a wallet account with a signer that is no account key.
    if (signer.key === address && signer.type === 'ed25519_public_key') master = signerWeight;
    else signers.push({key: signer.key, weight: signerWeight});
  }
  if (low === null || medium === null || high === null || master === null) throw unread(what);
  return {address, sequence: body.sequence, masterWeight: master, lowThreshold: low, mediumThreshold: medium, highThreshold: high, signers};
}

/**
 * The roles of a wallet account from its own setup transaction: the first transaction of the account in the public
 * ledger history, which the owner signed. A resume restores only the agent's key of this transaction.
 */
async function setupRoles(network: string, intent: OwnerIntent, send: typeof fetch): Promise<{agent: string; server: string}> {
  const what = 'The setup transaction of the wallet account';
  const response = await horizonGet(network, `/accounts/${intent.wallet}/transactions?order=asc&limit=1`, send);
  const body: unknown = response?.ok ? await response.json().catch(() => null) : null;
  const records = object(body) && object(body._embedded) ? body._embedded.records : null;
  const first: unknown = Array.isArray(records) ? records[0] : null;
  if (!object(first) || first.successful !== true || typeof first.envelope_xdr !== 'string') throw unread(what);
  // The ledger holds this transaction: it is read with the fee that it paid, whichever host of the rail built it.
  const setup = signedNativeSetupOf(first.envelope_xdr, network, true);
  if (!setup || setup.wallet !== intent.wallet) throw unread(what);
  if (setup.owner !== intent.owner) throw new OwnerStepRefused('Another account than yours set this wallet account up.');
  return {agent: setup.agent, server: setup.server};
}

/** What the verifier needs from the network for `intent`, read from the public ledger history. */
export async function chainFacts(network: string, intent: OwnerIntent, send: typeof fetch = fetch): Promise<ChainFacts> {
  const owner = await account(network, intent.owner, 'Your account', send);
  if (intent.walletKind !== 'native' || intent.wallet === undefined) return {owner};
  const [wallet, roles] = await Promise.all([account(network, intent.wallet, 'The wallet account', send), setupRoles(network, intent, send)]);
  return {owner, wallet, roles};
}

type Verifier = {
  memory: WebAssembly.Memory;
  owner_input: () => number;
  owner_verify: (length: number) => number;
};

const inputLimit = 512 * 1024;
const verifierHash = 'd48d64f89d406ee73869fdfe1cfdac298ea062e0be5bb0d66d653857ca03d85e';
let verifier: Promise<Verifier> | undefined;

async function loadVerifier(): Promise<Verifier> {
  const response = await fetch(new URL('./owner-verifier.wasm', import.meta.url));
  if (!response.ok) throw new Error('The Stellar owner verifier is unavailable.');
  const wasm = await response.arrayBuffer();
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', wasm));
  if (Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('') !== verifierHash) {
    throw new Error('The Stellar owner verifier differs from the reviewed artifact.');
  }
  const { instance } = await WebAssembly.instantiate(wasm);
  const { memory, owner_input, owner_verify } = instance.exports;
  if (!(memory instanceof WebAssembly.Memory) || typeof owner_input !== 'function' || typeof owner_verify !== 'function') {
    throw new Error('Invalid Stellar owner verifier.');
  }
  return {
    memory,
    owner_input: () => Number(owner_input()),
    owner_verify: length => Number(owner_verify(length)),
  };
}

/** The account as the verifier reads it. The sequence number is written as a JSON integer of any size. */
const accountJson = (a: AccountFacts) => `{"address":${JSON.stringify(a.address)},"sequence":${/^[0-9]{1,19}$/.test(a.sequence) ? a.sequence : '0'},"masterWeight":${JSON.stringify(a.masterWeight)},`
  + `"lowThreshold":${JSON.stringify(a.lowThreshold)},"mediumThreshold":${JSON.stringify(a.mediumThreshold)},"highThreshold":${JSON.stringify(a.highThreshold)},"signers":${JSON.stringify(a.signers.map(s => ({key: s.key, weight: s.weight})))}}`;

/**
 * Checks a prepared step against the owner's intent and the page's reads, at the present time. Resolves for the step
 * of the owner's request. Rejects with `OwnerStepRefused` (code `owner_step_differs`) and the verifier's text for any
 * other step.
 */
export async function verifyOwnerStep(step: VerifierStep, intent: OwnerIntent, chain: ChainFacts): Promise<void> {
  verifier ??= loadVerifier().catch(error => {
    verifier = undefined;
    throw error;
  });
  const module = await verifier;
  const {reviewed} = intent;
  const request = {
    action: intent.action, owner: intent.owner, walletKind: intent.walletKind, source: reviewed.source, params: reviewed.params,
    ...(reviewed.asset ? {asset: {symbol: reviewed.asset.symbol, issuer: reviewed.asset.issuer}} : {}),
    ...(intent.wallet === undefined ? {} : {wallet: intent.wallet}), ...(intent.installation === undefined ? {} : {installation: intent.installation}),
    ...(intent.agent === undefined ? {} : {agent: intent.agent}),
    ...(intent.amount === undefined ? {} : {amount: intent.amount}), ...(intent.codeHash === undefined ? {} : {codeHash: intent.codeHash}),
  };
  const facts = `{"owner":${accountJson(chain.owner)}${chain.wallet ? `,"wallet":${accountJson(chain.wallet)}` : ''}${chain.roles ? `,"roles":${JSON.stringify({agent: chain.roles.agent, server: chain.roles.server})}` : ''}}`;
  const input = `{"step":${JSON.stringify({network: step.network, action: step.action, transactionXdr: step.transactionXdr, transactionHash: step.transactionHash, expiresAt: step.expiresAt})},`
    + `"intent":${JSON.stringify(request)},"chain":${facts},"now":${Math.floor(Date.now() / 1000)}}`;
  const bytes = new TextEncoder().encode(input);
  if (bytes.length > inputLimit) throw new OwnerStepRefused('The step exceeds the size limit of the check against your request.');
  let address: number | undefined, refusal = '';
  try {
    address = module.owner_input();
    new Uint8Array(module.memory.buffer, address, bytes.length).set(bytes);
    const length = module.owner_verify(bytes.length);
    if (length > 0) refusal = new TextDecoder().decode(new Uint8Array(module.memory.buffer, address, length).slice());
    else return;
  } catch (error) {
    if (error instanceof WebAssembly.RuntimeError) verifier = undefined;
    throw error;
  } finally {
    if (address !== undefined) new Uint8Array(module.memory.buffer, address, Math.max(4096, bytes.length)).fill(0);
  }
  throw new OwnerStepRefused(refusal);
}
