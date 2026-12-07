import { horizonGet } from './chain-record.js';
import { signedNativeSetupOf } from './native-wallet.js';
/** The refusal of a step that differs from the owner's request, or that the page cannot compare with it. */
export class OwnerStepRefused extends Error {
    code;
    constructor(message, code = 'owner_step_differs') {
        super(message);
        this.code = code;
        this.name = 'OwnerStepRefused';
    }
}
const ACTIONS = ['create_wallet', 'extend', 'fund', 'update_params', 'pause', 'resume', 'return', 'close'];
const KINDS = ['native', 'simple', 'standard', 'custom'];
const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const text = (v) => typeof v === 'string' && v.length > 0 && v.length <= 1_048_576;
const optionalText = (v) => v === undefined || text(v);
/**
 * The owner's intent of host data, copied once: the element verifies and signs for this copy, whatever the host does
 * to its object later. Null for data that is no intent.
 */
export function ownerIntentOf(value) {
    if (!object(value) || !object(value.reviewed))
        return null;
    const { action, owner, walletKind, wallet, installation, agent, amount, codeHash } = value, { source, params, asset } = value.reviewed;
    if (!ACTIONS.includes(action) || !KINDS.includes(walletKind) || !text(owner) || typeof source !== 'string'
        || !object(params) || !optionalText(wallet) || !optionalText(installation) || !optionalText(agent) || !optionalText(amount) || !optionalText(codeHash))
        return null;
    if (asset !== undefined && asset !== null && !(object(asset) && text(asset.symbol) && (asset.issuer === null || text(asset.issuer))))
        return null;
    let values;
    try {
        values = JSON.parse(JSON.stringify(params));
    }
    catch {
        return null;
    }
    return {
        action: action, owner, walletKind: walletKind,
        reviewed: { source, params: values, ...(object(asset) ? { asset: { symbol: asset.symbol, issuer: asset.issuer } } : {}) },
        ...(wallet === undefined ? {} : { wallet }), ...(installation === undefined ? {} : { installation }), ...(agent === undefined ? {} : { agent }),
        ...(amount === undefined ? {} : { amount }), ...(codeHash === undefined ? {} : { codeHash }),
    };
}
const unread = (what) => new OwnerStepRefused(`${what} could not be read from the network, so this step cannot be compared with your request and was not signed. Try again.`, 'network_unavailable');
/** An account of the public ledger history, or a refusal: an account that cannot be read proves nothing. */
async function account(network, address, what, send) {
    const response = await horizonGet(network, `/accounts/${address}`, send);
    const body = response?.ok ? await response.json().catch(() => null) : null;
    if (!object(body) || body.account_id !== address || typeof body.sequence !== 'string' || !/^[0-9]{1,19}$/.test(body.sequence)
        || !object(body.thresholds) || !Array.isArray(body.signers))
        throw unread(what);
    const weight = (v) => Number.isInteger(v) && v >= 0 && v <= 255 ? v : null;
    const low = weight(body.thresholds.low_threshold), medium = weight(body.thresholds.med_threshold), high = weight(body.thresholds.high_threshold);
    const signers = [];
    let master = null;
    for (const signer of body.signers) {
        const signerWeight = object(signer) ? weight(signer.weight) : null;
        if (!object(signer) || typeof signer.key !== 'string' || signerWeight === null)
            throw unread(what);
        // The account's own key is its master key. Every other signer is listed as the ledger names it: the verifier
        // refuses a wallet account with a signer that is no account key.
        if (signer.key === address && signer.type === 'ed25519_public_key')
            master = signerWeight;
        else
            signers.push({ key: signer.key, weight: signerWeight });
    }
    if (low === null || medium === null || high === null || master === null)
        throw unread(what);
    return { address, sequence: body.sequence, masterWeight: master, lowThreshold: low, mediumThreshold: medium, highThreshold: high, signers };
}
/**
 * The roles of a wallet account from its own setup transaction: the first transaction of the account in the public
 * ledger history, which the owner signed. A resume restores only the agent's key of this transaction.
 */
async function setupRoles(network, intent, send) {
    const what = 'The setup transaction of the wallet account';
    const response = await horizonGet(network, `/accounts/${intent.wallet}/transactions?order=asc&limit=1`, send);
    const body = response?.ok ? await response.json().catch(() => null) : null;
    const records = object(body) && object(body._embedded) ? body._embedded.records : null;
    const first = Array.isArray(records) ? records[0] : null;
    if (!object(first) || first.successful !== true || typeof first.envelope_xdr !== 'string')
        throw unread(what);
    // The ledger holds this transaction: it is read with the fee that it paid, whichever host of the rail built it.
    const setup = signedNativeSetupOf(first.envelope_xdr, network, true);
    if (!setup || setup.wallet !== intent.wallet)
        throw unread(what);
    if (setup.owner !== intent.owner)
        throw new OwnerStepRefused('Another account than yours set this wallet account up.');
    return { agent: setup.agent, server: setup.server };
}
/** What the verifier needs from the network for `intent`, read from the public ledger history. */
export async function chainFacts(network, intent, send = fetch) {
    const owner = await account(network, intent.owner, 'Your account', send);
    if (intent.walletKind !== 'native' || intent.wallet === undefined)
        return { owner };
    const [wallet, roles] = await Promise.all([account(network, intent.wallet, 'The wallet account', send), setupRoles(network, intent, send)]);
    return { owner, wallet, roles };
}
const inputLimit = 512 * 1024;
const verifierHash = '212a4921d76945601cb729b3fdaaf4a35045528c59abc01d09967fbd140e4bc7';
let verifier;
async function loadVerifier() {
    const response = await fetch(new URL('./owner-verifier.wasm', import.meta.url));
    if (!response.ok)
        throw new Error('The Stellar owner verifier is unavailable.');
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
const accountJson = (a) => `{"address":${JSON.stringify(a.address)},"sequence":${/^[0-9]{1,19}$/.test(a.sequence) ? a.sequence : '0'},"masterWeight":${JSON.stringify(a.masterWeight)},`
    + `"lowThreshold":${JSON.stringify(a.lowThreshold)},"mediumThreshold":${JSON.stringify(a.mediumThreshold)},"highThreshold":${JSON.stringify(a.highThreshold)},"signers":${JSON.stringify(a.signers.map(s => ({ key: s.key, weight: s.weight })))}}`;
/**
 * Checks a prepared step against the owner's intent and the page's reads, at the present time. Resolves for the step
 * of the owner's request. Rejects with `OwnerStepRefused` (code `owner_step_differs`) and the verifier's text for any
 * other step.
 */
export async function verifyOwnerStep(step, intent, chain) {
    verifier ??= loadVerifier().catch(error => {
        verifier = undefined;
        throw error;
    });
    const module = await verifier;
    const { reviewed } = intent;
    const request = {
        action: intent.action, owner: intent.owner, walletKind: intent.walletKind, source: reviewed.source, params: reviewed.params,
        ...(reviewed.asset ? { asset: { symbol: reviewed.asset.symbol, issuer: reviewed.asset.issuer } } : {}),
        ...(intent.wallet === undefined ? {} : { wallet: intent.wallet }), ...(intent.installation === undefined ? {} : { installation: intent.installation }),
        ...(intent.agent === undefined ? {} : { agent: intent.agent }),
        ...(intent.amount === undefined ? {} : { amount: intent.amount }), ...(intent.codeHash === undefined ? {} : { codeHash: intent.codeHash }),
    };
    const facts = `{"owner":${accountJson(chain.owner)}${chain.wallet ? `,"wallet":${accountJson(chain.wallet)}` : ''}${chain.roles ? `,"roles":${JSON.stringify({ agent: chain.roles.agent, server: chain.roles.server })}` : ''}}`;
    const input = `{"step":${JSON.stringify({ network: step.network, action: step.action, transactionXdr: step.transactionXdr, transactionHash: step.transactionHash, expiresAt: step.expiresAt })},`
        + `"intent":${JSON.stringify(request)},"chain":${facts},"now":${Math.floor(Date.now() / 1000)}}`;
    const bytes = new TextEncoder().encode(input);
    if (bytes.length > inputLimit)
        throw new OwnerStepRefused('The step exceeds the size limit of the check against your request.');
    let address, refusal = '';
    try {
        address = module.owner_input();
        new Uint8Array(module.memory.buffer, address, bytes.length).set(bytes);
        const length = module.owner_verify(bytes.length);
        if (length > 0)
            refusal = new TextDecoder().decode(new Uint8Array(module.memory.buffer, address, length).slice());
        else
            return;
    }
    catch (error) {
        if (error instanceof WebAssembly.RuntimeError)
            verifier = undefined;
        throw error;
    }
    finally {
        if (address !== undefined)
            new Uint8Array(module.memory.buffer, address, Math.max(4096, bytes.length)).fill(0);
    }
    throw new OwnerStepRefused(refusal);
}
