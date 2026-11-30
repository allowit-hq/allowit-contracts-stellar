import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import {Keypair, Networks, TransactionBuilder} from '@stellar/stellar-sdk/base';

// The owner-sign element itself, with the least of a document that it needs and a wallet that counts what it is asked
// to sign. The steps are those of the verifier's fixture (crates/allowit-stellar/src/browser_owner.rs).
class Node extends EventTarget {
  constructor(tag) {
    super();
    this.tag = tag; this.children = []; this.attributes = {}; this.textContent = ''; this.disabled = false;
  }
  setAttribute(name, value) { this.attributes[name] = value; }
  append(...children) {
    for (const child of children) if (typeof child === 'string') this.textContent += child; else this.children.push(child);
  }
  click() { this.dispatchEvent(new Event('click')); }
}
globalThis.HTMLElement = class extends EventTarget {
  isConnected = true;
  replaceChildren(...children) { this.children = children; }
};
globalThis.document = {createElement: tag => new Node(tag)};
globalThis.location ??= {host: 'app.example.test'};

const fixture = JSON.parse(await readFile(new URL('./fixtures/owner-steps.json', import.meta.url), 'utf8'));
const {network, now, accounts} = fixture;
const key = n => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n));
const owner = key(accounts.owner);
const wasmUrl = new URL('../dist/owner-verifier.wasm', import.meta.url);
const horizon = 'https://horizon-testnet.stellar.org';
const json = (body, status = 200) => new Response(JSON.stringify(body), {status});
const record = facts => ({
  account_id: facts.address, sequence: String(facts.sequence),
  thresholds: {low_threshold: facts.lowThreshold, med_threshold: facts.mediumThreshold, high_threshold: facts.highThreshold},
  signers: [...facts.signers.map(s => ({key: s.key, weight: s.weight, type: 'ed25519_public_key'})),
    {key: facts.address, weight: facts.masterWeight, type: 'ed25519_public_key'}],
});

/** Every node under `nodes`, in order. */
const all = nodes => nodes.flatMap(node => [node, ...all(node.children ?? [])]);

/**
 * Mounts the element with `data`, presses "Sign in wallet" and waits for its answer: the event that it emits, how
 * often the wallet was asked to sign, and the status line.
 */
async function press(t, entry, data) {
  const {nativeSetupTransaction} = await import('../dist/native-wallet.js');
  const wallet = key(accounts.wallet);
  const setup = entry.chain.wallet && nativeSetupTransaction({network, owner: owner.publicKey(), sequence: '7', wallet: wallet.publicKey(),
    agent: entry.chain.roles.agent, server: entry.chain.roles.server, funding: 50_000_000n, requestId: 'setup-0001', expiresAt: now - 86_400});
  setup?.sign(owner, wallet);
  const replies = {
    [`${horizon}/accounts/${entry.chain.owner.address}`]: () => json(record(entry.chain.owner)),
    ...(entry.chain.wallet ? {
      [`${horizon}/accounts/${entry.chain.wallet.address}`]: () => json(record(entry.chain.wallet)),
      [`${horizon}/accounts/${entry.chain.wallet.address}/transactions?order=asc&limit=1`]: () => json({_embedded: {records: [{successful: true, envelope_xdr: setup.toXDR()}]}}),
    } : {}),
  };
  t.mock.method(globalThis, 'fetch', async url => {
    const href = String(url instanceof URL ? url.href : url);
    return href === wasmUrl.href ? new Response(await readFile(wasmUrl)) : replies[href]?.() ?? json({}, 404);
  });
  const {ownerSignElement} = await import('../dist/elements/signing.js');
  const element = new (ownerSignElement())();
  element.data = data;
  const sign = all(element.children).find(node => node.tag === 'button' && node.textContent === 'Sign in wallet');
  assert.ok(sign, 'the element shows its sign button');
  const before = signed.length;
  const answer = await new Promise(resolve => {
    for (const type of ['allowit-signed', 'allowit-error']) element.addEventListener(type, event => resolve({type, detail: event.detail}));
    sign.click();
  });
  const status = all(element.children).find(node => node.attributes.role === 'status')?.textContent ?? '';
  return {...answer, asked: signed.length - before, status};
}

// The wallet: it signs what it is given with the owner's key, and records it.
const signed = [];
test.before(() => {
  test.mock.module(new URL('../dist/elements/wallet.js', import.meta.url).href, {namedExports: {
    connectWallet: async () => owner.publicKey(),
    signWalletMessage: async () => assert.fail('no message is signed here'),
    signWalletTransaction: async payload => {
      signed.push(payload);
      const tx = TransactionBuilder.fromXDR(payload, Networks.TESTNET);
      tx.sign(owner);
      return tx.toXDR();
    },
  }});
});

const honest = fixture.cases.filter(entry => !entry.refusal), changed = fixture.cases.filter(entry => entry.refusal);
const data = entry => ({network, owner: owner.publicKey(), step: entry.step, intent: entry.intent,
  summary: [{label: 'Action', value: entry.intent.action}]});

test('the element signs the honest step of every owner action in the wallet, once', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  for (const entry of honest) {
    const answer = await press(t, entry, data(entry));
    assert.equal(answer.type, 'allowit-signed', `${entry.name}: ${answer.detail?.message}`);
    assert.equal(answer.detail.hash, entry.step.hash, entry.name);
    assert.equal(answer.asked, 1, entry.name);
  }
});

test('the wallet never opens for a step with a changed destination, amount or action, and the element says what the step does', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  for (const entry of changed) {
    const answer = await press(t, entry, data(entry));
    assert.equal(answer.asked, 0, `${entry.name}: the wallet was asked to sign`);
    assert.equal(answer.type, 'allowit-error', entry.name);
    assert.equal(answer.detail.code, 'owner_step_differs', entry.name);
    assert.ok(answer.detail.message.includes(entry.refusal), `${entry.name}: ${answer.detail.message}`);
    assert.equal(answer.status, answer.detail.message, entry.name);
    assert.match(answer.status, /Nothing was signed\.$/, entry.name);
  }
});

test('the wallet never opens for a transaction step when the page names no request of the owner', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  for (const entry of [honest.find(e => e.name === 'native return XLM'), honest.find(e => e.name === 'standard create_wallet')]) {
    const answer = await press(t, entry, {network, owner: owner.publicKey(), step: entry.step});
    assert.equal(answer.asked, 0, entry.name);
    assert.equal(answer.type, 'allowit-error', entry.name);
    assert.match(answer.detail.message, /did not say what you asked for with this step.+Nothing was signed\.$/, entry.name);
  }
});
