import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import {Asset, Keypair, Networks, TransactionBuilder} from '@stellar/stellar-sdk/base';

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
const json = (body, status = 200) => new Response(JSON.stringify(body), {status});
/** Every node under `nodes`, in order. */
const all = nodes => nodes.flatMap(node => [node, ...all(node.children ?? [])]);

/**
 * Mounts the element with `data`, presses "Sign in wallet" and waits for its answer: the event that it emits, how
 * often the wallet was asked to sign, and the status line.
 */
async function press(t, entry, data, label = 'Sign in wallet') {
  // The fixture holds what the public ledger history answers for the reads of the case.
  const replies = Object.fromEntries(Object.entries(entry.reads).map(([url, body]) => [url, () => json(body)]));
  t.mock.method(globalThis, 'fetch', async url => {
    const href = String(url instanceof URL ? url.href : url);
    return href === wasmUrl.href ? new Response(await readFile(wasmUrl)) : replies[href]?.() ?? json({}, 404);
  });
  const {ownerSignElement} = await import('../dist/elements/signing.js');
  const element = mounted = new (ownerSignElement())();
  element.data = data;
  const sign = all(element.children).find(node => node.tag === 'button' && node.textContent === label);
  assert.ok(sign, 'the element shows its sign button');
  const before = signed.length;
  const answer = await new Promise(resolve => {
    for (const type of ['allowit-signed', 'allowit-error']) element.addEventListener(type, event => resolve({type, detail: event.detail}));
    sign.click();
  });
  const status = all(element.children).find(node => node.attributes.role === 'status')?.textContent ?? '';
  return {...answer, asked: signed.length - before, status, element};
}

// The wallet: it signs what it is given with the owner's key, and records it.
const signed = [];
/** Whether the owner leaves the wallet's prompt open. */
let unanswered = false;
/** The element that `press` mounted last. */
let mounted;
test.before(() => {
  test.mock.module(new URL('../dist/elements/wallet.js', import.meta.url).href, {namedExports: {
    connectWallet: async () => owner.publicKey(),
    signWalletMessage: async () => assert.fail('no message is signed here'),
    signWalletTransaction: async payload => {
      signed.push(payload);
      if (unanswered) return new Promise(() => {});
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
    // The fixture's signed bytes are the step with the owner's signature: a host's test returns them as its wallet.
    assert.equal(answer.detail.signedPayload, entry.signed, entry.name);
    assert.equal(signed.at(-1), entry.step.payload, entry.name);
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
    assert.match(answer.status, /This step was not signed\.$/, entry.name);
  }
});

test('the wallet never opens for a transaction step when the page names no request of the owner', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  for (const entry of [honest.find(e => e.name === 'native return XLM'), honest.find(e => e.name === 'standard create_wallet')]) {
    const answer = await press(t, entry, {network, owner: owner.publicKey(), step: entry.step});
    assert.equal(answer.asked, 0, entry.name);
    assert.equal(answer.type, 'allowit-error', entry.name);
    assert.match(answer.detail.message, /did not say what you asked for with this step.+This step was not signed\.$/, entry.name);
  }
});

test('the element says that the step expired while the wallet prompt is still open, and counts the time down', async t => {
  const entry = honest.find(e => e.name === 'native return XLM'), real = Date.now, began = real();
  // A step with 1.3 s left on a clock that runs, and a wallet whose prompt nobody answers.
  t.mock.method(Date, 'now', () => entry.step.expiresAt * 1000 - 1_300 + (real() - began));
  unanswered = true;
  try {
    const answer = await press(t, entry, data(entry));
    assert.deepEqual([answer.type, answer.detail.code, answer.asked], ['allowit-error', 'owner_transaction_expired', 1]);
    assert.match(answer.status, /expired before it was signed\. Close the open request in your wallet, then prepare it again\./);
    await new Promise(resolve => setTimeout(resolve, 1_100));
    assert.ok(all(answer.element.children).some(node => /\(expired\)/.test(node.textContent)));
  } finally {unanswered = false;}
});

test('a review that the page replaced says nothing when its step expires', async t => {
  const entry = honest.find(e => e.name === 'native return XLM'), real = Date.now, began = real();
  t.mock.method(Date, 'now', () => entry.step.expiresAt * 1000 - 1_300 + (real() - began));
  unanswered = true;
  try {
    const answer = press(t, entry, data(entry));
    const before = signed.length;
    for (let i = 0; i < 100 && signed.length === before; i++) await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(signed.length, before + 1, 'the prompt is open');
    mounted.data = data(entry);
    mounted.render();
    assert.equal(await Promise.race([answer.then(() => 'said'), new Promise(resolve => setTimeout(() => resolve('silent'), 1_600))]), 'silent');
  } finally {unanswered = false;}
});

test('a message approval that arrives with a request for a transaction is not signed: the wallet never opens', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  const {approvalStep, policyApproval} = await import('../dist/native-wallet.js');
  // A well-formed approval of a policy on a wallet account, with values that the owner did not review.
  const sha = text => createHash('sha256').update(text).digest('hex'), wallet = key(accounts.wallet).publicKey(), source = 'use allowit::prelude::*;\n';
  const params = {payment_limit: {Int: '999'}};
  const payload = {asset: Asset.native().contractId(Networks.TESTNET), assetIssuer: null, assetSymbol: 'XLM', irHash: '', language: 'allowit-portable-v1',
    maxFeeStroops: 100000, moduleDigest: '00', network, params, paramsHash: sha(JSON.stringify(params)), policyId: 'policy-1',
    policyInstance: sha(`allowit-stellar-native-wallet-v1:${network}:${wallet}`), revision: 2, route: 'native', rules: ['payment_limit'], source, sourceHash: sha(source),
    tier: 'standard', version: 1, wallet};
  const message = `AllowIt Native policy approval v1\n${JSON.stringify(Object.fromEntries(Object.keys(payload).sort().map(name => [name, payload[name]])))}`;
  assert.ok(policyApproval(message, network), 'the message is a policy approval of this network');
  const step = approvalStep(message, now * 1000);
  // A service answers a deployment with this step, and the workflow states the owner's request, the creation.
  const creation = honest.find(e => e.name === 'standard create_wallet');
  const answer = await press(t, creation, {network, owner: owner.publicKey(), step, intent: creation.intent}, 'Sign the approval');
  assert.equal(answer.type, 'allowit-error');
  assert.equal(answer.detail.code, 'owner_step_differs');
  assert.match(answer.detail.message, /approve a policy with a signed message\. You asked for a step that signs a transaction\. This step was not signed\.$/);
  assert.equal(answer.asked, 0);
});
