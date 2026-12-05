// TASK-1395: the `wallet-sign-in` element signs the server's sign-in message only after the package's full challenge
// check. The element runs here with the least of a document that it needs. The wallet extension is replaced by its
// message channel, which records every message that it is asked to sign.
import assert from 'node:assert/strict';
import test, {after} from 'node:test';
import {Keypair, Networks} from '@stellar/stellar-sdk/base';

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
const previous = {HTMLElement: globalThis.HTMLElement, document: globalThis.document, window: globalThis.window, location: globalThis.location};
globalThis.HTMLElement = class extends EventTarget {
  isConnected = true;
  replaceChildren(...children) { this.children = children; }
};
globalThis.document = {createElement: tag => new Node(tag)};

const owner = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 7)), address = owner.publicKey();
const origin = 'https://app.example.test', host = 'app.example.test', listeners = new Set();
/** Every message that the wallet was asked to sign, and every request that the wallet got. */
const asked = [], requests = [];
/** What the wallet does when the page asks for access, for a case that needs it. */
let onAccess = null;
globalThis.window = {location: {origin, host}, postMessage(request) {
  requests.push(request.type);
  if (request.type === 'REQUEST_ACCESS') onAccess?.();
  const value = request.type === 'REQUEST_ACCESS' || request.type === 'REQUEST_PUBLIC_KEY' ? {publicKey: address}
    : request.type === 'REQUEST_NETWORK_DETAILS' ? {networkDetails: {network: 'TESTNET', networkUrl: '', networkPassphrase: Networks.TESTNET}}
    : request.type === 'REQUEST_ALLOWED_STATUS' ? {isAllowed: true}
    : request.type === 'REQUEST_CONNECTION_STATUS' ? {isConnected: true}
    : request.type === 'SUBMIT_BLOB' ? (asked.push(request.blob), {signedBlob: Buffer.from(owner.sign(Buffer.from(stellarMessageDigest(request.blob)))).toString('base64'), signerAddress: address})
    : assert.fail(`Unexpected wallet request ${request.type}`);
  queueMicrotask(() => { for (const listener of [...listeners]) listener({source: window, data: {source: 'FREIGHTER_EXTERNAL_MSG_RESPONSE', messagedId: request.messageId, ...value}}); });
}, addEventListener(_, listener) { listeners.add(listener); }, removeEventListener(_, listener) { listeners.delete(listener); }};
globalThis.location = window.location;
// The wallet API reads `window` when it loads, so the package loads after the channel is in place.
const {stellarMessageDigest} = await import('../dist/stellar-wallet.js');
after(() => { for (const [name, value] of Object.entries(previous)) if (value === undefined) delete globalThis[name]; else globalThis[name] = value; });

const {walletSignInElement} = await import('../dist/elements/signing.js');
const all = nodes => nodes.flatMap(node => [node, ...all(node.children ?? [])]);
/** Mounts the element with `message`, presses its button and waits for its answer. */
async function press(message) {
  const element = new (walletSignInElement())();
  element.data = {network: 'stellar:testnet', ...(message === undefined ? {} : {message})};
  const button = all(element.children).find(node => node.tag === 'button');
  assert.ok(button, 'the element shows its button');
  const before = asked.length, opened = requests.length;
  const answer = await new Promise(resolve => {
    for (const type of ['allowit-signed-in', 'allowit-error']) element.addEventListener(type, event => resolve({type, detail: event.detail}));
    button.click();
  });
  return {...answer, signed: asked.slice(before), requests: requests.slice(opened)};
}

const iso = time => new Date(time).toISOString().replace(/\.\d{3}Z$/, 'Z');
const STATEMENT = 'Sign in to AllowIt. This does not authorize spending or move funds.';
/** The server's sign-in message, with the parts that a case changes. */
function challenge({site = host, account = address, statement = STATEMENT, uri = origin, version = '1', nonce = 'ab'.repeat(32), issued = Date.now(), lifetime = 300_000, tail = ''} = {}) {
  const at = Math.floor(issued / 1000) * 1000;
  return `${site} wants you to sign in with your wallet account:\n${account}\n\n${statement}\n\nURI: ${uri}\nVersion: ${version}\nNonce: ${nonce}\nIssued At: ${iso(at)}\nExpiration Time: ${iso(at + lifetime)}${tail}`;
}

test('the first press only connects the wallet and reports the account', async () => {
  const answer = await press(undefined);
  assert.deepEqual([answer.type, answer.detail, answer.signed], ['allowit-signed-in', {address}, []]);
});

test('the server\'s sign-in message for this site and account is signed', async () => {
  const message = challenge();
  const answer = await press(message);
  assert.equal(answer.type, 'allowit-signed-in', JSON.stringify(answer.detail));
  assert.equal(answer.detail.address, address);
  assert.ok(owner.verify(Buffer.from(stellarMessageDigest(message)), Buffer.from(answer.detail.signature, 'base64')));
  // The wallet was asked for this text once and for no other.
  assert.deepEqual(answer.signed, [message]);
});

test('a message whose first two lines are right and whose other text is not the sign-in text is not signed', async () => {
  const opening = `${host} wants you to sign in with your wallet account:\n${address}\n\n`;
  const other = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 8)).publicKey();
  const cases = {
    'another body': `${opening}I approve the payment of 500 XLM to ${other}.`,
    'the statement with more text': challenge({statement: `${STATEMENT} I approve the policy 7.`}),
    'another statement': challenge({statement: 'Approve payment.'}),
    'a line before the address of the site': challenge({statement: `${STATEMENT}\n\nI approve the payment of 500 XLM.`}),
    'a line after the expiry': challenge({tail: '\nResources:\n- I approve the payment of 500 XLM.'}),
    'another site in the address': challenge({uri: 'https://other.example.test'}),
    'another version': challenge({version: '2'}),
    'a nonce that is no digest': challenge({nonce: 'approve-payment'}),
    'no nonce and no times': `${opening}${STATEMENT}\n\nURI: ${origin}\nVersion: 1`,
    'another label of the account': challenge().replace('your wallet account:', 'your payments account:'),
    'another site': challenge({site: 'other.example.test'}),
    'an account that is no account': challenge({account: 'the owner'}),
  };
  for (const [name, message] of Object.entries(cases)) {
    const answer = await press(message);
    // The check runs before the wallet opens: the wallet gets no request at all.
    assert.deepEqual([answer.type, answer.detail?.code, answer.signed, answer.requests], ['allowit-error', 'sign_in_expired', [], []], name);
  }
  // The whole sign-in text of another account: the wallet connects, names its own account and is not asked to sign.
  const answer = await press(challenge({account: other}));
  assert.deepEqual([answer.type, answer.detail?.code, answer.signed], ['allowit-error', 'sign_in_expired', []]);
  assert.ok(!answer.requests.includes('SUBMIT_BLOB'));
});

test('a sign-in message outside its time is not signed', async () => {
  const now = Date.now();
  const cases = {
    'expired': challenge({issued: now - 301_000}),
    'issued more than five minutes after this clock': challenge({issued: now + 400_000}),
    'valid for longer than five minutes': challenge({lifetime: 3_600_000}),
    'an expiry before its issue': challenge({issued: now + 10_000, lifetime: -60_000}),
    'a time that is no time': challenge().replace(/Issued At: [^\n]*/, 'Issued At: now'),
  };
  for (const [name, message] of Object.entries(cases)) {
    const answer = await press(message);
    assert.deepEqual([answer.type, answer.detail?.code, answer.signed, answer.requests], ['allowit-error', 'sign_in_expired', [], []], name);
  }
});

test('the server\'s clock can differ from the browser\'s by minutes', async () => {
  // A message issued a minute after this clock, and one issued four minutes before it, are signed.
  for (const issued of [Date.now() + 60_000, Date.now() - 240_000]) {
    const message = challenge({issued});
    const answer = await press(message);
    assert.deepEqual([answer.type, answer.signed], ['allowit-signed-in', [message]], JSON.stringify(answer.detail));
  }
});

test('a message that runs out while the owner opens the wallet is not signed', async () => {
  const clock = Date.now;
  onAccess = () => {const later = clock() + 301_000; Date.now = () => later;};
  try {
    const answer = await press(challenge());
    assert.deepEqual([answer.type, answer.detail?.code, answer.signed], ['allowit-error', 'sign_in_expired', []]);
    assert.ok(answer.requests.includes('REQUEST_ACCESS') && !answer.requests.includes('SUBMIT_BLOB'));
  } finally {Date.now = clock; onAccess = null;}
});
