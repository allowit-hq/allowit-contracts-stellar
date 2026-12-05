import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import {Keypair, Networks, TransactionBuilder, xdr} from '@stellar/stellar-sdk/base';
import {chainFacts, ownerIntentOf, verifyOwnerStep} from '../dist/owner-verifier.js';
import {ownerStepCheck} from '../dist/elements/signing.js';
import {nativeSetupTransaction} from '../dist/native-wallet.js';

// crates/allowit-stellar/src/browser_owner.rs writes the fixture: every honest owner step of every wallet kind, and
// steps whose destination, amount or action a service changed, each with the owner's intent and the accounts as the
// ledger holds them. The keys are test keys: account n is the key of the seed of 32 bytes n.
const fixture = JSON.parse(await readFile(new URL('./fixtures/owner-steps.json', import.meta.url), 'utf8'));
const {network, now, accounts} = fixture;
const key = n => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n));
const wasmUrl = new URL('../dist/owner-verifier.wasm', import.meta.url);
const horizon = 'https://horizon-testnet.stellar.org';
const json = (body, status = 200) => new Response(JSON.stringify(body), {status});

/** The Horizon record of an account as the fixture's ledger holds it. */
const record = facts => ({
  account_id: facts.address, sequence: String(facts.sequence),
  thresholds: {low_threshold: facts.lowThreshold, med_threshold: facts.mediumThreshold, high_threshold: facts.highThreshold},
  signers: [...facts.signers.map(s => ({key: s.key, weight: s.weight, type: 'ed25519_public_key'})),
    {key: facts.address, weight: facts.masterWeight, type: 'ed25519_public_key'}],
});
/** The signed setup transaction of the fixture's wallet account, as the ledger history holds it. */
function setupEnvelope(roles, owner = key(accounts.owner), feePerOperation = 100) {
  const wallet = key(accounts.wallet);
  let tx = nativeSetupTransaction({network, owner: owner.publicKey(), sequence: '7', wallet: wallet.publicKey(), agent: roles.agent,
    server: roles.server, funding: 50_000_000n, requestId: 'setup-0001', expiresAt: now - 86_400});
  // Another host of the rail, such as its command line, builds the same setup with the fee that its owner chose.
  const envelope = xdr.TransactionEnvelope.fromXDR(tx.toXDR(), 'base64');
  envelope.v1.tx.fee = feePerOperation * tx.operations.length;
  tx = TransactionBuilder.fromXDR(envelope.toXDR('base64'), Networks.TESTNET);
  tx.sign(owner, wallet);
  return tx.toXDR();
}
/** What the network answers for one case. `change` edits the replies; every request is recorded in `asked`. */
function ledger(t, entry, change = replies => replies) {
  // The fixture holds what the public ledger history answers for the reads of the case.
  const asked = [];
  const replies = change(Object.fromEntries(Object.entries(entry.reads).map(([url, body]) => [url, () => json(body)])));
  t.mock.method(globalThis, 'fetch', async url => {
    const href = String(url instanceof URL ? url.href : url);
    if (href === wasmUrl.href) return new Response(await readFile(wasmUrl));
    asked.push(href);
    return replies[href]?.() ?? json({}, 404);
  });
  return asked;
}
const data = entry => ({network, step: entry.step, intent: entry.intent});
const honest = fixture.cases.filter(entry => !entry.refusal), changed = fixture.cases.filter(entry => entry.refusal);

// This test runs first: the module keeps the verifier that it loads.
test('the verifier is the reviewed artifact, and a step past its time is not the owner\'s request', async t => {
  const entry = honest.find(e => e.name === 'standard fund');
  const step = {network, action: entry.step.action, transactionXdr: entry.step.payload, transactionHash: entry.step.hash, expiresAt: entry.step.expiresAt};
  const intent = ownerIntentOf(entry.intent);
  const wasm = await readFile(wasmUrl);
  const tampered = Buffer.from(wasm);
  tampered[tampered.length - 1] ^= 1;
  let bytes = tampered;
  t.mock.method(globalThis, 'fetch', async url => {
    assert.equal(url.href, wasmUrl.href);
    return new Response(bytes);
  });
  t.mock.method(Date, 'now', () => now * 1000);
  const facts = {owner: {...entry.chain.owner, sequence: String(entry.chain.owner.sequence)}};
  await assert.rejects(verifyOwnerStep(step, intent, facts), /reviewed artifact/);
  bytes = wasm;
  await verifyOwnerStep(step, intent, facts);
  t.mock.method(Date, 'now', () => (now + 300) * 1000);
  await assert.rejects(verifyOwnerStep(step, intent, facts), error => error.code === 'owner_step_differs' && /not the exact transaction/.test(error.message));
});

test('the fixture holds every owner action of every wallet kind, honest and changed', () => {
  const kinds = new Set(honest.map(entry => `${entry.intent.walletKind} ${entry.intent.action}`));
  for (const kind of ['simple', 'standard', 'custom']) for (const action of ['create_wallet', 'fund', 'update_params', 'pause', 'resume', 'return', 'extend'])
    assert.ok(kinds.has(`${kind} ${action}`), `${kind} ${action}`);
  for (const action of ['fund', 'pause', 'resume', 'return', 'close']) assert.ok(kinds.has(`native ${action}`), action);
  assert.ok(changed.length >= 80);
});

test('the honest step of every owner action passes the check, and the owner of the request signs', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  for (const entry of honest) {
    const asked = ledger(t, entry);
    assert.equal(await ownerStepCheck(network, entry.step, data(entry)), entry.intent.owner, entry.name);
    // The page reads the owner's account, and for a wallet account that account and its setup transaction.
    assert.equal(asked.length, entry.chain.wallet ? 3 : 1, entry.name);
    assert.ok(asked.every(url => url.startsWith(`${horizon}/accounts/`)), entry.name);
  }
});

test('a step with a changed destination, amount or action is refused before the wallet, and the refusal says what the step does', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  for (const entry of changed) {
    ledger(t, entry);
    await assert.rejects(ownerStepCheck(network, entry.step, data(entry)), error => {
      assert.equal(error.code, 'owner_step_differs', entry.name);
      assert.ok(error.message.includes(entry.refusal), `${entry.name}: ${error.message}`);
      assert.match(error.message, /You asked to .+\. This step was not signed\.$/, entry.name);
      return true;
    });
  }
});

test('a step without the owner\'s request, or for another account, is not signed', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  const entry = honest.find(e => e.name === 'native return XLM');
  ledger(t, entry);
  const refusedAs = async (input, code, text) => assert.rejects(ownerStepCheck(network, entry.step, input), error => {
    assert.equal(error.code, code);
    assert.match(error.message, text);
    return true;
  });
  // No intent, an intent without the reviewed policy, and an action that the check does not know.
  await refusedAs({network, step: entry.step}, 'owner_step_differs', /did not say what you asked for.+This step was not signed\.$/);
  await refusedAs({network, step: entry.step, intent: {...entry.intent, reviewed: undefined}}, 'owner_step_differs', /did not say what you asked for.+This step was not signed\.$/);
  await refusedAs({network, step: entry.step, intent: {...entry.intent, action: 'approve_policy'}}, 'owner_step_differs', /did not say what you asked for.+This step was not signed\.$/);
  // The signed-in owner of the page is another account than the owner of the request.
  await refusedAs({...data(entry), owner: key(accounts.other).publicKey()}, 'owner_step_differs', /another account than the signed-in owner/);
  assert.equal(ownerIntentOf(entry.intent).reviewed.source, entry.intent.reviewed.source);
  // The intent is copied once: a host that changes its object later changes nothing.
  const hostIntent = structuredClone(entry.intent), copied = ownerIntentOf(hostIntent);
  hostIntent.action = 'close';
  hostIntent.reviewed.params.payment_limit = {Int: '1'};
  assert.equal(copied.action, 'return');
  assert.deepEqual(copied.reviewed.params, entry.intent.reviewed.params);
});

test('the roles of a wallet account are those of its own setup transaction, and an unread network signs nothing', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  const resume = honest.find(e => e.name === 'native resume XLM');
  const other = key(accounts.other).publicKey();
  const url = path => `${horizon}/accounts/${resume.chain.wallet.address}${path}`;
  // The page's policy names another agent key than the wallet's setup: nothing restores that key.
  ledger(t, resume);
  await assert.rejects(ownerStepCheck(network, resume.step, {network, step: resume.step, intent: {...resume.intent, agent: other}}),
    /was set up for the agent key .+ This step was not signed\.$/);
  // A wallet account that another host of the rail set up, with another fee for each operation, is read as it is.
  for (const fee of [250, 100_000]) {
    ledger(t, resume, replies => ({...replies, [url('/transactions?order=asc&limit=1')]:
      () => json({_embedded: {records: [{successful: true, envelope_xdr: setupEnvelope(resume.chain.roles, key(accounts.owner), fee)}]}})}));
    assert.equal(await ownerStepCheck(network, resume.step, data(resume)), resume.chain.owner.address, `a setup that paid ${fee} for each operation`);
  }
  // A fee that is not the same for each operation, or below the network's base fee, is no setup of the rail's builder.
  ledger(t, resume, replies => ({...replies, [url('/transactions?order=asc&limit=1')]:
    () => json({_embedded: {records: [{successful: true, envelope_xdr: setupEnvelope(resume.chain.roles, key(accounts.owner), 99)}]}})}));
  await assert.rejects(ownerStepCheck(network, resume.step, data(resume)), error => error.code === 'network_unavailable');
  // The setup of the wallet account is another owner's: the page does not act on it.
  ledger(t, resume, replies => ({...replies, [url('/transactions?order=asc&limit=1')]:
    () => json({_embedded: {records: [{successful: true, envelope_xdr: setupEnvelope(resume.chain.roles, key(accounts.other))}]}})}));
  await assert.rejects(ownerStepCheck(network, resume.step, data(resume)), error => error.code === 'owner_step_differs' && /Another account than yours/.test(error.message));
  // Each read that fails, answers nothing or answers another account stops the step: unknown is not absent.
  const owner = `${horizon}/accounts/${resume.chain.owner.address}`;
  for (const [name, change] of [
    ['the owner account is not found', replies => ({...replies, [owner]: () => json({}, 404)})],
    ['the owner account read fails', replies => ({...replies, [owner]: () => { throw new Error('offline'); }})],
    ['the owner account is another one', replies => ({...replies, [owner]: () => json({...record(resume.chain.owner), account_id: other})})],
    ['the owner account has no sequence', replies => ({...replies, [owner]: () => json({...record(resume.chain.owner), sequence: 41})})],
    ['the wallet account is not found', replies => ({...replies, [url('')]: () => json({}, 404)})],
    ['the wallet has no transaction', replies => ({...replies, [url('/transactions?order=asc&limit=1')]: () => json({_embedded: {records: []}})})],
    ['the first transaction is no setup', replies => ({...replies, [url('/transactions?order=asc&limit=1')]: () => json({_embedded: {records: [{successful: true, envelope_xdr: resume.step.payload}]}})})],
    ['the first transaction failed', replies => ({...replies, [url('/transactions?order=asc&limit=1')]:
      () => json({_embedded: {records: [{successful: false, envelope_xdr: setupEnvelope(resume.chain.roles)}]}})})],
  ]) {
    ledger(t, resume, change);
    await assert.rejects(ownerStepCheck(network, resume.step, data(resume)), error => {
      assert.equal(error.code, 'network_unavailable', name);
      assert.match(error.message, /could not be read from the network, so this step cannot be compared with your request and was not signed\. Try again\.$/, name);
      return true;
    }, name);
  }
  // A sequence number above the range of a JavaScript number reaches the verifier exactly.
  const facts = await (ledger(t, resume), chainFacts(network, ownerIntentOf(resume.intent)));
  assert.equal(facts.owner.sequence, '41');
  const large = {...resume.chain.owner, sequence: '9007199254740993'};
  ledger(t, resume, replies => ({...replies, [owner]: () => json(record(large))}));
  await assert.rejects(ownerStepCheck(network, resume.step, data(resume)), /not the exact transaction/);
});

test('the setup of a wallet account is compared with the owner\'s request by the setup builder of this package', async t => {
  t.mock.method(Date, 'now', () => now * 1000);
  t.mock.method(globalThis, 'fetch', async () => assert.fail('a setup needs no network read'));
  const owner = key(accounts.owner).publicKey(), agent = key(accounts.agent).publicKey(), server = key(accounts.server).publicKey();
  const usdc = {symbol: 'USDC', issuer: 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5'};
  const setup = (terms = {}) => {
    const tx = nativeSetupTransaction({network, owner, sequence: '41', wallet: key(accounts.wallet).publicKey(), agent, server, funding: 15_000_000n,
      requestId: 'setup-0001', expiresAt: now + 300, ...terms});
    return {action: 'set_up_wallet', payload: tx.toXDR(), hash: Buffer.from(tx.hash()).toString('hex'), expiresAt: terms.expiresAt ?? now + 300};
  };
  const intent = {action: 'create_wallet', owner, walletKind: 'native', agent, amount: '1.5', reviewed: {source: 's', params: {}}};
  const check = (step, request = intent) => ownerStepCheck(network, step, {network, step, intent: request});
  assert.equal(await check(setup()), owner);
  assert.equal(await check(setup({asset: usdc}), {...intent, reviewed: {...intent.reviewed, asset: usdc}}), owner);
  assert.equal(await check(setup({funding: 0n}), {...intent, amount: undefined}), owner);
  for (const [name, step, request, text] of [
    ['another agent', setup({agent: key(accounts.other).publicKey()}), intent, /for the agent key .+ You asked for the agent key/],
    ['another amount', setup({funding: 15_000_001n}), intent, /with 1\.5000001 XLM\. You asked for 1\.5 XLM/],
    ['an amount that the owner did not ask for', setup(), {...intent, amount: undefined}, /with 1\.5 XLM\. You asked for 0 XLM/],
    ['another asset', setup({asset: usdc}), intent, /holds USDC of .+ You asked for XLM/],
    ['another owner', setup({owner: key(accounts.other).publicKey()}), intent, /not from your account/],
    ['no setup', {...setup(), payload: honest.find(e => e.name === 'native pause XLM').step.payload}, intent, /is no setup of a wallet account/],
    ['a request that names no agent key', setup(), {...intent, agent: undefined}, /named no agent key that you reviewed/],
    ['a time bound that the page does not state', {...setup(), expiresAt: now + 299}, intent, /valid until another time than this page states/],
    ['a time bound of more than five minutes', setup({expiresAt: now + 301}), intent, /valid for longer than five minutes/],
    ['a setup under another request', setup(), {...intent, action: 'fund', wallet: key(accounts.wallet).publicKey()}, /You asked for another step/],
    ['a setup for a contract wallet', setup(), {...intent, walletKind: 'standard'}, /You asked for another step/],
  ]) {
    await assert.rejects(check(step, request), error => {
      assert.equal(error.code, 'owner_step_differs', name);
      assert.match(error.message, text, name);
      assert.match(error.message, /This step was not signed\.$/, name);
      return true;
    }, name);
  }
});
