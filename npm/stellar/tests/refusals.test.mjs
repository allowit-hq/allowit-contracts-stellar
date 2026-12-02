// The refusals of the rail's browser package. Each one reaches the host with a code of Allowit's error catalogue and a
// message that says what happened and what the owner does next. A message names only what its own step did not sign or
// send: an earlier step of the same run can have signed.
import assert from 'node:assert/strict';
import {readFile, readdir} from 'node:fs/promises';
import test from 'node:test';
import {Account, Keypair, Networks, Operation, TransactionBuilder} from '@stellar/stellar-sdk/base';
import {errorEntry} from '@allowit/core';
import * as wallet from '../dist/native-wallet.js';
import * as signing from '../dist/elements/signing.js';
import {ownerChain} from '../dist/owner-chain.js';

const network = 'stellar:testnet';
const owner = Keypair.random(), agent = Keypair.random(), server = Keypair.random();
const roles = {owner: owner.publicKey(), agent: agent.publicKey(), server: server.publicKey()};
const usdc = {symbol: 'USDC', issuer: 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5'};
/** Horizon's answer for an account that the network does not hold. */
const NOT_FOUND = {type: 'https://stellar.org/horizon-errors/not_found', title: 'Resource Missing', status: 404};
/** The claim that a text makes of the whole run. */
const CLAIM = /nothing was (signed|sent)/i;
/** The owner's account record as Horizon reports it: its XLM, its entries, its liabilities and its other balances. */
const holding = (balance, extra = {}, lines = []) => async () => new Response(JSON.stringify({
  account_id: roles.owner, sequence: '41', subentry_count: lines.length, num_sponsoring: 0, num_sponsored: 0,
  balances: [...lines, {asset_type: 'native', balance, buying_liabilities: '0.0000000', selling_liabilities: '0.0000000'}], ...extra}));
const line = (balance, selling = '0.0000000') => ({asset_type: 'credit_alphanum4', asset_code: usdc.symbol, asset_issuer: usdc.issuer, balance, buying_liabilities: '0.0000000', selling_liabilities: selling,
  is_authorized: true, is_authorized_to_maintain_liabilities: true});
const prepare = input => wallet.prepareNativeSetup({network, ...roles, amount: '5', ...input});
const refusal = promise => promise.then(() => null, error => error);

test('TASK-1251: an owner address without an account is refused before any signature, with its code and the next step', async () => {
  const error = await refusal(prepare({fetch: async () => new Response(JSON.stringify(NOT_FOUND), {status: 404})}));
  assert.equal(error?.code, 'owner_account_unfunded');
  assert.match(error.message, /holds no account for the owner address/);
  assert.match(error.message, /Send XLM to /);
  assert.ok(error.message.includes(roles.owner), 'the message names the address to fund');
  // A 404 that is not Horizon's answer for a missing account, such as a proxy's page, is a failed read.
  for (const body of ['Not Found', JSON.stringify({status: 404}), JSON.stringify({type: 'https://proxy.example/not_found', status: 404})]) {
    const failed = await refusal(prepare({fetch: async () => new Response(body, {status: 404})}));
    assert.equal(failed?.code, undefined, body);
    assert.match(failed.message, /owner account could not be read/, body);
  }
  // No answer and a server error are failed reads too.
  for (const fetch of [async () => new Response('{}', {status: 503}), async () => { throw new Error('offline'); }]) {
    const failed = await refusal(prepare({fetch}));
    assert.equal(failed?.code, undefined);
    assert.match(failed.message, /owner account could not be read/);
  }
});

test('TASK-1251: a setup that the owner account cannot pay for is refused before any signature, with its code and the next step', async () => {
  // 5 XLM of funding needs the wallet's reserve (2.5 XLM), its fee float (0.5 XLM) and the fee of the setup transaction
  // (4 operations of 100 stroops), above the owner's own reserve (1 XLM).
  const low = await refusal(prepare({fetch: holding('9.0000399')}));
  assert.equal(low?.code, 'owner_balance_low');
  assert.match(low.message, /can spend 8\.0000399 XLM/);
  assert.match(low.message, /needs 8\.00004 XLM/);
  assert.match(low.message, /Add XLM to the owner account or lower the funding/);
  assert.doesNotMatch(low.message, CLAIM);
  // An owner who can pay exactly the setup and its fee is not refused.
  const exact = await prepare({fetch: holding('9.0000400')});
  assert.equal(exact.step.action, wallet.SET_UP_WALLET);
  // The check uses the fee of the transaction that the setup builds.
  assert.equal(TransactionBuilder.fromXDR(exact.step.payload, Networks.TESTNET).fee, '400');
  // Each entry of the account locks half an XLM more, and so does an amount on offer.
  assert.equal((await refusal(prepare({fetch: holding('9.0000400', {subentry_count: 1})})))?.code, 'owner_balance_low');
  assert.equal((await refusal(prepare({fetch: holding('9.5000400', {subentry_count: 1})}))), null);
  assert.equal((await refusal(prepare({fetch: async () => new Response(JSON.stringify({
    account_id: roles.owner, sequence: '41', subentry_count: 0, num_sponsoring: 0, num_sponsored: 0,
    balances: [{asset_type: 'native', balance: '9.0000400', buying_liabilities: '0.0000000', selling_liabilities: '0.0000001'}]}))})))?.code, 'owner_balance_low');
  // A reserve that another account sponsors is not the owner's own.
  assert.equal((await refusal(prepare({fetch: holding('8.5000400', {num_sponsored: 1})}))), null);
});

test('TASK-1251: a wallet of an issued asset needs the asset and the XLM of its account, trustline and fee', async () => {
  // The wallet starts with its reserve (2.5 XLM), the reserve of its trustline (0.5 XLM) and its fee float (0.5 XLM);
  // the setup has 6 operations. The owner's account has its own trustline: 1.5 XLM of reserve.
  const asset = {...usdc};
  assert.equal(await refusal(prepare({asset, fetch: holding('5.0000600', {}, [line('5.0000000')])})), null);
  const xlm = await refusal(prepare({asset, fetch: holding('5.0000599', {}, [line('5.0000000')])}));
  assert.equal(xlm?.code, 'owner_balance_low');
  assert.match(xlm.message, /Add XLM to the owner account/);
  // The owner pays the funding in the asset: an account that holds less of it, offers it for sale or has no trustline
  // of it cannot pay.
  for (const lines of [[line('4.9999999')], [line('5.0000000', '0.0000001')], []]) {
    const short = await refusal(prepare({asset, fetch: holding('100.0000000', {}, lines)}));
    assert.equal(short?.code, 'owner_balance_low', JSON.stringify(lines));
    assert.match(short.message, /USDC/);
    assert.match(short.message, /Add USDC to the owner account or lower the funding/);
  }
  // A setup that funds nothing in the asset needs no balance of it.
  assert.equal(await refusal(prepare({asset, amount: '0', fetch: holding('100.0000000')})), null);
  // The issuer of an asset pays it without a balance.
  const issuer = Keypair.random().publicKey();
  const issued = async () => new Response(JSON.stringify({account_id: issuer, sequence: '41', subentry_count: 0, num_sponsoring: 0, num_sponsored: 0,
    balances: [{asset_type: 'native', balance: '100.0000000', buying_liabilities: '0.0000000', selling_liabilities: '0.0000000'}]}));
  assert.equal(await refusal(wallet.prepareNativeSetup({network, ...roles, owner: issuer, amount: '5', asset: {symbol: 'USDC', issuer}, fetch: issued})), null);
});

test('TASK-1251: an issued asset that its issuer has not authorized the owner to send is refused before any signature', async () => {
  // Sol round on 245b3f6: a frozen trustline, also one that may only maintain its liabilities, sends nothing. The
  // setup would fail on the network after the owner signed it.
  const asset = {...usdc};
  for (const flags of [{is_authorized: false, is_authorized_to_maintain_liabilities: false}, {is_authorized: false, is_authorized_to_maintain_liabilities: true}]) {
    const frozen = await refusal(prepare({asset, fetch: holding('100.0000000', {}, [{...line('5.0000000'), ...flags}])}));
    assert.equal(frozen?.code, 'owner_balance_low', JSON.stringify(flags));
    assert.match(frozen.message, /The issuer of USDC has not authorized the owner account to send it/);
    assert.doesNotMatch(frozen.message, CLAIM);
  }
  assert.equal(await refusal(prepare({asset, fetch: holding('100.0000000', {}, [{...line('5.0000000'), is_authorized: true}])})), null);
  // A setup that funds nothing in the asset does not read the line.
  assert.equal(await refusal(prepare({asset, amount: '0', fetch: holding('100.0000000', {}, [{...line('5.0000000'), is_authorized: false}])})), null);
});

test('TASK-1251: a malformed balance list is a failed read, never a balance', async () => {
  // Sol round on 245b3f6: each case below gave a verdict from a record that establishes nothing.
  const native = {asset_type: 'native', balance: '100.0000000', buying_liabilities: '0.0000000', selling_liabilities: '0.0000000'};
  const record = (balances, extra = {}) => async () => new Response(JSON.stringify({account_id: roles.owner, sequence: '41', subentry_count: 1, num_sponsoring: 0, num_sponsored: 0, balances, ...extra}));
  const {asset_issuer: _issuer, ...noIssuer} = line('5.0000000');
  const {asset_type: _type, ...noType} = line('5.0000000');
  const {is_authorized: _authorized, ...noFlag} = line('5.0000000');
  for (const [name, fetch] of [
    ['a credit line without its issuer', record([noIssuer, native])],
    ['a line without its asset type', record([noType, native])],
    ['a line without its authorization', record([noFlag, native])],
    ['two lines of the asset', record([line('5.0000000'), line('1.0000000'), native])],
    ['two native lines', record([line('5.0000000'), native, {...native, balance: '0.0000000'}])],
    ['an entry that is no object', record([line('5.0000000'), native, 'x'])],
    ['more sponsored entries than the account has', record([line('5.0000000'), native], {num_sponsored: 4})],
  ]) {
    const error = await refusal(prepare({asset: {...usdc}, fetch}));
    assert.equal(error?.code, undefined, name);
    assert.match(error.message, /balance of the owner account could not be read/, name);
  }
  // The same list of an XLM setup is read as strictly.
  for (const fetch of [record([native, {...native}]), record([native, 'x']), record([noType, native]), record([native], {num_sponsored: 4})]) {
    const error = await refusal(prepare({fetch}));
    assert.equal(error?.code, undefined);
    assert.match(error.message, /balance of the owner account could not be read/);
  }
});

test('TASK-1251: a partial account record stops the setup as a failed read', async () => {
  // A record without a field of the reserve or the liabilities establishes nothing, also when the balance alone
  // would be low or enough.
  for (const extra of [{num_sponsored: undefined}, {subentry_count: '0'}, {balances: [{asset_type: 'native', balance: '0'}]}, {balances: []}, {balances: 'none'}]) {
    const error = await refusal(prepare({fetch: holding('100.0000000', extra)}));
    assert.equal(error?.code, undefined, JSON.stringify(extra));
    assert.match(error.message, /balance of the owner account could not be read/, JSON.stringify(extra));
  }
  // The same for the line of an issued asset that lacks its liabilities.
  const partial = {asset_type: 'credit_alphanum4', asset_code: usdc.symbol, asset_issuer: usdc.issuer, balance: '9.0000000', is_authorized: true};
  const error = await refusal(prepare({asset: {...usdc}, fetch: holding('100.0000000', {}, [partial])}));
  assert.equal(error?.code, undefined);
  assert.match(error.message, /balance of the owner account could not be read/);
});

/** A step, its unsigned bytes and the owner's key. */
function step() {
  const tx = new TransactionBuilder(new Account(roles.owner, '41'), {fee: '100', networkPassphrase: Networks.TESTNET})
    .addOperation(Operation.bumpSequence({bumpTo: '50'})).setTimeout(300).build();
  return {payload: tx.toXDR(), hash: Buffer.from(tx.hash()).toString('hex')};
}

test('TASK-1252: the signed envelope names only what it shows, and never another signer', async () => {
  const {payload, hash} = step();
  const problem = signed => signing.signedPayloadProblem(signed, network, hash, roles.owner);
  const signedBy = (...keys) => { const tx = TransactionBuilder.fromXDR(payload, Networks.TESTNET); for (const key of keys) tx.sign(key); return tx; };
  assert.equal(await problem(signedBy(owner).toXDR()), null);
  assert.equal(await problem(signedBy(Keypair.random(), owner).toXDR()), null);
  assert.equal(await problem('not a transaction'), 'unreadable');
  assert.equal(await problem(payload), 'no_owner_signature');
  const other = new TransactionBuilder(new Account(roles.owner, '41'), {fee: '200', networkPassphrase: Networks.TESTNET})
    .addOperation(Operation.bumpSequence({bumpTo: '50'})).setTimeout(300).build();
  other.sign(owner);
  assert.equal(await problem(other.toXDR()), 'other_transaction');
  // An envelope without the owner's key hint shows that the owner's signature is absent. It does not show who signed:
  // a signature with an unrelated hint can be any bytes.
  const stranger = signedBy(Keypair.random());
  assert.equal(await problem(stranger.toXDR()), 'no_owner_signature');
  const garbage = signedBy(Keypair.random());
  garbage.signatures[0].signature.value = Buffer.alloc(64, 7);
  assert.equal(await problem(garbage.toXDR()), 'no_owner_signature');
  // The owner's hint on a signature that does not verify is no owner signature either.
  const forged = signedBy();
  forged.signatures.push(other.signatures[0]);
  assert.equal(await problem(forged.toXDR()), 'no_owner_signature');
  assert.equal(await signing.signedPayloadValid(forged.toXDR(), network, hash, roles.owner), false);
  assert.equal(await signing.signedPayloadValid(signedBy(owner).toXDR(), network, hash, roles.owner), true);
});

test('TASK-1252: a failure names a code only for a refusal that the package made', () => {
  const {StepRefusal, failure} = signing;
  assert.equal(typeof StepRefusal, 'function');
  assert.deepEqual(failure(new StepRefusal('wallet_wrong_account', 'x'), 'wallet_signing_failed'), {code: 'wallet_wrong_account', message: 'x'});
  // An error from elsewhere, such as the wallet library's, never names the code: not its own code, and not a code
  // with the spelling of a catalogue code.
  for (const code of ['wallet_closed', 'wallet_wrong_account', -4, 'USER_DECLINED', undefined, null])
    assert.equal(failure(Object.assign(new Error('x'), {code}), 'wallet_signing_failed').code, 'wallet_signing_failed', String(code));
  assert.equal(failure(Object.assign(new Error('x'), {code: -1}), 'wallet_unavailable').code, 'wallet_unavailable');
  assert.deepEqual(failure('plain text', 'wallet_signing_failed'), {code: 'wallet_signing_failed', message: 'plain text'});
});

test('TASK-1379: the asset check of a setup that the owner signed claims nothing about what was signed', async () => {
  const signed = await (async () => {
    const prepared = await prepare({fetch: holding('100.0000000')});
    const tx = TransactionBuilder.fromXDR(prepared.step.payload, Networks.TESTNET);
    tx.sign(owner);
    return prepared.complete(tx.toXDR());
  })();
  const check = ownerChain.keypairSetup.checkAsset;
  // The owner has just signed this setup, and it is not sent yet.
  assert.ok(wallet.signedNativeSetupOf(signed, network));
  for (const asset of ['USDC', {symbol: 'XLM', issuer: usdc.issuer}, {symbol: 'USDC', issuer: null}]) {
    const error = (() => { try { check(signed, network, asset); return null; } catch (thrown) { return thrown; } })();
    assert.equal(error?.code, 'asset_mismatch', JSON.stringify(asset));
    assert.doesNotMatch(error.message, CLAIM, JSON.stringify(asset));
    assert.match(error.message, /stays saved/, JSON.stringify(asset));
  }
  // The same check on signed bytes of another network cannot read them, and claims nothing either.
  assert.throws(() => check(signed, 'stellar:pubnet', null), error => error.code === 'asset_mismatch' && !CLAIM.test(error.message) && /stays saved/.test(error.message));
});

/** The source files of the package. */
async function sources(dir = new URL('../src/', import.meta.url)) {
  const out = [];
  for (const entry of await readdir(dir, {withFileTypes: true})) {
    const path = new URL(entry.name + (entry.isDirectory() ? '/' : ''), dir);
    if (entry.isDirectory()) out.push(...await sources(path));
    else if (entry.name.endsWith('.ts')) out.push([path.pathname.split('/src/')[1], await readFile(path, 'utf8')]);
  }
  return out;
}

test('TASK-1379: no text of the package claims that nothing was signed or sent', async () => {
  const files = await sources();
  assert.ok(files.length >= 20, 'the sources were not found');
  const claims = files.flatMap(([file, text]) => text.split('\n').flatMap((content, index) => CLAIM.test(content) ? [`${file}:${index + 1}`] : []));
  assert.deepEqual(claims, []);
});

/**
 * The words where only a code can stand: `{code: 'word'}`, `refusal('word', …)`, `new StepRefusal('word', …)`, a
 * `failure` fallback (`failure(error, 'word')`) and each word of a `Fallback` type.
 */
const codesIn = text => [
  ...[...text.matchAll(/\bcode:\s*'([^']+)'/g), ...text.matchAll(/\b(?:refusal|new StepRefusal)\('([^']+)'/g),
    ...text.matchAll(/\bfailure\([^,()]+,\s*'([^']+)'\)/g)].map(match => match[1]),
  ...[...text.matchAll(/\btype Fallback\s*=\s*((?:'[^']+'\s*\|?\s*)+)/g)].flatMap(match => [...match[1].matchAll(/'([^']+)'/g)].map(word => word[1])),
];

test('the scan reads every form of a code', () => {
  assert.deepEqual(codesIn("throw Object.assign(new Error('x'), {code: 'one'}); refusal('two', 'x'); new StepRefusal('three', 'x'); failure(error, 'four'); type Fallback = 'five' | 'six';"),
    ['one', 'two', 'three', 'four', 'five', 'six']);
});

test('TASK-1252: every code that the package gives an error has an entry in the error catalogue', async () => {
  const found = (await sources()).flatMap(([file, text]) => codesIn(text).map(code => `${code} (${file})`));
  assert.ok(found.length >= 10, `the codes were not found: ${found}`);
  assert.deepEqual(found.filter(entry => !errorEntry(entry.split(' ')[0])), []);
  // The codes of this task reach the host from the places that detect them.
  for (const code of ['owner_account_unfunded', 'owner_balance_low', 'wallet_wrong_account', 'wallet_signed_other_transaction', 'review_differs'])
    assert.ok(found.some(entry => entry.startsWith(`${code} `)), code);
});
