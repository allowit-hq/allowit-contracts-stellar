// TASK-1252: the wallet access names another account only when the wallet itself names one. The wallet extension is
// replaced by its message channel: each test sets what the wallet answers.
import assert from 'node:assert/strict';
import test, {after} from 'node:test';
import {Account, Keypair, Networks, Operation, TransactionBuilder} from '@stellar/stellar-sdk/base';

const owner = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 7)), stranger = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 8));
const origin = 'https://app.example', listeners = new Set();
/** What the wallet answers: its active account, and the account and bytes of a signature. */
const answers = {active: owner.publicKey(), signer: owner.publicKey(), signed: null, apiError: undefined};
const previousWindow = globalThis.window, previousLocation = globalThis.location;
globalThis.window = {location: {origin}, postMessage(request) {
  const value = request.type === 'REQUEST_PUBLIC_KEY' || request.type === 'REQUEST_ACCESS' ? {publicKey: answers.active}
    : request.type === 'REQUEST_NETWORK_DETAILS' ? {networkDetails: {network: 'TESTNET', networkUrl: '', networkPassphrase: Networks.TESTNET}}
    : request.type === 'SUBMIT_TRANSACTION' ? {signedTransaction: answers.signed ?? request.transactionXdr, signerAddress: answers.signer, apiError: answers.apiError}
    : assert.fail(`Unexpected wallet request ${request.type}`);
  queueMicrotask(() => { for (const listener of [...listeners]) listener({source: window, data: {source: 'FREIGHTER_EXTERNAL_MSG_RESPONSE', messagedId: request.messageId, ...value}}); });
}, addEventListener(_, listener) { listeners.add(listener); }, removeEventListener(_, listener) { listeners.delete(listener); }};
globalThis.location = window.location;
after(() => {
  if (previousWindow === undefined) delete globalThis.window; else globalThis.window = previousWindow;
  if (previousLocation === undefined) delete globalThis.location; else globalThis.location = previousLocation;
});
const {signStellarTransaction} = await import('../dist/stellar-wallet.js');
const {StepRefusal, failure} = await import('../dist/elements/signing.js');

const payload = new TransactionBuilder(new Account(owner.publicKey(), '41'), {fee: '100', networkPassphrase: Networks.TESTNET})
  .addOperation(Operation.bumpSequence({bumpTo: '50'})).setTimeout(300).build().toXDR();
const sign = () => signStellarTransaction(payload, owner.publicKey(), 'stellar:testnet').then(() => null, error => error);
const reset = () => Object.assign(answers, {active: owner.publicKey(), signer: owner.publicKey(), signed: null, apiError: undefined});

test('the wallet signs the step of its owner account', async () => {
  reset();
  assert.equal(await signStellarTransaction(payload, owner.publicKey(), 'stellar:testnet'), payload);
});

test('another active account of the wallet is refused as wallet_wrong_account before the wallet signs', async () => {
  reset();
  answers.active = stranger.publicKey();
  const error = await sign();
  assert.ok(error instanceof StepRefusal);
  assert.deepEqual(failure(error, 'wallet_signing_failed').code, 'wallet_wrong_account');
  assert.match(error.message, /Select that account in Varial, then try again\.$/);
});

test('a signature that the wallet names for another account is wallet_wrong_account', async () => {
  reset();
  answers.signer = stranger.publicKey();
  const error = await sign();
  assert.ok(error instanceof StepRefusal);
  assert.equal(error.code, 'wallet_wrong_account');
  assert.match(error.message, /Select the owner account in Varial and sign again\.$/);
  assert.doesNotMatch(error.message, /nothing was (signed|sent)/i);
});

test('an answer that names no signer proves no other account, and the wallet library\'s own code names nothing', async () => {
  // Sol round on 245b3f6: a word that is no account address names no account either.
  for (const signer of ['', 'garbage', 'G' + 'A'.repeat(55)]) {
    reset();
    answers.signer = signer;
    const unnamed = await sign();
    assert.ok(!(unnamed instanceof StepRefusal), signer);
    assert.equal(failure(unnamed, 'wallet_signing_failed').code, 'wallet_signing_failed', signer);
    assert.doesNotMatch(unnamed.message, /another account/, signer);
  }
  // The wallet names another account and returns no signature of it: the text says what the wallet names, not who signed.
  reset();
  answers.signer = stranger.publicKey();
  assert.match((await sign()).message, /^Varial names another account than the owner account as the signer of this step\./);
  // The wallet library's own error carries a code of its own. The host never reads it as a catalogue code.
  reset();
  answers.apiError = {code: -4, message: 'The user rejected this request.'};
  const declined = await sign();
  assert.equal(declined.code, -4);
  assert.deepEqual(failure(declined, 'wallet_signing_failed'), {code: 'wallet_signing_failed', message: 'The user rejected this request.'});
  reset();
  answers.apiError = {code: 'wallet_wrong_account', message: 'Spoofed.'};
  assert.equal(failure(await sign(), 'wallet_signing_failed').code, 'wallet_signing_failed');
});
