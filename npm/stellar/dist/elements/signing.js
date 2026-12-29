import { canonicalNetwork, networkPassphrase, strkey } from '../plugin.js';
import { base, countDown, emit, h, inTime } from './base.js';
import { link } from './display.js';
import { StepRefusal, refusal } from '../refusal.js';
import { APPROVE_POLICY, SET_UP_WALLET, TRUSTLINE_RESERVE, WALLET_FEE_FLOAT, WALLET_RESERVE, approvalMessage, nativeSetupDifference, nativeSetupOf, policyApproval, validUntilOf } from '../native-wallet.js';
/** XLM text of stroops, without trailing zeros. */
/** Base units as a decimal amount with its unit. XLM and every issued asset have seven decimals. */
const units = (value, symbol) => `${value / 10000000n}${value % 10000000n ? `.${(value % 10000000n).toString().padStart(7, '0').replace(/0+$/, '')}` : ''} ${symbol}`;
const xlm = (value) => units(value, 'XLM');
export { StepRefusal };
/**
 * The failure that an element reports. Its code is the code of a refusal that this package made itself, or else
 * `fallback`, the catalogue code of the step. An error from elsewhere, such as a wallet library's, never names the
 * code, also when its own `code` has the spelling of a catalogue code.
 */
export const failure = (error, fallback) => ({ code: error instanceof StepRefusal ? error.code : fallback, message: error instanceof Error ? error.message : String(error) });
const hex = (bytes) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
export function ownerStep(value) {
    if (!value || typeof value !== 'object')
        return null;
    const v = value;
    const expiresAt = Number(v.expiresAt ?? v.expires_at);
    if (typeof v.action !== 'string' || typeof v.payload !== 'string' || typeof v.hash !== 'string' || !/^[0-9a-f]{64}$/.test(v.hash)
        || !Number.isSafeInteger(expiresAt) || expiresAt <= 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(v.payload) || v.payload.length > 1_398_104)
        return null;
    return { action: v.action, payload: v.payload, hash: v.hash, expiresAt, explorer: typeof v.explorer === 'string' ? v.explorer : null };
}
/** The transaction hash of `payload` on `network`. The owner signs nothing whose hash differs from the reviewed step. */
export async function payloadHash(payload, network) {
    const { TransactionBuilder } = await import('@stellar/stellar-sdk/base');
    return hex(TransactionBuilder.fromXDR(payload, networkPassphrase(network)).hash());
}
/**
 * The wallet's signed envelope is the reviewed transaction (same hash on `network`) and carries a valid
 * signature by `owner` over that hash.
 */
export async function signedPayloadValid(signed, network, hash, owner) {
    return await signedPayloadProblem(signed, network, hash, owner) === null;
}
export async function signedPayloadProblem(signed, network, hash, owner) {
    try {
        const { Keypair, TransactionBuilder } = await import('@stellar/stellar-sdk/base');
        const tx = TransactionBuilder.fromXDR(signed, networkPassphrase(network));
        const digest = tx.hash();
        if (hex(digest) !== hash)
            return 'other_transaction';
        const key = Keypair.fromPublicKey(owner);
        // XDR opaque values wrap their bytes in `value`.
        const bytes = (v) => Uint8Array.from((v instanceof Uint8Array ? v : v.value));
        const hint = hex(bytes(key.signatureHint()));
        return tx.signatures.some(s => hex(bytes(s.hint)) === hint && key.verify(digest, bytes(s.signature))) ? null : 'no_owner_signature';
    }
    catch {
        return 'unreadable';
    }
}
/**
 * The check that every transaction step passes before the wallet opens: the step is the owner's request. The host
 * says what the owner asked for in `data.intent` (Core's `OwnerIntent`), from the owner's own input on its page; a step
 * without one is not signed. A wallet account's setup is compared here, with the setup builder of this package. Every
 * other step goes to the verifier with the page's own reads of the public ledger history. Resolves with the owner's
 * account, which signs. Rejects with a text that says what the step does and the code `owner_step_differs`, or
 * `network_unavailable` when the network could not be read.
 */
export async function ownerStepCheck(network, step, data, send = fetch) {
    const { ownerIntentOf, chainFacts, verifyOwnerStep, OwnerStepRefused } = await import('../owner-verifier.js');
    const intent = ownerIntentOf(data.intent);
    if (!intent)
        throw refusal('owner_step_differs', 'This page did not say what you asked for with this step, so the step cannot be compared with your request. This step was not signed.');
    if (!strkey(intent.owner) || (typeof data.owner === 'string' && data.owner !== intent.owner))
        throw refusal('owner_step_differs', 'This step is for another account than the signed-in owner. This step was not signed.');
    try {
        if (step.action === SET_UP_WALLET) {
            const setup = nativeSetupOf(step.payload, network);
            // The bytes are valid until the time that the page states, and for five minutes at most, as every owner step.
            const bound = (until) => until !== step.expiresAt ? 'The step is valid until another time than this page states.'
                : until - Math.floor(Date.now() / 1000) > 300 ? 'The step stays valid for longer than five minutes.' : null;
            const difference = intent.action !== 'create_wallet' || intent.walletKind !== 'native' ? 'The step sets up a wallet account. You asked for another step.'
                : setup ? nativeSetupDifference(setup, { owner: intent.owner, agent: intent.agent, amount: intent.amount, asset: intent.reviewed.asset }) ?? bound(validUntilOf(step.payload, network))
                    : 'The step is no setup of a wallet account.';
            if (difference !== null)
                throw new OwnerStepRefused(difference);
            return intent.owner;
        }
        await verifyOwnerStep({ network, action: step.action, transactionXdr: step.payload, transactionHash: step.hash, expiresAt: step.expiresAt }, intent, await chainFacts(network, intent, send));
    }
    catch (error) {
        // A refusal of the comparison says of this step only that it was not signed: an earlier step of the run can have signed.
        if (error instanceof OwnerStepRefused)
            throw refusal(error.code, error.code === 'owner_step_differs' ? `${error.message} This step was not signed.` : error.message);
        throw error;
    }
    return intent.owner;
}
function button(text, onClick) {
    const node = h('button', { type: 'button' }, text);
    node.addEventListener('click', onClick);
    return node;
}
export function walletSignInElement() {
    return class extends base() {
        render() {
            const { network } = (this.data ?? {});
            const id = canonicalNetwork(network);
            const status = h('p', { class: 'status', role: 'status' });
            const pending = this.data?.message;
            // Two phases: without a message the element only connects and reports the address; with the
            // server's address-bound message it signs that message.
            const go = button(typeof pending === 'string' ? 'Approve the sign-in message' : 'Sign in with a Stellar wallet', async () => {
                const message = this.data?.message;
                go.disabled = true;
                status.textContent = 'Waiting for the wallet…';
                // A failure before the wallet connects is its availability; after it, the signature of the message.
                let phase = 'wallet_unavailable';
                try {
                    if (!id || (message != null && typeof message !== 'string'))
                        throw refusal('sign_in_expired', 'The sign-in request is invalid. Start the sign-in again.');
                    const { checkSignIn, connectWallet, signInWithWallet } = await import('./wallet.js');
                    // The package's full challenge check runs before the wallet opens: the wallet is asked for nothing when
                    // the message is any other text than the server's whole sign-in text for this site, inside its time.
                    if (message != null)
                        checkSignIn(message);
                    const address = await connectWallet(id);
                    phase = 'wallet_signing_failed';
                    if (message == null) {
                        status.textContent = '';
                        emit(this, 'allowit-signed-in', { address });
                        return;
                    }
                    // The same check holds the text to the account that the wallet connected, before the wallet signs.
                    const signature = await signInWithWallet(message, address, id);
                    status.textContent = '';
                    emit(this, 'allowit-signed-in', { address, signature });
                }
                catch (error) {
                    status.textContent = error instanceof Error ? error.message : String(error);
                    emit(this, 'allowit-error', failure(error, phase));
                }
                finally {
                    go.disabled = false;
                }
            });
            go.disabled = !id;
            this.replaceChildren(go, status);
        }
    };
}
/** The review that each owner-sign element shows now: a host that replaces `.data` ends the review before it. */
const reviews = new WeakMap();
export function ownerSignElement() {
    return class extends base() {
        render() {
            const data = (this.data ?? {});
            const review = {};
            reviews.set(this, review);
            const live = () => this.isConnected && reviews.get(this) === review;
            const id = canonicalNetwork(data.network), step = ownerStep(data.step);
            const summary = Array.isArray(data.summary) ? data.summary : [];
            if (!id || !step) {
                this.replaceChildren(h('p', { class: 'invalid' }, 'This owner step is invalid.'));
                return;
            }
            const rows = summary.flatMap(row => [h('dt', {}, String(row.label ?? '')), h('dd', {}, String(row.value ?? ''))]);
            const cancel = button('Cancel', () => emit(this, 'allowit-cancel'));
            if (step.action === APPROVE_POLICY) {
                // This step signs a message, never a transaction: the owner's approval of the exact source and values of
                // one policy on one wallet account. Only an approval message of this network is signed, and the owner
                // reads what it names. `data.expected` binds it to the policy that the page reviewed.
                const message = approvalMessage(step), fields = policyApproval(message, id);
                const expected = data.expected && typeof data.expected === 'object' ? data.expected : null;
                const differs = (key) => expected?.[key] !== undefined && expected[key] !== fields?.[key];
                if (message === null || !fields || differs('policyId') || differs('sourceHash') || differs('paramsHash') || differs('wallet')) {
                    this.replaceChildren(h('p', { class: 'invalid' }, 'This owner step is invalid.'));
                    return;
                }
                rows.push(h('dt', {}, 'Wallet account'), h('dd', {}, link(id, 'address', fields.wallet, fields.wallet)));
                rows.push(h('dt', {}, 'Policy source hash'), h('dd', { class: 'mono' }, fields.sourceHash));
                rows.push(h('dt', {}, 'Values hash'), h('dd', { class: 'mono' }, fields.paramsHash));
                rows.push(h('dt', {}, 'What you sign'), h('dd', {}, 'A message that approves this policy for the wallet account. The server then checks every payment of your agent against it. It moves no funds.'));
                const status = h('p', { class: 'status', role: 'status' });
                const sign = button('Sign the approval', async () => {
                    sign.disabled = true;
                    status.textContent = 'Waiting for the wallet…';
                    try {
                        if (step.expiresAt <= Date.now() / 1000)
                            throw refusal('wallet_signing_failed', 'This approval expired before it was signed. Prepare it again.');
                        // A host states an intent only with a request that signs a transaction. A message approval under such a
                        // request is another step than the owner asked for, whatever its message names.
                        if (data.intent !== undefined)
                            throw refusal('owner_step_differs', 'The step asks you to approve a policy with a signed message. You asked for a step that signs a transaction. This step was not signed.');
                        const { connectWallet, signWalletMessage } = await import('./wallet.js');
                        const owner = typeof data.owner === 'string' && strkey(data.owner) ? data.owner : await connectWallet(id);
                        const late = () => refusal('wallet_signing_failed', 'This approval expired before it was signed. Prepare it again.');
                        if (step.expiresAt <= Date.now() / 1000)
                            throw late();
                        const signedPayload = await inTime(signWalletMessage(message, owner, id), step.expiresAt, () => refusal('wallet_signing_failed', 'This approval expired before it was signed. Close the open request in your wallet, then prepare it again.'));
                        status.textContent = 'Signed.';
                        emit(this, 'allowit-signed', { signedPayload, hash: step.hash });
                    }
                    catch (error) {
                        // A review that the host replaced reports nothing once its step expired: the page shows another step.
                        if (step.expiresAt <= Date.now() / 1000 && !live())
                            return;
                        status.textContent = error instanceof Error ? error.message : String(error);
                        emit(this, 'allowit-error', failure(error, 'wallet_signing_failed'));
                    }
                    finally {
                        sign.disabled = false;
                    }
                });
                this.replaceChildren(h('dl', { class: 'owner-step' }, ...rows), h('div', { class: 'actions' }, sign, cancel), status);
                return;
            }
            if (step.action === SET_UP_WALLET) {
                // The owner reads what this step creates before the wallet opens: the agent's wallet account, its
                // signers, the asset that it holds and what it starts with. Any other transaction under this action is refused.
                const setup = nativeSetupOf(step.payload, id);
                if (!setup || (typeof data.owner === 'string' && data.owner !== setup.owner)) {
                    this.replaceChildren(h('p', { class: 'invalid' }, 'This owner step is invalid.'));
                    return;
                }
                const { funding, asset } = setup;
                rows.push(h('dt', {}, 'Wallet account'), h('dd', {}, link(id, 'address', setup.wallet, setup.wallet)));
                rows.push(h('dt', {}, 'Agent'), h('dd', {}, link(id, 'address', setup.agent, setup.agent)));
                if (asset.issuer === null) {
                    rows.push(h('dt', {}, 'You fund it with'), h('dd', {}, `${xlm(setup.startingBalance)}: ${funding > 0n ? `${xlm(funding)} for your agent's payments, ` : ''}${xlm(WALLET_RESERVE)} that the network locks in the account and ${xlm(WALLET_FEE_FLOAT)} for the fees of your own steps. Only you can take it back.`));
                }
                else {
                    // A wallet of an issued asset: the asset by its code and its issuer, the funding in that asset, and the
                    // XLM that the account, its trustline and the owner's own steps need.
                    rows.push(h('dt', {}, 'Asset'), h('dd', {}, `${asset.symbol}, issued by `, link(id, 'address', asset.issuer, asset.issuer)));
                    rows.push(h('dt', {}, 'You fund it with'), h('dd', {}, `${funding > 0n ? `${units(funding, asset.symbol)} for your agent's payments, and ` : ''}${xlm(setup.startingBalance)}: ${xlm(WALLET_RESERVE + TRUSTLINE_RESERVE)} that the network locks in the account and its ${asset.symbol} trustline, and ${xlm(WALLET_FEE_FLOAT)} for network fees. Only you can close the wallet, which returns its XLM to you. The ${asset.symbol} follows the rules of its issuer.`));
                }
                rows.push(h('dt', {}, 'Who can pay'), h('dd', {}, 'Your agent and the server, only together. You can do everything alone.'));
            }
            rows.push(h('dt', {}, 'Transaction'), h('dd', {}, link(id, 'tx', step.hash, `${step.hash.slice(0, 8)}…`)));
            // The time left counts down while this review is shown.
            const left = h('dd', {});
            countDown(left, step.expiresAt, live);
            rows.push(h('dt', {}, 'Expires'), left);
            const list = h('dl', { class: 'owner-step' }, ...rows);
            const status = h('p', { class: 'status', role: 'status' });
            const sign = button('Sign in wallet', async () => {
                sign.disabled = true;
                status.textContent = 'Checking the transaction…';
                try {
                    const late = () => refusal('owner_transaction_expired', 'This owner step expired before it was signed. Prepare it again.');
                    if (step.expiresAt <= Date.now() / 1000)
                        throw late();
                    if (await payloadHash(step.payload, id) !== step.hash)
                        throw refusal('review_differs', 'The transaction differs from the reviewed step, so this step was not signed. Prepare it again.');
                    // The step is compared with what the owner asked for before the wallet opens. The owner's account of that
                    // request signs.
                    const owner = await ownerStepCheck(id, step, data);
                    const { signWalletTransaction } = await import('./wallet.js');
                    // The owner cancelled while the ledger was read: an element that its host removed opens no wallet.
                    if (!this.isConnected)
                        return;
                    // The read of the ledger took time: a step that expired in between opens no wallet.
                    if (step.expiresAt <= Date.now() / 1000)
                        throw late();
                    status.textContent = 'Waiting for the wallet…';
                    const signedPayload = await inTime(signWalletTransaction(step.payload, owner, id), step.expiresAt, () => refusal('owner_transaction_expired', 'This owner step expired before it was signed. Close the open request in your wallet, then prepare it again.'));
                    // The envelope shows another transaction, or no owner signature. It never shows another signer.
                    const problem = await signedPayloadProblem(signedPayload, id, step.hash, owner);
                    if (problem === 'other_transaction')
                        throw refusal('wallet_signed_other_transaction', 'The wallet returned another transaction than the reviewed step. Its bytes were not sent; sign the reviewed step again.');
                    if (problem === 'unreadable')
                        throw refusal('wallet_signing_failed', 'The wallet returned bytes that are no transaction of this network. They were not sent; sign the reviewed step again.');
                    if (problem)
                        throw refusal('wallet_signing_failed', 'The wallet returned the step without the signature of the owner account. Its bytes were not sent; select the owner account in the wallet and sign again.');
                    status.textContent = 'Signed.';
                    emit(this, 'allowit-signed', { signedPayload, hash: step.hash });
                }
                catch (error) {
                    // A review that the host replaced reports nothing once its step expired: the page shows another step.
                    if (step.expiresAt <= Date.now() / 1000 && !live())
                        return;
                    status.textContent = error instanceof Error ? error.message : String(error);
                    emit(this, 'allowit-error', failure(error, 'wallet_signing_failed'));
                }
                finally {
                    sign.disabled = false;
                }
            });
            this.replaceChildren(list, h('div', { class: 'actions' }, sign, cancel), status);
        }
    };
}
const REVIEW_TITLE = 'Allowit owner review';
const REVIEW_NOTE = 'This answer is for this request only. Every rule and limit of the policy still applies.';
const REVIEW_ANSWERS = { 'Allow this one request': 'allow', 'Deny this one request': 'deny' };
const REVIEW_SCORE = /^[0-9.]+ of 100 \(below [0-9.]+ denies; [0-9.]+ or more allows\)$/;
const REVIEW_NOT_SCORED = 'none. A lookup failed, so nothing was scored';
const REVIEW_LOOKUP = /^[\x21-\x7e]{1,128} failed \([\x21-\x7e]{1,128}\)$/;
/**
 * Reads the exact text of an owner review answer: the title, the answer, what is answered in `Key: value` lines, the
 * note, then the network, the review and the snapshot hash. Line 8 is the decision `Question` with a numeric `Score`
 * on line 9, or the failed `Lookup` with the score line that says that nothing was scored. Any other text is null.
 * Each value is one line without a control character; the snapshot is 64 lowercase hexadecimal characters.
 */
export function reviewAnswer(message) {
    if (typeof message !== 'string' || message.length > 8192)
        return null;
    const lines = message.split('\n');
    if (lines.length !== 15 || lines[0] !== REVIEW_TITLE || lines[1] !== '' || lines[9] !== '' || lines[10] !== REVIEW_NOTE || lines[11] !== '')
        return null;
    const value = (index, key) => {
        const prefix = `${key}: `, line = lines[index];
        // No control character and no line or paragraph separator: one value is one visible line.
        return line.startsWith(prefix) && !/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(line) ? line.slice(prefix.length) : null;
    };
    const keys = [[2, 'Answer'], [3, 'Operation'], [4, 'Amount'], [5, 'To'], [6, 'Policy'], [8, 'Score'], [12, 'Network'], [13, 'Review'], [14, 'Snapshot']];
    const values = keys.map(([index, key]) => value(index, key));
    if (values.some(v => v === null))
        return null;
    const [answerText, operation, amount, to, policy, score, network, review, snapshot] = values;
    if (!Object.hasOwn(REVIEW_ANSWERS, answerText))
        return null;
    if (!operation || !amount || !to)
        return null;
    // A question goes with a numeric score, and a failed lookup with the line that nothing was scored. Never mixed.
    const question = value(7, 'Question'), lookup = value(7, 'Lookup');
    const cause = question ? (REVIEW_SCORE.test(score) ? { question } : null) : lookup !== null && REVIEW_LOOKUP.test(lookup) && score === REVIEW_NOT_SCORED ? { lookup } : null;
    if (!cause)
        return null;
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(review) || !/^[0-9a-f]{64}$/.test(snapshot))
        return null;
    return { answer: REVIEW_ANSWERS[answerText], operation, amount, to, policy, ...cause, score, network, review, snapshot };
}
/**
 * Signs the owner's answer to a held request with the wallet's message signature. It signs only an owner review
 * answer message of this network, with the account `owner`, and shows the fields of the message that it signs.
 */
export function ownerAnswerElement() {
    return class extends base() {
        render() {
            const data = (this.data ?? {});
            // The text that was validated and shown is the text that the wallet signs: a later change of `data` is not.
            const message = typeof data.message === 'string' ? data.message : null;
            const owner = typeof data.owner === 'string' ? data.owner : '';
            const id = canonicalNetwork(data.network), fields = reviewAnswer(message);
            if (!id || message === null || !fields || fields.network !== id || !strkey(owner)) {
                this.replaceChildren(h('p', { class: 'invalid' }, 'This answer is invalid.'));
                return;
            }
            const rows = [
                h('dt', {}, 'Answer'), h('dd', {}, fields.answer === 'allow' ? 'Allow this one request' : 'Deny this one request'),
                h('dt', {}, 'Request'), h('dd', {}, `${fields.operation} ${fields.amount}`),
                h('dt', {}, 'To'), h('dd', { class: 'mono' }, fields.to),
                h('dt', {}, 'Policy'), h('dd', {}, fields.policy),
                ...(fields.question !== undefined ? [h('dt', {}, 'Question'), h('dd', {}, fields.question)] : [h('dt', {}, 'Lookup'), h('dd', {}, fields.lookup ?? '')]),
                h('dt', {}, 'Score'), h('dd', {}, fields.score),
                h('dt', {}, 'Snapshot'), h('dd', { class: 'mono' }, fields.snapshot),
            ];
            const status = h('p', { class: 'status', role: 'status' });
            const sign = button('Sign the answer', async () => {
                sign.disabled = true;
                status.textContent = 'Waiting for the wallet…';
                try {
                    const { connectWallet, signWalletMessage } = await import('./wallet.js');
                    const address = await connectWallet(id);
                    // The wallet names its own account: another account than the owner is proven here, before any signature.
                    if (address !== owner)
                        throw refusal('wallet_wrong_account', 'The wallet account is not the owner of this policy, so the answer was not signed. Select the owner account in the wallet and sign again.');
                    const signature = await signWalletMessage(message, address, id);
                    status.textContent = 'Signed.';
                    emit(this, 'allowit-signed', { signature, answer: fields.answer, snapshot: fields.snapshot });
                }
                catch (error) {
                    status.textContent = error instanceof Error ? error.message : String(error);
                    emit(this, 'allowit-error', failure(error, 'wallet_signing_failed'));
                }
                finally {
                    sign.disabled = false;
                }
            });
            const cancel = button('Cancel', () => emit(this, 'allowit-cancel'));
            this.replaceChildren(h('dl', { class: 'owner-step' }, ...rows), h('div', { class: 'actions' }, sign, cancel), status);
        }
    };
}
/** Checks an installation's shape and identities, and reports the result. The host keeps the server checks. */
export function bindingReviewElement() {
    return class extends base() {
        render() {
            const data = (this.data ?? {});
            const id = canonicalNetwork(data.network);
            const installation = (data.installation ?? {});
            const owner = typeof installation.owner === 'string' ? installation.owner : '';
            const wallet = typeof installation.wallet === 'string' ? installation.wallet : '';
            const ok = !!id && installation.network === id && !!strkey(owner) && !!strkey(wallet)
                && /^[a-f0-9]{64}$/.test(String(installation.sourceHash)) && installation.state === 'installed';
            const rows = [
                h('dt', {}, 'Wallet'), h('dd', {}, id && wallet ? link(id, wallet.startsWith('C') ? 'contract' : 'address', wallet, wallet) : wallet),
                h('dt', {}, 'Owner'), h('dd', {}, id && owner ? link(id, 'address', owner, owner) : owner),
                h('dt', {}, 'Result'), h('dd', {}, ok ? 'The installation matches this network and policy source.' : 'The installation does not match.'),
            ];
            this.replaceChildren(h('dl', { class: 'binding-review' }, ...rows));
            queueMicrotask(() => emit(this, 'allowit-verified', { ok, detail: ok ? 'installed' : 'mismatch' }));
        }
    };
}
