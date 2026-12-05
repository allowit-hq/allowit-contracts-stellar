/** Wallet access for the signing elements. Loaded on demand, so importing the plugin never loads the wallet API. */
import {connectStellarWallet, signStellarTransaction, stellarSignInChallengeTimes, type StellarNetwork, type StellarSignInChallenge} from '../stellar-wallet.js';
import {refusal} from '../refusal.js';

const open = new Map<string, Awaited<ReturnType<typeof connectStellarWallet>>>();

/**
 * The longest time that a sign-in message is valid, and how far its issue time may be after this clock. The server
 * issues a message at its own time: a browser clock that is up to five minutes behind the server still signs in.
 */
const SIGN_IN_LIFETIME_MS = 300_000, SIGN_IN_SKEW_MS = 300_000;
/**
 * The times of a sign-in message that the elements admit: issued no later than five minutes after this clock, not
 * expired, and valid for five minutes at most.
 */
function admitted(times: {issuedAt: number; expiresAt: number}): boolean {
  const now = Date.now();
  return times.issuedAt <= now + SIGN_IN_SKEW_MS && times.expiresAt > now && times.expiresAt > times.issuedAt && times.expiresAt - times.issuedAt <= SIGN_IN_LIFETIME_MS;
}
/**
 * The challenge that a sign-in message states. The element gets the message alone, so the nonce and the expiry are
 * those of the message's own last lines. The package's full check then holds the whole text to them: a text without
 * those lines states no challenge and the check refuses it.
 */
function signInChallenge(message: string, address: string): StellarSignInChallenge {
  const stated = /\nNonce: ([0-9a-f]{64})\nIssued At: [^\n]*\nExpiration Time: ([^\n]*)$/.exec(message);
  return {id: stated?.[1] ?? '', message, address, origin: location.origin, expiresAt: stated?.[2] ?? ''};
}

/** Asks the wallet for access on `network` and returns the account. */
export async function connectWallet(network: string): Promise<string> {
  const wallet = await connectStellarWallet(network as StellarNetwork, admitted);
  open.set(wallet.address, wallet);
  return wallet.address;
}
/** A SEP-53 message signature, checked against the account. */
export async function signWalletMessage(message: string, address: string, network: string): Promise<string> {
  const wallet = open.get(address) ?? await connectStellarWallet(network as StellarNetwork, admitted);
  // The wallet names the account that it connected: another account than the one of the step is proven by that answer.
  if (wallet.address !== address) throw refusal('wallet_wrong_account', 'The wallet connected another account than the account of this step. Select that account in the wallet, then try again.');
  return wallet.signMessage(message);
}
/**
 * The full challenge check of a sign-in message, before the wallet is asked for anything. The whole text must be the
 * server's sign-in message for this site's origin and for the account that its second line names, with a nonce and
 * with times that this clock admits. Any other text has the package's `sign_in_expired` refusal.
 */
export function checkSignIn(message: string): void {
  const account = message.split('\n', 2)[1] ?? '';
  if (!admitted(stellarSignInChallengeTimes(signInChallenge(message, account), account, location.origin)))
    throw refusal('sign_in_expired', 'The sign-in challenge is invalid or expired. Start the sign-in again.');
}
/**
 * The signature of the server's sign-in message. `checkSignIn` runs first, so a caller that connected no wallet
 * opens none for another text. The same full check (`validateChallenge`) then holds the whole text to the account
 * that the wallet connected, at the time of the signature: a message for another account, with any other text, or
 * that ran out while the wallet opened, is not signed.
 */
export async function signInWithWallet(message: string, address: string, network: string): Promise<string> {
  checkSignIn(message);
  const wallet = open.get(address) ?? await connectStellarWallet(network as StellarNetwork, admitted);
  if (wallet.address !== address) throw refusal('wallet_wrong_account', 'The wallet connected another account than the account of this sign-in. Select that account in the wallet, then sign in again.');
  wallet.validateChallenge(signInChallenge(message, address));
  return wallet.signMessage(message);
}
export function signWalletTransaction(payload: string, owner: string, network: string): Promise<string> {
  return signStellarTransaction(payload, owner, network as StellarNetwork);
}
