/** Wallet access for the signing elements. Loaded on demand, so importing the plugin never loads the wallet API. */
import { connectStellarWallet, signStellarTransaction } from '../stellar-wallet.js';
import { refusal } from '../refusal.js';
const open = new Map();
/** Asks the wallet for access on `network` and returns the account. */
export async function connectWallet(network) {
    const wallet = await connectStellarWallet(network, () => true);
    open.set(wallet.address, wallet);
    return wallet.address;
}
/** A SEP-53 message signature, checked against the account. */
export async function signWalletMessage(message, address, network) {
    const wallet = open.get(address) ?? await connectStellarWallet(network, () => true);
    // The wallet names the account that it connected: another account than the one of the step is proven by that answer.
    if (wallet.address !== address)
        throw refusal('wallet_wrong_account', 'The wallet connected another account than the account of this step. Select that account in the wallet, then try again.');
    return wallet.signMessage(message);
}
export function signWalletTransaction(payload, owner, network) {
    return signStellarTransaction(payload, owner, network);
}
