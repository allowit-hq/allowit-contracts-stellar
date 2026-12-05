/** Asks the wallet for access on `network` and returns the account. */
export declare function connectWallet(network: string): Promise<string>;
/** A SEP-53 message signature, checked against the account. */
export declare function signWalletMessage(message: string, address: string, network: string): Promise<string>;
/**
 * The full challenge check of a sign-in message, before the wallet is asked for anything. The whole text must be the
 * server's sign-in message for this site's origin and for the account that its second line names, with a nonce and
 * with times that this clock admits. Any other text has the package's `sign_in_expired` refusal.
 */
export declare function checkSignIn(message: string): void;
/**
 * The signature of the server's sign-in message. `checkSignIn` runs first, so a caller that connected no wallet
 * opens none for another text. The same full check (`validateChallenge`) then holds the whole text to the account
 * that the wallet connected, at the time of the signature: a message for another account, with any other text, or
 * that ran out while the wallet opened, is not signed.
 */
export declare function signInWithWallet(message: string, address: string, network: string): Promise<string>;
export declare function signWalletTransaction(payload: string, owner: string, network: string): Promise<string>;
