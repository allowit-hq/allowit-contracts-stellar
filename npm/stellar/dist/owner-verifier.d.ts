/**
 * The check of an owner step against what the owner asked for, before the wallet opens.
 *
 * The page gives the step that the service prepared and the owner's intent (Core's `OwnerIntent`, from the owner's own
 * input). This module reads the owner's account, and for a wallet account that account and its own setup transaction,
 * from the public ledger history, never from the service. The verifier (the rail's native validator, built for the
 * browser) then builds the owner's action from the intent and those reads and compares the step with it. A step that
 * differs is refused with the code `owner_step_differs` and a text that says what the step does.
 */
import type { OwnerIntent } from '@allowit/core';
/** The fields of the owner step that the verifier reads. `network` is the canonical network id of the page. */
export interface VerifierStep {
    network: string;
    action: string;
    transactionXdr: string;
    transactionHash: string;
    expiresAt: number;
}
/** An account as the ledger holds it. `sequence` is decimal text: a sequence number exceeds a JavaScript number. */
export interface AccountFacts {
    address: string;
    sequence: string;
    masterWeight: number;
    lowThreshold: number;
    mediumThreshold: number;
    highThreshold: number;
    signers: {
        key: string;
        weight: number;
    }[];
}
/** What the page read from the network for one step. */
export interface ChainFacts {
    owner: AccountFacts;
    /** The wallet account of a Native wallet. */
    wallet?: AccountFacts;
    /** The roles of a Native wallet, as its own setup transaction names them. */
    roles?: {
        agent: string;
        server: string;
    };
}
/** The refusal of a step that differs from the owner's request, or that the page cannot compare with it. */
export declare class OwnerStepRefused extends Error {
    readonly code: 'owner_step_differs' | 'network_unavailable';
    constructor(message: string, code?: 'owner_step_differs' | 'network_unavailable');
}
/**
 * The owner's intent of host data, copied once: the element verifies and signs for this copy, whatever the host does
 * to its object later. Null for data that is no intent.
 */
export declare function ownerIntentOf(value: unknown): OwnerIntent | null;
/** What the verifier needs from the network for `intent`, read from the public ledger history. */
export declare function chainFacts(network: string, intent: OwnerIntent, send?: typeof fetch): Promise<ChainFacts>;
/**
 * Checks a prepared step against the owner's intent and the page's reads, at the present time. Resolves for the step
 * of the owner's request. Rejects with `OwnerStepRefused` (code `owner_step_differs`) and the verifier's text for any
 * other step.
 */
export declare function verifyOwnerStep(step: VerifierStep, intent: OwnerIntent, chain: ChainFacts): Promise<void>;
