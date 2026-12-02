/**
 * A refusal that this package makes itself. `code` is a code of Allowit's error catalogue, which gives it a title and
 * a help page; the message says what happened and what the owner does next. A host reads the code of an error only
 * from this class: an error of a wallet library can carry a `code` of its own.
 */
export class StepRefusal extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'StepRefusal';
    this.code = code;
  }
}
/** A refusal of this package with its catalogue code. */
export const refusal = (code: string, message: string): StepRefusal => new StepRefusal(code, message);
