/** The user closed the re-prompt without confirming: the action is dropped, nothing to report. */
export class RepromptCancelled extends Error {
  constructor() {
    super("Cancelled");
    this.name = "RepromptCancelled";
  }
}

/** Runs a request; on 400 RE_ENTRY_REQUIRED asks for the master passphrase once and repeats it. */
export type Confirm = <T>(run: () => Promise<T>) => Promise<T>;
