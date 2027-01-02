import { ApiError } from "../api/client";

/** How often a request that takes longer is asked for. */
export const POLL_MS = 2000;

/** No answer (or the token was replaced on the way), or too many requests: this says nothing about the request that runs. */
export const saysNothing = (err: unknown): boolean => err instanceof ApiError && (err.kind === "network" || err.status === 429);

/**
 * Asks for the outcome of a request that answered RUNNING until there is one (or the error that ended it, which is thrown);
 * a question without an answer is none. Null once `ended` says that nobody waits any more.
 */
export async function slowOutcome<T extends { result?: string }>(
  first: T,
  ask: () => Promise<T>,
  ended: () => boolean,
  onNoAnswer: (err: unknown) => void,
): Promise<T | null> {
  let result = first;
  while (result.result === "RUNNING") {
    await new Promise((resolve) => setTimeout(resolve, POLL_MS));
    if (ended()) return null;
    try {
      result = await ask();
    } catch (err) {
      if (!saysNothing(err)) throw err;
      onNoAnswer(err);
    }
  }
  return ended() ? null : result;
}
