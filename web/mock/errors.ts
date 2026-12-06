export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly reason: string | null = null,
    /** Further fields of the error body, e.g. the group of a typo in a recovery code. */
    readonly fields: Record<string, unknown> = {},
  ) {
    super(message);
  }
}
