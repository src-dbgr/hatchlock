package app.hatchlock.bridge;

/**
 * The errors of the bridge protocol (docs/API.md, "Browser bridge"). Sent as {@code {"type":"error","error":
 * "<name>"}}, in clear before a session and when a session ends, sealed inside a session otherwise.
 */
public enum BridgeError {
    /** The message is not one of the protocol's, or a field is missing or invalid. */
    BAD_REQUEST,
    /** The message is larger than 64 KiB. */
    TOO_LARGE,
    /** The vault is locked (or not created yet): nothing but {@code status} and {@code open}. Ends the session. */
    LOCKED,
    /** The open vault has "browser access" turned off. */
    NO_ACCESS,
    /** The pairing does not exist (any more), or belongs to another caller. Ends the session. */
    UNPAIRED,
    /** The vault was locked and unlocked, or switched, since the session began. Ends the session. */
    OTHER_VAULT,
    /** The {@code hello} named another instance than the one that answers. */
    WRONG_INSTANCE,
    /** A sealed message failed (wrong key, replayed, reordered, dropped or truncated). Ends the session. */
    SESSION_ENDED,
    /** A sealed message without a session on this connection. */
    NO_SESSION,
    /** A budget is used up: the user must allow this in the Hatchlock app. */
    CONFIRM_IN_APP,
    /** The entry has the re-prompt flag: the user must re-enter the master in the Hatchlock app. */
    REPROMPT,
    /** Too many requests in a short time; try again later. */
    RATE_LIMITED,
    /** The {@code ref} is unknown, belongs to another origin, or no longer matches. */
    NOT_FOUND,
    /** The login has no password. */
    NO_PASSWORD,
    /** The login has no one-time code. */
    NO_TOTP,
    /** Another browser is pairing at this moment. */
    PAIRING_BUSY,
    /** No pairing is pending on this connection (none began, it expired, or it ended). */
    NO_PENDING_PAIRING,
    /** The code is wrong; the answer says how many attempts are left. */
    WRONG_CODE,
    /** The third wrong code ended the pending pairing. */
    PAIRING_FAILED,
    /** The app has too little free memory; nothing was done. */
    MEMORY_LOW,
    /** The app cannot do it here (no clipboard, the bridge is not ready). */
    UNAVAILABLE
}
