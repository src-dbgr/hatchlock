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
    /**
     * A copy of the password or the code of a login of another host of the site (a {@code site} match) without the
     * popup's confirmation that names both hosts ({@code "confirmed": true}).
     */
    CONFIRM_SITE,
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
    UNAVAILABLE,
    /** The pairing may not save logins: the app asks the user ("may save logins", off by default). */
    NO_WRITE,
    /** The open vault is read-only, or the login was written by a newer version: nothing is saved. */
    READ_ONLY,
    /** A new login only for an {@code https} page; an {@code http} page may only update its own exact login. */
    NOT_SECURE,
    /** The page imitates a saved site (a strong lookalike): no login is saved for it. */
    LOOKALIKE,
    /** Several logins of this origin have this username: change it in the app. */
    AMBIGUOUS,
    /** The login's password is generated from a token: a typed password is not saved into it here. */
    GENERATED_ENTRY,
    /** A value from the page is not plain text (a control character, a placeholder), empty or too long. */
    INVALID_VALUE,
    /** The app shows a picker for another browser or page at this moment: choose or cancel it there first. */
    PICK_BUSY,
    /** The card or identity has none of the values the page's form asks for: nothing was released or counted. */
    NO_VALUE,
    /** The pairing may not fill identities: the app asks the user ("may fill identities", off by default). */
    NO_IDENTITIES
}
