package app.hatchlock.bridge;

import app.hatchlock.crypto.PassphraseGenerator;
import app.hatchlock.crypto.Utf8;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.vault.BridgeCode;
import app.hatchlock.vault.BridgeFields;
import app.hatchlock.vault.BridgeItem;
import app.hatchlock.vault.BridgeLogin;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.HealthFlag;
import app.hatchlock.vault.VaultReadOnlyException;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.HostIndex;
import app.hatchlock.vault.Origin;
import app.hatchlock.vault.ReEntryRequiredException;
import app.hatchlock.vault.VaultService;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.bouncycastle.crypto.InvalidCipherTextException;

import java.io.IOException;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.LongSupplier;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The app's side of the browser bridge (docs/concepts/browser-extension.md, sections 4 and 5; docs/API.md,
 * "Browser bridge"): it answers the messages a browser extension sends through the relay over the bridge socket.
 * The socket itself ({@code web.BridgeEndpoint}) only frames bytes; everything the protocol decides is here.
 * <p>
 * <b>Messages in clear</b> (JSON): {@code status}, {@code open}, {@code pair.begin}, {@code pair.confirm} and
 * {@code hello}. <b>Sealed messages</b> {@code {"s": n, "c": base64}} carry AES-256-GCM under the session key
 * ({@link SessionCipher}); their plaintext is a JSON request ({@code candidates}, {@code secret},
 * {@code copy}, {@code copyTotp}, {@code unpair}). An answer with a secret is a secret frame, built in an owned
 * {@code byte[]} from the {@code char[]} of the password or the digits of the code and sealed, every buffer wiped
 * after use: a password, a code or {@code K_p} never becomes a {@link String} here.
 * <p>
 * <b>Rules</b> enforced here: one pending pairing, bound to the connection that began it, a 6-digit code, three
 * attempts, two minutes, one {@code pair.begin} per 30 seconds; sessions bound to the instance handle {@code I},
 * the canonical caller {@code O} and the unlock they began in; the pairing's file and {@code K_p} checked before
 * every sealed request (a removal in any instance ends the session); "No browser access" per vault; at most one
 * secret a second, 20 per unlock and 60 per pairing and day (a copied password or code is such a secret), then
 * {@code CONFIRM_IN_APP}; at most 10 lookups a minute and 200 per unlock (a copied username is a lookup); lookups
 * never count as activity, secrets only within the per-unlock budget; re-prompt entries only with a grant of their
 * own; every released secret and every copy shown as a notice in the app until it is marked as seen. Every lock
 * (and vault switch) ends the sessions and starts the per-unlock budgets again.
 * <p>
 * <b>Search in Hatchlock</b> ({@code pick}, concept 5.6): a page without a login may ask the app to show a picker;
 * the user chooses one login there, and only that one is then listed to that session for that page, for a few
 * minutes and one fill. No query, list or search result ever crosses the bridge.
 * <p>
 * <b>Cards and identities</b> ({@code items}, {@code values}, concept 5.7): at most ten of each kind with display data
 * only, then the values of exactly the parts a page's form has, as one secret of the budgets; never a PIN or a
 * document number, never a card for an {@code http} page, nothing on a strong lookalike.
 * <p>
 * Thread-safe: requests of all connections and the app's own calls are serialised on this object.
 */
public final class BridgeService {

    /** The largest message in either direction. */
    public static final int MAX_MESSAGE = 64 * 1024;
    /** The most bridge connections at a time. */
    public static final int MAX_CONNECTIONS = 4;
    /**
     * What one request may allocate at most ({@code BridgeAllocationTest} measures it): the largest lookup, an
     * answer of one whole frame (titles and usernames of the longest length in 3-byte UTF-8, the longest host), is
     * about 216 KiB, its plaintext, ciphertext and envelope once each; the heap check before every request makes
     * sure the app's memory has room for it.
     */
    public static final long REQUEST_ALLOCATION_BUDGET = 256 * 1024;

    static final int SECRETS_PER_UNLOCK = 20;
    static final int SECRETS_PER_DAY = 60;
    static final int LOOKUPS_PER_UNLOCK = 200;
    static final int LOOKUPS_PER_MINUTE = 10;
    static final long SECRET_INTERVAL_NANOS = Duration.ofSeconds(1).toNanos();
    static final Duration PAIRING_TTL = Duration.ofMinutes(2);
    static final int PAIRING_ATTEMPTS = 3;
    static final long PAIR_BEGIN_INTERVAL_NANOS = Duration.ofSeconds(30).toNanos();
    static final long OPEN_INTERVAL_NANOS = Duration.ofSeconds(10).toNanos();
    /** Without a tab that shows a pending pairing within this time, the app opens its UI. */
    static final Duration UI_WAIT = Duration.ofSeconds(3);
    static final long GRANT_NANOS = Duration.ofMinutes(2).toNanos();
    static final long GRANT_FILL_NANOS = Duration.ofMinutes(1).toNanos();
    static final long ALLOWANCE_NANOS = Duration.ofMinutes(2).toNanos();
    /** "Allow once" works only this long after the confirmation was shown. */
    static final long ALLOW_DELAY_NANOS = Duration.ofSeconds(1).toNanos();
    static final int MAX_NOTICES = 100;
    static final int MAX_ACTIVITY = 100;
    static final int MAX_CONFIRMATIONS = 20;
    static final int MAX_REF_ORIGINS = 4;
    /**
     * The largest plaintext of a sealed answer whose envelope {@code {"s":n,"c":"<base64>"}} still fits one frame
     * of {@link #MAX_MESSAGE}: base64 of plaintext and tag, plus 64 bytes for the rest.
     */
    static final int MAX_PLAINTEXT = (MAX_MESSAGE - 64) / 4 * 3 - SessionCipher.TAG_BYTES;
    /** Requests in clear ({@code status}, {@code hello}) per second, all connections together. */
    static final int CLEAR_PER_SECOND = 10;
    /** A connection without a session (and not pairing) that sent nothing for this long is closed by the socket. */
    public static final long IDLE_NANOS = Duration.ofSeconds(30).toNanos();

    static final String WHAT_PASSWORD = "password";
    static final String WHAT_USERNAME = "username";
    static final String WHAT_TOTP = "totp";
    /** The {@code what} of a card's or an identity's values (a secret frame, a notice, a confirmation). */
    static final String WHAT_CARD = FormParts.CARD;
    static final String WHAT_IDENTITY = FormParts.IDENTITY;
    /** The request that lists the cards and identities a page's form may take (concept 5.7). */
    static final String ITEMS = "items";
    /** The request that gives the values of one card or identity for the parts a page's form has. */
    static final String VALUES = "values";
    /** The most cards, and the most identities, one {@code items} answer lists. */
    static final int MAX_ITEMS = 10;
    /** The most parts one {@code values} request may ask for. */
    static final int MAX_PARTS = 18;
    /** What a notice and Browser activity say of a value the app copied for the browser. */
    static final String COPIED_USERNAME = "copiedUsername";
    static final String COPIED_PASSWORD = "copiedPassword";
    static final String COPIED_CODE = "copiedCode";
    /** The {@code what} of an allowance for one more write beyond the write budget. */
    static final String WHAT_WRITE = "write";

    // ---- writes (concept 9): "save this login" and "generate a password for this site"
    /** Logins saved or generated per unlock (all pairings together), then {@code CONFIRM_IN_APP}. */
    static final int WRITES_PER_UNLOCK = 10;
    /** Logins saved or generated per pairing and calendar day (all instances), then {@code CONFIRM_IN_APP}. */
    static final int WRITES_PER_DAY = 30;
    /** At most one write every 2 seconds. */
    static final long WRITE_INTERVAL_NANOS = Duration.ofSeconds(2).toNanos();
    /** A proposal waits this long for its {@code write.confirm}. */
    static final long PROPOSAL_NANOS = Duration.ofMinutes(2).toNanos();
    /**
     * What one write may allocate besides rebuilding the host index (a transaction of the vault); with
     * {@link #INDEX_BYTES_PER_WEBSITE} per indexed website for the rebuild, checked against the heap before it.
     */
    public static final long WRITE_ALLOCATION_BUDGET = 1024 * 1024;
    /** What rebuilding the host index costs per website, at most ({@code BridgeAllocationTest} measures it). */
    public static final long INDEX_BYTES_PER_WEBSITE = 4 * 1024;
    /** The longest username a browser may save, in UTF-16 code units. */
    static final int MAX_USERNAME = 256;
    /** The longest password a browser may save, in UTF-16 code units. */
    static final int MAX_SAVED_PASSWORD = 1024;
    /** The first byte of a sealed request that is a request frame (a JSON request begins with {@code '{'}). */
    static final byte REQUEST_FRAME = 0x00;
    static final String SAVE = "save";
    /** Why a write needs a click in the app (the confirmation's {@code reason}). */
    static final String REASON_UNLOCK = "unlock";
    static final String REASON_DAY = "daily";
    static final String REASON_ENTRY_DAY = "entryDaily";
    static final String REASON_HISTORY = "historyFull";
    /** Why a card fill waits for the user: every card is confirmed in the app (concept 5.7). */
    static final String REASON_CARD = "card";
    static final String GENERATE = "generate";
    /**
     * A placeholder or reference as KeePass-style tools interpret them ({@code {REF:P@I:…}}, {@code {USERNAME}},
     * {@code {S:…}}, {@code {T-REPLACE-RX:…}}, {@code {CMD:…}}): Hatchlock interprets nothing, but a value saved from
     * a page must stay inert in every tool an export may reach (the KeePassXC 2.8.0 finding, concept 9).
     */
    private static final java.util.regex.Pattern PLACEHOLDER = java.util.regex.Pattern.compile(
            "\\{[A-Za-z][A-Za-z0-9_-]*[:}]");
    /** The first byte of a sealed answer that is a secret frame (a JSON answer begins with {@code '{'}). */
    static final byte SECRET_FRAME = 0x00;

    // ---- "Search in Hatchlock" (concept 5.6): the user chooses one login in the app for a page without one
    /** A picker waits this long for the user, then closes without a choice. */
    static final Duration PICK_TTL = Duration.ofMinutes(2);
    /** A pairing opens at most one picker every 10 seconds. */
    static final long PICK_INTERVAL_NANOS = Duration.ofSeconds(10).toNanos();
    /** What the user chose may be filled within 5 minutes of the choice ... */
    static final long PICKED_NANOS = Duration.ofMinutes(5).toNanos();
    /** ... and, once its password or code was filled, for one more minute (the code after the password). */
    static final long PICKED_FILL_NANOS = Duration.ofMinutes(1).toNanos();
    /** After a picker the user cancelled or let expire, the pairing waits 1 minute, then 2, 4 … up to 16. */
    static final long PICK_BACKOFF_FIRST = Duration.ofMinutes(1).toNanos();
    static final long PICK_BACKOFF_MAX = Duration.ofMinutes(16).toNanos();
    static final String PICK = "pick";
    /** The request that opens the app's password check at one candidate. */
    static final String HEALTH_SHOW = "health.show";
    /** How long the app's UI may take to show the password check a browser asked for. */
    static final Duration HEALTH_FOCUS_TTL = Duration.ofMinutes(1);
    /** The {@code match} of the login the user chose in the app. */
    static final String MATCH_PICKED = "picked";

    private static final ObjectMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();
    private static final Base64.Encoder BASE64 = Base64.getEncoder();
    private static final Base64.Decoder BASE64_IN = Base64.getDecoder();

    /** What the bridge needs from the rest of the app. */
    public interface Hooks {
        /** Before every request: lock the vault if it was idle too long or the clock jumped, as the HTTP API does. */
        default void beforeRequest() {
        }

        /** Whether the app's memory budget is reached (it is stopping): the request is refused. */
        default boolean memoryLow() {
            return false;
        }

        /** A secret was released within the per-unlock budget: it counts as activity for the auto-lock. */
        default void activity() {
        }

        /** Brings the app's UI to the front (opens its own address in the default browser). */
        default void openUi() {
        }

        /**
         * Copies a value (a username, a password or a code) to the system clipboard and clears it after 20 s if it
         * still holds it; the array is not modified, the caller wipes it. The clipboard tool runs on the calling
         * thread, so the bridge waits for it (at most 10 s, then the tool is killed).
         *
         * @return false if there is no clipboard: nothing was written
         * @throws IllegalStateException if the clipboard tool failed or hung: the value may have reached it
         */
        default boolean copy(char[] text) {
            return false;
        }

        /** Clears at once what {@link #copy} put on the clipboard and is still there (a lock, a vault switch). */
        default void clearCopies() {
        }

        /** The name of the open vault. */
        default String vaultName() {
            return "vault";
        }

        /** Runs a task once after a delay, on another thread. */
        default void later(Runnable task, Duration delay) {
        }
    }

    // ---- views for the app's UI (serialised as JSON by the web API) ----

    /**
     * A pairing waiting for its code. {@code code} is the UI's own copy of the six digits: serialised straight
     * from the array into the JSON buffer (never a {@link String}), and wiped by {@link #wipe} once it was sent.
     */
    public record PendingView(String browser, String label, String caller,
                              @JsonSerialize(using = DigitsSerializer.class) char[] code, String expires) {

        /** Wipes this view's copy of the code. */
        public void wipe() {
            Arrays.fill(code, '\0');
        }
    }

    /** Writes a {@code char[]} as a JSON string directly from the array, without a {@link String} in between. */
    static final class DigitsSerializer extends com.fasterxml.jackson.databind.ser.std.StdSerializer<char[]> {
        DigitsSerializer() {
            super(char[].class);
        }

        @Override
        public void serialize(char[] value, com.fasterxml.jackson.core.JsonGenerator generator,
                              com.fasterxml.jackson.databind.SerializerProvider provider) throws IOException {
            generator.writeString(value, 0, value.length);
        }
    }

    /**
     * A picker the app shows: the browser asks the user to choose one login for the page {@code origin}
     * ({@code https://host[:port]}); {@code lookalike} is a saved site the page may be a sister of (a weak
     * lookalike), or null.
     */
    public record PickView(String id, String browser, String label, String origin, String host, boolean secure,
                           String lookalike, String expires) {
    }

    /** A released secret the user has not marked as seen. */
    public record NoticeView(String id, String time, String browser, String label, String entry, String host,
                             String what) {
    }

    /** A request that waits for the user in the app. */
    public record ConfirmationView(String id, String kind, String browser, String label, String entry, String host,
                                   String what, boolean daily, String action, String reason) {
    }

    /**
     * What {@code GET /api/state} tells about the bridge; {@code browserAccess} is the open vault's setting (null
     * while it is not unlocked), shown with a pending pairing.
     */
    public record UiState(boolean available, String unavailable, int sessions, PendingView pairing,
                          List<NoticeView> notices, List<ConfirmationView> confirmations, Boolean browserAccess,
                          PickView pick, HealthFocusView healthFocus) {

        /** Wipes the copy of the pairing code this state carries, if any: call it once the state was sent. */
        public void wipe() {
            if (pairing != null) {
                pairing.wipe();
            }
        }
    }

    /**
     * A browser asked to see the password check of one login ({@code health.show}): the UI opens it at the entry and
     * says so with {@code POST /api/browsers/health/{id}/shown}.
     */
    public record HealthFocusView(String id, String entry, String expires) {
    }

    /** What {@code health.show} asked for, until the UI showed it or it expired. */
    private record HealthFocus(String id, Session session, UUID entry, Instant expires) {
    }

    /** A pairing as the settings list it. */
    public record PairingView(String id, String label, String browser, String caller, String created,
                              String lastUsed, boolean write, boolean identities) {
    }

    /** One entry of "Browser activity". */
    public record ActivityView(String time, String browser, String label, String entry, String host, String what) {
    }

    /** The outcome of "Allow once" and its siblings. */
    public enum Decision {
        DONE,
        NOT_FOUND,
        /** "Allow once" was clicked before the confirmation was shown for a second */
        TOO_EARLY,
        /** A website would be added to a login none of whose sites the page is: it needs an explicit confirmation */
        CONFIRM_OTHER_SITE
    }

    /** One socket connection (one {@code connectNative} port of one browser profile). */
    public static final class Connection {
        private final Caller caller;
        private Session session;
        private boolean closed;
        /** Why the app ended the session without a request (a lock): told once, at the next sealed message. */
        private BridgeError ended;

        Connection(Caller caller) {
            this.caller = caller;
        }

        public Caller caller() {
            return caller;
        }
    }

    /**
     * A candidate handed out to a session; {@code picked}: the login the user chose in the app (no index match);
     * {@code form}: {@code card} or {@code identity} for an item of {@code items} (concept 5.7), null for a login.
     */
    private record Ref(UUID entry, Origin origin, String matchedHost, HostIndex.Kind kind, boolean picked,
                       String form) {

        static Ref matched(UUID entry, Origin origin, String matchedHost, HostIndex.Kind kind) {
            return new Ref(entry, origin, matchedHost, Objects.requireNonNull(kind, "kind"), false, null);
        }

        static Ref chosen(UUID entry, Origin origin) {
            return new Ref(entry, origin, origin.host(), null, true, null);
        }

        static Ref item(UUID entry, Origin origin, String form) {
            return new Ref(entry, origin, origin.host(), null, false, Objects.requireNonNull(form, "form"));
        }
    }

    /** A session: its key, its sequence numbers, the refs it handed out. */
    private static final class Session implements AutoCloseable {
        final String pairingId;
        final String label;
        final String browser;
        final byte[] key;
        final SessionCipher cipher;
        final long serial;
        long received;
        long sent;
        final LinkedHashMap<Origin, Map<String, Ref>> refs = new LinkedHashMap<>(8, 0.75f, true);
        /** The one proposal waiting for {@code write.confirm}; a new one replaces it (and wipes its password). */
        PendingWrite proposal;

        Session(PairingStore.Pairing pairing, byte[] key, SessionCipher cipher, long serial) {
            this.pairingId = pairing.id();
            this.label = pairing.label();
            this.browser = pairing.browser();
            this.key = key;
            this.cipher = cipher;
            this.serial = serial;
        }

        @Override
        public void close() {
            Arrays.fill(key, (byte) 0);
            cipher.close();
            refs.clear();
            dropProposal();
        }

        void dropProposal() {
            if (proposal != null) {
                proposal.wipe();
                proposal = null;
            }
        }
    }

    /**
     * A write the popup shows for confirmation: a login to create for the origin, or the login {@code target} to
     * update; a typed password (save) is held only here, as an owned {@code char[]}, until it is written or dropped.
     */
    private static final class PendingWrite {
        final String token;
        final String kind;
        final Origin origin;
        final String username;
        final UUID target;
        final String title;
        final PasswordPolicy policy;
        final int words;
        final long createdNanos;
        char[] password;

        PendingWrite(String token, String kind, Origin origin, String username, UUID target, String title,
                     PasswordPolicy policy, int words, char[] password, long createdNanos) {
            this.token = token;
            this.kind = kind;
            this.origin = origin;
            this.username = username;
            this.target = target;
            this.title = title;
            this.policy = policy;
            this.words = words;
            this.password = password;
            this.createdNanos = createdNanos;
        }

        void wipe() {
            if (password != null) {
                Arrays.fill(password, '\0');
                password = null;
            }
        }
    }

    /** The pending pairing; its code is an owned {@code char[]}, wiped when the pairing ends ({@link #dropPending}). */
    private static final class Pending {
        final Connection connection;
        final char[] code;
        final String browser;
        final String label;
        final Caller caller;
        final Instant expires;
        int attempts;
        boolean shown;

        Pending(Connection connection, char[] code, String browser, String label, Caller caller, Instant expires) {
            this.connection = connection;
            this.code = code;
            this.browser = browser;
            this.label = label;
            this.caller = caller;
            this.expires = expires;
        }
    }

    private enum Kind {
        SECRET("secret"), LOOKUPS("lookups"), REPROMPT("reprompt"),
        /** a write beyond the write budget (or a generated password beyond the secret budget) */
        WRITE("write"),
        /** the first write of a pairing without the scope "may save logins" */
        WRITE_SCOPE("writeScope"),
        /** the first identity fill of a pairing without the scope "may fill identities" (concept 5.7) */
        IDENTITY_SCOPE("identityScope");

        final String wire;

        Kind(String wire) {
            this.wire = wire;
        }
    }

    private static final class Confirmation {
        final String id;
        final Kind kind;
        final String pairingId;
        final String browser;
        final String label;
        final UUID entry;
        final String entryTitle;
        final Origin origin;
        final String what;
        final boolean daily;
        /** Writes: create or update, and why it needs the click (null for other kinds). */
        final String action;
        final String reason;
        long shownNanos = -1;

        Confirmation(String id, Kind kind, Session session, UUID entry, String entryTitle, Origin origin, String what,
                     boolean daily, String action, String reason) {
            this.id = id;
            this.kind = kind;
            this.pairingId = session.pairingId;
            this.browser = session.browser;
            this.label = session.label;
            this.entry = entry;
            this.entryTitle = entryTitle;
            this.origin = origin;
            this.what = what;
            this.daily = daily;
            this.action = action;
            this.reason = reason;
        }

        boolean sameRequest(Kind kind, String pairingId, UUID entry, Origin origin, String what, String action) {
            return this.kind == kind && this.pairingId.equals(pairingId) && Objects.equals(this.entry, entry)
                    && Objects.equals(this.origin, origin) && Objects.equals(this.what, what)
                    && Objects.equals(this.action, action);
        }
    }

    /** "Allow once": one secret of this entry for this pairing and origin. */
    private record Allowance(String pairingId, UUID entry, Origin origin, String what, long expiresNanos) {
    }

    /** A re-prompt grant: one fill of this entry for this pairing and origin (concept 5.4). */
    private static final class Grant {
        final String pairingId;
        final UUID entry;
        final Origin origin;
        final long createdNanos;
        long firstUseNanos = -1;
        boolean passwordUsed;
        boolean codeUsed;

        Grant(String pairingId, UUID entry, Origin origin, long createdNanos) {
            this.pairingId = pairingId;
            this.entry = entry;
            this.origin = origin;
            this.createdNanos = createdNanos;
        }

        boolean allows(String what, long now) {
            if (now - createdNanos > GRANT_NANOS || firstUseNanos >= 0 && now - firstUseNanos > GRANT_FILL_NANOS) {
                return false;
            }
            if (isForm(what)) {
                return firstUseNanos < 0; // a card or an identity: exactly one fill
            }
            return what.equals(WHAT_PASSWORD) ? !passwordUsed : !codeUsed;
        }

        void use(String what, long now) {
            if (firstUseNanos < 0) {
                firstUseNanos = now;
            }
            if (isForm(what)) {
                passwordUsed = true;
                codeUsed = true; // spent
            } else if (what.equals(WHAT_PASSWORD)) {
                passwordUsed = true;
            } else {
                codeUsed = true;
            }
        }

        boolean spent(long now) {
            return passwordUsed && codeUsed || now - createdNanos > GRANT_NANOS
                    || firstUseNanos >= 0 && now - firstUseNanos > GRANT_FILL_NANOS;
        }
    }

    /** An open picker: the request of one session for one origin, until the user chooses, cancels, or it expires. */
    private static final class Pick {
        final String id;
        final Session session;
        final Origin origin;
        /** A saved site the page may be a sister of (a weak lookalike), or null. */
        final String lookalike;
        final Instant expires;
        long shownNanos = -1;

        Pick(String id, Session session, Origin origin, String lookalike, Instant expires) {
            this.id = id;
            this.session = session;
            this.origin = origin;
            this.lookalike = lookalike;
            this.expires = expires;
        }
    }

    /**
     * What the user chose in a picker: this one login for this session (so this pairing, this unlock and this
     * connection) and this origin, in memory only. It lives {@link #PICKED_NANOS}, and from its first fill on
     * {@link #PICKED_FILL_NANOS} more, for one password and one code; it ends with the session, at every lock and
     * with a new choice for the session.
     */
    private static final class Picked {
        final Session session;
        final UUID entry;
        final Origin origin;
        final long createdNanos;
        long firstUseNanos = -1;
        boolean passwordUsed;
        boolean codeUsed;

        Picked(Session session, UUID entry, Origin origin, long createdNanos) {
            this.session = session;
            this.entry = entry;
            this.origin = origin;
            this.createdNanos = createdNanos;
        }

        boolean spent(long now) {
            return passwordUsed && codeUsed || now - createdNanos > PICKED_NANOS
                    || firstUseNanos >= 0 && now - firstUseNanos > PICKED_FILL_NANOS;
        }

        /** Whether it still gives {@code what}; a username only while it lives. */
        boolean allows(String what, long now) {
            if (spent(now)) {
                return false;
            }
            return switch (what) {
                case WHAT_PASSWORD -> !passwordUsed;
                case WHAT_TOTP -> !codeUsed;
                default -> true;
            };
        }

        void use(String what, long now) {
            if (what.equals(WHAT_USERNAME)) {
                return;
            }
            if (firstUseNanos < 0) {
                firstUseNanos = now;
            }
            if (what.equals(WHAT_PASSWORD)) {
                passwordUsed = true;
            } else {
                codeUsed = true;
            }
        }
    }

    private record Notice(String id, Instant time, String browser, String label, String entry, String host,
                          String what) {
        NoticeView view() {
            return new NoticeView(id, time.toString(), browser, label, entry, host, what);
        }

        ActivityView activity() {
            return new ActivityView(time.toString(), browser, label, entry, host, what);
        }
    }

    private final VaultService vault;
    private final PairingStore store;
    private final SecureRandom random;
    private final Clock clock;
    private final LongSupplier nanos;
    private final Hooks hooks;
    private final Set<Connection> connections = new LinkedHashSet<>();

    private String instance;
    /** Why the bridge does not run, with its code (docs/API.md, "Message codes"); null while it runs. */
    private app.hatchlock.message.Notice unavailable = app.hatchlock.message.Notice.of(
            app.hatchlock.message.Code.BRIDGE_NOT_STARTED, "The browser connection has not started.", Map.of());

    private long serial;
    private int secretsThisUnlock;
    private int lookupsThisUnlock;
    private int lookupLimit = LOOKUPS_PER_UNLOCK;
    private int writesThisUnlock;
    private long lastWriteNanos;
    private boolean anyWrite;
    /** Pairings whose write count could not be written, and the day: over their write cap until the day ends. */
    private final Map<String, LocalDate> overWriteCap = new HashMap<>();
    /** Pairings whose request for the write scope the user refused in this unlock: not asked again until a lock. */
    private final Set<String> scopeRefused = new java.util.HashSet<>();
    /** Pairings whose request for the identity scope the user refused in this unlock: not asked again until a lock. */
    private final Set<String> identityScopeRefused = new java.util.HashSet<>();
    /** Logins whose replacement could not be recorded, and the day: treated as replaced until the day ends. */
    private final Map<UUID, LocalDate> replacedCap = new HashMap<>();
    private long lastSecretNanos;
    /** Something was copied for a browser in this unlock: a lock clears the clipboard. */
    private boolean copiedThisUnlock;
    private boolean anySecret;
    private final ArrayDeque<Long> lookupTimes = new ArrayDeque<>();
    private final ArrayDeque<Long> clearTimes = new ArrayDeque<>();
    /** Pairings whose day count could not be written, and the day: over their cap until the day ends. */
    private final Map<String, LocalDate> overCap = new HashMap<>();
    private long lastPairBeginNanos;
    private boolean anyPairBegin;
    private long lastOpenNanos;
    private boolean anyOpen;
    private Pending pending;
    private final List<Confirmation> confirmations = new ArrayList<>();
    private final List<Allowance> allowances = new ArrayList<>();
    private final List<Grant> grants = new ArrayList<>();
    private final LinkedHashMap<String, Notice> notices = new LinkedHashMap<>();
    /** The one open picker (all pairings together), or null. */
    private Pick pick;
    /** The login whose password check a browser asked to see in the app ({@code health.show}), or null. */
    private HealthFocus healthFocus;
    /** What the user chose in pickers: at most one per session. */
    private final List<Picked> picked = new ArrayList<>();
    /** When each pairing last opened a picker. */
    private final Map<String, Long> lastPickNanos = new HashMap<>();
    /** Per pairing: until when it waits after a picker without a choice, and the next wait. */
    private final Map<String, long[]> pickBackoff = new HashMap<>();
    private final ArrayDeque<Notice> activity = new ArrayDeque<>();

    public BridgeService(VaultService vault, PairingStore store, SecureRandom random, Clock clock, LongSupplier nanos,
                         Hooks hooks) {
        this.vault = Objects.requireNonNull(vault, "vault");
        this.store = store;
        this.random = Objects.requireNonNull(random, "random");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.nanos = Objects.requireNonNull(nanos, "nanos");
        this.hooks = Objects.requireNonNull(hooks, "hooks");
        if (store == null) {
            unavailable = app.hatchlock.message.Notice.of(app.hatchlock.message.Code.BRIDGE_PAIRINGS_FOLDER,
                    "The folder for browser pairings cannot be used.", Map.of());
        }
    }

    // ------------------------------------------------------------------ the endpoint

    /**
     * The bridge socket is ready for the instance with handle {@code I} (the first 16 hex characters of its id).
     */
    public synchronized void attach(String instanceHandle) {
        if (instanceHandle == null || !instanceHandle.matches("[0-9a-f]{16}")) {
            throw new IllegalArgumentException("Invalid instance handle");
        }
        if (store != null) {
            this.instance = instanceHandle;
            this.unavailable = null;
        }
    }

    /** The bridge cannot run; {@code reason} is shown in the app (its English text on the command line). */
    public synchronized void unavailable(app.hatchlock.message.Notice reason) {
        this.instance = null;
        this.unavailable = Objects.requireNonNull(reason, "reason");
    }

    /** Why the bridge does not run, with its code; null while it runs. */
    public synchronized app.hatchlock.message.Notice unavailableReason() {
        return unavailable;
    }

    /** The instance handle, once attached. */
    public synchronized String instance() {
        return instance;
    }

    /** A new connection from the relay, with the canonical caller it reported. */
    public synchronized Connection connect(Caller caller) {
        Connection connection = new Connection(Objects.requireNonNull(caller, "caller"));
        connections.add(connection);
        return connection;
    }

    /** The connection was closed: its session ends, and a pairing it began is cancelled. */
    public synchronized void disconnect(Connection connection) {
        connection.closed = true;
        endSession(connection);
        if (pending != null && pending.connection == connection) {
            dropPending();
        }
        connections.remove(connection);
    }

    /**
     * Answers one message of a connection.
     *
     * @return the answer, an owned array the caller wipes after sending it
     */
    public synchronized byte[] handle(Connection connection, byte[] message) {
        if (connection.closed) {
            throw new IllegalStateException("closed");
        }
        if (message.length > MAX_MESSAGE) {
            return error(BridgeError.TOO_LARGE);
        }
        hooks.beforeRequest();
        if (hooks.memoryLow()) {
            return error(BridgeError.MEMORY_LOW);
        }
        try {
            HeapCheck.require(REQUEST_ALLOCATION_BUDGET);
        } catch (HeapCheck.Refused e) {
            return error(BridgeError.MEMORY_LOW);
        }
        observeUnlock();
        JsonNode node;
        try {
            node = JSON.readTree(message);
        } catch (IOException e) {
            return error(BridgeError.BAD_REQUEST);
        }
        if (node == null || !node.isObject()) {
            return error(BridgeError.BAD_REQUEST);
        }
        if (node.has("s") || node.has("c")) {
            return sealed(connection, node);
        }
        String type = text(node, "type", 20);
        if (type == null) {
            return error(BridgeError.BAD_REQUEST);
        }
        if (type.equals("status") || type.equals("hello")) {
            long now = nanos.getAsLong();
            while (!clearTimes.isEmpty() && now - clearTimes.peekFirst() >= SECRET_INTERVAL_NANOS) {
                clearTimes.removeFirst();
            }
            if (clearTimes.size() >= CLEAR_PER_SECOND) {
                return error(BridgeError.RATE_LIMITED);
            }
            clearTimes.addLast(now);
        }
        try {
            return switch (type) {
                case "status" -> status();
                case "open" -> open();
                case "pair.begin" -> pairBegin(connection, node);
                case "pair.confirm" -> pairConfirm(connection, node);
                case "hello" -> hello(connection, node);
                default -> error(BridgeError.BAD_REQUEST);
            };
        } catch (IllegalStateException e) {
            return error(vault.unlockSerial() == 0 ? BridgeError.LOCKED : BridgeError.BAD_REQUEST);
        }
    }

    // ------------------------------------------------------------------ unlock and per-unlock state

    /**
     * Checks the vault's unlock at once, without a request: the app calls it right after every request of its own
     * and once a second, so a lock ends the bridge's sessions (and wipes their keys) within a second, not only at
     * the next bridge request.
     */
    public synchronized void sweep() {
        observeUnlock();
        if (pending != null && !clock.instant().isBefore(pending.expires)) {
            dropPending(); // an expired code is wiped within a second, not only at the next request
        }
    }

    /** Ends the pending pairing, if any, and wipes its code. */
    private void dropPending() {
        if (pending != null) {
            Arrays.fill(pending.code, '\0');
            pending = null;
        }
    }

    /** Compares the typed code with the pending one in constant time (both six ASCII digits). */
    private static boolean sameDigits(String typed, char[] code) {
        int difference = typed.length() ^ code.length;
        for (int i = 0; i < code.length; i++) {
            difference |= (i < typed.length() ? typed.charAt(i) : 0) ^ code[i];
        }
        return difference == 0;
    }

    /** Tests: the pending pairing's own code array (wiped when the pairing ends), or null. */
    synchronized char[] pendingCodeForTest() {
        return pending == null ? null : pending.code;
    }

    /**
     * Whether the socket may close a connection that sent nothing for {@link #IDLE_NANOS}: it has no session and
     * no pending pairing, so four idle connections cannot hold every slot.
     */
    public synchronized boolean idle(Connection connection) {
        return connection.session == null && (pending == null || pending.connection != connection);
    }

    /** Every lock (and switch of vault) ends the sessions, the per-unlock budgets, grants, confirmations and the pending pairing. */
    private void observeUnlock() {
        long current = vault.unlockSerial();
        if (current == serial) {
            return;
        }
        serial = current;
        if (copiedThisUnlock) {
            copiedThisUnlock = false;
            hooks.clearCopies(); // a lock or a vault switch clears what the app copied for a browser, if unchanged
        }
        for (Connection connection : connections) {
            if (connection.session != null && connection.session.serial != current) {
                endSession(connection); // every lock ends every session, its keys wiped at once
                connection.ended = current == 0 ? BridgeError.LOCKED : BridgeError.OTHER_VAULT;
            }
        }
        secretsThisUnlock = 0;
        lookupsThisUnlock = 0;
        lookupLimit = LOOKUPS_PER_UNLOCK;
        writesThisUnlock = 0;
        scopeRefused.clear();
        identityScopeRefused.clear();
        lookupTimes.clear();
        confirmations.clear();
        allowances.clear();
        grants.clear();
        dropPending();
        pick = null;
        picked.clear();
        healthFocus = null;
    }

    // ------------------------------------------------------------------ messages in clear

    private byte[] status() {
        ObjectNode answer = JSON.createObjectNode();
        answer.put("type", "status");
        answer.put("instance", instance);
        answer.put("state", instance == null ? "UNAVAILABLE" : serial == 0 ? "LOCKED" : "UNLOCKED");
        return bytes(answer);
    }

    private byte[] open() {
        long now = nanos.getAsLong();
        if (anyOpen && now - lastOpenNanos < OPEN_INTERVAL_NANOS) {
            return error(BridgeError.RATE_LIMITED);
        }
        anyOpen = true;
        lastOpenNanos = now;
        hooks.openUi();
        return ok();
    }

    private byte[] pairBegin(Connection connection, JsonNode request) {
        if (instance == null) {
            return error(BridgeError.UNAVAILABLE);
        }
        if (serial == 0) {
            return error(BridgeError.LOCKED);
        }
        Instant nowInstant = clock.instant();
        if (pending != null && !nowInstant.isBefore(pending.expires)) {
            dropPending();
        }
        if (pending != null && pending.connection != connection) {
            return error(BridgeError.PAIRING_BUSY);
        }
        String browser = Labels.browser(text(request, "browser", 20)).orElse(null);
        String rawLabel = text(request, "label", 400);
        if (browser == null || request.has("label") && rawLabel == null) {
            return error(BridgeError.BAD_REQUEST);
        }
        long now = nanos.getAsLong();
        if (anyPairBegin && now - lastPairBeginNanos < PAIR_BEGIN_INTERVAL_NANOS) {
            return error(BridgeError.RATE_LIMITED);
        }
        anyPairBegin = true;
        lastPairBeginNanos = now;
        char[] code = new char[6];
        int number = random.nextInt(1_000_000);
        for (int i = code.length - 1; i >= 0; i--) {
            code[i] = (char) ('0' + number % 10); // six digits, leading zeros kept, never a String
            number /= 10;
        }
        dropPending(); // a new pair.begin of the same connection replaces its pairing
        Pending started = new Pending(connection, code, browser, Labels.clean(rawLabel), connection.caller,
                nowInstant.plus(PAIRING_TTL));
        pending = started;
        hooks.later(() -> {
            boolean open;
            synchronized (this) {
                open = pending == started && !started.shown;
            }
            if (open) {
                hooks.openUi(); // no tab showed the code: open the app's UI, as a second start does
            }
        }, UI_WAIT);
        ObjectNode answer = JSON.createObjectNode();
        answer.put("type", "pair.pending");
        answer.put("expires", started.expires.toString());
        answer.put("attempts", PAIRING_ATTEMPTS);
        return bytes(answer);
    }

    private byte[] pairConfirm(Connection connection, JsonNode request) {
        Pending current = pending;
        if (current == null || current.connection != connection) {
            return error(BridgeError.NO_PENDING_PAIRING); // also: another connection's pairing, never confirmed here
        }
        if (!clock.instant().isBefore(current.expires)) {
            dropPending();
            return error(BridgeError.NO_PENDING_PAIRING);
        }
        if (serial == 0) {
            dropPending();
            return error(BridgeError.LOCKED);
        }
        String code = text(request, "code", 6);
        if (code == null || !code.matches("\\d{6}")) {
            return error(BridgeError.BAD_REQUEST);
        }
        if (!sameDigits(code, current.code)) {
            current.attempts++;
            if (current.attempts >= PAIRING_ATTEMPTS) {
                dropPending();
                return error(BridgeError.PAIRING_FAILED);
            }
            ObjectNode answer = errorNode(BridgeError.WRONG_CODE);
            answer.put("attemptsLeft", PAIRING_ATTEMPTS - current.attempts);
            return bytes(answer);
        }
        dropPending();
        byte[] id = new byte[16];
        random.nextBytes(id);
        String pairingId = HexFormat.of().formatHex(id);
        byte[] key = new byte[PairingStore.KEY_BYTES];
        random.nextBytes(key);
        try {
            store.create(pairingId, current.label, current.browser, current.caller, key, today());
            return pairedAnswer(pairingId, key);
        } catch (IOException e) {
            return error(BridgeError.UNAVAILABLE);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** {@code {"type":"paired","pairingId":"…","key":"<base64 K_p>"}} built in an owned array, never a String. */
    private static byte[] pairedAnswer(String pairingId, byte[] key) {
        byte[] head = ("{\"type\":\"paired\",\"pairingId\":\"" + pairingId + "\",\"key\":\"").getBytes(US_ASCII);
        byte[] tail = "\"}".getBytes(US_ASCII);
        byte[] encoded = BASE64.encode(key);
        byte[] out = new byte[head.length + encoded.length + tail.length];
        System.arraycopy(head, 0, out, 0, head.length);
        System.arraycopy(encoded, 0, out, head.length, encoded.length);
        System.arraycopy(tail, 0, out, head.length + encoded.length, tail.length);
        Arrays.fill(encoded, (byte) 0);
        return out;
    }

    private byte[] hello(Connection connection, JsonNode request) {
        if (instance == null) {
            return error(BridgeError.UNAVAILABLE);
        }
        String pairingId = text(request, "pairingId", 32);
        String handle = text(request, "instance", 16);
        byte[] ne = bytesField(request, "nonce", SessionKeys.NONCE_BYTES);
        if (pairingId == null || handle == null || ne == null) {
            return error(BridgeError.BAD_REQUEST);
        }
        endSession(connection); // a new hello replaces the connection's session
        connection.ended = null;
        if (serial == 0) {
            return error(BridgeError.LOCKED);
        }
        if (!handle.equals(instance)) {
            return error(BridgeError.WRONG_INSTANCE);
        }
        try (PairingStore.Loaded loaded = store.load(pairingId)) {
            if (loaded == null || !loaded.pairing().caller().equals(connection.caller)) {
                return error(BridgeError.UNPAIRED);
            }
            if (!vault.browserAccess()) {
                return error(BridgeError.NO_ACCESS);
            }
            byte[] na = new byte[SessionKeys.NONCE_BYTES];
            random.nextBytes(na);
            byte[] mac = new byte[SessionKeys.MAC_BYTES];
            byte[] kenc = SessionKeys.derive(loaded.key(), ne, na, instance, connection.caller.value(), pairingId, mac);
            try {
                connection.session = new Session(loaded.pairing(), loaded.key().clone(), new SessionCipher(kenc), serial);
            } finally {
                Arrays.fill(kenc, (byte) 0);
            }
            try {
                store.touch(loaded, today());
            } catch (IOException e) {
                // lastUsed is information only
            }
            ObjectNode answer = JSON.createObjectNode();
            answer.put("type", "hello");
            answer.put("nonce", BASE64.encodeToString(na));
            answer.put("mac", BASE64.encodeToString(mac));
            return bytes(answer);
        }
    }

    // ------------------------------------------------------------------ sealed messages

    private byte[] sealed(Connection connection, JsonNode envelope) {
        Session session = connection.session;
        if (session == null) {
            BridgeError ended = connection.ended;
            connection.ended = null;
            return error(ended != null ? ended : BridgeError.NO_SESSION);
        }
        JsonNode s = envelope.get("s");
        String c = text(envelope, "c", MAX_MESSAGE);
        if (envelope.size() != 2 || s == null || !s.canConvertToExactIntegral() || !s.isIntegralNumber() || c == null
                || s.asLong() != session.received + 1) {
            return endWith(connection, BridgeError.SESSION_ENDED); // replayed, reordered, dropped or malformed
        }
        byte[] ciphertext;
        try {
            ciphertext = BASE64_IN.decode(c);
        } catch (IllegalArgumentException e) {
            return endWith(connection, BridgeError.SESSION_ENDED);
        }
        byte[] plaintext;
        try {
            plaintext = session.cipher.open(SessionCipher.TO_APP, s.asLong(), ciphertext);
        } catch (InvalidCipherTextException | IllegalArgumentException e) {
            return endWith(connection, BridgeError.SESSION_ENDED); // wrong key, truncated, altered
        }
        session.received = s.asLong();
        try {
            long current = vault.unlockSerial();
            if (current == 0) {
                return endWith(connection, BridgeError.LOCKED);
            }
            if (current != session.serial) {
                return endWith(connection, BridgeError.OTHER_VAULT);
            }
            if (!stillPaired(session, connection.caller)) {
                return endWith(connection, BridgeError.UNPAIRED);
            }
            JsonNode request;
            int valueAt = -1;
            int valueLength = 0;
            if (plaintext.length > 0 && plaintext[0] == REQUEST_FRAME) {
                // a request frame: a JSON head without a secret, then the secret value as UTF-8 bytes (never JSON,
                // so it never becomes a String): 0x00, length + head, length + value
                int headLength = lengthAt(plaintext, 1);
                int valueField = 5 + headLength;
                valueLength = headLength < 2 ? -1 : lengthAt(plaintext, valueField);
                if (valueLength < 0 || (long) valueField + 4 + valueLength != plaintext.length) {
                    return seal(session, error(BridgeError.BAD_REQUEST));
                }
                valueAt = valueField + 4;
                try {
                    request = JSON.readTree(plaintext, 5, headLength);
                } catch (IOException e) {
                    return seal(session, error(BridgeError.BAD_REQUEST));
                }
            } else {
                try {
                    request = JSON.readTree(plaintext);
                } catch (IOException e) {
                    return seal(session, error(BridgeError.BAD_REQUEST));
                }
            }
            String type = request == null || !request.isObject() ? null : text(request, "type", 20);
            if (type == null || valueAt >= 0 != SAVE.equals(type)) {
                return seal(session, error(BridgeError.BAD_REQUEST)); // only save is a frame, and save only one
            }
            if (type.equals("unpair")) {
                return unpair(connection, session);
            }
            if (!vault.browserAccess()) {
                return seal(session, error(BridgeError.NO_ACCESS));
            }
            byte[] answer;
            try {
                answer = switch (type) {
                    case "candidates" -> candidates(session, request);
                    case "secret" -> secret(session, request, Release.FRAME);
                    case "copy" -> secret(session, request, Release.COPY);
                    case "copyTotp" -> secret(session, request, Release.COPY_TOTP);
                    case SAVE -> save(session, request, plaintext, valueAt, valueLength);
                    case GENERATE -> generate(session, request);
                    case "write.confirm" -> confirmWrite(session, request);
                    case "write.cancel" -> cancelWrite(session, request);
                    case PICK -> pick(session, request);
                    case HEALTH_SHOW -> healthShow(session, request);
                    case ITEMS -> items(session, request);
                    case VALUES -> values(session, request);
                    default -> error(BridgeError.BAD_REQUEST);
                };
            } catch (IllegalStateException e) {
                if (vault.unlockSerial() == 0) {
                    return endWith(connection, BridgeError.LOCKED); // locked meanwhile
                }
                answer = error(BridgeError.BAD_REQUEST);
            }
            if (answer.length > MAX_PLAINTEXT) {
                java.util.Arrays.fill(answer, (byte) 0);
                answer = error(BridgeError.TOO_LARGE); // never a frame the socket cannot send
            }
            return seal(session, answer);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /**
     * The pairing's file must still exist and hold the key the session was opened with (compared in constant time),
     * for the same caller: a removal in any instance ends the session at its next request.
     */
    private boolean stillPaired(Session session, Caller caller) {
        try (PairingStore.Loaded loaded = store.load(session.pairingId)) {
            return loaded != null && MessageDigest.isEqual(loaded.key(), session.key)
                    && loaded.pairing().caller().equals(caller);
        }
    }

    /** Seals an answer for the extension and wipes the plaintext. */
    private static byte[] seal(Session session, byte[] plaintext) {
        try {
            session.sent++;
            return envelope(session.sent, session.cipher.seal(SessionCipher.TO_EXTENSION, session.sent, plaintext));
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /** The envelope {@code {"s":<sequence>,"c":"<base64 of ciphertext and tag>"}} of a sealed answer. */
    static byte[] envelope(long sequence, byte[] ciphertext) {
        byte[] head = ("{\"s\":" + sequence + ",\"c\":\"").getBytes(US_ASCII);
        int body = (ciphertext.length + 2) / 3 * 4;
        byte[] out = new byte[head.length + body + 2];
        System.arraycopy(head, 0, out, 0, head.length);
        base64(ciphertext, out, head.length); // straight into the envelope: no second copy of the body
        out[out.length - 2] = '"';
        out[out.length - 1] = '}';
        return out;
    }

    private byte[] unpair(Connection connection, Session session) {
        try {
            store.remove(session.pairingId);
        } catch (IOException e) {
            return seal(session, error(BridgeError.UNAVAILABLE));
        }
        forgetPairing(session.pairingId);
        byte[] answer = seal(session, ok());
        endSession(connection);
        return answer;
    }

    private byte[] candidates(Session session, JsonNode request) {
        Origin origin = origin(request);
        if (origin == null) {
            return error(BridgeError.BAD_REQUEST);
        }
        BridgeError refused = lookup(session);
        if (refused != null) {
            return error(refused);
        }
        HostIndex index = vault.hostIndex();
        List<HostIndex.Candidate> matches = index.match(origin);
        Map<String, Ref> refs = keptRefs(session, origin, null);
        ObjectNode answer = JSON.createObjectNode();
        answer.put("type", "candidates");
        answer.put("vault", hooks.vaultName());
        if (vault.bridgeHealthUnavailable()) {
            answer.put("healthUnavailable", true); // the password check could not run: the popup says "not checked"
        }
        ArrayNode list = answer.putArray("candidates");
        // room for {"truncated":true} and the list's brackets beside what the empty answer holds
        int size = length(answer) + 32;
        Picked chosen = picked(session, origin, nanos.getAsLong());
        boolean pickedListed = false;
        if (chosen != null && matches.stream().noneMatch(m -> m.entry().equals(chosen.entry))) {
            // the one login the user chose in the app for this page (concept 5.6), first; never any other
            BridgeLogin login = pickable(chosen.entry);
            if (login != null) {
                String ref = newRef();
                ObjectNode item = candidate(ref, login, origin.host(), MATCH_PICKED);
                int health = health(chosen.entry, login);
                size += length(item) + 1 + HEALTH_FIELD_LENGTHS.get(health);
                list.add(withHealth(item, health));
                refs.put(ref, Ref.chosen(chosen.entry, origin));
                pickedListed = true;
            }
        }
        for (HostIndex.Candidate match : matches) {
            BridgeLogin login;
            try {
                login = vault.bridgeLogin(match.entry());
            } catch (NoSuchElementException e) {
                continue;
            }
            String ref = newRef();
            ObjectNode item = candidate(ref, login, match.matchedHost(),
                    match.kind() == HostIndex.Kind.EXACT ? "exact" : "site");
            int health = health(match.entry(), login);
            int itemSize = length(item) + 1 + HEALTH_FIELD_LENGTHS.get(health);
            if (size + itemSize > MAX_PLAINTEXT) {
                answer.put("truncated", true); // the sealed answer must fit one frame; best candidates come first
                break;
            }
            size += itemSize;
            list.add(withHealth(item, health));
            refs.put(ref, Ref.matched(match.entry(), origin, match.matchedHost(), match.kind()));
        }
        if (matches.isEmpty() && !pickedListed) {
            // one saved registrable domain the page imitates, for the popup's warning; never an entry's data
            index.lookalike(origin).ifPresent(lookalike -> answer.putObject("lookalike")
                    .put("host", lookalike.site()).put("kind", lookalike.strong() ? "strong" : "weak"));
        }
        keepRefs(session, origin, refs);
        return bytes(answer);
    }

    /**
     * The refs of this session and origin that a new lookup keeps: a list of logins replaces only the logins' refs
     * ({@code forms} null), a list of items only those of the kinds it lists, so the popup's two lookups of a page do
     * not undo each other.
     */
    private static Map<String, Ref> keptRefs(Session session, Origin origin, Set<String> forms) {
        Map<String, Ref> kept = new HashMap<>();
        Map<String, Ref> old = session.refs.get(origin);
        if (old != null) {
            old.forEach((key, ref) -> {
                boolean replaced = forms == null ? ref.form() == null : ref.form() != null && forms.contains(ref.form());
                if (!replaced) {
                    kept.put(key, ref);
                }
            });
        }
        return kept;
    }

    private static void keepRefs(Session session, Origin origin, Map<String, Ref> refs) {
        session.refs.put(origin, refs);
        while (session.refs.size() > MAX_REF_ORIGINS) {
            Iterator<Origin> oldest = session.refs.keySet().iterator();
            oldest.next();
            oldest.remove();
        }
    }

    private static ObjectNode candidate(String ref, BridgeLogin login, String matchedHost, String match) {
        ObjectNode item = JSON.createObjectNode();
        item.put("ref", ref);
        item.put("title", login.title());
        item.put("username", login.username());
        item.put("matchedHost", matchedHost);
        item.put("match", match);
        item.put("reprompt", login.reprompt());
        item.put("hasTotp", login.hasTotp());
        return item;
    }

    /** The candidate with its {@code health}, written as prepared text: flags only, in the order of HealthFlag. */
    private static ObjectNode withHealth(ObjectNode item, int health) {
        if (health != 0) {
            item.putRawValue("health", HEALTH_RAW.get(health));
        }
        return item;
    }

    /**
     * The {@code health} array of every mask of {@link HealthFlag}s as prepared JSON text, and the length of the
     * field it makes ({@code ,"health":[…]}), built once and never changed: a lookup adds a field, not a list of nodes
     * per candidate, and measures it without writing it (the lookup's allocation budget).
     */
    private static final List<com.fasterxml.jackson.databind.util.RawValue> HEALTH_RAW;
    private static final List<Integer> HEALTH_FIELD_LENGTHS;

    static {
        HealthFlag[] flags = HealthFlag.values();
        List<com.fasterxml.jackson.databind.util.RawValue> raw = new ArrayList<>();
        List<Integer> lengths = new ArrayList<>();
        for (int mask = 0; mask < 1 << flags.length; mask++) {
            StringBuilder text = new StringBuilder("[");
            for (HealthFlag flag : flags) {
                if ((mask & flag.bit()) != 0) {
                    text.append(text.length() > 1 ? "," : "").append('"').append(flag.wire()).append('"');
                }
            }
            text.append(']');
            raw.add(new com.fasterxml.jackson.databind.util.RawValue(text.toString()));
            lengths.add(mask == 0 ? 0 : ",\"health\":".length() + text.length());
        }
        HEALTH_RAW = List.copyOf(raw);
        HEALTH_FIELD_LENGTHS = List.copyOf(lengths);
    }

    /**
     * The password check's findings for a candidate (DESIGN.md 9.18): none for a login with the re-prompt flag,
     * whose password the browser may only use after the master password was entered again in the app; what the
     * check found out about it (weak, shared, leaked) is derived from that password, so it stays in the app as
     * well. Every other login: the vault's cached flags, a map access per candidate.
     */
    private int health(UUID entry, BridgeLogin login) {
        return login.reprompt() ? 0 : vault.bridgeHealth(entry) & (HEALTH_RAW.size() - 1);
    }

    /**
     * Counts one lookup (a list of candidates, or a write proposal, which tells whether a login exists): at most 10 a
     * minute and 200 per unlock. Null if it may go on.
     */
    private BridgeError lookup(Session session) {
        long now = nanos.getAsLong();
        while (!lookupTimes.isEmpty() && now - lookupTimes.peekFirst() >= Duration.ofMinutes(1).toNanos()) {
            lookupTimes.removeFirst();
        }
        if (lookupTimes.size() >= LOOKUPS_PER_MINUTE) {
            return BridgeError.RATE_LIMITED;
        }
        if (lookupsThisUnlock >= lookupLimit) {
            confirm(Kind.LOOKUPS, session, null, null, null, null, false);
            return BridgeError.CONFIRM_IN_APP;
        }
        lookupTimes.addLast(now);
        lookupsThisUnlock++; // a lookup is never activity: it does not keep the vault unlocked
        return null;
    }

    private String newRef() {
        byte[] bytes = new byte[16];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** How a released value leaves the app. */
    private enum Release {
        /** a secret frame for the extension ({@code secret}) */
        FRAME,
        /** onto the app's clipboard, answered {@code copied} ({@code copy}) */
        COPY,
        /** onto the app's clipboard, answered {@code ok} ({@code copyTotp}, the earlier form of a code copy) */
        COPY_TOTP
    }

    /**
     * {@code secret} (one value in a secret frame), {@code copy} (the app copies the username, the password or the
     * code to the system clipboard; the value never crosses the bridge) or {@code copyTotp} (the earlier form of
     * {@code copy} with {@code totp}).
     */
    private byte[] secret(Session session, JsonNode request, Release release) {
        Origin origin = origin(request);
        String refText = text(request, "ref", 32);
        String what = release == Release.COPY_TOTP ? WHAT_TOTP : text(request, "what", 10);
        if (origin == null || refText == null || what == null
                || !(what.equals(WHAT_PASSWORD) || what.equals(WHAT_USERNAME) || what.equals(WHAT_TOTP))) {
            return error(BridgeError.BAD_REQUEST);
        }
        Map<String, Ref> refs = session.refs.get(origin);
        Ref ref = refs == null ? null : refs.get(refText);
        if (ref != null && ref.form() != null) {
            return error(BridgeError.NOT_FOUND); // a card or an identity has no password, code or username
        }
        long now = nanos.getAsLong();
        Picked chosen = null;
        if (ref != null && ref.picked()) {
            chosen = picked(session, origin, now); // the login the user chose in the app: while that choice lasts
            if (chosen == null || !chosen.entry.equals(ref.entry()) || !chosen.allows(what, now)
                    || pickable(ref.entry()) == null) {
                return error(BridgeError.NOT_FOUND);
            }
        } else if (ref == null || !stillMatches(ref, origin)) {
            return error(BridgeError.NOT_FOUND); // a ref of another session or origin, or a changed entry
        }
        BridgeLogin login;
        try {
            login = vault.bridgeLogin(ref.entry());
        } catch (NoSuchElementException e) {
            return error(BridgeError.NOT_FOUND);
        }
        if (what.equals(WHAT_TOTP) && !login.hasTotp()) {
            return error(BridgeError.NO_TOTP);
        }
        boolean copy = release != Release.FRAME;
        boolean counted = !what.equals(WHAT_USERNAME);
        JsonNode confirmed = request.get("confirmed");
        if (confirmed != null && (!copy || !confirmed.isBoolean())) {
            return error(BridgeError.BAD_REQUEST);
        }
        if (copy && counted && !ref.picked() && ref.kind() == HostIndex.Kind.SITE
                && (confirmed == null || !confirmed.booleanValue())) {
            // a password or a code of another host of the site: only after the popup's confirmation naming both
            // hosts, as for a fill; a rule of the extension, checked here too
            return error(BridgeError.CONFIRM_SITE);
        }
        if (copy && !counted) {
            // a username is listed anyway, but a copy changes the clipboard: it counts as a lookup (10 a minute,
            // 200 per unlock), not as a secret, and needs no re-prompt grant
            BridgeError refused = lookup(session);
            if (refused != null) {
                return error(refused);
            }
        }
        Grant grant = null;
        if (counted && login.reprompt()) {
            grant = grant(session.pairingId, ref.entry(), origin, what, now);
            if (grant == null) {
                confirm(Kind.REPROMPT, session, ref.entry(), login.title(), origin, what, false);
                return error(BridgeError.REPROMPT);
            }
        }
        boolean viaAllowance = false;
        if (counted) {
            if (anySecret && now - lastSecretNanos < SECRET_INTERVAL_NANOS) {
                return error(BridgeError.RATE_LIMITED);
            }
            boolean daily = store.dayCount(session.pairingId, today()) >= SECRETS_PER_DAY
                    || today().equals(overCap.get(session.pairingId));
            if (daily || secretsThisUnlock >= SECRETS_PER_UNLOCK) {
                viaAllowance = useAllowance(session.pairingId, ref.entry(), origin, what, now);
                if (!viaAllowance) {
                    confirm(Kind.SECRET, session, ref.entry(), login.title(), origin, what, daily);
                    return error(BridgeError.CONFIRM_IN_APP);
                }
            }
        }
        Instant at = clock.instant();
        Password value;
        int period = 0;
        try {
            switch (what) {
                case WHAT_USERNAME -> value = new Password(login.username().toCharArray()); // shown in the list anyway
                case WHAT_PASSWORD -> value = vault.bridgePassword(ref.entry(), grant != null);
                default -> {
                    BridgeCode code = vault.bridgeTotp(ref.entry(), grant != null, at); // the code and its period
                    value = code.digits();
                    period = code.period();
                }
            }
        } catch (ReEntryRequiredException e) {
            return error(BridgeError.REPROMPT);
        } catch (NoSuchElementException e) {
            return error(what.equals(WHAT_TOTP) ? BridgeError.NO_TOTP : BridgeError.NOT_FOUND);
        } catch (IllegalStateException e) {
            if (vault.unlockSerial() == 0) {
                throw e;
            }
            return error(what.equals(WHAT_PASSWORD) ? BridgeError.NO_PASSWORD : BridgeError.NOT_FOUND);
        }
        try (value) {
            byte[] answer = null;
            if (copy) {
                boolean written;
                try {
                    written = hooks.copy(value.characters());
                } catch (RuntimeException e) {
                    written = true; // the tool failed or hung after it got the value: counted, fail closed
                    answer = error(BridgeError.UNAVAILABLE);
                }
                if (!written) {
                    return error(BridgeError.UNAVAILABLE); // no clipboard: nothing left the vault, nothing counted
                }
                copiedThisUnlock = true;
                if (answer == null) {
                    answer = release == Release.COPY_TOTP ? ok() : copied(what, what.equals(WHAT_TOTP) ? period : 0, at);
                }
            } else {
                answer = secretFrame(what, value.characters());
            }
            if (counted) {
                released(session, login.title(), origin, what, copy, grant, viaAllowance, now);
            } else if (copy) {
                show(session, login.title(), origin, COPIED_USERNAME); // a lookup: neither counted nor activity
            }
            if (chosen != null) {
                chosen.use(what, now);
                if (chosen.spent(now)) {
                    picked.remove(chosen);
                }
            }
            return answer;
        }
    }

    /**
     * The answer to {@code copy}: what was copied, and for a code its period and the seconds it is still valid (never
     * the code); the app clears the clipboard after 20 s if it still holds the value.
     */
    private static byte[] copied(String what, int period, Instant at) {
        ObjectNode answer = JSON.createObjectNode();
        answer.put("type", "copied");
        answer.put("what", what);
        if (period > 0) {
            answer.put("period", period);
            answer.put("remaining", (int) (period - Math.floorMod(at.getEpochSecond(), (long) period)));
        }
        return bytes(answer);
    }

    /** Whether the app finds the same match again for the origin: same entry, same host, same rules. */
    private boolean stillMatches(Ref ref, Origin origin) {
        if (!ref.origin().equals(origin)) {
            return false;
        }
        for (HostIndex.Candidate candidate : vault.hostIndex().match(origin)) {
            if (candidate.entry().equals(ref.entry())) {
                return candidate.matchedHost().equals(ref.matchedHost()) && candidate.kind() == ref.kind();
            }
        }
        return false;
    }

    /**
     * The sealed plaintext of a secret: {@code 0x00}, then two fields of a 4-byte big-endian length and their
     * bytes: {@code what} (ASCII) and the value (UTF-8). Built in one owned array; the UTF-8 copy is wiped.
     */
    static byte[] secretFrame(String what, char[] value) {
        byte[] name = what.getBytes(US_ASCII);
        byte[] utf8 = Utf8.encode(value);
        try {
            byte[] out = new byte[1 + 4 + name.length + 4 + utf8.length];
            out[0] = SECRET_FRAME;
            int at = putLength(out, 1, name.length);
            System.arraycopy(name, 0, out, at, name.length);
            at = putLength(out, at + name.length, utf8.length);
            System.arraycopy(utf8, 0, out, at, utf8.length);
            return out;
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }

    private static int putLength(byte[] out, int at, int length) {
        out[at] = (byte) (length >>> 24);
        out[at + 1] = (byte) (length >>> 16);
        out[at + 2] = (byte) (length >>> 8);
        out[at + 3] = (byte) length;
        return at + 4;
    }

    /** Counts a released secret, shows it in the app, and records it as activity while within the budget. */
    private void released(Session session, String title, Origin origin, String what, boolean copied,
                          Grant grant, boolean viaAllowance, long now) {
        anySecret = true;
        lastSecretNanos = now;
        secretsThisUnlock++;
        try {
            store.countSecret(session.pairingId, today());
        } catch (IOException e) {
            // the count could not be written: this instance treats the pairing as over its daily cap for today
            overCap.put(session.pairingId, today());
        }
        if (grant != null) {
            grant.use(what, now);
            if (grant.spent(now)) {
                grants.remove(grant);
            }
        }
        if (!viaAllowance && secretsThisUnlock <= SECRETS_PER_UNLOCK) {
            hooks.activity(); // only within the budget: an extension cannot keep the vault unlocked
        }
        show(session, title, origin, !copied ? what : what.equals(WHAT_PASSWORD) ? COPIED_PASSWORD
                : COPIED_CODE);
    }

    /** A notice in the app until it is seen, and a line of Browser activity (memory only). */
    private void show(Session session, String title, Origin origin, String what) {
        byte[] id = new byte[8];
        random.nextBytes(id);
        Notice notice = new Notice(HexFormat.of().formatHex(id), clock.instant(), session.browser, session.label,
                title, origin.host(), what);
        notices.put(notice.id(), notice);
        while (notices.size() > MAX_NOTICES) {
            notices.remove(notices.keySet().iterator().next());
        }
        log(notice);
    }

    /** A line of Browser activity only: what the user did in the app needs no notice. */
    private void log(Session session, String title, Origin origin, String what) {
        log(new Notice("", clock.instant(), session.browser, session.label, title, origin.host(), what));
    }

    private void log(Notice notice) {
        activity.addFirst(notice);
        while (activity.size() > MAX_ACTIVITY) {
            activity.removeLast();
        }
    }

    private Grant grant(String pairingId, UUID entry, Origin origin, String what, long now) {
        grants.removeIf(g -> g.spent(now));
        for (Grant grant : grants) {
            if (grant.pairingId.equals(pairingId) && grant.entry.equals(entry) && grant.origin.equals(origin)) {
                return grant.allows(what, now) ? grant : null;
            }
        }
        return null;
    }

    /** Whether {@link #useAllowance} would find one, without using it up. */
    private boolean hasAllowance(String pairingId, UUID entry, Origin origin, String what, long now) {
        allowances.removeIf(a -> now - a.expiresNanos() > 0);
        for (Allowance allowance : allowances) {
            if (allowance.pairingId().equals(pairingId) && Objects.equals(allowance.entry(), entry)
                    && Objects.equals(allowance.origin(), origin) && allowance.what().equals(what)) {
                return true;
            }
        }
        return false;
    }

    private boolean useAllowance(String pairingId, UUID entry, Origin origin, String what, long now) {
        allowances.removeIf(a -> now - a.expiresNanos() > 0);
        for (Iterator<Allowance> it = allowances.iterator(); it.hasNext(); ) {
            Allowance allowance = it.next();
            if (allowance.pairingId().equals(pairingId) && Objects.equals(allowance.entry(), entry)
                    && Objects.equals(allowance.origin(), origin) && allowance.what().equals(what)) {
                it.remove();
                return true;
            }
        }
        return false;
    }

    private void confirm(Kind kind, Session session, UUID entry, String title, Origin origin, String what,
                         boolean daily) {
        confirm(kind, session, entry, title, origin, what, daily, null, null);
    }

    /** A write that waits for the user: what (save or generate), create or update, and why. */
    private void confirm(Kind kind, Session session, UUID entry, String title, Origin origin, String what,
                         String action, String reason) {
        confirm(kind, session, entry, title, origin, what, REASON_DAY.equals(reason), action, reason);
    }

    private void confirm(Kind kind, Session session, UUID entry, String title, Origin origin, String what,
                         boolean daily, String action, String reason) {
        for (Confirmation existing : confirmations) {
            if (existing.sameRequest(kind, session.pairingId, entry, origin, what, action)) {
                return;
            }
        }
        if (confirmations.size() >= MAX_CONFIRMATIONS) {
            return;
        }
        byte[] id = new byte[8];
        random.nextBytes(id);
        confirmations.add(new Confirmation(HexFormat.of().formatHex(id), kind, session, entry, title, origin, what,
                daily, action, reason));
    }

    // ------------------------------------------------------------------ writes (concept 9)

    /**
     * {@code save} (a request frame whose value is the typed password): proposes to create a stored login for the
     * origin, or to update this origin's exact login with this username. Nothing is written before
     * {@code write.confirm}.
     */
    private byte[] save(Session session, JsonNode request, byte[] plaintext, int valueAt, int valueLength) {
        char[] password;
        try {
            password = Utf8.decode(plaintext, valueAt, valueLength);
        } catch (IllegalArgumentException e) {
            return error(BridgeError.INVALID_VALUE);
        }
        try {
            if (!plainText(password, MAX_SAVED_PASSWORD) || password.length == 0) {
                return error(BridgeError.INVALID_VALUE);
            }
            byte[] answer = propose(session, request, SAVE, null, 0, password);
            password = null; // the proposal owns it now (or propose wiped it)
            return answer;
        } finally {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
    }

    /**
     * {@code generate}: proposes a login with a new password for the origin (or a new password for this origin's
     * exact login with this username). Options: {@code length} and {@code classes} (a token, the default kind), or
     * {@code words} (a passphrase, stored); none: the app's default (32 characters of all classes).
     */
    private byte[] generate(Session session, JsonNode request) {
        PasswordPolicy policy = null;
        int words = 0;
        JsonNode wordsNode = request.get("words");
        JsonNode lengthNode = request.get("length");
        String classes = text(request, "classes", 4);
        if (wordsNode != null) {
            if (lengthNode != null || request.has("classes") || !wordsNode.isInt()
                    || wordsNode.asInt() < PassphraseGenerator.MIN_WORDS
                    || wordsNode.asInt() > PassphraseGenerator.MAX_WORDS) {
                return error(BridgeError.INVALID_VALUE);
            }
            words = wordsNode.asInt();
        } else if (lengthNode == null && !request.has("classes")) {
            policy = PasswordPolicy.DEFAULT;
        } else {
            if (lengthNode == null || !lengthNode.isInt() || classes == null || !classes.matches("[luds]{1,4}")) {
                return error(BridgeError.INVALID_VALUE);
            }
            try {
                policy = new PasswordPolicy(lengthNode.asInt(), CharacterClass.parse(classes));
            } catch (IllegalArgumentException e) {
                return error(BridgeError.INVALID_VALUE); // too short, too long or too weak
            }
        }
        return propose(session, request, GENERATE, policy, words, null);
    }

    /**
     * The checks and the proposal common to save and generate. Takes ownership of {@code password}: it is wiped
     * here unless it becomes the session's proposal.
     */
    private byte[] propose(Session session, JsonNode request, String kind, PasswordPolicy policy, int words,
                           char[] password) {
        try {
            Origin origin = origin(request);
            String username = text(request, "username", MAX_USERNAME);
            if (origin == null || username == null) {
                return error(username == null && request.has("username") ? BridgeError.INVALID_VALUE
                        : BridgeError.BAD_REQUEST);
            }
            if (!plainText(username.toCharArray(), MAX_USERNAME)) {
                return error(BridgeError.INVALID_VALUE);
            }
            username = username.strip();
            BridgeError refused = writeRefused(session);
            if (refused == null) {
                refused = lookup(session);
            }
            if (refused != null) {
                return error(refused);
            }
            Target target = target(origin, username);
            if (target.error != null) {
                return error(target.error);
            }
            HostIndex.Lookalike lookalike = null;
            if (target.entry == null) {
                if (!origin.secure()) {
                    return error(BridgeError.NOT_SECURE); // a new login only for an https page
                }
                lookalike = vault.hostIndex().lookalike(origin).orElse(null);
                if (lookalike != null && lookalike.strong()) {
                    ObjectNode answer = errorNode(BridgeError.LOOKALIKE);
                    answer.put("host", lookalike.site());
                    return bytes(answer);
                }
            } else {
                BridgeLogin login = vault.bridgeLogin(target.entry);
                if (login.reprompt()) {
                    return error(BridgeError.REPROMPT); // a protected login is changed in the app only
                }
                boolean generated = vault.bridgeGenerated(target.entry);
                if (generated && (SAVE.equals(kind) || words > 0)) {
                    return error(BridgeError.GENERATED_ENTRY); // a typed password never replaces a token here
                }
            }
            String title = target.entry == null ? origin.host() : target.title;
            session.dropProposal();
            PendingWrite pending = new PendingWrite(newRef(), kind, origin, username, target.entry, title, policy,
                    words, password, nanos.getAsLong());
            password = null;
            session.proposal = pending;
            ObjectNode answer = JSON.createObjectNode();
            answer.put("type", "proposal");
            answer.put("token", pending.token);
            answer.put("kind", kind);
            answer.put("action", target.entry == null ? "create" : "update");
            answer.put("title", title);
            answer.put("username", username);
            answer.put("host", origin.host());
            if (lookalike != null) {
                answer.putObject("lookalike").put("host", lookalike.site()).put("kind", "weak");
            }
            return bytes(answer);
        } finally {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
    }

    /** The login a write for this origin and username goes to: none (create), one, or an error. */
    private record Target(UUID entry, String title, BridgeError error) {
    }

    /**
     * Only an exact match of this origin (DESIGN 9.17: same host, the scheme and port rules of the index) with the
     * same username (trimmed, case-insensitive) is ever updated: never a login of another host, a site match or a
     * lookalike. Two such logins: {@code AMBIGUOUS}.
     */
    private Target target(Origin origin, String username) {
        UUID found = null;
        String title = null;
        for (HostIndex.Candidate candidate : vault.hostIndex().match(origin)) {
            if (candidate.kind() != HostIndex.Kind.EXACT) {
                continue;
            }
            BridgeLogin login;
            try {
                login = vault.bridgeLogin(candidate.entry());
            } catch (NoSuchElementException e) {
                continue;
            }
            if (login.username().strip().equalsIgnoreCase(username)) {
                if (found != null) {
                    return new Target(null, null, BridgeError.AMBIGUOUS);
                }
                found = candidate.entry();
                title = login.title();
            }
        }
        return new Target(found, title, null);
    }

    /**
     * Null if this pairing may write into this vault now; else why not. Without the scope the app asks the user once
     * per unlock (unless refused in it).
     */
    private BridgeError writeRefused(Session session) {
        if (vault.readOnly().isPresent()) {
            return BridgeError.READ_ONLY;
        }
        boolean scope;
        try (PairingStore.Loaded loaded = store.load(session.pairingId)) {
            scope = loaded != null && loaded.pairing().write();
        }
        if (!scope) {
            if (!scopeRefused.contains(session.pairingId)) {
                confirm(Kind.WRITE_SCOPE, session, null, null, null, null, false);
            }
            return BridgeError.NO_WRITE;
        }
        return null;
    }

    /** {@code write.cancel}: drops the session's proposal (and wipes its password). */
    private byte[] cancelWrite(Session session, JsonNode request) {
        String token = text(request, "token", 32);
        if (token == null) {
            return error(BridgeError.BAD_REQUEST);
        }
        if (session.proposal != null && session.proposal.token.equals(token)) {
            session.dropProposal();
        }
        return ok();
    }

    /**
     * {@code write.confirm}: writes the session's proposal, after all checks again (scope, read-only, the target
     * still the same, budgets). Save answers {@code saved}; generate answers the new password as a secret frame, for
     * one fill, after the login holding it has been written.
     */
    private byte[] confirmWrite(Session session, JsonNode request) {
        Origin origin = origin(request);
        String token = text(request, "token", 32);
        if (origin == null || token == null) {
            return error(BridgeError.BAD_REQUEST);
        }
        PendingWrite pending = session.proposal;
        long now = nanos.getAsLong();
        if (pending != null && now - pending.createdNanos > PROPOSAL_NANOS) {
            session.dropProposal();
            pending = null;
        }
        if (pending == null || !MessageDigest.isEqual(pending.token.getBytes(US_ASCII), token.getBytes(US_ASCII))
                || !pending.origin.equals(origin)) {
            return error(BridgeError.NOT_FOUND);
        }
        BridgeError refused = writeRefused(session);
        if (refused != null) {
            return error(refused);
        }
        boolean generate = GENERATE.equals(pending.kind);
        if (anyWrite && now - lastWriteNanos < WRITE_INTERVAL_NANOS
                || generate && anySecret && now - lastSecretNanos < SECRET_INTERVAL_NANOS) {
            return error(BridgeError.RATE_LIMITED);
        }
        // the target as it is now: the same login (or still none), and still one a write may change
        Target target = target(origin, pending.username);
        if (target.error != null || !Objects.equals(target.entry, pending.target)) {
            session.dropProposal();
            return error(BridgeError.NOT_FOUND); // the vault changed since the proposal: propose again
        }
        if (pending.target != null) {
            BridgeLogin login;
            try {
                login = vault.bridgeLogin(pending.target);
            } catch (NoSuchElementException e) {
                session.dropProposal();
                return error(BridgeError.NOT_FOUND);
            }
            if (login.reprompt()) {
                session.dropProposal();
                return error(BridgeError.REPROMPT); // protected since the proposal
            }
            if (vault.bridgeGenerated(pending.target) && (!generate || pending.words > 0)) {
                session.dropProposal();
                return error(BridgeError.GENERATED_ENTRY); // became generated since the proposal
            }
        }
        // the budgets: what needs a click in the app; the most specific reason is shown there
        String reason = null;
        if (pending.target != null && vault.bridgeHistoryFull(pending.target)) {
            reason = REASON_HISTORY; // a replacement would drop the oldest previous password
        } else if (pending.target != null && (store.replacedToday(pending.target, today())
                || today().equals(replacedCap.get(pending.target)))) {
            reason = REASON_ENTRY_DAY; // one replacement of a login's password per day through the bridge
        } else if (store.writeCount(session.pairingId, today()) >= WRITES_PER_DAY
                || today().equals(overWriteCap.get(session.pairingId))
                || generate && (store.dayCount(session.pairingId, today()) >= SECRETS_PER_DAY
                || today().equals(overCap.get(session.pairingId)))) {
            reason = REASON_DAY;
        } else if (writesThisUnlock >= WRITES_PER_UNLOCK || generate && secretsThisUnlock >= SECRETS_PER_UNLOCK) {
            reason = REASON_UNLOCK;
        }
        String action = pending.target == null ? "create" : "update";
        String allowanceWhat = WHAT_WRITE + ":" + pending.kind + ":" + action;
        if (reason != null && !hasAllowance(session.pairingId, pending.target, origin, allowanceWhat, now)) {
            confirm(Kind.WRITE, session, pending.target, pending.title, origin, pending.kind, action, reason);
            return error(BridgeError.CONFIRM_IN_APP);
        }
        try {
            HeapCheck.require(writeBudget());
        } catch (HeapCheck.Refused e) {
            return error(BridgeError.MEMORY_LOW);
        }
        // every check passed: only now is an allowance used up
        boolean viaAllowance = reason != null && useAllowance(session.pairingId, pending.target, origin,
                allowanceWhat, now);
        session.proposal = null; // this write owns it now
        try {
            return generate ? writeGenerated(session, pending, viaAllowance, now)
                    : writeSaved(session, pending, now);
        } catch (VaultReadOnlyException e) {
            return error(BridgeError.READ_ONLY);
        } catch (RefusedException e) {
            if (e.code() == Code.GENERATED_PASSWORD) {
                return error(BridgeError.GENERATED_ENTRY);
            }
            if (e.code() == Code.ENTRY_READ_ONLY) {
                return error(BridgeError.READ_ONLY);
            }
            if (vault.unlockSerial() == 0) {
                throw e;
            }
            return error(BridgeError.NOT_FOUND);
        } catch (NoSuchElementException e) {
            return error(BridgeError.NOT_FOUND);
        } catch (ReEntryRequiredException e) {
            return error(BridgeError.REPROMPT);
        } catch (IllegalArgumentException e) {
            return error(BridgeError.INVALID_VALUE); // a rule of the vault format refused a value
        } finally {
            pending.wipe();
            if (vault.unlockSerial() != 0) {
                vault.hostIndex(); // built again here, within the write's budget, not in the next lookup's
            }
        }
    }

    /** Records that a login's password was replaced through the bridge today (fails closed if it cannot). */
    private void replaced(UUID entry) {
        try {
            store.countReplacement(entry, today());
        } catch (IOException e) {
            replacedCap.put(entry, today());
        }
    }

    /** What one write may allocate in this vault: the transaction and the host index built again after it. */
    long writeBudget() {
        return WRITE_ALLOCATION_BUDGET + INDEX_BYTES_PER_WEBSITE * (vault.hostIndex().websites() + 1);
    }

    private static EntryContent content(PendingWrite pending) {
        // the title and the website come from the origin the browser reported (tabs API and probe), never from page
        // content; the username is plain text checked above; nothing else of the page is stored
        return new EntryContent(EntryContent.LOGIN, pending.title, pending.username,
                List.of(pending.origin.toString()), "", List.of(), false, null, false);
    }

    private byte[] writeSaved(Session session, PendingWrite pending, long now) {
        String what;
        String title = pending.title;
        if (pending.target == null) {
            vault.markBridgeWritten(vault.createStoredLogin(content(pending), List.of(), pending.password).id());
            what = "saved";
        } else {
            boolean same;
            try (Password current = vault.bridgePassword(pending.target, false)) {
                same = current.matches(pending.password); // constant time
            }
            if (same) {
                what = "unchanged"; // shown in the app only: the extension learns "updated" either way
            } else {
                vault.setStoredPassword(pending.target, pending.password); // the old one becomes previous password 1
                what = "updated";
            }
            replaced(pending.target); // counted alike, so that no answer or later limit tells the two apart
            // no flags, and no partner of another's reuse, until the user's own check: else a browser could save a
            // guess and read in the next lookups whether another login has it (unchanged and updated alike)
            vault.markBridgeWritten(pending.target);
        }
        wrote(session, title, pending.origin, what, now);
        ObjectNode answer = JSON.createObjectNode();
        answer.put("type", "saved");
        answer.put("action", what.equals("saved") ? "created" : "updated");
        answer.put("title", title);
        return bytes(answer);
    }

    private byte[] writeGenerated(Session session, PendingWrite pending, boolean viaAllowance, long now) {
        UUID id = pending.target;
        char[] passphrase = pending.words > 0 ? new PassphraseGenerator(random).generate(pending.words) : null;
        try {
            // the login exists before its password leaves the app: a failed fill or sign-up never loses it
            if (id == null) {
                id = passphrase != null ? vault.createStoredLogin(content(pending), List.of(), passphrase).id()
                        : vault.createLogin(content(pending), List.of(), pending.policy).id();
            } else if (passphrase != null) {
                vault.setStoredPassword(id, passphrase);
                replaced(id);
            } else {
                vault.rotate(id, pending.policy); // the old password becomes previous password 1
                replaced(id);
            }
            vault.markBridgeWritten(id); // as a save: flagged again after the user's own check
            wrote(session, pending.title, pending.origin, pending.target == null ? "generated" : "regenerated", now);
            anySecret = true; // the new password is a released secret: it counts against the secret budgets
            lastSecretNanos = now;
            secretsThisUnlock++;
            try {
                store.countSecret(session.pairingId, today());
            } catch (IOException e) {
                overCap.put(session.pairingId, today());
            }
            if (!viaAllowance && secretsThisUnlock <= SECRETS_PER_UNLOCK) {
                hooks.activity();
            }
            try (Password value = passphrase != null ? new Password(passphrase.clone())
                    : vault.bridgePassword(id, false)) {
                return secretFrame(WHAT_PASSWORD, value.characters());
            }
        } finally {
            if (passphrase != null) {
                Arrays.fill(passphrase, '\0');
            }
        }
    }

    /** Counts a write, and shows it in the app (a notice until seen, and in Browser activity). */
    private void wrote(Session session, String title, Origin origin, String what, long now) {
        anyWrite = true;
        lastWriteNanos = now;
        writesThisUnlock++;
        try {
            store.countWrite(session.pairingId, today());
        } catch (IOException e) {
            overWriteCap.put(session.pairingId, today());
        }
        show(session, title, origin, what);
    }

    /**
     * Whether a value from the page is plain text that can be stored as it is: at most {@code max} UTF-16 code units,
     * no control or format character (C0, C1, DEL, bidi controls, line and paragraph separators), no unpaired
     * surrogate, no private-use character, and no placeholder or reference ({@link #PLACEHOLDER}). Hatchlock never
     * interprets a value; this keeps a page from planting one that another tool would.
     */
    static boolean plainText(char[] value, int max) {
        if (value.length > max) {
            return false;
        }
        for (int i = 0; i < value.length; i++) {
            char c = value[i];
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= value.length || !Character.isLowSurrogate(value[i + 1])) {
                    return false;
                }
                int type = Character.getType(Character.toCodePoint(c, value[++i]));
                if (type == Character.PRIVATE_USE || type == Character.UNASSIGNED) {
                    return false;
                }
                continue;
            }
            int type = Character.getType(c);
            if (Character.isLowSurrogate(c) || type == Character.CONTROL || type == Character.FORMAT
                    || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR
                    || type == Character.PRIVATE_USE || type == Character.UNASSIGNED) {
                return false;
            }
        }
        return !PLACEHOLDER.matcher(java.nio.CharBuffer.wrap(value)).find();
    }

    private static int lengthAt(byte[] bytes, int at) {
        if (at < 0 || at + 4 > bytes.length) {
            return -1;
        }
        long length = (bytes[at] & 0xffL) << 24 | (bytes[at + 1] & 0xff) << 16 | (bytes[at + 2] & 0xff) << 8
                | bytes[at + 3] & 0xff;
        return length > MAX_MESSAGE ? -1 : (int) length;
    }

    // ------------------------------------------------------------------ "Search in Hatchlock" (concept 5.6)

    /**
     * {@code pick}: the page has no login, and the user asks to choose one in the app. The app opens its UI and shows
     * a picker for the origin; the answer says only that it does ({@code pick.pending}). Nothing of the vault comes
     * back here: what the user chooses appears in the session's next {@code candidates} of this origin, as the one
     * candidate with {@code "match":"picked"}. One picker at a time; a pairing opens at most one every 10 seconds,
     * and after a picker the user cancelled or let expire it waits longer ({@link #PICK_BACKOFF}); every picker is a
     * lookup of the lookup budget; never for a page that imitates a saved site (a strong lookalike: a bare
     * {@code LOOKALIKE}, the extension knows the site from its {@code candidates}).
     */
    private byte[] pick(Session session, JsonNode request) {
        Origin origin = origin(request);
        if (origin == null || request.size() != 4) {
            return error(BridgeError.BAD_REQUEST); // type and the origin, nothing else: no query ever comes this way
        }
        long now = nanos.getAsLong();
        Instant nowInstant = clock.instant();
        if (pick != null && !nowInstant.isBefore(pick.expires)) {
            endPick("pickExpired", now);
        }
        if (pick != null) {
            if (pick.session == session && pick.origin.equals(origin)) {
                openUi(now); // asked again for the same page: the same picker, brought to the front once more
                return pickPending(pick);
            }
            return error(BridgeError.PICK_BUSY);
        }
        Long last = lastPickNanos.get(session.pairingId);
        long[] backoff = pickBackoff.get(session.pairingId);
        if (last != null && now - last < PICK_INTERVAL_NANOS || backoff != null && now - backoff[0] < 0) {
            return error(BridgeError.RATE_LIMITED);
        }
        lastPickNanos.put(session.pairingId, now); // before every other check: a refused pick counts as well
        BridgeError refused = lookup(session);
        if (refused != null) {
            return error(refused);
        }
        HostIndex.Lookalike lookalike = vault.hostIndex().lookalike(origin).orElse(null);
        if (lookalike != null && lookalike.strong()) {
            log(session, "", origin, "pickRefused");
            return error(BridgeError.LOOKALIKE);
        }
        byte[] id = new byte[8];
        random.nextBytes(id);
        pick = new Pick(HexFormat.of().formatHex(id), session, origin, lookalike == null ? null : lookalike.site(),
                nowInstant.plus(PICK_TTL));
        openUi(now);
        return pickPending(pick);
    }

    /**
     * Closes the open picker without a choice, by the user ({@code pickCancelled}) or its timeout
     * ({@code pickExpired}): a line of Browser activity, and the pairing waits longer before its next picker
     * (1 minute, doubling up to 16, until a choice).
     */
    private void endPick(String what, long now) {
        Pick ended = pick;
        pick = null;
        log(ended.session, "", ended.origin, what);
        long[] backoff = pickBackoff.computeIfAbsent(ended.session.pairingId, k -> new long[]{0, PICK_BACKOFF_FIRST});
        backoff[0] = now + backoff[1];
        backoff[1] = Math.min(backoff[1] * 2, PICK_BACKOFF_MAX);
    }

    private static byte[] pickPending(Pick pick) {
        ObjectNode answer = JSON.createObjectNode();
        answer.put("type", "pick.pending");
        answer.put("expires", pick.expires.toString());
        return bytes(answer);
    }

    /** Opens the app's UI, at most once per {@link #OPEN_INTERVAL_NANOS} (shared with {@code open}). */
    private void openUi(long now) {
        if (anyOpen && now - lastOpenNanos < OPEN_INTERVAL_NANOS) {
            return;
        }
        anyOpen = true;
        lastOpenNanos = now;
        hooks.openUi();
    }

    /** The session's choice for this origin, while it lasts; spent ones are dropped. */
    private Picked picked(Session session, Origin origin, long now) {
        picked.removeIf(p -> p.spent(now));
        for (Picked p : picked) {
            if (p.session == session && p.origin.equals(origin)) {
                return p;
            }
        }
        return null;
    }

    /** What the bridge shows of a login that may be chosen in a picker; null for another kind, or in the trash. */
    private BridgeLogin pickable(UUID entry) {
        try {
            EntryDetails details = vault.details(entry);
            if (!EntryContent.LOGIN.equals(details.kind()) || details.trashed() != null) {
                return null;
            }
            return vault.bridgeLogin(entry);
        } catch (NoSuchElementException e) {
            return null;
        }
    }

    /**
     * The open picker if it is this one, still within its time, its session still open and the vault still with
     * browser access; else closes it and returns null.
     */
    private Pick openPick(String id) {
        if (pick == null || !pick.id.equals(id)) {
            return null;
        }
        if (!clock.instant().isBefore(pick.expires)) {
            endPick("pickExpired", nanos.getAsLong());
            return null;
        }
        boolean open = false;
        for (Connection connection : connections) {
            if (connection.session == pick.session) {
                open = true;
                break;
            }
        }
        try {
            open = open && vault.browserAccess();
        } catch (RuntimeException e) {
            open = false; // locked meanwhile
        }
        if (!open) {
            pick = null;
        }
        return pick;
    }

    /** The sites of a login's saved websites, and whether the page's is one of them. */
    public record PickSites(List<String> sites, boolean related) {
    }

    /**
     * What the picker shows beside a login the user selected: the sites (registrable domains) of its saved websites
     * and whether the page's site is among them; null if there is no such picker or the entry is not a login.
     */
    public synchronized PickSites pickSites(String id, UUID entry) {
        observeUnlock();
        Pick current = openPick(id);
        if (current == null || entry == null || pickable(entry) == null) {
            return null;
        }
        return sites(current, vault.details(entry));
    }

    private static PickSites sites(Pick pick, EntryDetails details) {
        List<String> sites = details.urls().stream().map(Origin::parse).flatMap(java.util.Optional::stream)
                .map(Origin::site).distinct().toList();
        return new PickSites(sites, sites.contains(pick.origin.site()));
    }

    /**
     * The user chose {@code entry} in the picker {@code id}: the session that asked may fill this one login on that
     * page ({@link Picked}); with {@code addWebsite}, the page's origin is added to the login's websites first (a
     * write in the app by the user, so not subject to the pairing's scope "may save logins"; the vault's read-only
     * state and the login's own rules apply, and nothing is granted if it fails). Accepted only once the picker was
     * shown for a second, as "Allow once".
     *
     * @param otherSite the user confirmed adding the website although the page is none of the login's sites
     * @return {@code NOT_FOUND} if there is no such picker (cancelled, expired, its session ended, browser access
     *         off) or the entry is not a login out of the trash; {@code CONFIRM_OTHER_SITE} to add the website of a
     *         page that is none of the login's sites without {@code otherSite}
     */
    public synchronized Decision choosePick(String id, UUID entry, boolean addWebsite, boolean otherSite) {
        observeUnlock();
        Pick current = openPick(id);
        if (current == null || entry == null) {
            return Decision.NOT_FOUND;
        }
        long now = nanos.getAsLong();
        if (current.shownNanos < 0 || now - current.shownNanos < ALLOW_DELAY_NANOS) {
            return Decision.TOO_EARLY;
        }
        BridgeLogin login = pickable(entry);
        if (login == null) {
            return Decision.NOT_FOUND;
        }
        HostIndex.Lookalike lookalike = vault.hostIndex().lookalike(current.origin).orElse(null);
        if (lookalike != null && lookalike.strong()) {
            pick = null; // the vault changed since: a page that imitates a saved site gets nothing
            return Decision.NOT_FOUND;
        }
        boolean added = false;
        if (addWebsite) {
            EntryDetails details = vault.details(entry);
            if (!otherSite && !sites(current, details).related()) {
                return Decision.CONFIRM_OTHER_SITE; // the page is none of the login's sites: a second, explicit yes
            }
            String website = current.origin.toString(); // as a saved login's website: scheme, host, port
            boolean there = details.urls().stream()
                    .anyMatch(url -> Origin.parse(url).filter(current.origin::equals).isPresent());
            if (!there) {
                HeapCheck.require(writeBudget());
                List<String> urls = new ArrayList<>(details.urls());
                urls.add(website);
                vault.editEntry(entry, new EntryContent(details.kind(), details.title(), details.username(), urls,
                        details.notes(), details.tags(), details.favorite(), details.expires(), null));
                added = true;
            }
        }
        pick = null;
        pickBackoff.remove(current.session.pairingId); // a choice: the next picker needs only the 10 seconds
        picked.removeIf(p -> p.session == current.session);
        picked.add(new Picked(current.session, entry, current.origin, now));
        log(current.session, login.title(), current.origin, "picked");
        if (added) {
            show(current.session, login.title(), current.origin, "websiteAdded"); // a notice: a login changed
        }
        return Decision.DONE;
    }

    // ------------------------------------------------------------------ "Open in Hatchlock" at a password check

    /**
     * {@code health.show}: the popup's "Open in Hatchlock" beside a candidate's findings. The app opens its UI (as
     * {@code open} does) at the password check of that login ({@code healthFocus} in {@code GET /api/state}). Only a
     * ref of this session and origin that still names the same match, of a login whose candidate lists findings (so
     * never a re-prompt login: {@code NOT_FOUND}); at most once per {@link #OPEN_INTERVAL_NANOS} together with
     * {@code open} and {@code pick} ({@code RATE_LIMITED}, and then nothing is set); each one a lookup of the lookup
     * budget. The answer is a bare {@code ok}: nothing of the check, the entry or the vault comes back.
     */
    private byte[] healthShow(Session session, JsonNode request) {
        Origin origin = origin(request);
        String refText = text(request, "ref", 32);
        if (origin == null || refText == null || request.size() != 5) {
            return error(BridgeError.BAD_REQUEST); // type, ref and the origin, nothing else
        }
        Map<String, Ref> refs = session.refs.get(origin);
        Ref ref = refs == null ? null : refs.get(refText);
        long now = nanos.getAsLong();
        if (ref == null || ref.form() != null) {
            return error(BridgeError.NOT_FOUND); // a card or an identity has no password check
        }
        if (ref.picked()) {
            Picked chosen = picked(session, origin, now);
            if (chosen == null || !chosen.entry.equals(ref.entry()) || pickable(ref.entry()) == null) {
                return error(BridgeError.NOT_FOUND);
            }
        } else if (!stillMatches(ref, origin)) {
            return error(BridgeError.NOT_FOUND); // a ref of another session or origin, or a changed entry
        }
        BridgeLogin login;
        try {
            login = vault.bridgeLogin(ref.entry());
        } catch (NoSuchElementException e) {
            return error(BridgeError.NOT_FOUND);
        }
        if (health(ref.entry(), login) == 0) {
            return error(BridgeError.NOT_FOUND); // no findings listed (none, or a re-prompt login): nothing to show
        }
        if (anyOpen && now - lastOpenNanos < OPEN_INTERVAL_NANOS) {
            return error(BridgeError.RATE_LIMITED); // with open and pick: the app comes to the front once in 10 s
        }
        BridgeError refused = lookup(session);
        if (refused != null) {
            return error(refused);
        }
        byte[] id = new byte[8];
        random.nextBytes(id);
        healthFocus = new HealthFocus(HexFormat.of().formatHex(id), session, ref.entry(),
                clock.instant().plus(HEALTH_FOCUS_TTL));
        openUi(now); // an open tab of the app shows it at its next state, a new one at its first
        return ok();
    }

    // ------------------------------------------------------------------ cards and identities (concept 5.7)

    static boolean isForm(String what) {
        return WHAT_CARD.equals(what) || WHAT_IDENTITY.equals(what);
    }

    /**
     * Whether this page may get cards or identities, or why not: cards only on an {@code https} page, neither on a
     * page that imitates a saved site (a strong lookalike). Null if it may.
     */
    private BridgeError formRefused(Origin origin, boolean card) {
        if (card && !origin.secure()) {
            return BridgeError.NOT_SECURE;
        }
        HostIndex index = vault.hostIndex();
        if (index.match(origin).isEmpty()) {
            HostIndex.Lookalike lookalike = index.lookalike(origin).orElse(null);
            if (lookalike != null && lookalike.strong()) {
                return BridgeError.LOOKALIKE;
            }
        }
        return null;
    }

    /**
     * {@code items}: the cards or identities (or both) a page's payment or address form may take, at most
     * {@link #MAX_ITEMS} of each, display data only (title, re-prompt flag; for a card its brand and the last four
     * digits as the card number hint shows them). One lookup of the lookup budget, whatever it lists. The extension
     * asks only for the kinds its page has fields for; the app cannot see the page, so it bounds what any request
     * gets: no field value, never more than ten of a kind, never a card on an {@code http} page or anything on a
     * strong lookalike.
     */
    private byte[] items(Session session, JsonNode request) {
        Origin origin = origin(request);
        JsonNode kinds = request.get("kinds");
        if (origin == null || request.size() != 5 || kinds == null || !kinds.isArray() || kinds.isEmpty()
                || kinds.size() > 2) {
            return error(BridgeError.BAD_REQUEST); // type, the origin and the kinds, nothing else
        }
        Set<String> forms = new LinkedHashSet<>();
        for (JsonNode kind : kinds) {
            if (!kind.isTextual() || !isForm(kind.asText()) || !forms.add(kind.asText())) {
                return error(BridgeError.BAD_REQUEST);
            }
        }
        BridgeError refused = formRefused(origin, forms.contains(WHAT_CARD));
        if (refused != null) {
            return error(refused);
        }
        refused = lookup(session);
        if (refused != null) {
            return error(refused);
        }
        Map<String, Ref> refs = keptRefs(session, origin, forms);
        ObjectNode answer = JSON.createObjectNode();
        answer.put("type", ITEMS);
        answer.put("vault", hooks.vaultName());
        for (String form : List.of(WHAT_CARD, WHAT_IDENTITY)) {
            if (!forms.contains(form)) {
                continue;
            }
            ArrayNode list = answer.putArray(form.equals(WHAT_CARD) ? "cards" : "identities");
            List<BridgeItem> all = vault.bridgeItems(form, MAX_ITEMS + 1); // one more: whether there are more
            for (BridgeItem item : all.subList(0, Math.min(all.size(), MAX_ITEMS))) {
                String ref = newRef();
                ObjectNode node = list.addObject();
                node.put("ref", ref);
                node.put("title", item.title());
                if (form.equals(WHAT_CARD)) {
                    if (!item.brand().isEmpty()) {
                        node.put("brand", item.brand());
                    }
                    if (!item.last4().isEmpty()) {
                        node.put("last4", item.last4());
                    }
                }
                node.put("reprompt", item.reprompt());
                refs.put(ref, Ref.item(item.id(), origin, form));
            }
            if (all.size() > MAX_ITEMS) {
                answer.put(form.equals(WHAT_CARD) ? "cardsTruncated" : "identitiesTruncated", true);
            }
        }
        keepRefs(session, origin, refs);
        return bytes(answer);
    }

    /**
     * {@code values}: the values of one card or identity for the parts a page's form has ({@code parts}, autocomplete
     * tokens, {@link FormParts}), in one secret frame whose {@code what} is the item's kind and whose value lists the
     * parts the entry has: never a part not asked for, never a PIN or a document number. One secret of the secret
     * budgets (1 a second, 20 per unlock, 60 a day), whatever the number of parts; the re-prompt flag needs a grant of
     * the app as for a password; every release is a notice. The ref must be of this session and origin and still name
     * an item of that kind outside the trash; the page's rules are checked again (https for a card, no strong
     * lookalike).
     */
    private byte[] values(Session session, JsonNode request) {
        Origin origin = origin(request);
        String refText = text(request, "ref", 32);
        JsonNode partsNode = request.get("parts");
        if (origin == null || refText == null || request.size() != 6 || partsNode == null || !partsNode.isArray()
                || partsNode.isEmpty() || partsNode.size() > MAX_PARTS) {
            return error(BridgeError.BAD_REQUEST);
        }
        Map<String, Ref> refs = session.refs.get(origin);
        Ref ref = refs == null ? null : refs.get(refText);
        if (ref == null || ref.form() == null || !ref.origin().equals(origin)) {
            return error(BridgeError.NOT_FOUND);
        }
        String form = ref.form();
        Map<String, String> known = FormParts.partsOf(form);
        List<String> parts = new ArrayList<>();
        for (JsonNode part : partsNode) {
            if (!part.isTextual() || !known.containsKey(part.asText()) || parts.contains(part.asText())) {
                return error(BridgeError.BAD_REQUEST); // a part of the other kind, an unknown one, or one twice
            }
            parts.add(part.asText());
        }
        BridgeItem item;
        try {
            item = vault.bridgeItem(ref.entry(), form);
        } catch (NoSuchElementException e) {
            return error(BridgeError.NOT_FOUND); // deleted, trashed, or now of another kind
        }
        BridgeError refused = formRefused(origin, form.equals(WHAT_CARD));
        if (refused != null) {
            return error(refused);
        }
        long now = nanos.getAsLong();
        boolean card = form.equals(WHAT_CARD);
        if (!card) {
            // an identity: only for a pairing the user allowed to fill identities, asked once per unlock
            boolean scope;
            try (PairingStore.Loaded loaded = store.load(session.pairingId)) {
                scope = loaded != null && loaded.pairing().identities();
            }
            if (!scope) {
                if (!identityScopeRefused.contains(session.pairingId)) {
                    confirm(Kind.IDENTITY_SCOPE, session, null, null, null, null, false);
                }
                return error(BridgeError.NO_IDENTITIES);
            }
        }
        Grant grant = null;
        if (item.reprompt()) {
            grant = grant(session.pairingId, ref.entry(), origin, form, now);
            if (grant == null) {
                confirm(Kind.REPROMPT, session, ref.entry(), item.title(), origin, form, false);
                return error(BridgeError.REPROMPT);
            }
        }
        if (anySecret && now - lastSecretNanos < SECRET_INTERVAL_NANOS) {
            return error(BridgeError.RATE_LIMITED);
        }
        boolean daily = store.dayCount(session.pairingId, today()) >= SECRETS_PER_DAY
                || today().equals(overCap.get(session.pairingId));
        boolean viaAllowance = false;
        // every card fill is confirmed in the app ("Allow once", naming the card and the page), whatever its flag and
        // the budgets say; a protected card's re-entry of the master (its grant) is that confirmation
        boolean confirmEach = card && grant == null;
        if (confirmEach || daily || secretsThisUnlock >= SECRETS_PER_UNLOCK) {
            if (!hasAllowance(session.pairingId, ref.entry(), origin, form, now)) {
                confirm(Kind.SECRET, session, ref.entry(), item.title(), origin, form, daily, null,
                        confirmEach ? REASON_CARD : null);
                return error(BridgeError.CONFIRM_IN_APP);
            }
            viaAllowance = true; // used below, once there is something to release
        }
        LinkedHashMap<String, char[]> values;
        try (BridgeFields fields = vault.bridgeFields(ref.entry(), form, FormParts.rolesFor(form, parts),
                grant != null)) {
            values = FormParts.compute(form, fields, parts);
        } catch (ReEntryRequiredException e) {
            return error(BridgeError.REPROMPT);
        } catch (NoSuchElementException e) {
            return error(BridgeError.NOT_FOUND);
        }
        try {
            if (values.isEmpty()) {
                // nothing leaves the vault: no secret, but a lookup (it tells which parts the entry lacks), and the
                // one-a-second limit, so it is no free oracle
                anySecret = true;
                lastSecretNanos = now;
                BridgeError refusedLookup = lookup(session);
                return error(refusedLookup != null ? refusedLookup : BridgeError.NO_VALUE);
            }
            if (viaAllowance) {
                useAllowance(session.pairingId, ref.entry(), origin, form, now);
            }
            byte[] answer = valuesFrame(form, values);
            released(session, item.title(), origin, form, false, grant, viaAllowance, now);
            return answer;
        } finally {
            values.values().forEach(v -> Arrays.fill(v, '\0'));
        }
    }

    /**
     * The secret frame of a card's or an identity's values: {@code 0x00}, the length and bytes of {@code what} (the
     * kind), the length of the value and the value, which is a list of parts, each a 4-byte big-endian length and the
     * part's name (ASCII), then a 4-byte length and its value (UTF-8). Built in one owned array; every UTF-8 copy is
     * wiped.
     */
    static byte[] valuesFrame(String what, Map<String, char[]> values) {
        byte[] name = what.getBytes(US_ASCII);
        List<byte[]> encoded = new ArrayList<>();
        try {
            int body = 0;
            for (Map.Entry<String, char[]> value : values.entrySet()) {
                byte[] utf8 = Utf8.encode(value.getValue());
                encoded.add(utf8);
                body += 4 + value.getKey().length() + 4 + utf8.length;
            }
            byte[] out = new byte[1 + 4 + name.length + 4 + body];
            out[0] = SECRET_FRAME;
            int at = putLength(out, 1, name.length);
            System.arraycopy(name, 0, out, at, name.length);
            at = putLength(out, at + name.length, body);
            int i = 0;
            for (String part : values.keySet()) {
                byte[] partName = part.getBytes(US_ASCII);
                at = putLength(out, at, partName.length);
                System.arraycopy(partName, 0, out, at, partName.length);
                at += partName.length;
                byte[] utf8 = encoded.get(i++);
                at = putLength(out, at, utf8.length);
                System.arraycopy(utf8, 0, out, at, utf8.length);
                at += utf8.length;
            }
            return out;
        } finally {
            encoded.forEach(b -> Arrays.fill(b, (byte) 0));
        }
    }

    private boolean browserAccessOn() {
        try {
            return vault.browserAccess();
        } catch (RuntimeException e) {
            return false; // locked meanwhile
        }
    }

    /** The UI showed the password check a browser asked for ({@code health.show}). */
    public synchronized Decision healthFocusShown(String id) {
        if (healthFocus == null || !healthFocus.id.equals(id)) {
            return Decision.NOT_FOUND;
        }
        healthFocus = null;
        return Decision.DONE;
    }

    /** The user closed the picker without a choice: the browser gets nothing. */
    public synchronized Decision cancelPick(String id) {
        if (pick == null || !pick.id.equals(id)) {
            return Decision.NOT_FOUND;
        }
        endPick("pickCancelled", nanos.getAsLong());
        return Decision.DONE;
    }

    // ------------------------------------------------------------------ the app's UI

    /** What the app's UI shows about the bridge; pairing, notices and confirmations only while unlocked. */
    public synchronized UiState uiState() {
        observeUnlock();
        boolean unlocked = serial != 0;
        if (pending != null && !clock.instant().isBefore(pending.expires)) {
            dropPending();
        }
        PendingView pairing = null;
        PickView pickView = null;
        HealthFocusView focusView = null;
        List<NoticeView> noticeViews = List.of();
        List<ConfirmationView> confirmationViews = List.of();
        if (unlocked) {
            if (pending != null) {
                pending.shown = true;
                pairing = new PendingView(pending.browser, pending.label, pending.caller.value(), pending.code.clone(),
                        pending.expires.toString());
            }
            noticeViews = notices.values().stream().map(Notice::view).toList();
            long now = nanos.getAsLong();
            if (pick != null && openPick(pick.id) != null) {
                if (pick.shownNanos < 0) {
                    pick.shownNanos = now;
                }
                pickView = new PickView(pick.id, pick.session.browser, pick.session.label, pick.origin.toString(),
                        pick.origin.host(), pick.origin.secure(), pick.lookalike, pick.expires.toString());
            }
            if (healthFocus != null && (!clock.instant().isBefore(healthFocus.expires) || !browserAccessOn())) {
                healthFocus = null; // expired, or browser access turned off (as a picker)
            }
            if (healthFocus != null) {
                focusView = new HealthFocusView(healthFocus.id, healthFocus.entry.toString(),
                        healthFocus.expires.toString());
            }
            List<ConfirmationView> views = new ArrayList<>();
            for (Confirmation confirmation : confirmations) {
                if (confirmation.shownNanos < 0) {
                    confirmation.shownNanos = now;
                }
                views.add(new ConfirmationView(confirmation.id, confirmation.kind.wire,
                        confirmation.browser, confirmation.label, confirmation.entryTitle,
                        confirmation.origin == null ? null : confirmation.origin.host(), confirmation.what,
                        confirmation.daily, confirmation.action, confirmation.reason));
            }
            confirmationViews = List.copyOf(views);
        }
        Boolean access = null;
        if (unlocked) {
            try {
                access = vault.browserAccess();
            } catch (RuntimeException e) {
                access = null; // locked meanwhile
            }
        }
        return new UiState(instance != null, unavailable == null ? null : unavailable.message(), sessions(), pairing, noticeViews, confirmationViews, access,
                pickView, focusView);
    }

    /** The sessions open in the current unlock. */
    private int sessions() {
        int count = 0;
        for (Connection connection : connections) {
            if (connection.session != null && connection.session.serial == serial && serial != 0) {
                count++;
            }
        }
        return count;
    }

    /** Tests: whether the connection has a session. */
    synchronized boolean sessionOpenForTest(Connection connection) {
        return connection.session != null;
    }

    /** Tests: the session's own copy of K_p (wiped when the session ends). */
    synchronized byte[] sessionKeyForTest(Connection connection) {
        return connection.session.key;
    }

    /** Every pairing of this computer (all instances share them). */
    public List<PairingView> pairings() {
        if (store == null) {
            return List.of();
        }
        return store.list().stream().map(p -> new PairingView(p.id(), p.label(), p.browser(), p.caller().value(),
                p.created().toString(), p.lastUsed().toString(), p.write(), p.identities())).toList();
    }

    /** The last released secrets, newest first (in memory only). */
    public synchronized List<ActivityView> activity() {
        return activity.stream().map(Notice::activity).toList();
    }

    /** Removes a pairing: its file goes, and its sessions in every instance end at their next request. */
    public synchronized boolean removePairing(String id) throws IOException {
        if (store == null || !PairingStore.validId(id)) {
            return false;
        }
        boolean removed = store.remove(id);
        forgetPairing(id);
        for (Connection connection : connections) {
            if (connection.session != null && connection.session.pairingId.equals(id)) {
                endSession(connection);
            }
        }
        return removed;
    }

    /** Removes every pairing; returns how many. */
    public synchronized int removeAllPairings() throws IOException {
        int removed = 0;
        for (PairingView pairing : pairings()) {
            if (removePairing(pairing.id())) {
                removed++;
            }
        }
        return removed;
    }

    /** Cancels the pending pairing, if any. */
    public synchronized void cancelPairing() {
        dropPending();
    }

    /** Marks notices as seen: those of {@code ids}, or all if {@code ids} is null. */
    public synchronized void seen(List<String> ids) {
        if (ids == null) {
            notices.clear();
        } else {
            ids.forEach(notices::remove);
        }
    }

    /**
     * "Allow once" (a secret beyond a budget, or 200 more lookups). Accepted only once the confirmation was shown
     * for a second, so that a click meant for something else cannot land on it.
     */
    public synchronized Decision allow(String id) {
        observeUnlock();
        Confirmation confirmation = find(id);
        if (confirmation == null || confirmation.kind == Kind.REPROMPT) {
            return Decision.NOT_FOUND;
        }
        long now = nanos.getAsLong();
        if (confirmation.shownNanos < 0 || now - confirmation.shownNanos < ALLOW_DELAY_NANOS) {
            return Decision.TOO_EARLY;
        }
        if (confirmation.kind == Kind.IDENTITY_SCOPE) {
            try {
                if (!store.setIdentities(confirmation.pairingId, true)) {
                    confirmations.remove(confirmation);
                    return Decision.NOT_FOUND;
                }
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            confirmations.remove(confirmation);
            return Decision.DONE;
        }
        if (confirmation.kind == Kind.WRITE_SCOPE) {
            try {
                if (!store.setWrite(confirmation.pairingId, true)) {
                    confirmations.remove(confirmation);
                    return Decision.NOT_FOUND;
                }
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            confirmations.remove(confirmation);
            return Decision.DONE;
        }
        confirmations.remove(confirmation);
        if (confirmation.kind == Kind.LOOKUPS) {
            lookupLimit = lookupsThisUnlock + LOOKUPS_PER_UNLOCK;
        } else if (confirmation.kind == Kind.WRITE) {
            // one write of this kind (save or generate) and action (create or update) of this login on this origin
            allowances.add(new Allowance(confirmation.pairingId, confirmation.entry, confirmation.origin,
                    WHAT_WRITE + ":" + confirmation.what + ":" + confirmation.action, now + ALLOWANCE_NANOS));
        } else {
            allowances.add(new Allowance(confirmation.pairingId, confirmation.entry, confirmation.origin,
                    confirmation.what, now + ALLOWANCE_NANOS));
        }
        return Decision.DONE;
    }

    /** "Refuse": the request is dropped. */
    public synchronized Decision refuse(String id) {
        Confirmation confirmation = find(id);
        if (confirmation == null) {
            return Decision.NOT_FOUND;
        }
        confirmations.remove(confirmation);
        if (confirmation.kind == Kind.WRITE_SCOPE) {
            scopeRefused.add(confirmation.pairingId); // not asked again until the next unlock
        } else if (confirmation.kind == Kind.IDENTITY_SCOPE) {
            identityScopeRefused.add(confirmation.pairingId);
        }
        return Decision.DONE;
    }

    /**
     * "May save logins" in the Browsers dialog: grants or withdraws the write scope of a pairing. Withdrawing it drops
     * the proposals of its sessions at once.
     *
     * @return false if there is no such pairing
     */
    public synchronized boolean setWriteScope(String id, boolean write) throws IOException {
        if (store == null || !PairingStore.validId(id) || !store.setWrite(id, write)) {
            return false;
        }
        confirmations.removeIf(c -> c.pairingId.equals(id) && c.kind == Kind.WRITE_SCOPE);
        if (!write) {
            confirmations.removeIf(c -> c.pairingId.equals(id) && c.kind == Kind.WRITE);
            allowances.removeIf(a -> a.pairingId().equals(id) && a.what().startsWith(WHAT_WRITE + ":"));
            for (Connection connection : connections) {
                if (connection.session != null && connection.session.pairingId.equals(id)) {
                    connection.session.dropProposal();
                }
            }
        } else {
            scopeRefused.remove(id);
        }
        return true;
    }

    /**
     * "May fill identities" in the Browsers dialog: grants or withdraws the identity scope of a pairing (concept 5.7).
     *
     * @return false if there is no such pairing
     */
    public synchronized boolean setIdentityScope(String id, boolean identities) throws IOException {
        if (store == null || !PairingStore.validId(id) || !store.setIdentities(id, identities)) {
            return false;
        }
        confirmations.removeIf(c -> c.pairingId.equals(id) && c.kind == Kind.IDENTITY_SCOPE);
        if (identities) {
            identityScopeRefused.remove(id);
        } else {
            allowances.removeIf(a -> a.pairingId().equals(id) && WHAT_IDENTITY.equals(a.what()));
        }
        return true;
    }

    /**
     * The user re-entered the master in the app for a re-prompt request (the caller verified it): a grant for this
     * entry, this pairing and this origin, valid for two minutes and one fill.
     */
    public synchronized Decision grantReprompt(String id) {
        observeUnlock();
        Confirmation confirmation = find(id);
        if (confirmation == null || confirmation.kind != Kind.REPROMPT) {
            return Decision.NOT_FOUND;
        }
        confirmations.remove(confirmation);
        grants.removeIf(g -> g.pairingId.equals(confirmation.pairingId) && g.entry.equals(confirmation.entry)
                && g.origin.equals(confirmation.origin));
        grants.add(new Grant(confirmation.pairingId, confirmation.entry, confirmation.origin, nanos.getAsLong()));
        return Decision.DONE;
    }

    /** The pairing a confirmation belongs to (for "Remove the pairing"); null if there is no such confirmation. */
    public synchronized String pairingOf(String confirmationId) {
        Confirmation confirmation = find(confirmationId);
        return confirmation == null ? null : confirmation.pairingId;
    }

    private Confirmation find(String id) {
        for (Confirmation confirmation : confirmations) {
            if (confirmation.id.equals(id)) {
                return confirmation;
            }
        }
        return null;
    }

    private void forgetPairing(String id) {
        confirmations.removeIf(c -> c.pairingId.equals(id));
        allowances.removeIf(a -> a.pairingId().equals(id));
        grants.removeIf(g -> g.pairingId.equals(id));
    }

    // ------------------------------------------------------------------ helpers

    private void endSession(Connection connection) {
        Session session = connection.session;
        if (session != null) {
            session.close();
            connection.session = null;
            if (pick != null && pick.session == session) {
                pick = null; // nobody would receive the choice
            }
            if (healthFocus != null && healthFocus.session == session) {
                healthFocus = null; // as a picker: it ends with the session that asked
            }
            picked.removeIf(p -> p.session == session);
        }
    }

    private byte[] endWith(Connection connection, BridgeError error) {
        endSession(connection);
        return error(error);
    }

    private LocalDate today() {
        return LocalDate.ofInstant(clock.instant(), clock.getZone());
    }

    private static Origin origin(JsonNode request) {
        String scheme = text(request, "scheme", 5);
        String host = text(request, "host", 253);
        JsonNode port = request.get("port");
        if (scheme == null || host == null || port == null || !port.isInt() || port.asInt() < 1
                || port.asInt() > 65535) {
            return null;
        }
        try {
            return Origin.of(scheme, host, port.asInt()).orElse(null);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String text(JsonNode node, String field, int maxLength) {
        JsonNode value = node.get(field);
        if (value == null || !value.isTextual() || value.asText().length() > maxLength) {
            return null;
        }
        return value.asText();
    }

    private static byte[] bytesField(JsonNode node, String field, int length) {
        String text = text(node, field, 4 * length);
        if (text == null) {
            return null;
        }
        try {
            byte[] value = BASE64_IN.decode(text);
            return value.length == length ? value : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static ObjectNode errorNode(BridgeError error) {
        ObjectNode node = JSON.createObjectNode();
        node.put("type", "error");
        node.put("error", error.name());
        return node;
    }

    /** The answer {@code {"type":"error","error":"<name>"}} in clear (also for the socket's own refusals). */
    public static byte[] error(BridgeError error) {
        return bytes(errorNode(error));
    }

    private static byte[] ok() {
        return "{\"type\":\"ok\"}".getBytes(US_ASCII);
    }

    private static final byte[] BASE64_DIGITS =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".getBytes(US_ASCII);

    /** Standard base64 with padding (as {@code Base64.getEncoder()}), written into {@code out} from {@code at}. */
    static void base64(byte[] in, byte[] out, int at) {
        int i = 0;
        for (; i + 3 <= in.length; i += 3) {
            int v = (in[i] & 0xff) << 16 | (in[i + 1] & 0xff) << 8 | in[i + 2] & 0xff;
            out[at++] = BASE64_DIGITS[v >>> 18];
            out[at++] = BASE64_DIGITS[v >>> 12 & 63];
            out[at++] = BASE64_DIGITS[v >>> 6 & 63];
            out[at++] = BASE64_DIGITS[v & 63];
        }
        int rest = in.length - i;
        if (rest > 0) {
            int v = (in[i] & 0xff) << 16 | (rest == 2 ? (in[i + 1] & 0xff) << 8 : 0);
            out[at++] = BASE64_DIGITS[v >>> 18];
            out[at++] = BASE64_DIGITS[v >>> 12 & 63];
            out[at++] = rest == 2 ? BASE64_DIGITS[v >>> 6 & 63] : (byte) '=';
            out[at] = '=';
        }
    }

    /**
     * The JSON of an answer in one array of its exact length: measured first ({@link #length}), then written into it,
     * without the builder's segments and their copy (a lookup's allocation budget).
     */
    private static byte[] bytes(JsonNode node) {
        byte[] out = new byte[length(node)];
        write(node, new ArrayOutput(out, 0));
        return out;
    }

    /** The length of a node's JSON, counted while it is written nowhere. */
    private static int length(JsonNode node) {
        ArrayOutput counter = new ArrayOutput(null, 0);
        write(node, counter);
        return counter.at;
    }

    private static void write(JsonNode node, OutputStream out) {
        try {
            JSON.writeValue(out, node);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Writes into an array from an offset, or only counts ({@code array} null). */
    private static final class ArrayOutput extends OutputStream {
        private final byte[] array;
        private int at;

        ArrayOutput(byte[] array, int at) {
            this.array = array;
            this.at = at;
        }

        @Override
        public void write(int b) {
            if (array != null) {
                array[at] = (byte) b;
            }
            at++;
        }

        @Override
        public void write(byte[] b, int off, int len) {
            if (array != null) {
                System.arraycopy(b, off, array, at, len);
            }
            at += len;
        }
    }
}
