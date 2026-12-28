package app.hatchlock.bridge;

import java.io.IOException;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The pairings of the browser bridge (docs/concepts/browser-extension.md 4.1): one owner-only file per pairing in
 * the per-user, local {@code pairings} folder, so that every instance of the user, for every vault folder and
 * every vault, knows them; nothing of a pairing is ever written into a vault. A file {@code <pairingId>} holds
 * ASCII lines:
 * <pre>
 *   proto=1
 *   id=&lt;32 hex characters&gt;
 *   browser=Chrome
 *   caller=chromium:abcdefghijklmnopabcdefghijklmnop
 *   label=&lt;base64url of the cleaned label's UTF-8&gt;
 *   created=2026-12-10
 *   lastUsed=2026-12-10
 *   write=1
 *   identities=1
 *   key=&lt;base64url of K_p, 32 bytes&gt;
 * </pre>
 * {@code write=1} is the scope "may save logins" (concept 9), granted in the app only; without the line (and in
 * files of earlier versions, which also drop it when they rewrite the file) the pairing may not write.
 * {@code identities=1} is the scope "may fill identities" (concept 5.7), granted in the app only, in the same way.
 * {@code K_p} is read and written as bytes only: decoded from the file's bytes into an owned array and encoded
 * into the file's bytes, never a {@link String}; every buffer that held it is wiped. {@code lastUsed} is written
 * at most once a day. Beside it, {@code <pairingId>.day} counts the secrets released to the pairing on one
 * calendar day ({@code date=…} and {@code count=…}), for the daily cap of 5.2, and {@code <pairingId>.writes} the
 * logins it saved or generated that day, in the same form, for the daily cap of writes.
 */
public final class PairingStore {

    /** The length of {@code K_p}. */
    public static final int KEY_BYTES = 32;
    static final String PROTO = "1";
    static final String DAY_SUFFIX = ".day";
    static final String WRITES_SUFFIX = ".writes";
    /**
     * The logins whose password a browser replaced today, for all pairings and instances: {@code date=YYYY-MM-DD},
     * then one entry id per line. Entry ids only (random UUIDs, nothing of the entry); never in a vault.
     */
    static final String REPLACED = "replaced";
    /** More lines than this count as unreadable (fail closed). */
    static final int MAX_REPLACED = 10_000;
    private static final Pattern ID = Pattern.compile("[0-9a-f]{32}");
    private static final int MAX_LINES = 16;

    /** A pairing as the app lists it; its key is never part of it. */
    public record Pairing(String id, String label, String browser, Caller caller, LocalDate created,
                          LocalDate lastUsed, boolean write, boolean identities) {

        /** A pairing without the scope "may fill identities". */
        public Pairing(String id, String label, String browser, Caller caller, LocalDate created, LocalDate lastUsed,
                       boolean write) {
            this(id, label, browser, caller, created, lastUsed, write, false);
        }

        public Pairing {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(label, "label");
            Objects.requireNonNull(browser, "browser");
            Objects.requireNonNull(caller, "caller");
            Objects.requireNonNull(created, "created");
            Objects.requireNonNull(lastUsed, "lastUsed");
        }
    }

    /** A pairing with its key, an owned array that {@link #close()} wipes. */
    public static final class Loaded implements AutoCloseable {
        private final Pairing pairing;
        private final byte[] key;

        Loaded(Pairing pairing, byte[] key) {
            this.pairing = pairing;
            this.key = key;
        }

        public Pairing pairing() {
            return pairing;
        }

        /** The key itself, not a copy; valid until {@link #close()}. */
        byte[] key() {
            return key;
        }

        @Override
        public void close() {
            Arrays.fill(key, (byte) 0);
        }
    }

    private final PrivateStore store;

    public PairingStore(PrivateStore store) {
        this.store = Objects.requireNonNull(store, "store");
    }

    /** Whether {@code id} has the form of a pairing id (so that it can never name another file). */
    public static boolean validId(String id) {
        return id != null && ID.matcher(id).matches();
    }

    /**
     * Writes a new pairing.
     *
     * @param id  a fresh id ({@link #validId})
     * @param key {@code K_p}; copied into the file's bytes, the caller wipes its array
     */
    Pairing create(String id, String label, String browser, Caller caller, byte[] key, LocalDate today)
            throws IOException {
        if (!validId(id) || key.length != KEY_BYTES) {
            throw new IllegalArgumentException("Invalid pairing");
        }
        Pairing pairing = new Pairing(id, label, browser, caller, today, today, false);
        write(pairing, key);
        return pairing;
    }

    private void write(Pairing pairing, byte[] key) throws IOException {
        byte[] head = ("proto=" + PROTO + "\nid=" + pairing.id() + "\nbrowser=" + pairing.browser() + "\ncaller="
                + pairing.caller().value() + "\nlabel="
                + Base64.getUrlEncoder().withoutPadding().encodeToString(pairing.label().getBytes(UTF_8))
                + "\ncreated=" + pairing.created() + "\nlastUsed=" + pairing.lastUsed()
                + (pairing.write() ? "\nwrite=1" : "") + (pairing.identities() ? "\nidentities=1" : "")
                + "\nkey=").getBytes(US_ASCII);
        byte[] encodedKey = Base64.getUrlEncoder().withoutPadding().encode(key);
        byte[] content = new byte[head.length + encodedKey.length + 1];
        try {
            System.arraycopy(head, 0, content, 0, head.length);
            System.arraycopy(encodedKey, 0, content, head.length, encodedKey.length);
            content[content.length - 1] = '\n';
            store.write(pairing.id(), content);
        } finally {
            Arrays.fill(encodedKey, (byte) 0);
            Arrays.fill(content, (byte) 0);
        }
    }

    /**
     * The pairing with its key; null if there is none of this id, or its file is not trustworthy or malformed
     * (such a pairing does not exist for the bridge: its sessions end with {@code UNPAIRED}).
     */
    public Loaded load(String id) {
        if (!validId(id)) {
            return null;
        }
        byte[] content;
        try {
            content = store.read(id);
        } catch (IOException | RuntimeException e) {
            return null;
        }
        if (content == null) {
            return null;
        }
        try {
            return parse(id, content);
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    private static Loaded parse(String id, byte[] content) {
        String proto = null;
        String fileId = null;
        String browser = null;
        String caller = null;
        String label = null;
        String created = null;
        String lastUsed = null;
        String write = null;
        String identities = null;
        byte[] key = null;
        int lines = 0;
        int start = 0;
        try {
            while (start < content.length) {
                int end = start;
                while (end < content.length && content[end] != '\n') {
                    end++;
                }
                if (end == content.length || ++lines > MAX_LINES) {
                    return discard(key); // every line ends with a newline
                }
                int equals = start;
                while (equals < end && content[equals] != '=') {
                    equals++;
                }
                if (equals == end) {
                    return discard(key);
                }
                String name = new String(content, start, equals - start, US_ASCII);
                if (name.equals("key")) {
                    if (key != null) {
                        return discard(key);
                    }
                    key = decodeKey(content, equals + 1, end);
                    if (key == null) {
                        return null;
                    }
                } else {
                    String value = new String(content, equals + 1, end - equals - 1, US_ASCII);
                    switch (name) {
                        case "proto" -> proto = proto == null ? value : "";
                        case "id" -> fileId = fileId == null ? value : "";
                        case "browser" -> browser = browser == null ? value : "";
                        case "caller" -> caller = caller == null ? value : "";
                        case "label" -> label = label == null ? value : "";
                        case "created" -> created = created == null ? value : "";
                        case "lastUsed" -> lastUsed = lastUsed == null ? value : "";
                        case "write" -> write = write == null ? value : "";
                        case "identities" -> identities = identities == null ? value : "";
                        default -> {
                            // a line a later version added: ignored
                        }
                    }
                }
                start = end + 1;
            }
            if (!PROTO.equals(proto) || !id.equals(fileId) || key == null || Labels.browser(browser).isEmpty()
                    || label == null || created == null || lastUsed == null) {
                return discard(key);
            }
            Caller parsedCaller = Caller.parse(caller).orElse(null);
            String decodedLabel = Labels.clean(new String(Base64.getUrlDecoder().decode(label), UTF_8));
            if (parsedCaller == null) {
                return discard(key);
            }
            // only exactly "1" grants the scope; anything else (a repeated line included) is "no"
            Pairing pairing = new Pairing(id, decodedLabel, browser, parsedCaller, LocalDate.parse(created),
                    LocalDate.parse(lastUsed), "1".equals(write), "1".equals(identities));
            Loaded loaded = new Loaded(pairing, key);
            key = null;
            return loaded;
        } catch (IllegalArgumentException | DateTimeParseException e) {
            return discard(key);
        }
    }

    private static Loaded discard(byte[] key) {
        if (key != null) {
            Arrays.fill(key, (byte) 0);
        }
        return null;
    }

    /** {@code K_p} from its base64url characters in the file's bytes; null unless exactly 32 bytes. */
    private static byte[] decodeKey(byte[] content, int from, int to) {
        if (to - from != 43) { // 32 bytes, base64url without padding
            return null;
        }
        byte[] encoded = Arrays.copyOfRange(content, from, to);
        byte[] key = new byte[KEY_BYTES];
        try {
            int length = Base64.getUrlDecoder().decode(encoded, key);
            if (length != KEY_BYTES) {
                Arrays.fill(key, (byte) 0);
                return null;
            }
            return key;
        } catch (IllegalArgumentException e) {
            Arrays.fill(key, (byte) 0);
            return null;
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    /** Every pairing whose file is trustworthy and well-formed, oldest first; keys are wiped at once. */
    public List<Pairing> list() {
        List<Pairing> pairings = new ArrayList<>();
        List<String> names;
        try {
            names = store.list();
        } catch (IOException e) {
            return List.of();
        }
        for (String name : names) {
            if (!validId(name)) {
                continue;
            }
            try (Loaded loaded = load(name)) {
                if (loaded != null) {
                    pairings.add(loaded.pairing());
                }
            }
        }
        pairings.sort(Comparator.comparing(Pairing::created).thenComparing(Pairing::id));
        return List.copyOf(pairings);
    }

    /**
     * Deletes a pairing and its day count, under the pairing's lock (so that no instance writes it back at the same
     * moment); false if there was none.
     */
    public boolean remove(String id) throws IOException {
        if (!validId(id)) {
            return false;
        }
        try (PrivateStore.Lock ignored = store.lock(id)) {
            store.delete(id + DAY_SUFFIX);
            store.delete(id + WRITES_SUFFIX);
            return store.delete(id);
        }
    }

    /**
     * Writes {@code lastUsed = today} if it says another day (at most one write a day). Under the pairing's lock the
     * file is read again first: if another instance removed the pairing meanwhile, or it holds another key, nothing
     * is written, so a removal is never undone.
     */
    void touch(Loaded loaded, LocalDate today) throws IOException {
        Pairing pairing = loaded.pairing();
        if (pairing.lastUsed().equals(today)) {
            return;
        }
        try (PrivateStore.Lock ignored = store.lock(pairing.id());
             Loaded current = load(pairing.id())) {
            if (current == null || !java.security.MessageDigest.isEqual(current.key(), loaded.key())) {
                return;
            }
            Pairing now = current.pairing();
            write(new Pairing(now.id(), now.label(), now.browser(), now.caller(), now.created(), today, now.write(),
                    now.identities()), current.key());
        }
    }

    /**
     * Grants or withdraws the scope "may save logins" (only the app's UI calls this). Under the pairing's lock the
     * file is read again and rewritten with its own key; false if there is no such pairing.
     */
    boolean setWrite(String id, boolean write) throws IOException {
        if (!validId(id)) {
            return false;
        }
        try (PrivateStore.Lock ignored = store.lock(id);
             Loaded current = load(id)) {
            if (current == null) {
                return false;
            }
            Pairing now = current.pairing();
            if (now.write() != write) {
                write(new Pairing(now.id(), now.label(), now.browser(), now.caller(), now.created(), now.lastUsed(),
                        write, now.identities()), current.key());
            }
            return true;
        }
    }

    /**
     * Grants or withdraws the scope "may fill identities" (only the app's UI calls this), as {@link #setWrite}; false
     * if there is no such pairing.
     */
    boolean setIdentities(String id, boolean identities) throws IOException {
        if (!validId(id)) {
            return false;
        }
        try (PrivateStore.Lock ignored = store.lock(id);
             Loaded current = load(id)) {
            if (current == null) {
                return false;
            }
            Pairing now = current.pairing();
            if (now.identities() != identities) {
                write(new Pairing(now.id(), now.label(), now.browser(), now.caller(), now.created(), now.lastUsed(),
                        now.write(), identities), current.key());
            }
            return true;
        }
    }

    private static final java.util.regex.Pattern DAY = java.util.regex.Pattern.compile(
            "date=(\\d{4}-\\d{2}-\\d{2})\ncount=(\\d{1,6})\n");

    /**
     * The secrets released to a pairing today. 0 only if there is no count yet, or a well-formed count of another
     * day; anything else (unreadable, empty, a line missing or extra, a date that does not parse) fails closed with
     * {@link Integer#MAX_VALUE}: nothing more today without a click in the app.
     */
    int dayCount(String id, LocalDate today) {
        return count(id, DAY_SUFFIX, today);
    }

    /** The logins the pairing saved or generated today, read as {@link #dayCount} reads its count (fails closed). */
    int writeCount(String id, LocalDate today) {
        return count(id, WRITES_SUFFIX, today);
    }

    private int count(String id, String suffix, LocalDate today) {
        if (!validId(id)) {
            return Integer.MAX_VALUE;
        }
        byte[] content;
        try {
            content = store.read(id + suffix);
        } catch (IOException | RuntimeException e) {
            return Integer.MAX_VALUE;
        }
        if (content == null) {
            return 0;
        }
        java.util.regex.Matcher matcher = DAY.matcher(new String(content, US_ASCII));
        if (!matcher.matches()) {
            return Integer.MAX_VALUE;
        }
        LocalDate date;
        try {
            date = LocalDate.parse(matcher.group(1));
        } catch (DateTimeParseException e) {
            return Integer.MAX_VALUE;
        }
        return date.equals(today) ? Integer.parseInt(matcher.group(2)) : 0;
    }

    /**
     * Counts one more secret released to the pairing today: read, add one and write under the pairing's lock, so two
     * instances never lose each other's count.
     *
     * @throws IOException if the count could not be written (the caller treats the pairing as over its cap)
     */
    void countSecret(String id, LocalDate today) throws IOException {
        countOne(id, DAY_SUFFIX, today);
    }

    /** Counts one more login saved or generated by the pairing today, as {@link #countSecret} counts. */
    void countWrite(String id, LocalDate today) throws IOException {
        countOne(id, WRITES_SUFFIX, today);
    }

    private void countOne(String id, String suffix, LocalDate today) throws IOException {
        if (!validId(id)) {
            throw new IOException("Invalid pairing id");
        }
        try (PrivateStore.Lock ignored = store.lock(id)) {
            int current = count(id, suffix, today);
            int next = current >= 999_999 ? 999_999 : current + 1; // also a count that does not parse (MAX_VALUE)
            store.write(id + suffix, ("date=" + today + "\ncount=" + next + "\n").getBytes(US_ASCII));
        }
    }

    /** The line that says "every login counts as replaced today" (written when the record could not be trusted). */
    static final String ALL_REPLACED = "*";

    /**
     * Whether the password of {@code entry} was replaced through the bridge today. Fails closed: a record that is
     * unreadable, malformed or too long is rewritten as "every login replaced today" (and answers true), so a
     * further replacement needs a click in the app for the rest of the day, and the record is normal again the next
     * day, as the day counts are.
     */
    boolean replacedToday(java.util.UUID entry, LocalDate today) {
        Replaced record = replacedOn(today);
        if (record == null) {
            try (PrivateStore.Lock ignored = store.lock(REPLACED)) {
                if (replacedOn(today) == null) {
                    writeAllReplaced(today);
                }
            } catch (IOException | RuntimeException e) {
                // still untrusted: true below, and tried again at the next request
            }
            return true;
        }
        return record.all() || record.ids().contains(entry);
    }

    /** The record of today: every id replaced, or "all"; empty for another day or no file. */
    private record Replaced(boolean all, List<java.util.UUID> ids) {
    }

    /** Today's record; null if the file cannot be trusted. */
    private Replaced replacedOn(LocalDate today) {
        byte[] content;
        try {
            content = store.read(REPLACED);
        } catch (IOException | RuntimeException e) {
            return null;
        }
        if (content == null) {
            return new Replaced(false, List.of());
        }
        String text = new String(content, US_ASCII);
        if (!text.endsWith("\n")) {
            return null;
        }
        String[] lines = text.split("\n", -1);
        if (lines.length - 1 > MAX_REPLACED + 1 || !lines[0].startsWith("date=")) {
            return null;
        }
        LocalDate date;
        try {
            date = LocalDate.parse(lines[0].substring(5));
        } catch (DateTimeParseException e) {
            return null;
        }
        boolean all = false;
        List<java.util.UUID> ids = new ArrayList<>();
        for (int i = 1; i < lines.length - 1; i++) {
            if (lines[i].equals(ALL_REPLACED)) {
                all = true;
            } else if (lines[i].matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
                ids.add(java.util.UUID.fromString(lines[i]));
            } else {
                return null;
            }
        }
        return date.equals(today) ? new Replaced(all, ids) : new Replaced(false, List.of());
    }

    private void writeAllReplaced(LocalDate today) throws IOException {
        store.write(REPLACED, ("date=" + today + "\n" + ALL_REPLACED + "\n").getBytes(US_ASCII));
    }

    /**
     * Records that the password of {@code entry} was replaced through the bridge today, under the lock of the file.
     * A record that cannot be trusted, or is full, becomes "every login replaced today".
     *
     * @throws IOException if it could not be written (the caller treats the login as replaced today)
     */
    void countReplacement(java.util.UUID entry, LocalDate today) throws IOException {
        try (PrivateStore.Lock ignored = store.lock(REPLACED)) {
            Replaced record = replacedOn(today);
            if (record == null || record.all() || record.ids().size() >= MAX_REPLACED) {
                writeAllReplaced(today);
                return;
            }
            StringBuilder out = new StringBuilder("date=").append(today).append('\n');
            for (java.util.UUID id : record.ids()) {
                out.append(id).append('\n');
            }
            if (!record.ids().contains(entry)) {
                out.append(entry).append('\n');
            }
            store.write(REPLACED, out.toString().getBytes(US_ASCII));
        }
    }
}
