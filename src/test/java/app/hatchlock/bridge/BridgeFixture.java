package app.hatchlock.bridge;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;

import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** A vault with logins and a bridge on it, with clocks the test moves. */
public final class BridgeFixture implements AutoCloseable {

    static final String MASTER = "a long master passphrase";
    static final String CHROME = "chromium:abcdefghijklmnopabcdefghijklmnop";
    static final String FIREFOX = "gecko:hatchlock@example.org";
    static final String INSTANCE = "0123456789abcdef";
    static final String RFC_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    /** Files in memory, shared by the bridges of several "instances"; writes can be made to fail. */
    public static final class MemoryStore implements PrivateStore {
        public final Map<String, byte[]> files = new ConcurrentHashMap<>();
        /** Names whose writes fail (a full disk, say). */
        public final java.util.Set<String> failing = ConcurrentHashMap.newKeySet();
        private final Map<String, java.util.concurrent.locks.ReentrantLock> locks = new ConcurrentHashMap<>();
        /** Locks taken so far. */
        public final java.util.concurrent.atomic.AtomicInteger locked = new java.util.concurrent.atomic.AtomicInteger();

        @Override
        public byte[] read(String name) {
            byte[] content = files.get(name);
            return content == null ? null : content.clone();
        }

        @Override
        public void write(String name, byte[] content) throws IOException {
            if (failing.contains(name)) {
                throw new IOException("write failed");
            }
            files.put(name, content.clone());
        }

        @Override
        public Lock lock(String name) {
            java.util.concurrent.locks.ReentrantLock lock = locks.computeIfAbsent(name,
                    n -> new java.util.concurrent.locks.ReentrantLock());
            lock.lock();
            locked.incrementAndGet();
            return lock::unlock;
        }

        @Override
        public boolean delete(String name) {
            return files.remove(name) != null;
        }

        @Override
        public List<String> list() {
            return new ArrayList<>(new TreeMap<>(files).keySet());
        }
    }

    /** A clock the test sets. */
    static final class TestClock extends Clock {
        Instant now = Instant.parse("2026-12-10T10:00:00Z");

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    /** Records what the bridge asked of the app. */
    static final class RecordingHooks implements BridgeService.Hooks {
        int activity;
        int opened;
        final List<String> copied = new ArrayList<>();
        /** No clipboard: {@link #copy} writes nothing, as the app's does without a clipboard tool. */
        boolean noClipboard;
        /** The clipboard tool fails after it got the value (it hung and was killed, say). */
        boolean clipboardFails;
        /** How often a lock or switch cleared the copies. */
        int clears;
        final List<Runnable> later = new ArrayList<>();

        @Override
        public void activity() {
            activity++;
        }

        @Override
        public void openUi() {
            opened++;
        }

        @Override
        public boolean copy(char[] text) {
            if (noClipboard) {
                return false;
            }
            copied.add(new String(text));
            if (clipboardFails) {
                throw new IllegalStateException("The clipboard could not be written (tool did not finish).");
            }
            return true;
        }

        @Override
        public void clearCopies() {
            clears++;
        }

        @Override
        public String vaultName() {
            return "work";
        }

        @Override
        public void later(Runnable task, Duration delay) {
            later.add(task);
        }
    }

    final SqliteVault vault;
    final MemoryStore files;
    final PairingStore store;
    final TestClock clock = new TestClock();
    long nanos = 1_000_000_000L;
    final RecordingHooks hooks = new RecordingHooks();
    final BridgeService service;
    final UUID github;
    final UUID bank;
    final UUID shop;

    BridgeFixture(Path dir) {
        this(dir, new MemoryStore());
    }

    BridgeFixture(Path dir, MemoryStore files) {
        this(dir, files, new SecureRandom());
    }

    /** A fixture whose bridge draws from {@code random} (pairing ids, keys, nonces, refs, codes). */
    BridgeFixture(Path dir, MemoryStore files, SecureRandom random) {
        this.files = files;
        this.store = new PairingStore(files);
        vault = new SqliteVault(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        TestVaults.manualHealth(vault); // the password check's passes run when a test asks (healthReady)
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
        }
        github = login("GitHub", "octo", "github-password", false, List.of("https://github.com/login"), List.of());
        bank = login("Bank", "jane", "bank-password", true, List.of("https://bank.example"),
                List.of(FieldDraft.totp("Code", "", RFC_KEY.toCharArray())));
        shop = login("Shop", "joe", "shop-password", false, List.of("https://accounts.shop.example"),
                List.of(FieldDraft.totp("Code", "", RFC_KEY.toCharArray())));
        service = new BridgeService(vault, store, random, clock, () -> nanos, hooks);
        service.attach(INSTANCE);
    }

    UUID login(String title, String username, String password, boolean reprompt, List<String> urls,
               List<FieldDraft> fields) {
        return vault.createStoredLogin(new EntryContent("login", title, username, urls, "", List.of(), false, null,
                reprompt), fields, password.toCharArray()).id();
    }

    /** A card with the built-in fields of the app's form (docs/vault-format-7.md 9.6); null values are left out. */
    UUID card(String title, String holder, String number, String expiry, String cvv, String pin, String brand,
              boolean reprompt) {
        List<FieldDraft> fields = new ArrayList<>();
        if (holder != null) {
            fields.add(FieldDraft.text("Cardholder", "card.holder", holder));
        }
        if (number != null) {
            fields.add(FieldDraft.hidden("Number", "card.number", number.toCharArray()));
        }
        if (expiry != null) {
            fields.add(FieldDraft.date("Expiry", "card.expiry", expiry));
        }
        if (cvv != null) {
            fields.add(FieldDraft.hidden("Security code", "card.cvv", cvv.toCharArray()));
        }
        if (pin != null) {
            fields.add(FieldDraft.hidden("PIN", "card.pin", pin.toCharArray()));
        }
        if (brand != null) {
            fields.add(FieldDraft.text("Brand", "card.brand", brand));
        }
        return vault.createEntry(new EntryContent("card", title, "", List.of(), "", List.of(), false, null, reprompt),
                fields).id();
    }

    /** An identity; {@code fields} alternate role and value ({@code id.document} becomes a hidden field). */
    UUID identity(String title, boolean reprompt, String... fields) {
        List<FieldDraft> drafts = new ArrayList<>();
        for (int i = 0; i < fields.length; i += 2) {
            String role = fields[i];
            String value = fields[i + 1];
            drafts.add(switch (role) {
                case "id.document" -> FieldDraft.hidden("Passport", role, value.toCharArray());
                case "id.birthdate" -> FieldDraft.date("Birth date", role, value);
                default -> FieldDraft.text(role, role, value);
            });
        }
        return vault.createEntry(new EntryContent("identity", title, "", List.of(), "", List.of(), false, null,
                reprompt), drafts).id();
    }

    /** Runs the vault's pending pass of the password check: the flags of the candidates are ready. */
    void healthReady() {
        TestVaults.awaitHealth(vault);
    }

    void advance(Duration duration) {
        nanos += duration.toNanos();
        clock.now = clock.now.plus(duration);
    }

    void relock() {
        vault.lockVault();
        unlock();
    }

    void unlock() {
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    /** A paired extension with an open session. */
    TestExtension paired(String caller) {
        TestExtension extension = new TestExtension(service, caller);
        extension.pair(caller.startsWith("gecko") ? "Firefox" : "Chrome", "Work profile");
        advance(Duration.ofSeconds(31)); // past the limit of one pair.begin per 30 seconds
        extension.hello(INSTANCE);
        return extension;
    }

    static String text(byte[] bytes) {
        return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
    }

    static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    static byte[] withByte(byte[] bytes, int index, int delta) {
        byte[] copy = Arrays.copyOf(bytes, bytes.length);
        copy[index] += (byte) delta;
        return copy;
    }

    @Override
    public void close() throws IOException {
        vault.close();
    }
}
