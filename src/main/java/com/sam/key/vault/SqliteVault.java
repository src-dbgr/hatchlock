package com.sam.key.vault;

import com.sam.key.PasswordManager;
import com.sam.key.crypto.Argon2idKdf;
import com.sam.key.crypto.Hkdf;
import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.KeyDerivationFunction;
import com.sam.key.crypto.KeyFile;
import com.sam.key.crypto.Randomness;
import com.sam.key.crypto.Secret;
import com.sam.key.password.Password;
import com.sam.key.password.PasswordPolicy;
import com.sam.key.token.Token;
import com.sam.key.vault.RecordCipher.InvalidRecordException;
import com.sam.key.vault.VaultRepository.Metadata;
import com.sam.key.vault.VaultRepository.Snapshot;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * {@link VaultService} backed by a SQLite file (schema version 4).
 * <pre>
 *   KEK       = KDF(master, kek salt, vault KDF parameters)             one Argon2id run per unlock
 *   UK        = KEK, or KeyFile.unlockKey(KEK) with a key file           unlock key
 *   DK        = 64 random bytes, created once per vault                 data key
 *   wrapped   = RecordCipher.seal(UK, "vault-dk", DK)                    stored in the vault table
 *   RK        = HKDF-Expand(DK, "seed-perm-pw-mgr/v1/vault/record-key", 64)
 *   entry     = RecordCipher.seal(RK, entry id, JSON(site, url, username, notes, token or secret id, history, times))
 *   secret    = RecordCipher.seal(RK, entry id + "/secret/" + secret id, UTF-8(stored password))
 *   keyring   = RecordCipher.seal(RK, "vault-keyring", (salt(32) || m(4) || t(1) || p(1) || K(64))*)
 *   manifest  = RecordCipher.seal(RK, "vault-manifest", see {@link Manifest})
 *   password  = PasswordManager.passwordFromKey(DK, token)              vault tokens (token salt, vault parameters)
 *             = PasswordManager.passwordFromKey(K, token)               imported tokens, K from the keyring
 * </pre>
 * Opening {@code wrapped} is the check for the master passphrase and the key file. Changing
 * the master or turning the key file on, off or replacing it only re-wraps DK; no record is
 * re-encrypted and no password changes. The master passphrase is not kept after
 * {@link #unlock}: while unlocked the vault holds KEK (to re-wrap DK for a key file change and
 * to verify the master for {@link #importToken(EntryDraft, Token, Secret)}), DK and RK.
 * Imported tokens with another salt or other parameters need K = Argon2id(master, their
 * salt, their parameters); it is derived once at import time and kept in the encrypted
 * keyring, which is opened only for the moment a password is derived.
 * <p>
 * Stored passwords (entries of kind {@link Entry.Kind#STORED}, and previous stored
 * passwords in the history) each live in their own sealed secret record, which is opened
 * only inside {@link #password} and {@link #previousPassword}; they never become a String.
 * <p>
 * <b>Migration.</b> Vaults of versions 2 and 3 are migrated on the first unlock, in one
 * transaction: the old vault key VK = KDF(master, salt, parameters) is verified with the
 * old check record and becomes DK, so every password stays identical. A fresh KEK salt is
 * chosen (one extra Argon2id run), so KEK never equals DK and no key is encrypted under
 * itself. Keys of imported tokens are derived into the keyring, all records are re-sealed
 * under RK, and the old check record is overwritten and dropped.
 * <p>
 * <b>Rollback and deletion.</b> Every write replaces the changed records and the
 * {@link Manifest} in one SQLite transaction and increments the generation. The manifest
 * covers entries, secrets, the keyring and the public header (salts, parameters, wrapped
 * data key, key file id). On unlock it must verify and describe exactly the rows in the
 * database, so an attacker who edits the file cannot restore an old record, delete or insert
 * a row, or copy a row from another vault without {@link VaultCorruptedException}. Rolling
 * back the <em>whole</em> file to an earlier consistent state can only be detected with state
 * kept outside the file, which is out of scope.
 * <p>
 * All public methods are {@code synchronized}. Note that an unlock, a migration and the
 * import of a foreign token run Argon2id while holding the lock.
 * <p>
 * Unknown entry ids throw {@link NoSuchElementException}; an invalid history index throws
 * {@link IndexOutOfBoundsException}; database failures throw {@link VaultStorageException},
 * records that fail authentication although the master is right throw
 * {@link VaultCorruptedException}.
 */
public final class SqliteVault implements VaultService, AutoCloseable {

    static final byte[] DATA_KEY_AAD = "vault-dk".getBytes(US_ASCII);
    static final byte[] KEYRING_AAD = "vault-keyring".getBytes(US_ASCII);
    static final byte[] RECORD_KEY_LABEL = "seed-perm-pw-mgr/v1/vault/record-key".getBytes(US_ASCII);
    /** check record of vault versions 2 and 3, only read for the migration */
    static final byte[] LEGACY_CHECK_AAD = "vault-check".getBytes(US_ASCII);
    static final byte[] LEGACY_CHECK_PLAINTEXT = "seed-perm-pw-mgr vault v1".getBytes(US_ASCII);

    static final int DATA_KEY_LENGTH = KeyDerivationFunction.KEY_LENGTH;
    /** salt (32) || memory KiB (4) || iterations (1) || parallelism (1) || key (64) */
    static final int KEYRING_ENTRY_LENGTH = Token.SALT_LENGTH + 6 + KeyDerivationFunction.KEY_LENGTH;
    /** As many keys as fit into one record: 160. */
    static final int MAX_KEYRING_KEYS = RecordCipher.MAX_PLAINTEXT_LENGTH / KEYRING_ENTRY_LENGTH;

    private static final Comparator<Entry> ORDER = Comparator
            .comparing((Entry entry) -> entry.draft().site(), String.CASE_INSENSITIVE_ORDER)
            .thenComparing(entry -> entry.draft().username(), String.CASE_INSENSITIVE_ORDER)
            .thenComparing(entry -> entry.draft().site())
            .thenComparing(entry -> entry.draft().username())
            .thenComparing(Entry::id);

    /** Identifies a key of the keyring: the salt and parameters of the tokens it belongs to (both public). */
    private record KeyId(String salt, KdfParameters kdf) {
        static KeyId of(Token token) {
            return new KeyId(HexFormat.of().formatHex(token.salt()), token.kdf());
        }
    }

    private final VaultRepository repository;
    private VaultLock fileLock; // null for instances created directly (tests)
    private final KeyDerivationFunction kdf;
    private final SecureRandom random;

    /** null while UNINITIALIZED */
    private Metadata metadata;
    /** all three null while not UNLOCKED */
    private Secret keyEncryptionKey;
    private Secret dataKey;
    private Secret recordKey;
    private final Map<UUID, StoredEntry> entries = new HashMap<>();
    /** sealed secret records by secret id (ciphertext only) */
    private final Map<UUID, byte[]> secretRecords = new HashMap<>();
    /** sealed keyring record and the (public) ids of the keys in it */
    private byte[] keyringRecord;
    private final Set<KeyId> keyringIds = new HashSet<>();
    /** the manifest of the stored records; null while not UNLOCKED */
    private Manifest manifest;

    /**
     * @param file   the database file; it and missing parent directories are created on {@link #create}
     * @param kdf    Argon2id in production
     * @param random source for salts, seeds, keys and nonces
     */
    public SqliteVault(Path file, KeyDerivationFunction kdf, SecureRandom random) {
        this(file, kdf, random, null);
    }

    private SqliteVault(Path file, KeyDerivationFunction kdf, SecureRandom random, VaultLock fileLock) {
        this.fileLock = fileLock;
        this.repository = new VaultRepository(Objects.requireNonNull(file));
        this.kdf = Objects.requireNonNull(kdf);
        this.random = Objects.requireNonNull(random);
        this.metadata = repository.loadMetadata().orElse(null);
    }

    /**
     * Production vault: Argon2id and the same DRBG as {@link PasswordManager#createDefault()}
     * (NIST SP 800-90A, 256-bit strength, prediction resistance).
     */
    public static SqliteVault open(Path file) {
        return open(file, new Argon2idKdf(), Randomness.drbg());
    }

    /**
     * Opens the vault exclusively for this process (see {@link VaultLock}); close it to
     * release the lock.
     *
     * @throws VaultLock.VaultInUseException if another instance has the vault open
     */
    public static SqliteVault open(Path file, KeyDerivationFunction kdf, SecureRandom random) {
        return adopt(file, kdf, random, VaultLock.acquire(file));
    }

    /** Opens the vault with a lock the caller already holds; the vault owns it afterwards (also on failure). */
    static SqliteVault adopt(Path file, KeyDerivationFunction kdf, SecureRandom random, VaultLock lock) {
        try {
            return new SqliteVault(file, kdf, random, lock);
        } catch (RuntimeException | Error e) {
            lock.close();
            throw e;
        }
    }

    /** Locks the vault (wiping all keys) and releases the file lock. */
    @Override
    public synchronized void close() {
        lock();
        if (fileLock != null) {
            fileLock.close();
            fileLock = null;
        }
    }

    /**
     * Locks the vault and hands its file lock to the caller, e.g. to rename the file while
     * nobody else can open it. The instance must not be used afterwards.
     */
    synchronized VaultLock detachFileLock() {
        lock();
        VaultLock detached = fileLock;
        fileLock = null;
        return detached;
    }

    Path file() {
        return repository.file();
    }

    @Override
    public synchronized State state() {
        if (metadata == null) {
            return State.UNINITIALIZED;
        }
        return dataKey == null ? State.LOCKED : State.UNLOCKED;
    }

    @Override
    public synchronized KdfParameters kdfParameters() {
        return metadata == null ? KdfParameters.DEFAULT : metadata.kdf();
    }

    @Override
    public synchronized boolean requiresKeyFile() {
        return metadata != null && metadata.keyFileId() != null;
    }

    // ------------------------------------------------------------------ create, unlock, lock

    @Override
    public synchronized void create(Secret master, KeyFile keyFile) {
        if (metadata != null) {
            throw new IllegalStateException("The vault already exists");
        }
        byte[] kekSalt = randomBytes(Token.SALT_LENGTH);
        byte[] tokenSalt = randomBytes(Token.SALT_LENGTH);
        KdfParameters parameters = KdfParameters.DEFAULT;
        Secret kek = kdf.deriveKey(master, kekSalt, parameters);
        Secret dk = null;
        Secret uk = null;
        Secret rk = null;
        boolean done = false;
        try {
            dk = Secret.wrap(randomBytes(DATA_KEY_LENGTH));
            uk = keyFile == null ? copyOf(kek) : keyFile.unlockKey(kek);
            byte[] wrapped = RecordCipher.seal(uk, DATA_KEY_AAD, dk.bytes(), random);
            rk = recordKeyOf(dk);
            Metadata created = Metadata.current(kekSalt, parameters, wrapped, tokenSalt,
                    keyFile == null ? null : keyFile.id(), Instant.now());
            byte[] keyring = RecordCipher.seal(rk, KEYRING_AAD, new byte[0], random);
            Manifest initial = Manifest.of(0, created.headerDigest(), keyring, Map.of(), Map.of());
            repository.create(created, keyring, sealManifest(rk, initial));
            this.metadata = created;
            install(kek, dk, rk, new Loaded(initial, Map.of(), Map.of(), keyring, Set.of()));
            done = true;
        } finally {
            closeAll(uk);
            if (!done) { // also on Errors such as OutOfMemoryError
                closeAll(kek, dk, rk);
            }
        }
    }

    @Override
    public synchronized void unlock(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        if (metadata == null) {
            throw new IllegalStateException("The vault has not been created yet");
        }
        // checked before Argon2id: a missing or wrong key file is reported as such, quickly
        requireMatchingKeyFile(keyFile);
        if (metadata.isLegacy()) {
            migrate(master, keyFile);
            return;
        }
        Secret kek = kdf.deriveKey(master, metadata.kekSalt(), metadata.kdf());
        Secret dk = null;
        Secret rk = null;
        boolean done = false;
        try {
            dk = unwrapDataKey(kek, keyFile);
            if (dataKey != null) { // already unlocked with the same master
                return;
            }
            rk = recordKeyOf(dk);
            Loaded loaded = load(rk, repository.loadSnapshot());
            install(kek, dk, rk, loaded);
            done = true;
        } finally {
            if (!done) { // wrong master, corrupted data, already unlocked, or an Error
                closeAll(kek, dk, rk);
            }
        }
    }

    @Override
    public synchronized void lock() {
        closeAll(keyEncryptionKey, dataKey, recordKey);
        keyEncryptionKey = null;
        dataKey = null;
        recordKey = null;
        entries.clear();
        secretRecords.clear();
        keyringRecord = null;
        keyringIds.clear();
        manifest = null;
    }

    /** Everything read and verified on unlock. */
    private record Loaded(Manifest manifest, Map<UUID, StoredEntry> entries, Map<UUID, byte[]> secrets,
                          byte[] keyring, Set<KeyId> keyringIds) {
    }

    private void install(Secret kek, Secret dk, Secret rk, Loaded loaded) {
        this.keyEncryptionKey = kek;
        this.dataKey = dk;
        this.recordKey = rk;
        this.manifest = loaded.manifest();
        this.entries.putAll(loaded.entries());
        this.secretRecords.putAll(loaded.secrets());
        this.keyringRecord = loaded.keyring();
        this.keyringIds.addAll(loaded.keyringIds());
    }

    /** Verifies the manifest against the snapshot, decodes the entries and checks every reference. */
    private Loaded load(Secret rk, Snapshot snapshot) {
        requireCanonicalIds(snapshot.entries().keySet(), "Entry");
        requireCanonicalIds(snapshot.secrets().keySet(), "Secret");
        byte[] plaintext;
        try {
            plaintext = RecordCipher.open(rk, Manifest.AAD, snapshot.manifest());
        } catch (InvalidRecordException e) {
            throw new VaultCorruptedException("The vault manifest was modified or is damaged", e);
        }
        Manifest actual = Manifest.of(0, metadata.headerDigest(), snapshot.keyring(), snapshot.entries(), snapshot.secrets());
        Manifest verified = actual.withGeneration(actual.verify(plaintext));

        Map<UUID, StoredEntry> loaded = new HashMap<>();
        for (Map.Entry<String, byte[]> row : snapshot.entries().entrySet()) {
            UUID id = UUID.fromString(row.getKey()); // checked above
            byte[] json = openRecord(rk, aad(id), row.getValue(), "Entry " + id);
            try {
                loaded.put(id, EntryCodec.decode(id, json));
            } finally {
                Arrays.fill(json, (byte) 0);
            }
        }
        Map<UUID, byte[]> secrets = new HashMap<>();
        snapshot.secrets().forEach((id, record) -> secrets.put(UUID.fromString(id), record));
        Set<UUID> referenced = new HashSet<>();
        for (StoredEntry entry : loaded.values()) {
            for (UUID secret : entry.allSecrets()) {
                if (!secrets.containsKey(secret) || !referenced.add(secret)) {
                    throw new VaultCorruptedException("Entry " + entry.id() + " refers to a missing or shared secret");
                }
            }
        }
        if (!referenced.equals(secrets.keySet())) {
            throw new VaultCorruptedException("The vault contains secrets that belong to no entry");
        }
        Set<KeyId> ids = keyringIdsOf(rk, snapshot.keyring());
        for (StoredEntry entry : loaded.values()) {
            if (!ids.containsAll(foreignKeys(entry))) {
                throw new VaultCorruptedException("The keyring lacks the key of an imported token of entry " + entry.id());
            }
        }
        return new Loaded(verified, loaded, secrets, snapshot.keyring(), ids);
    }

    // ------------------------------------------------------------------ migration from versions 2 and 3

    /**
     * Migrates a version 2 or 3 vault on its first unlock (see the class comment). Nothing is
     * written unless the master (and key file) open the old check record, the old manifest
     * verifies and every entry decrypts.
     */
    private void migrate(Secret master, KeyFile keyFile) throws WrongMasterException {
        boolean withKeyFile = requiresKeyFile();
        Secret vaultKey = kdf.deriveKey(master, metadata.kekSalt(), metadata.kdf());
        Secret oldRecordKey = null;
        Secret kek = null;
        Secret dk = null;
        Secret uk = null;
        Secret rk = null;
        byte[] keyring = null;
        boolean done = false;
        try {
            oldRecordKey = withKeyFile ? keyFile.recordKey(vaultKey) : copyOf(vaultKey);
            if (!opensLegacyCheckRecord(oldRecordKey)) {
                throw new WrongMasterException();
            }
            Snapshot snapshot = repository.loadSnapshot();
            requireCanonicalIds(snapshot.entries().keySet(), "Entry");
            byte[] oldManifest = openRecord(oldRecordKey, Manifest.AAD, snapshot.manifest(), "The vault manifest");
            long generation = Manifest.verifyLegacy(oldManifest, snapshot.entries());
            Map<UUID, StoredEntry> migrated = new LinkedHashMap<>();
            for (Map.Entry<String, byte[]> row : snapshot.entries().entrySet()) {
                UUID id = UUID.fromString(row.getKey());
                byte[] json = openRecord(oldRecordKey, aad(id), row.getValue(), "Entry " + id);
                try {
                    migrated.put(id, StoredEntry.generated(EntryCodec.decodeLegacy(id, json)));
                } finally {
                    Arrays.fill(json, (byte) 0);
                }
            }

            dk = copyOf(vaultKey); // every password stays identical
            byte[] tokenSalt = metadata.kekSalt(); // the old vault salt: existing vault tokens use it
            byte[] kekSalt = randomBytes(Token.SALT_LENGTH); // fresh: KEK != DK
            kek = kdf.deriveKey(master, kekSalt, metadata.kdf());
            uk = withKeyFile ? keyFile.unlockKey(kek) : copyOf(kek);
            byte[] wrapped = RecordCipher.seal(uk, DATA_KEY_AAD, dk.bytes(), random);
            rk = recordKeyOf(dk);
            Metadata next = Metadata.current(kekSalt, metadata.kdf(), wrapped, tokenSalt, metadata.keyFileId(),
                    metadata.created());

            // keys of imported tokens: derived once now, while the master is at hand
            Map<KeyId, Token> foreign = new LinkedHashMap<>();
            for (StoredEntry entry : migrated.values()) {
                for (Token token : tokensOf(entry.entry())) {
                    if (!isOwn(token, next)) {
                        foreign.putIfAbsent(KeyId.of(token), token);
                    }
                }
            }
            if (foreign.size() > MAX_KEYRING_KEYS) {
                throw new IllegalStateException("The vault refers to more than " + MAX_KEYRING_KEYS + " foreign keys");
            }
            keyring = new byte[foreign.size() * KEYRING_ENTRY_LENGTH];
            int offset = 0;
            for (Token token : foreign.values()) {
                try (Secret key = kdf.deriveKey(master, token.salt(), token.kdf())) {
                    writeKeyringEntry(keyring, offset, token, key);
                }
                offset += KEYRING_ENTRY_LENGTH;
            }
            byte[] sealedKeyring = RecordCipher.seal(rk, KEYRING_AAD, keyring, random);

            Map<String, byte[]> records = new LinkedHashMap<>();
            for (StoredEntry entry : migrated.values()) {
                records.put(entry.id().toString(), sealEntry(rk, entry));
            }
            Manifest manifestV4 = Manifest.of(Math.addExact(generation, 1), next.headerDigest(), sealedKeyring,
                    records, Map.of());
            repository.migrate(metadata.version(), next, sealedKeyring, records, sealManifest(rk, manifestV4));
            this.metadata = next;
            Set<KeyId> ids = new HashSet<>(foreign.keySet());
            install(kek, dk, rk, new Loaded(manifestV4, migrated, Map.of(), sealedKeyring, ids));
            done = true;
        } finally {
            closeAll(vaultKey, oldRecordKey, uk);
            wipe(keyring);
            if (!done) {
                closeAll(kek, dk, rk);
            }
        }
    }

    private boolean opensLegacyCheckRecord(Secret oldRecordKey) {
        try {
            byte[] plaintext = RecordCipher.open(oldRecordKey, LEGACY_CHECK_AAD, metadata.legacyCheckRecord());
            boolean matches = MessageDigest.isEqual(plaintext, LEGACY_CHECK_PLAINTEXT);
            wipe(plaintext);
            return matches;
        } catch (InvalidRecordException e) {
            return false;
        }
    }

    // ------------------------------------------------------------------ master and key file

    @Override
    public synchronized void changeMaster(Secret newMaster, KeyFile keyFile) throws WrongKeyFileException {
        requireUnlocked();
        Objects.requireNonNull(newMaster, "newMaster");
        if (requiresKeyFile()) {
            requireMatchingKeyFile(keyFile);
            requireKeyFileOpensDataKey(keyFile);
        }
        byte[] kekSalt = randomBytes(Token.SALT_LENGTH);
        Secret newKek = kdf.deriveKey(newMaster, kekSalt, metadata.kdf());
        boolean done = false;
        try {
            byte[] wrapped = wrap(newKek, requiresKeyFile() ? keyFile : null);
            Change change = new Change();
            change.setHeader(metadata.withHeader(kekSalt, wrapped, metadata.keyFileId()));
            change.commit();
            Secret previous = keyEncryptionKey;
            keyEncryptionKey = newKek;
            previous.close();
            done = true;
        } finally {
            if (!done) {
                newKek.close();
            }
        }
    }

    @Override
    public synchronized void enableKeyFile(KeyFile keyFile) {
        requireUnlocked();
        Objects.requireNonNull(keyFile, "keyFile");
        Change change = new Change();
        change.setHeader(metadata.withHeader(metadata.kekSalt(), wrap(keyEncryptionKey, keyFile), keyFile.id()));
        change.commit();
    }

    @Override
    public synchronized void disableKeyFile() {
        requireUnlocked();
        if (!requiresKeyFile()) {
            throw new IllegalStateException("The vault has no key file");
        }
        Change change = new Change();
        change.setHeader(metadata.withHeader(metadata.kekSalt(), wrap(keyEncryptionKey, null), null));
        change.commit();
    }

    /** DK sealed under the unlock key of {@code kek} and the optional key file. */
    private byte[] wrap(Secret kek, KeyFile keyFile) {
        try (Secret uk = keyFile == null ? copyOf(kek) : keyFile.unlockKey(kek)) {
            return RecordCipher.seal(uk, DATA_KEY_AAD, dataKey.bytes(), random);
        }
    }

    /**
     * Opens the wrapped data key; the key file is used only if the vault has one.
     *
     * @throws WrongMasterException if it does not open (wrong master, or a key file that has the right id
     *                              but does not open it, which only happens after tampering)
     */
    private Secret unwrapDataKey(Secret kek, KeyFile keyFile) throws WrongMasterException {
        try (Secret uk = requiresKeyFile() ? keyFile.unlockKey(kek) : copyOf(kek)) {
            byte[] plaintext = RecordCipher.open(uk, DATA_KEY_AAD, metadata.wrappedDataKey());
            if (plaintext.length != DATA_KEY_LENGTH) {
                wipe(plaintext);
                throw new VaultCorruptedException("The wrapped data key is malformed");
            }
            return Secret.wrap(plaintext);
        } catch (InvalidRecordException e) {
            throw new WrongMasterException();
        }
    }

    private void requireMatchingKeyFile(KeyFile keyFile) throws WrongKeyFileException {
        if (!requiresKeyFile()) {
            return; // ignored, as documented
        }
        if (keyFile == null) {
            throw new KeyFileRequiredException();
        }
        if (!MessageDigest.isEqual(keyFile.id(), metadata.keyFileId())) {
            throw new WrongKeyFileException();
        }
    }

    /** The key file in use must really open the stored data key with the current KEK. */
    private void requireKeyFileOpensDataKey(KeyFile keyFile) throws WrongKeyFileException {
        try (Secret dk = unwrapDataKey(keyEncryptionKey, keyFile)) {
            if (!MessageDigest.isEqual(dk.bytes(), dataKey.bytes())) {
                throw new WrongKeyFileException();
            }
        } catch (WrongMasterException e) {
            throw new WrongKeyFileException();
        }
    }

    // ------------------------------------------------------------------ entries

    @Override
    public synchronized List<Entry> entries() {
        requireUnlocked();
        List<Entry> sorted = new ArrayList<>(entries.size());
        entries.values().forEach(entry -> sorted.add(entry.entry()));
        sorted.sort(ORDER);
        return List.copyOf(sorted);
    }

    @Override
    public synchronized Entry add(EntryDraft draft, PasswordPolicy policy) {
        requireUnlocked();
        Objects.requireNonNull(draft, "draft");
        Token token = newToken(Objects.requireNonNull(policy, "policy"));
        Change change = new Change();
        Entry entry = change.insertGenerated(draft, token);
        change.commit();
        return entry;
    }

    @Override
    public synchronized Entry addStored(EntryDraft draft, char[] password) {
        requireUnlocked();
        Objects.requireNonNull(draft, "draft");
        requireValidStoredPassword(password);
        Change change = new Change();
        Entry entry = change.insertStored(draft, password);
        change.commit();
        return entry;
    }

    @Override
    public synchronized List<Entry> importAll(List<ImportItem> items) {
        requireUnlocked();
        Objects.requireNonNull(items, "items");
        for (int i = 0; i < items.size(); i++) { // everything is checked before anything is sealed or written
            ImportItem item = Objects.requireNonNull(items.get(i), "item");
            try {
                requireValidStoredPassword(item.password());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Item " + (i + 1) + " (" + item.draft().site() + "): " + e.getMessage(), e);
            }
        }
        Change change = new Change();
        List<Entry> imported = new ArrayList<>(items.size());
        for (ImportItem item : items) {
            imported.add(change.insertStored(item.draft(), item.password()));
        }
        change.commit();
        return List.copyOf(imported);
    }

    @Override
    public synchronized Entry importToken(EntryDraft draft, Token token) {
        try {
            return importToken(draft, token, null);
        } catch (WrongMasterException e) {
            throw new IllegalStateException("unreachable without a master", e);
        }
    }

    @Override
    public synchronized Entry importToken(EntryDraft draft, Token token, Secret master) throws WrongMasterException {
        requireUnlocked();
        Objects.requireNonNull(draft, "draft");
        Objects.requireNonNull(token, "token");
        KeyId keyId = KeyId.of(token);
        if (isOwn(token, metadata) || keyringIds.contains(keyId)) {
            Change change = new Change();
            Entry entry = change.insertGenerated(draft, token);
            change.commit();
            return entry;
        }
        if (master == null) {
            throw new MasterRequiredException();
        }
        if (keyringIds.size() >= MAX_KEYRING_KEYS) {
            throw new IllegalStateException("The keyring is full (" + MAX_KEYRING_KEYS + " keys of imported tokens)");
        }
        // the master must be the vault's: compare its KEK with ours, in constant time
        try (Secret candidate = kdf.deriveKey(master, metadata.kekSalt(), metadata.kdf())) {
            if (!MessageDigest.isEqual(candidate.bytes(), keyEncryptionKey.bytes())) {
                throw new WrongMasterException();
            }
        }
        byte[] keys = openKeyring();
        byte[] extended = null;
        try (Secret key = kdf.deriveKey(master, token.salt(), token.kdf())) {
            extended = Arrays.copyOf(keys, keys.length + KEYRING_ENTRY_LENGTH);
            writeKeyringEntry(extended, keys.length, token, key);
            Set<KeyId> ids = new HashSet<>(keyringIds);
            ids.add(keyId);
            Change change = new Change();
            change.setKeyring(RecordCipher.seal(recordKey, KEYRING_AAD, extended, random), ids);
            Entry entry = change.insertGenerated(draft, token);
            change.commit();
            return entry;
        } finally {
            wipe(keys);
            wipe(extended);
        }
    }

    @Override
    public synchronized Entry update(UUID id, EntryDraft draft) {
        requireUnlocked();
        Objects.requireNonNull(draft, "draft");
        StoredEntry old = existing(id);
        Entry entry = old.entry();
        Entry updated = new Entry(id, draft, entry.token(), entry.history(), entry.created(), Instant.now());
        Change change = new Change();
        change.updateEntry(new StoredEntry(updated, old.secret(), old.previousSecrets()));
        change.commit();
        return updated;
    }

    @Override
    public synchronized Entry rotate(UUID id, PasswordPolicy policy) {
        requireUnlocked();
        Objects.requireNonNull(policy, "policy");
        StoredEntry old = existing(id);
        Change change = new Change();
        Entry rotated = change.replacePassword(old, newToken(policy), null);
        change.commit();
        return rotated;
    }

    @Override
    public synchronized Entry setStoredPassword(UUID id, char[] password) {
        requireUnlocked();
        StoredEntry old = existing(id);
        if (old.entry().kind() != Entry.Kind.STORED) {
            throw new IllegalStateException("Only a stored password can be replaced; use rotate for a generated one");
        }
        requireValidStoredPassword(password);
        Change change = new Change();
        UUID secret = change.insertSecret(id, password);
        Entry updated = change.replacePassword(old, null, secret);
        change.commit();
        return updated;
    }

    @Override
    public synchronized void delete(UUID id) {
        requireUnlocked();
        StoredEntry old = existing(id);
        Change change = new Change();
        change.deleteEntry(old);
        change.commit();
    }

    // ------------------------------------------------------------------ passwords

    @Override
    public synchronized Password password(UUID id) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        Token token = entry.entry().token();
        return token != null ? derive(token) : openSecret(id, entry.secret());
    }

    @Override
    public synchronized Password previousPassword(UUID id, int index) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        List<Entry.Previous> history = entry.entry().history();
        Objects.checkIndex(index, history.size());
        Token token = history.get(index).token();
        return token != null ? derive(token) : openSecret(id, entry.previousSecrets().get(index));
    }

    private Password derive(Token token) {
        if (isOwn(token, metadata)) {
            return PasswordManager.passwordFromKey(dataKey, token);
        }
        try (Secret key = keyringKey(KeyId.of(token))) {
            return PasswordManager.passwordFromKey(key, token);
        }
    }

    /** Opens a secret record (tag checked first) and decodes its UTF-8 straight into a char[]. */
    private Password openSecret(UUID entryId, UUID secretId) {
        byte[] record = secretRecords.get(secretId);
        if (record == null) {
            throw new VaultCorruptedException("The stored password of entry " + entryId + " is missing");
        }
        byte[] utf8 = openRecord(recordKey, secretAad(entryId, secretId), record, "The stored password of entry " + entryId);
        char[] buffer = new char[utf8.length]; // UTF-8 never yields more chars than bytes
        try {
            CharsetDecoder decoder = UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            CharBuffer out = CharBuffer.wrap(buffer);
            CoderResult result = decoder.decode(ByteBuffer.wrap(utf8), out, true);
            if (result.isError()) {
                result.throwException();
            }
            decoder.flush(out);
            return new Password(Arrays.copyOf(buffer, out.position()));
        } catch (CharacterCodingException e) {
            throw new VaultCorruptedException("The stored password of entry " + entryId + " is not valid UTF-8", e);
        } finally {
            wipe(utf8);
            Arrays.fill(buffer, '\0');
        }
    }

    /**
     * @throws IllegalArgumentException if the password is empty, longer than
     *                                  {@link #MAX_STORED_PASSWORD_LENGTH} or not valid UTF-16
     */
    private static void requireValidStoredPassword(char[] password) {
        Objects.requireNonNull(password, "password");
        if (password.length == 0) {
            throw new IllegalArgumentException("The password must not be empty");
        }
        if (password.length > MAX_STORED_PASSWORD_LENGTH) {
            throw new IllegalArgumentException("The password must not be longer than " + MAX_STORED_PASSWORD_LENGTH
                    + " characters");
        }
        for (int i = 0; i < password.length; i++) {
            char c = password[i];
            if (Character.isHighSurrogate(c) && i + 1 < password.length && Character.isLowSurrogate(password[i + 1])) {
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new IllegalArgumentException("The password contains an invalid character");
            }
        }
    }

    // ------------------------------------------------------------------ keyring

    /** @return the decrypted keyring; the caller wipes it */
    private byte[] openKeyring() {
        return openKeyring(recordKey, keyringRecord);
    }

    private static byte[] openKeyring(Secret rk, byte[] sealed) {
        byte[] keys = openRecord(rk, KEYRING_AAD, sealed, "The keyring");
        if (keys.length % KEYRING_ENTRY_LENGTH != 0) {
            wipe(keys);
            throw new VaultCorruptedException("The keyring is malformed");
        }
        return keys;
    }

    private static Set<KeyId> keyringIdsOf(Secret rk, byte[] sealed) {
        byte[] keys = openKeyring(rk, sealed);
        try {
            Set<KeyId> ids = new HashSet<>();
            for (int offset = 0; offset < keys.length; offset += KEYRING_ENTRY_LENGTH) {
                if (!ids.add(keyIdAt(keys, offset))) {
                    throw new VaultCorruptedException("The keyring contains a key twice");
                }
            }
            return ids;
        } finally {
            wipe(keys);
        }
    }

    private static KeyId keyIdAt(byte[] keys, int offset) {
        ByteBuffer entry = ByteBuffer.wrap(keys, offset, KEYRING_ENTRY_LENGTH);
        byte[] salt = new byte[Token.SALT_LENGTH];
        entry.get(salt);
        try {
            KdfParameters parameters = new KdfParameters(entry.getInt(), Byte.toUnsignedInt(entry.get()),
                    Byte.toUnsignedInt(entry.get()));
            return new KeyId(HexFormat.of().formatHex(salt), parameters);
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("The keyring contains invalid parameters", e);
        }
    }

    private static void writeKeyringEntry(byte[] keys, int offset, Token token, Secret key) {
        ByteBuffer.wrap(keys, offset, KEYRING_ENTRY_LENGTH)
                .put(token.salt())
                .putInt(token.kdf().memoryKiB())
                .put((byte) token.kdf().iterations())
                .put((byte) token.kdf().parallelism())
                .put(key.bytes());
    }

    /** A copy of one key of the keyring; the caller closes it. */
    private Secret keyringKey(KeyId id) {
        byte[] keys = openKeyring();
        try {
            for (int offset = 0; offset < keys.length; offset += KEYRING_ENTRY_LENGTH) {
                if (keyIdAt(keys, offset).equals(id)) {
                    int start = offset + KEYRING_ENTRY_LENGTH - KeyDerivationFunction.KEY_LENGTH;
                    return Secret.wrap(Arrays.copyOfRange(keys, start, offset + KEYRING_ENTRY_LENGTH));
                }
            }
            throw new IllegalStateException("The vault has no key for this token");
        } finally {
            wipe(keys);
        }
    }

    /** Keys of imported tokens the entry needs: its current and previous tokens that are not the vault's own. */
    private Set<KeyId> foreignKeys(StoredEntry entry) {
        Set<KeyId> ids = new HashSet<>();
        for (Token token : tokensOf(entry.entry())) {
            if (!isOwn(token, metadata)) {
                ids.add(KeyId.of(token));
            }
        }
        return ids;
    }

    private static List<Token> tokensOf(Entry entry) {
        List<Token> tokens = new ArrayList<>();
        if (entry.token() != null) {
            tokens.add(entry.token());
        }
        for (Entry.Previous previous : entry.history()) {
            if (previous.token() != null) {
                tokens.add(previous.token());
            }
        }
        return tokens;
    }

    private static boolean isOwn(Token token, Metadata vault) {
        return Arrays.equals(token.salt(), vault.tokenSalt()) && token.kdf().equals(vault.kdf());
    }

    // ------------------------------------------------------------------ writes

    /**
     * The changes of one operation: rows to write, the next manifest and the new memory state.
     * {@link #commit()} writes everything in one transaction and only then updates the memory
     * state, so a failed write leaves the vault exactly as it was.
     */
    private final class Change {
        private final VaultRepository.Write write = new VaultRepository.Write();
        private Manifest next = manifest;
        private final Map<UUID, StoredEntry> putEntries = new LinkedHashMap<>();
        private final Set<UUID> removedEntries = new HashSet<>();
        private final Map<UUID, byte[]> putSecrets = new HashMap<>();
        private final Set<UUID> removedSecrets = new HashSet<>();
        private byte[] newKeyring;
        private Set<KeyId> newKeyringIds;
        private Metadata newMetadata;

        Entry insertGenerated(EntryDraft draft, Token token) {
            Instant now = Instant.now();
            Entry entry = new Entry(UUID.randomUUID(), draft, token, List.of(), now, now);
            insertEntry(StoredEntry.generated(entry));
            return entry;
        }

        Entry insertStored(EntryDraft draft, char[] password) {
            Instant now = Instant.now();
            UUID id = UUID.randomUUID();
            UUID secret = insertSecret(id, password);
            Entry entry = new Entry(id, draft, null, List.of(), now, now);
            insertEntry(new StoredEntry(entry, secret, List.of()));
            return entry;
        }

        /**
         * Makes the current password the most recent previous one and sets the new current
         * password: a token (GENERATED) or a secret record (STORED). Previous passwords beyond
         * {@link Entry#MAX_HISTORY} are dropped, their secret records deleted.
         */
        Entry replacePassword(StoredEntry old, Token token, UUID secret) {
            Entry entry = old.entry();
            List<Entry.Previous> history = new ArrayList<>(Entry.MAX_HISTORY + 1);
            List<UUID> previousSecrets = new ArrayList<>(Entry.MAX_HISTORY + 1);
            history.add(entry.token() == null ? Entry.Previous.STORED : Entry.Previous.of(entry.token()));
            previousSecrets.add(old.secret());
            history.addAll(entry.history());
            previousSecrets.addAll(old.previousSecrets());
            while (history.size() > Entry.MAX_HISTORY) {
                history.removeLast();
                UUID dropped = previousSecrets.removeLast();
                if (dropped != null) {
                    deleteSecret(dropped);
                }
            }
            Entry replaced = new Entry(entry.id(), entry.draft(), token, history, entry.created(), Instant.now());
            updateEntry(new StoredEntry(replaced, secret, previousSecrets));
            return replaced;
        }

        void insertEntry(StoredEntry entry) {
            byte[] record = sealEntry(recordKey, entry);
            write.insertedEntries.put(entry.id().toString(), record);
            next = next.withEntry(entry.id().toString(), record);
            putEntries.put(entry.id(), entry);
        }

        void updateEntry(StoredEntry entry) {
            byte[] record = sealEntry(recordKey, entry);
            write.updatedEntries.put(entry.id().toString(), record);
            next = next.withEntry(entry.id().toString(), record);
            putEntries.put(entry.id(), entry);
        }

        void deleteEntry(StoredEntry entry) {
            write.deletedEntries.add(entry.id().toString());
            next = next.withoutEntry(entry.id().toString());
            removedEntries.add(entry.id());
            entry.allSecrets().forEach(this::deleteSecret);
        }

        UUID insertSecret(UUID entryId, char[] password) {
            UUID secretId = UUID.randomUUID();
            byte[] utf8 = Secret.encodeUtf8(password); // valid UTF-16 was checked: nothing is replaced
            try {
                byte[] record = RecordCipher.seal(recordKey, secretAad(entryId, secretId), utf8, random);
                write.insertedSecrets.put(secretId.toString(), record);
                next = next.withSecret(secretId.toString(), record);
                putSecrets.put(secretId, record);
                return secretId;
            } finally {
                wipe(utf8);
            }
        }

        void deleteSecret(UUID secretId) {
            write.deletedSecrets.add(secretId.toString());
            next = next.withoutSecret(secretId.toString());
            removedSecrets.add(secretId);
        }

        void setKeyring(byte[] sealed, Set<KeyId> ids) {
            write.keyring = sealed;
            next = next.withKeyring(sealed);
            newKeyring = sealed;
            newKeyringIds = ids;
        }

        void setHeader(Metadata header) {
            write.header = header;
            next = next.withHeader(header.headerDigest());
            newMetadata = header;
        }

        void commit() {
            pruneKeyring();
            Manifest committed = next.next();
            write.manifest = sealManifest(recordKey, committed);
            repository.apply(write);
            // the transaction is committed: now the memory state follows
            removedEntries.forEach(entries::remove);
            entries.putAll(putEntries);
            removedSecrets.forEach(secretRecords::remove);
            secretRecords.putAll(putSecrets);
            if (newKeyring != null) {
                keyringRecord = newKeyring;
                keyringIds.clear();
                keyringIds.addAll(newKeyringIds);
            }
            if (newMetadata != null) {
                metadata = newMetadata;
            }
            manifest = committed;
        }

        /** Removes keys no entry needs any more (deleted entries, tokens dropped from the history). */
        private void pruneKeyring() {
            Set<KeyId> current = newKeyringIds != null ? newKeyringIds : keyringIds;
            Set<KeyId> needed = new HashSet<>();
            for (Map.Entry<UUID, StoredEntry> entry : entries.entrySet()) {
                if (!removedEntries.contains(entry.getKey()) && !putEntries.containsKey(entry.getKey())) {
                    needed.addAll(foreignKeys(entry.getValue()));
                }
            }
            putEntries.values().forEach(entry -> needed.addAll(foreignKeys(entry)));
            if (needed.containsAll(current)) {
                return;
            }
            byte[] keys = newKeyring != null ? openKeyring(recordKey, newKeyring) : openKeyring();
            byte[] kept = new byte[keys.length];
            try {
                int length = 0;
                for (int offset = 0; offset < keys.length; offset += KEYRING_ENTRY_LENGTH) {
                    if (needed.contains(keyIdAt(keys, offset))) {
                        System.arraycopy(keys, offset, kept, length, KEYRING_ENTRY_LENGTH);
                        length += KEYRING_ENTRY_LENGTH;
                    }
                }
                Set<KeyId> ids = new HashSet<>(current);
                ids.retainAll(needed);
                setKeyring(RecordCipher.seal(recordKey, KEYRING_AAD, Arrays.copyOf(kept, length), random), ids);
            } finally {
                wipe(keys);
                wipe(kept);
            }
        }
    }

    // ------------------------------------------------------------------ test hooks

    /** Test hook: the write generation of the manifest, -1 while not unlocked. */
    synchronized long generationForTest() {
        return manifest == null ? -1 : manifest.generation();
    }

    /** Test hook: all keys currently held (KEK, DK, RK); the master is never kept. */
    synchronized List<Secret> secretsForTest() {
        List<Secret> secrets = new ArrayList<>();
        for (Secret secret : new Secret[] {keyEncryptionKey, dataKey, recordKey}) {
            if (secret != null) {
                secrets.add(secret);
            }
        }
        return secrets;
    }

    // ------------------------------------------------------------------ helpers

    private Token newToken(PasswordPolicy policy) {
        return new Token(metadata.kdf(), metadata.tokenSalt(), randomBytes(Token.SEED_LENGTH), policy);
    }

    private byte[] sealEntry(Secret key, StoredEntry entry) {
        byte[] json = EntryCodec.encode(entry);
        try {
            if (json.length > RecordCipher.MAX_PLAINTEXT_LENGTH) {
                throw new IllegalArgumentException("Entry is too large to be stored (" + json.length + " bytes, at most "
                        + RecordCipher.MAX_PLAINTEXT_LENGTH + "); shorten the notes");
            }
            return RecordCipher.seal(key, aad(entry.id()), json, random);
        } finally {
            wipe(json);
        }
    }

    private byte[] sealManifest(Secret key, Manifest content) {
        return RecordCipher.seal(key, Manifest.AAD, content.encode(), random);
    }

    /** @return the plaintext; the caller wipes it */
    private static byte[] openRecord(Secret key, byte[] aad, byte[] record, String what) {
        try {
            return RecordCipher.open(key, aad, record);
        } catch (InvalidRecordException e) {
            throw new VaultCorruptedException(what + " was modified or is damaged", e);
        }
    }

    /** RK = HKDF-Expand(DK, "seed-perm-pw-mgr/v1/vault/record-key", 64); DK is uniformly random, so no Extract. */
    static Secret recordKeyOf(Secret dataKey) {
        return Secret.wrap(Hkdf.sha512().expand(dataKey.bytes(), RECORD_KEY_LABEL, KeyDerivationFunction.KEY_LENGTH));
    }

    private static void requireCanonicalIds(Set<String> ids, String what) {
        for (String text : ids) {
            UUID id;
            try {
                id = UUID.fromString(text);
            } catch (IllegalArgumentException e) {
                throw new VaultCorruptedException("Invalid " + what.toLowerCase() + " id in the vault", e);
            }
            if (!id.toString().equals(text)) {
                throw new VaultCorruptedException(what + " id " + text + " is not canonical");
            }
        }
    }

    private StoredEntry existing(UUID id) {
        StoredEntry entry = entries.get(Objects.requireNonNull(id, "id"));
        if (entry == null) {
            throw new NoSuchElementException("No entry with id " + id);
        }
        return entry;
    }

    private void requireUnlocked() {
        State state = state();
        if (state != State.UNLOCKED) {
            throw new IllegalStateException("The vault is " + state.name().toLowerCase());
        }
    }

    private static byte[] aad(UUID entryId) {
        return entryId.toString().getBytes(US_ASCII);
    }

    static byte[] secretAad(UUID entryId, UUID secretId) {
        return (entryId + "/secret/" + secretId).getBytes(US_ASCII);
    }

    private static void closeAll(Secret... secrets) {
        for (Secret secret : secrets) {
            if (secret != null) {
                secret.close();
            }
        }
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static Secret copyOf(Secret secret) {
        return Secret.wrap(secret.bytes().clone());
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }
}
