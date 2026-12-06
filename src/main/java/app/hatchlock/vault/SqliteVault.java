package app.hatchlock.vault;

import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.Argon2idKdf;
import app.hatchlock.crypto.Hkdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.MasterPassphrase;
import app.hatchlock.crypto.Randomness;
import app.hatchlock.crypto.Secret;
import app.hatchlock.crypto.Utf8;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.vault.Keyring.KeyId;
import app.hatchlock.vault.RecordCipher.InvalidRecordException;
import app.hatchlock.vault.VaultRepository.Metadata;
import app.hatchlock.vault.VaultRepository.Snapshot;

import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;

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
 *   keyring   = RecordCipher.seal(RK, "vault-keyring", see {@link Keyring})
 *   manifest  = RecordCipher.seal(RK, "vault-manifest", see {@link Manifest})
 *   password  = PasswordManager.passwordFromKey(DK, token)              vault tokens (token salt, vault parameters)
 *             = PasswordManager.passwordFromKey(K, token)               other tokens, K from the keyring
 * </pre>
 * Opening {@code wrapped} is the check for the master passphrase and the key file. Changing
 * the master or turning the key file on, off or replacing it only re-wraps DK; no record is
 * re-encrypted and no password changes. The master passphrase is not kept after
 * {@link #unlockVault}: while unlocked the vault holds KEK (to re-wrap DK for a key file change and
 * to verify the master for {@link #importToken(EntryDraft, Token, Secret)}, a master change
 * and a key file change), DK and RK.
 * Imported tokens with another salt or other parameters need K = Argon2id(master, their
 * salt, their parameters); it is derived once at import time and kept in the encrypted
 * keyring, which is opened only for the moment a password is derived.
 * <p>
 * Stored passwords (entries of kind {@link Entry.Kind#STORED}, and previous stored
 * passwords in the history) each live in their own sealed secret record, which is opened
 * only inside {@link #password} and {@link #previousPassword}; they never become a String.
 * <p>
 * <b>Migration and re-keying.</b> Vaults of versions 2 and 3 are migrated on the first unlock,
 * in one transaction: the old vault key VK = KDF(master, salt, parameters) is verified with
 * the old check record. The vault gets a <em>new random</em> DK, a new token salt and a fresh
 * KEK salt (one extra Argon2id run); VK goes into the keyring under the old salt, so every
 * existing token keeps its password. Keys of imported tokens are derived into the keyring,
 * all records are re-sealed under the new RK, and the old check record is overwritten and
 * dropped. Version 4 vaults (whose DK may be VK of an earlier migration, with the old salt
 * stored in plain text as token salt) are re-keyed the same way on their next unlock, without
 * an Argon2id run: their DK moves into the keyring. Afterwards no plain-text salt leads to a
 * key that verifies a record, so with a key file there is no offline oracle (DESIGN.md 9.9).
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
    // format identifier from the original name; never change
    static final byte[] RECORD_KEY_LABEL = "seed-perm-pw-mgr/v1/vault/record-key".getBytes(US_ASCII);
    /** check record of vault versions 2 and 3, only read for the migration */
    static final byte[] LEGACY_CHECK_AAD = "vault-check".getBytes(US_ASCII);
    // format identifier from the original name; never change
    static final byte[] LEGACY_CHECK_PLAINTEXT = "seed-perm-pw-mgr vault v1".getBytes(US_ASCII);

    static final int DATA_KEY_LENGTH = KeyDerivationFunction.KEY_LENGTH;

    private static final Comparator<Entry> ORDER = Comparator
            .comparing((Entry entry) -> entry.draft().site(), String.CASE_INSENSITIVE_ORDER)
            .thenComparing(entry -> entry.draft().username(), String.CASE_INSENSITIVE_ORDER)
            .thenComparing(entry -> entry.draft().site())
            .thenComparing(entry -> entry.draft().username())
            .thenComparing(Entry::id);

    private final VaultRepository repository;
    private VaultLock fileLock; // null for instances created directly (tests)
    private final KeyDerivationFunction kdf;
    private final SecureRandom random;

    /** null while UNINITIALIZED or TOO_NEW */
    private Metadata metadata;
    /** the format of a file that this build cannot read ({@link State#TOO_NEW}), else 0 */
    private final int tooNewFormat;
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
        Metadata loaded = null;
        int tooNew = 0;
        try {
            loaded = repository.loadMetadata().orElse(null);
        } catch (VaultTooNewException e) {
            tooNew = e.format(); // a state, not a failure: nothing was written (DESIGN.md 9.11)
        }
        this.metadata = loaded;
        this.tooNewFormat = tooNew;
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
        lockVault();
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
        lockVault();
        VaultLock detached = fileLock;
        fileLock = null;
        return detached;
    }

    Path file() {
        return repository.file();
    }

    @Override
    public synchronized State state() {
        if (tooNewFormat != 0) {
            return State.TOO_NEW;
        }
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
        requireKnownFormat();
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
            byte[] keyring = Keyring.seal(rk, new byte[0], random);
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
    public synchronized void unlockVault(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        requireKnownFormat();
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
            if (metadata.needsRekey()) {
                done = true; // rekeyVersion4 owns the keys from here on
                rekeyVersion4(kek, keyFile, dk, rk, loaded);
                return;
            }
            install(kek, dk, rk, loaded);
            done = true;
            repository.settleJournal(); // no unfinished transaction is left behind (rename, delete)
        } finally {
            if (!done) { // wrong master, corrupted data, already unlocked, or an Error
                closeAll(kek, dk, rk);
            }
        }
    }

    @Override
    public synchronized int tooNewFormat() {
        return tooNewFormat;
    }

    /** @throws VaultTooNewException in the state {@link State#TOO_NEW}: nothing may touch the file */
    private void requireKnownFormat() {
        if (tooNewFormat != 0) {
            throw new VaultTooNewException(tooNewFormat);
        }
    }

    @Override
    public synchronized void lockVault() {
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
        Set<KeyId> ids = Keyring.ids(rk, snapshot.keyring());
        for (StoredEntry entry : loaded.values()) {
            if (!ids.containsAll(foreignKeys(entry))) {
                throw new VaultCorruptedException("The keyring lacks the key of an imported token of entry " + entry.id());
            }
        }
        return new Loaded(verified, loaded, secrets, snapshot.keyring(), ids);
    }

    // ------------------------------------------------------------------ migration and re-keying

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
        Secret uk = null;
        byte[] keys = new byte[0];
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

            // keys of imported tokens: derived once now, while the master is at hand
            byte[] oldSalt = metadata.kekSalt(); // the old vault salt: VK is the key of the tokens with it
            KeyId vaultTokens = KeyId.of(oldSalt, metadata.kdf());
            Map<KeyId, Token> foreign = new LinkedHashMap<>();
            for (StoredEntry entry : migrated.values()) {
                for (Token token : tokensOf(entry.entry())) {
                    KeyId id = KeyId.of(token);
                    if (!id.equals(vaultTokens)) {
                        foreign.putIfAbsent(id, token);
                    }
                }
            }
            // checked before the first Argon2id run, not after a hundred of them
            if (foreign.size() > Keyring.MAX_IMPORTED_KEYS) {
                throw new IllegalStateException(Keyring.fullMessage() + " This vault has " + foreign.size()
                        + "; open it with the version that created it and delete some of them first.");
            }
            foreign.values().forEach(token -> requireHeapFor(token.kdf()));
            for (Map.Entry<KeyId, Token> imported : foreign.entrySet()) {
                Token token = imported.getValue();
                try (Secret key = kdf.deriveKey(master, token.salt(), token.kdf())) {
                    keys = replace(keys, Keyring.append(keys, imported.getKey(), key));
                }
            }
            byte[] kekSalt = randomBytes(Token.SALT_LENGTH); // fresh: KEK != VK
            kek = kdf.deriveKey(master, kekSalt, metadata.kdf());
            uk = withKeyFile ? keyFile.unlockKey(kek) : copyOf(kek);
            Rekeyed rekeyed = rekey(kekSalt, uk, migrated, null, Map.of(), keys, vaultKey, oldSalt, generation);
            done = true; // commitRekey owns the keys from here on
            commitRekey(kek, rekeyed);
        } finally {
            closeAll(vaultKey, oldRecordKey, uk);
            wipe(keys);
            if (!done) {
                closeAll(kek);
            }
        }
    }

    /**
     * Re-keys a version 4 vault after it was unlocked and verified: its data key may be VK of
     * an earlier migration, i.e. derivable from the old master and the token salt that was
     * stored in plain text. Takes ownership of {@code kek}, {@code oldDataKey} and
     * {@code oldRecordKey}. No Argon2id run.
     */
    private void rekeyVersion4(Secret kek, KeyFile keyFile, Secret oldDataKey, Secret oldRecordKey, Loaded loaded) {
        byte[] keys = null;
        Secret uk = null;
        boolean done = false;
        try {
            keys = Keyring.open(oldRecordKey, loaded.keyring());
            uk = requiresKeyFile() ? keyFile.unlockKey(kek) : copyOf(kek);
            Rekeyed rekeyed = rekey(metadata.kekSalt(), uk, loaded.entries(), oldRecordKey, loaded.secrets(), keys,
                    oldDataKey, metadata.tokenSalt(), loaded.manifest().generation());
            done = true; // commitRekey owns the keys from here on
            commitRekey(kek, rekeyed);
        } finally {
            wipe(keys);
            closeAll(uk, oldDataKey, oldRecordKey);
            if (!done) {
                closeAll(kek);
            }
        }
    }

    /** A vault sealed under new keys, ready to be written; nothing is written yet. */
    private record Rekeyed(Metadata metadata, Secret dataKey, Secret recordKey, Map<UUID, StoredEntry> entries,
                           Map<String, byte[]> entryRecords, Map<UUID, byte[]> secretRecords, byte[] keyring,
                           Set<KeyId> keyringIds, Manifest manifest) {

        Map<String, byte[]> secretRows() {
            return rowsOf(secretRecords);
        }
    }

    private static Map<String, byte[]> rowsOf(Map<UUID, byte[]> records) {
        Map<String, byte[]> rows = new LinkedHashMap<>();
        records.forEach((id, record) -> rows.put(id.toString(), record));
        return rows;
    }

    /**
     * Seals the vault under a new random data key and a new token salt. The former data key
     * goes into the keyring under the former token salt (if a token still needs it), so every
     * password stays the same. Nothing is written.
     *
     * @param oldRecordKey opens the secret records in {@code oldSecrets}; null if there are none
     * @param oldKeys      the keyring plaintext so far; not modified
     */
    private Rekeyed rekey(byte[] kekSalt, Secret uk, Map<UUID, StoredEntry> entries, Secret oldRecordKey,
                          Map<UUID, byte[]> oldSecrets, byte[] oldKeys, Secret formerDataKey, byte[] formerTokenSalt,
                          long generation) {
        Secret dk = Secret.wrap(randomBytes(DATA_KEY_LENGTH));
        Secret rk = null;
        byte[] keys = null;
        boolean done = false;
        try {
            rk = recordKeyOf(dk);
            byte[] wrapped = RecordCipher.seal(uk, DATA_KEY_AAD, dk.bytes(), random);
            // a new token salt: the former one is only in the encrypted tokens and keyring now
            Metadata next = Metadata.current(kekSalt, metadata.kdf(), wrapped, randomBytes(Token.SALT_LENGTH),
                    metadata.keyFileId(), metadata.created());

            Set<KeyId> needed = new HashSet<>();
            entries.values().forEach(entry -> tokensOf(entry.entry()).forEach(token -> needed.add(KeyId.of(token))));
            KeyId former = KeyId.of(formerTokenSalt, metadata.kdf());
            // only the keys some token still needs, so that the former data key always fits
            byte[] retained = Keyring.retain(oldKeys, needed);
            try {
                keys = needed.contains(former) ? Keyring.append(retained, former, formerDataKey) : retained.clone();
            } finally {
                wipe(retained);
            }
            byte[] sealedKeyring = Keyring.seal(rk, keys, random);
            Set<KeyId> ids = Keyring.ids(rk, sealedKeyring);
            if (!ids.containsAll(needed)) {
                throw new VaultCorruptedException("The keyring lacks the key of a token");
            }

            Map<String, byte[]> entryRecords = new LinkedHashMap<>();
            Map<UUID, byte[]> secretRecords = new LinkedHashMap<>();
            for (StoredEntry entry : entries.values()) {
                entryRecords.put(entry.id().toString(), sealEntry(rk, entry));
                for (UUID secret : entry.allSecrets()) {
                    byte[] aad = secretAad(entry.id(), secret);
                    byte[] plaintext = openRecord(oldRecordKey, aad, oldSecrets.get(secret),
                            "The stored password of entry " + entry.id());
                    try {
                        secretRecords.put(secret, RecordCipher.seal(rk, aad, plaintext, random));
                    } finally {
                        wipe(plaintext);
                    }
                }
            }
            Manifest manifest = Manifest.of(Math.addExact(generation, 1), next.headerDigest(), sealedKeyring,
                    entryRecords, rowsOf(secretRecords));
            done = true;
            return new Rekeyed(next, dk, rk, entries, entryRecords, secretRecords, sealedKeyring, ids, manifest);
        } finally {
            wipe(keys);
            if (!done) {
                closeAll(dk, rk);
            }
        }
    }

    /**
     * Writes a re-keyed vault in one transaction (a crash leaves the old or the new vault,
     * never a mix), then installs its keys. Takes ownership of {@code kek} and the new keys.
     */
    private void commitRekey(Secret kek, Rekeyed rekeyed) {
        boolean done = false;
        try {
            repository.migrate(metadata.version(), rekeyed.metadata(), rekeyed.keyring(), rekeyed.entryRecords(),
                    rekeyed.secretRows(), sealManifest(rekeyed.recordKey(), rekeyed.manifest()));
            this.metadata = rekeyed.metadata();
            install(kek, rekeyed.dataKey(), rekeyed.recordKey(), new Loaded(rekeyed.manifest(), rekeyed.entries(),
                    rekeyed.secretRecords(), rekeyed.keyring(), rekeyed.keyringIds()));
            done = true;
        } finally {
            if (!done) {
                closeAll(kek, rekeyed.dataKey(), rekeyed.recordKey());
            }
        }
    }

    /** Returns {@code next} and wipes {@code previous}. */
    private static byte[] replace(byte[] previous, byte[] next) {
        wipe(previous);
        return next;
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
    public synchronized void changeMaster(Secret currentMaster, Secret newMaster, KeyFile keyFile)
            throws WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        Objects.requireNonNull(currentMaster, "currentMaster");
        Objects.requireNonNull(newMaster, "newMaster");
        // Before any Argon2id run, on the canonical (NFC, UTF-8) encoding the KDF receives. Says
        // nothing about the stored master: refused whether or not currentMaster is the right one.
        if (MasterPassphrase.same(currentMaster, newMaster)) {
            throw new SameMasterException();
        }
        requireMaster(currentMaster);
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
    public synchronized void enableKeyFile(KeyFile keyFile, Secret currentMaster) throws WrongMasterException {
        requireUnlocked();
        Objects.requireNonNull(keyFile, "keyFile");
        requireMaster(currentMaster);
        Change change = new Change();
        change.setHeader(metadata.withHeader(metadata.kekSalt(), wrap(keyEncryptionKey, keyFile), keyFile.id()));
        change.commit();
    }

    @Override
    public synchronized void disableKeyFile(Secret currentMaster) throws WrongMasterException {
        requireUnlocked();
        if (!requiresKeyFile()) {
            throw new NoKeyFileException();
        }
        requireMaster(currentMaster);
        Change change = new Change();
        change.setHeader(metadata.withHeader(metadata.kekSalt(), wrap(keyEncryptionKey, null), null));
        change.commit();
    }

    /**
     * The master must be the vault's: its KEK (one Argon2id run) is compared with ours in
     * constant time. The master is not kept.
     *
     * @throws WrongMasterException if it is not
     */
    private void requireMaster(Secret master) throws WrongMasterException {
        Objects.requireNonNull(master, "master");
        try (Secret candidate = kdf.deriveKey(master, metadata.kekSalt(), metadata.kdf())) {
            if (!MessageDigest.isEqual(candidate.bytes(), keyEncryptionKey.bytes())) {
                throw new WrongMasterException();
            }
        }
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
    public synchronized List<Entry> duplicatesOf(String site, String username) {
        requireUnlocked();
        AccountKey account = AccountKey.of(site, username);
        List<Entry> duplicates = new ArrayList<>();
        entries.values().forEach(entry -> {
            if (AccountKey.of(entry.entry().draft()).equals(account)) {
                duplicates.add(entry.entry());
            }
        });
        duplicates.sort(ORDER);
        return List.copyOf(duplicates);
    }

    @Override
    public synchronized ImportOutcome importAll(List<ImportItem> items, DuplicateMode mode) {
        requireUnlocked();
        Objects.requireNonNull(items, "items");
        Objects.requireNonNull(mode, "mode");
        for (int i = 0; i < items.size(); i++) { // everything is checked before anything is sealed or written
            ImportItem item = Objects.requireNonNull(items.get(i), "item");
            try {
                requireValidStoredPassword(item.password());
            } catch (IllegalArgumentException e) {
                throw itemFailed(i, item, e);
            }
        }
        ImportDuplicates existing = ImportDuplicates.of(entries.values().stream().map(entry -> entry.entry().draft()).toList());
        Change change = new Change();
        List<Entry> imported = new ArrayList<>(items.size());
        int skipped = 0;
        for (int i = 0; i < items.size(); i++) {
            ImportItem item = items.get(i);
            if (mode == DuplicateMode.SKIP && existing.matches(item.draft())) {
                skipped++;
                continue;
            }
            try {
                imported.add(derives(item.token(), item.password())
                        ? change.insertGenerated(item.draft(), item.token())
                        : change.insertStored(item.draft(), item.password()));
            } catch (IllegalArgumentException e) {
                throw itemFailed(i, item, e);
            }
        }
        if (!imported.isEmpty()) {
            change.commit(); // one transaction: all or nothing
        }
        return new ImportOutcome(imported, skipped);
    }

    /**
     * True if the vault has the key of {@code token} (its own, or one in the keyring) and the
     * token derives exactly {@code password}; constant-time comparison.
     */
    private boolean derives(Token token, char[] password) {
        if (token == null || !(isOwn(token, metadata) || keyringIds.contains(KeyId.of(token)))) {
            return false;
        }
        try (Password derived = derive(token)) {
            return derived.matches(password);
        }
    }

    @Override
    public synchronized void verifyMaster(Secret master) throws WrongMasterException {
        requireUnlocked();
        requireMaster(master);
    }

    /** Names the item by its 1-based position and source line; the message never contains a password. */
    private static IllegalArgumentException itemFailed(int index, ImportItem item, IllegalArgumentException cause) {
        String where = "Item " + (index + 1) + (item.line() > 0 ? " (line " + item.line() + ")" : "");
        return new IllegalArgumentException(where + ": " + cause.getMessage(), cause);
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
        Set<KeyId> needed = new HashSet<>();
        entries.values().forEach(entry -> needed.addAll(foreignKeys(entry)));
        needed.retainAll(keyringIds);
        if (needed.size() >= Keyring.MAX_IMPORTED_KEYS) {
            throw new IllegalStateException(Keyring.fullMessage());
        }
        requireMaster(master);
        byte[] opened = Keyring.open(recordKey, keyringRecord);
        byte[] keys = null;
        byte[] extended = null;
        try (Secret key = kdf.deriveKey(master, token.salt(), token.kdf())) {
            keys = Keyring.retain(opened, needed); // keys nobody needs any more make room
            extended = Keyring.append(keys, keyId, key);
            Set<KeyId> ids = new HashSet<>(needed);
            ids.add(keyId);
            Change change = new Change();
            change.setKeyring(Keyring.seal(recordKey, extended, random), ids);
            Entry entry = change.insertGenerated(draft, token);
            change.commit();
            return entry;
        } finally {
            wipe(opened);
            wipe(keys);
            wipe(extended);
        }
    }

    /** Fails early with a clear message instead of an OutOfMemoryError in the middle of Argon2id. */
    private static void requireHeapFor(KdfParameters parameters) {
        long required = parameters.requiredHeapBytes();
        if (Runtime.getRuntime().maxMemory() < required) {
            throw new IllegalStateException("Argon2id needs about " + ((required + (1 << 20) - 1) >> 20)
                    + " MiB of Java heap for a token of this vault; start Java with more memory (-Xmx)");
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
        byte[] keys = Keyring.open(recordKey, keyringRecord);
        try (Secret key = Keyring.key(keys, KeyId.of(token))) {
            if (key == null) {
                throw new IllegalStateException("The vault has no key for this token");
            }
            return PasswordManager.passwordFromKey(key, token);
        } finally {
            wipe(keys);
        }
    }

    /** Opens a secret record (tag checked first) and decodes its UTF-8 straight into a char[]. */
    private Password openSecret(UUID entryId, UUID secretId) {
        byte[] record = secretRecords.get(secretId);
        if (record == null) {
            throw new VaultCorruptedException("The stored password of entry " + entryId + " is missing");
        }
        byte[] utf8 = openRecord(recordKey, secretAad(entryId, secretId), record, "The stored password of entry " + entryId);
        try {
            return new Password(Utf8.decode(utf8));
        } catch (Utf8.InvalidUtf8Exception e) {
            throw new VaultCorruptedException("The stored password of entry " + entryId + " is not valid UTF-8", e);
        } finally {
            wipe(utf8);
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
            byte[] keys = Keyring.open(recordKey, newKeyring != null ? newKeyring : keyringRecord);
            byte[] kept = null;
            try {
                kept = Keyring.retain(keys, needed);
                Set<KeyId> ids = new HashSet<>(current);
                ids.retainAll(needed);
                setKeyring(Keyring.seal(recordKey, kept, random), ids);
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
