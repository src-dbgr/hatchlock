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

import java.nio.file.Files;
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
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * {@link VaultService} backed by a SQLite file in vault format 6 (docs/vault-format-6.md).
 * <pre>
 *   DK        = 64 random bytes, created once per vault                 data key
 *   slot      = seal(SK, "vault-slot/…", DK), one per key slot           see {@link Slot}, {@link SlotKeys}
 *   SK_M      = Argon2id(master, kek salt, parameters), with the key file mixed in if the slot has one
 *   RK        = HKDF-Expand(DK, "seed-perm-pw-mgr/v1/vault/record-key", 64)
 *   entry     = RecordCipher.seal(RK, entry id, JSON(site, url, username, notes, token or secret id, history, times))
 *   secret    = RecordCipher.seal(RK, entry id + "/secret/" + secret id, UTF-8(stored password))
 *   keyring   = RecordCipher.seal(RK, "vault-keyring", see {@link Keyring})
 *   state     = RecordCipher.seal(RK, "vault-state", see {@link VaultState})
 *   manifest  = RecordCipher.seal(RK, "vault-manifest", see {@link Manifest})
 *   password  = PasswordManager.passwordFromKey(DK, token)              vault tokens (token salt, vault parameters)
 *             = PasswordManager.passwordFromKey(K, token)               other tokens, K from the keyring
 * </pre>
 * Opening a slot is the check of its secret. This version unlocks with the master slot; the
 * recovery slot opens only the restricted recover flow ({@link #startRecovery}, {@link State#RECOVERING}),
 * which ends with a new master and a new recovery code in one transaction ({@link #finishRecovery}).
 * Slots of the other kinds are read, kept and verified, never dropped or rewritten. A vault is
 * created with a master and a recovery code ({@code {M, R}}, concept 5.1); a vault without recovery
 * slot (updated from format 5) gets it in the mandatory step ({@link #recoveryCodeDue}). While
 * unlocked the vault holds DK and RK only: the master passphrase and the key encryption key
 * are not kept, so every operation that needs the master (a master or key file change, an
 * export, the import of a foreign token) gets it again in its own request, a <i>re-entry</i>
 * ({@link ReEntry}). A master or key file change writes a new master slot.
 * <p>
 * Stored passwords (entries of kind {@link Entry.Kind#STORED}, and previous stored
 * passwords in the history) each live in their own sealed secret record, which is opened
 * only inside {@link #password} and {@link #previousPassword}; they never become a String.
 * <p>
 * <b>Older formats.</b> Vaults of formats 2 to 5 are updated to 6 by an unlock that may do so
 * (interactive, a file that is neither a copy under {@code backups/} or {@code .trash/} nor on a
 * read-only medium): first a verified backup ({@link PreUpdateBackup}), then the existing
 * migration of formats 2 and 3 (and the re-key of format 4) to format 5 in one transaction, then
 * 5 to 6 in a second one. Otherwise, or if any step fails, the vault is opened read-only in its
 * old format ({@link #readOnly()}); the next unlock tries again. Formats 2 to 4 are then read
 * through the migrated state in memory, nothing of which is written. Vaults of versions 2 and 3
 * get a <em>new random</em> DK on that migration, and version 4 is re-keyed once, so that no
 * plain-text salt leads to a key that verifies a record (DESIGN.md 9.9).
 * <p>
 * <b>Rollback and deletion.</b> Every write replaces the changed records and the
 * {@link Manifest} in one SQLite transaction and increments the generation. The manifest
 * covers every record of the file: slots (id, kind, parameters, wrap, meta), state, keyring,
 * entries, secrets and the plain token parameters. On unlock it must verify and describe
 * exactly the rows in the database, so an attacker who edits the file cannot restore an old
 * record, delete or insert a row, or copy a row from another vault without
 * {@link VaultCorruptedException}. Rolling back the <em>whole</em> file to an earlier consistent
 * state can only be detected with state kept outside the file, which is out of scope.
 * <p>
 * All public methods are {@code synchronized}. Note that an unlock, a migration and the
 * import of a foreign token run Argon2id while holding the lock.
 * <p>
 * Unknown entry ids throw {@link NoSuchElementException}; an invalid history index throws
 * {@link IndexOutOfBoundsException}; database failures throw {@link VaultStorageException},
 * records that fail authentication although the master is right throw
 * {@link VaultCorruptedException}; writes to a read-only vault throw {@link VaultReadOnlyException}.
 */
public final class SqliteVault implements VaultService, AutoCloseable {

    /** aad of the wrapped data key of formats 4 and 5, only read (and verified in a backup) before the update to 6 */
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
    private VaultLock fileLock; // null for instances created directly (tests), or without a lock on a read-only folder
    private final KeyDerivationFunction kdf;
    private final SecureRandom random;
    /** whether an unlock may update an older format (web app; hatch with a terminal) */
    private final boolean interactive;
    /** read-only because of where the file is (a copy under backups/ or .trash/, a read-only medium); else null */
    private final ReadOnly locationReadOnly;

    /** what the file holds; null while UNINITIALIZED or TOO_NEW */
    private Metadata stored;
    /**
     * the metadata in effect: {@link #stored}, except while a vault of format 2 or 3 is open read-only,
     * whose migrated (format 5) state exists in memory only
     */
    private Metadata metadata;
    /** the format of a file that this build cannot read ({@link State#TOO_NEW}), else 0 */
    private final int tooNewFormat;
    /** why the last unlock left the vault read-only (update failed, not interactive, a newer slot); else null */
    private ReadOnly unlockReadOnly;
    /** both null while not UNLOCKED */
    private Secret dataKey;
    private Secret recordKey;
    /** format 6, while unlocked: the verified slots and their meta records */
    private final List<Slot> slots = new ArrayList<>();
    private final Map<String, SlotMeta> slotMetas = new HashMap<>();
    /** format 6, while unlocked: the sealed state record and its content */
    private byte[] stateRecord;
    private VaultState state;
    private final Map<UUID, StoredEntry> entries = new HashMap<>();
    /** sealed secret records by secret id (ciphertext only) */
    private final Map<UUID, byte[]> secretRecords = new HashMap<>();
    /** sealed keyring record and the (public) ids of the keys in it */
    private byte[] keyringRecord;
    private final Set<KeyId> keyringIds = new HashSet<>();
    /** the manifest of the stored records; null while not UNLOCKED */
    private Manifest manifest;
    /** the update of the format done by the last unlock; null if none */
    private FormatUpdate formatUpdate;
    /** a folder the user chose for the backup before the update ({@link #updateFormat}); null: next to the vault */
    private Path backupFolderOverride;
    /** the recover flow: the data key was opened with the recovery code; only finishRecovery and lock are possible */
    private boolean recovering;
    /** when the keys were installed by the last unlock (or creation); null while locked */
    private Instant unlockedAt;
    /**
     * How long after the unlock the mandatory recovery code needs no re-entry: right after the unlock
     * the master was just typed; later someone at an unattended session could create a code they keep.
     */
    static final java.time.Duration MANDATORY_WITHOUT_REENTRY = java.time.Duration.ofMinutes(5);

    /** What an offered recovery code is for. */
    private enum Purpose {
        /** a new vault ({@link #create}) */
        CREATE,
        /** the mandatory recovery code of a vault without one (concept 5.4) */
        MANDATORY,
        /** a new code that replaces the current one */
        REGENERATE,
        /** the new code of the recover flow ({@link #finishRecovery}) */
        RECOVER
    }

    /** the recovery code offered last and not committed yet (null if none), what it is for, its groups to confirm */
    private RecoveryCode pendingCode;
    private Purpose pendingPurpose;
    private int pendingFirstGroup;
    private int pendingSecondGroup;
    private long pendingSequence;

    /**
     * An interactive vault (an unlock may update an older format), as the web app opens it.
     *
     * @param file   the database file; it and missing parent directories are created on {@link #create}
     * @param kdf    Argon2id in production
     * @param random source for salts, seeds, keys and nonces
     */
    public SqliteVault(Path file, KeyDerivationFunction kdf, SecureRandom random) {
        this(file, kdf, random, null, true);
    }

    private SqliteVault(Path file, KeyDerivationFunction kdf, SecureRandom random, VaultLock fileLock, boolean interactive) {
        this.fileLock = fileLock;
        Path absolute = Objects.requireNonNull(file).toAbsolutePath().normalize();
        this.locationReadOnly = locationReadOnly(absolute);
        this.repository = new VaultRepository(absolute, locationReadOnly != null);
        this.kdf = Objects.requireNonNull(kdf);
        this.random = Objects.requireNonNull(random);
        this.interactive = interactive;
        Metadata loaded = null;
        int tooNew = 0;
        try {
            loaded = repository.loadMetadata().orElse(null);
        } catch (VaultTooNewException e) {
            tooNew = e.format(); // a state, not a failure: nothing was written (DESIGN.md 9.11)
        }
        this.stored = loaded;
        this.metadata = loaded;
        this.tooNewFormat = tooNew;
    }

    /**
     * Production vault: Argon2id and the same DRBG as {@link PasswordManager#createDefault()}
     * (NIST SP 800-90A, 256-bit strength, prediction resistance); interactive.
     */
    public static SqliteVault open(Path file) {
        return open(file, new Argon2idKdf(), Randomness.drbg());
    }

    /** {@link #open(Path, KeyDerivationFunction, SecureRandom, boolean)}, interactive (the web app, tests). */
    public static SqliteVault open(Path file, KeyDerivationFunction kdf, SecureRandom random) {
        return open(file, kdf, random, true);
    }

    /**
     * Opens the vault exclusively for this process (see {@link VaultLock}); close it to
     * release the lock. A vault in a folder that cannot be written, where no lock file can be
     * created, is opened without a lock and read-only: nothing can write it there.
     *
     * @param interactive whether an unlock may update an older format: true for the web app and for
     *                    {@code hatch} with a terminal, false for scripts (concept 15.3)
     * @throws VaultLock.VaultInUseException if another instance has the vault open
     */
    public static SqliteVault open(Path file, KeyDerivationFunction kdf, SecureRandom random, boolean interactive) {
        if (VaultDirectory.isCopy(file) && Files.isRegularFile(file)) {
            // a copy is opened read-only and never written: no lock file inside backups/ or .trash/
            return new SqliteVault(file, kdf, random, null, interactive);
        }
        VaultLock lock;
        try {
            lock = VaultLock.acquire(file);
        } catch (VaultStorageException e) {
            Path folder = file.toAbsolutePath().normalize().getParent();
            if (folder != null && Files.isDirectory(folder) && !Files.isWritable(folder) && Files.isRegularFile(file)) {
                return new SqliteVault(file, kdf, random, null, interactive); // read-only: see locationReadOnly
            }
            throw e;
        }
        return adopt(file, kdf, random, lock, interactive);
    }

    /** Opens the vault with a lock the caller already holds; the vault owns it afterwards (also on failure). */
    static SqliteVault adopt(Path file, KeyDerivationFunction kdf, SecureRandom random, VaultLock lock, boolean interactive) {
        try {
            return new SqliteVault(file, kdf, random, lock, interactive);
        } catch (RuntimeException | Error e) {
            lock.close();
            throw e;
        }
    }

    /**
     * Read-only because of where the file lies: a copy under {@code backups/} or {@code .trash/}
     * is never updated or changed (concept 15.4), and a file or folder that cannot be written is
     * never written (not even a journal).
     */
    private static ReadOnly locationReadOnly(Path file) {
        Path folder = file.getParent();
        if (VaultDirectory.isCopy(file)) {
            return new ReadOnly(ReadOnly.Reason.BACKUP_COPY, "This file is a copy that Hatchlock saved (in "
                    + folder.getFileName() + "/), which is opened read-only and never updated. To use it as a vault, take it"
                    + " in under a new name: hatch vaults restore " + file + " <name>");
        }
        boolean fileReadOnly = Files.exists(file) && !Files.isWritable(file);
        boolean folderReadOnly = folder != null && Files.isDirectory(folder) && !Files.isWritable(folder);
        if (fileReadOnly || folderReadOnly) {
            return new ReadOnly(ReadOnly.Reason.NOT_WRITABLE, "The vault " + (fileReadOnly ? "file" : "folder")
                    + " cannot be written (a read-only medium or folder), so the vault is opened read-only.");
        }
        return null;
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

    boolean isInteractive() {
        return interactive;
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
        if (dataKey == null) {
            return State.LOCKED;
        }
        return recovering ? State.RECOVERING : State.UNLOCKED;
    }

    @Override
    public synchronized int format() {
        return stored == null ? 0 : stored.version();
    }

    /** The Argon2id parameters an unlock with the master costs: those of the master slot. */
    @Override
    public synchronized KdfParameters kdfParameters() {
        if (metadata == null) {
            return KdfParameters.DEFAULT;
        }
        if (metadata.hasSlots()) {
            return masterParamsOf(metadata.slots()).map(SlotParams.Master::kdf).orElse(metadata.kdf());
        }
        return metadata.kdf();
    }

    @Override
    public synchronized boolean requiresKeyFile() {
        if (metadata == null) {
            return false;
        }
        if (metadata.hasSlots()) {
            return masterParamsOf(metadata.slots()).map(SlotParams.Master::hasKeyFile).orElse(false);
        }
        return metadata.keyFileId() != null;
    }

    @Override
    public synchronized SlotSummary slots() {
        if (metadata == null) {
            return SlotSummary.NONE;
        }
        if (!metadata.hasSlots()) {
            return SlotSummary.masterOnly(metadata.keyFileId() != null);
        }
        List<Slot> current = dataKey != null ? slots : metadata.slots();
        int passkeys = 0;
        int devices = 0;
        int unknown = 0;
        boolean master = false;
        boolean recovery = false;
        for (Slot slot : current) {
            if (!understood(slot)) {
                unknown++;
                continue;
            }
            switch (slot.knownKind().orElseThrow()) {
                case MASTER -> master = true;
                case PASSKEY -> passkeys++;
                case RECOVERY -> recovery = true;
                case DEVICE -> devices++;
            }
        }
        return new SlotSummary(master, requiresKeyFile(), passkeys, recovery, devices, unknown);
    }

    @Override
    public synchronized Optional<ReadOnly> readOnly() {
        if (tooNewFormat != 0) {
            return Optional.empty(); // TOO_NEW is its own state
        }
        if (locationReadOnly != null) {
            return Optional.of(locationReadOnly);
        }
        if (unlockReadOnly != null) {
            return Optional.of(unlockReadOnly);
        }
        if (stored != null && !stored.hasSlots() && !interactive) {
            return Optional.of(notInteractive(stored.version()));
        }
        if (metadata != null && metadata.hasSlots() && metadata.slots().stream().anyMatch(slot -> !understood(slot))) {
            return Optional.of(newerSlot());
        }
        return Optional.empty();
    }

    /** The copies saved before an update of the format that the state record lists (unlocked format 6). */
    @Override
    public synchronized List<Path> recordedBackups() {
        if (state == null) {
            return List.of();
        }
        List<Path> files = new ArrayList<>();
        for (VaultState.Backup backup : state.preUpdateBackups()) {
            try {
                files.add(Path.of(backup.file()));
            } catch (java.nio.file.InvalidPathException e) {
                // a path of another system (a synced vault): not listed here
            }
        }
        return files;
    }

    @Override
    public synchronized Optional<FormatUpdate> formatUpdate() {
        return Optional.ofNullable(formatUpdate);
    }

    private static ReadOnly notInteractive(int format) {
        return new ReadOnly(ReadOnly.Reason.NOT_INTERACTIVE, "This vault has the older format " + format + ", and only an"
                + " interactive unlock updates it to format " + VaultRepository.SCHEMA_VERSION + ": open it once in the app,"
                + " or run any hatch command in a terminal. Until then it opens read-only.");
    }

    private static ReadOnly newerSlot() {
        return new ReadOnly(ReadOnly.Reason.NEWER_SLOT, "This vault has a way to unlock it that only a newer Hatchlock"
                + " knows, so this version opens it read-only. Install the latest Hatchlock to change it.");
    }

    private static ReadOnly updateFailed(int format, RuntimeException cause) {
        String reason = cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage();
        return new ReadOnly(ReadOnly.Reason.UPDATE_FAILED, "This vault could not be updated to format "
                + VaultRepository.SCHEMA_VERSION + ", so it is open read-only in its format " + format + ": " + reason
                + " Nothing was changed; the next unlock tries again.");
    }

    /** Whether this version understands a slot (its kind and parameters); a malformed known slot counts as understood. */
    private static boolean understood(Slot slot) {
        if (slot.knownKind().isEmpty()) {
            return false;
        }
        try {
            return slot.decodedParams().isPresent();
        } catch (IllegalArgumentException e) {
            return true; // damaged, not newer: the unlock reports it
        }
    }

    // ------------------------------------------------------------------ create, unlock, lock

    @Override
    public synchronized void create(Secret master, KeyFile keyFile, RecoveryConfirmation confirmation) {
        requireKnownFormat();
        if (metadata != null) {
            throw new IllegalStateException("The vault already exists");
        }
        if (locationReadOnly != null) {
            throw new VaultReadOnlyException(locationReadOnly);
        }
        Objects.requireNonNull(master, "master");
        RecoveryCode code = confirmedCode(confirmation, Purpose.CREATE); // before any Argon2id run
        byte[] kekSalt = randomBytes(Token.SALT_LENGTH);
        byte[] tokenSalt = randomBytes(Token.SALT_LENGTH);
        KdfParameters parameters = KdfParameters.DEFAULT;
        Secret dk = null;
        Secret rk = null;
        boolean done = false;
        try (Secret kek = kdf.deriveKey(master, kekSalt, parameters)) {
            dk = Secret.wrap(randomBytes(DATA_KEY_LENGTH));
            rk = recordKeyOf(dk);
            Instant now = Instant.now();
            Slot masterSlot = newMasterSlot(kek, kekSalt, parameters, keyFile, dk, rk);
            Slot recoverySlot = newRecoverySlot(code, parameters, pendingSequence, dk, rk);
            VaultState initial = VaultState.empty(); // {M, R}: no recovery code is due
            byte[] sealedState = RecordCipher.seal(rk, VaultState.AAD, initial.encode(), random);
            byte[] keyring = Keyring.seal(rk, new byte[0], random);
            Metadata created = Metadata.format6(tokenSalt, parameters, now, List.of(masterSlot, recoverySlot));
            SlotPolicy.check(created.slots(), false);
            Manifest initialManifest = Manifest.ofSlots(0, created.tokenHeaderDigest(), keyring, sealedState,
                    created.slots(), Map.of(), Map.of());
            repository.create(created, keyring, sealedState, sealManifest(rk, initialManifest));
            this.stored = created;
            this.metadata = created;
            Map<String, SlotMeta> metas = new HashMap<>();
            for (Slot slot : created.slots()) {
                metas.put(slot.idHex(), SlotMeta.parse(openRecord(rk, slot.metaAad(), slot.meta(), "The slot meta")));
            }
            install(dk, rk, new Loaded(initialManifest, Map.of(), Map.of(), keyring, Set.of(), created.slots(), metas,
                    sealedState, initial));
            done = true;
            discardPendingCode();
        } finally {
            if (!done) { // also on Errors such as OutOfMemoryError
                closeAll(dk, rk);
            }
        }
    }

    /**
     * A new master slot for {@code dk}: SK_M from {@code kek} (Argon2id of the master with
     * {@code kekSalt} and {@code parameters}) and the key file, if any; meta sealed under {@code rk}.
     */
    private Slot newMasterSlot(Secret kek, byte[] kekSalt, KdfParameters parameters, KeyFile keyFile, Secret dk, Secret rk) {
        byte[] id = randomBytes(Slot.ID_LENGTH);
        byte[] params = new SlotParams.Master(kekSalt, parameters, keyFile == null ? null : keyFile.id()).encode();
        byte[] wrapped;
        try (Secret sk = SlotKeys.master(kek, keyFile)) {
            wrapped = RecordCipher.seal(sk, Slot.aad(SlotKind.MASTER, id, params), dk.bytes(), random);
        }
        byte[] meta = RecordCipher.seal(rk, Slot.metaAad(id), new SlotMeta("", Instant.now(), null).encode(), random);
        return new Slot(id, SlotKind.MASTER.code(), params, wrapped, meta);
    }

    @Override
    public synchronized void unlockVault(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        requireKnownFormat();
        if (metadata == null) {
            throw new IllegalStateException("The vault has not been created yet");
        }
        if (dataKey != null) { // already unlocked: only a check of the master
            verifyReEntry(new ReEntry.Master(master, keyFile));
            return;
        }
        // checked before Argon2id: a missing or wrong key file is reported as such, quickly
        requireMatchingKeyFile(keyFile);
        if (metadata.hasSlots()) {
            unlockSlots(master, keyFile);
        } else if (metadata.isLegacy()) {
            unlockLegacy(master, keyFile);
        } else {
            unlockFormat5(master, keyFile);
        }
    }

    /**
     * Updates an older vault that could not be updated before (concept 15.3, "a failure that
     * repeats"): the backup goes to {@code backupFolder}, which the user chose, instead of
     * {@code backups/} next to the vault, then the update runs as on an unlock. The master (and
     * key file) are given again: the vault does not keep what the update needs. On any failure
     * the vault stays open read-only, as before.
     *
     * @throws IllegalStateException if the vault is not unlocked or has the current format already
     * @throws VaultReadOnlyException if the vault cannot be updated here at all (a copy, a read-only medium,
     *                                a non-interactive unlock)
     */
    @Override
    public synchronized void updateFormat(Secret master, KeyFile keyFile, Path backupFolder)
            throws WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        if (metadata.hasSlots() && stored.hasSlots()) {
            throw new IllegalStateException("The vault has the current format already");
        }
        ReadOnly blocked = updateBlocker();
        if (blocked != null) {
            throw new VaultReadOnlyException(blocked);
        }
        requireBackupFolder(backupFolder);
        verifyReEntry(new ReEntry.Master(master, keyFile)); // before the keys are wiped: a typo changes nothing
        lockVault();
        backupFolderOverride = Objects.requireNonNull(backupFolder, "backupFolder");
        try {
            unlockVault(master, keyFile);
        } finally {
            backupFolderOverride = null;
        }
    }

    /**
     * Sets the folder for the backup before an update of the format by the next unlock, instead of
     * {@code backups/} next to the vault ({@code hatch --backup-to <folder>}); null resets it.
     *
     * @throws IllegalArgumentException for the vault's own folder (a copy there would be listed and
     *                                  opened as a vault of its own)
     */
    public synchronized void backupFolderForUpdate(Path folder) {
        if (folder != null) {
            requireBackupFolder(folder);
        }
        backupFolderOverride = folder;
    }

    private void requireBackupFolder(Path folder) {
        Path chosen = Objects.requireNonNull(folder, "backupFolder").toAbsolutePath().normalize();
        Path vaultFolder = repository.file().getParent();
        boolean same = chosen.equals(vaultFolder);
        if (!same && Files.isDirectory(chosen) && vaultFolder != null) {
            try {
                same = Files.isSameFile(chosen, vaultFolder);
            } catch (java.io.IOException e) {
                same = false;
            }
        }
        if (same) {
            throw new IllegalArgumentException("Choose another folder than the vault's own: a copy there would be taken"
                    + " for a vault.");
        }
    }

    /** Format 6: opens the master slot, then reads and verifies every record. */
    private void unlockSlots(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        Snapshot snapshot = repository.loadSnapshot();
        Slot masterSlot = masterSlotOf(snapshot.slots());
        SlotParams.Master params = masterParams(masterSlot);
        requireMatchingKeyFile(params, keyFile);
        Secret dk = openMasterSlot(master, keyFile, masterSlot, params);
        Secret rk = null;
        boolean done = false;
        try {
            rk = recordKeyOf(dk);
            Loaded loaded = loadSlots(rk, snapshot);
            this.stored = snapshot.metadata();
            this.metadata = snapshot.metadata();
            install(dk, rk, loaded);
            done = true;
            unlockReadOnly = slots.stream().allMatch(SqliteVault::understood) ? null : newerSlot();
            if (readOnly().isEmpty()) {
                repository.settleJournal(); // no unfinished transaction is left behind (rename, delete)
            }
        } finally {
            if (!done) {
                closeAll(dk, rk);
            }
        }
    }

    /** Opens a master slot with the master and key file; the caller closes the data key. */
    private Secret openMasterSlot(Secret master, KeyFile keyFile, Slot slot, SlotParams.Master params)
            throws WrongMasterException {
        Objects.requireNonNull(master, "master");
        try (Secret kek = kdf.deriveKey(master, params.kekSalt(), params.kdf());
             Secret sk = SlotKeys.master(kek, params.hasKeyFile() ? keyFile : null)) {
            return openDataKey(sk, slot.aad(), slot.wrapped());
        }
    }

    /** @throws WrongMasterException if the record does not open under {@code key} */
    private static Secret openDataKey(Secret key, byte[] aad, byte[] wrapped) throws WrongMasterException {
        byte[] plaintext;
        try {
            plaintext = RecordCipher.open(key, aad, wrapped);
        } catch (InvalidRecordException e) {
            throw new WrongMasterException();
        }
        if (plaintext.length != DATA_KEY_LENGTH) {
            wipe(plaintext);
            throw new VaultCorruptedException("The wrapped data key is malformed");
        }
        return Secret.wrap(plaintext);
    }

    /** Formats 4 and 5: opens the wrapped data key, verifies, then updates to 6 if it may. */
    private void unlockFormat5(Secret master, KeyFile keyFile) throws WrongMasterException {
        Secret uk = null;
        Secret dk = null;
        Secret rk = null;
        boolean done = false;
        try {
            try (Secret kek = kdf.deriveKey(master, metadata.kekSalt(), metadata.kdf())) {
                uk = SlotKeys.master(kek, requiresKeyFile() ? keyFile : null);
            }
            dk = openDataKey(uk, DATA_KEY_AAD, metadata.wrappedDataKey());
            rk = recordKeyOf(dk);
            Snapshot snapshot = repository.loadSnapshot();
            Loaded loaded = load5(rk, snapshot, metadata);
            ReadOnly blocked = updateBlocker();
            Path backup;
            if (blocked == null) {
                try {
                    Secret checkUk = uk;
                    Secret checkDk = dk;
                    Secret checkRk = rk;
                    int format = metadata.version();
                    backup = backupBeforeUpdate(format, loaded.manifest().generation(), snapshot.manifest(),
                            copy -> verifyFormat5Copy(copy, format, checkUk, checkDk, checkRk));
                } catch (VaultStorageException e) {
                    blocked = updateFailed(metadata.version(), e);
                    backup = null;
                }
            } else {
                backup = null;
            }
            if (blocked != null) {
                install(dk, rk, loaded);
                done = true;
                unlockReadOnly = locationReadOnly == null ? blocked : null;
                return;
            }
            int fromFormat = metadata.version();
            Map<String, byte[]> entryRows = snapshot.entries();
            Map<String, byte[]> secretRows = snapshot.secrets();
            byte[] manifestRecord = snapshot.manifest();
            if (metadata.needsRekey()) {
                Secret oldDk = dk;
                Secret oldRk = rk;
                dk = null; // rekeyVersion4 owns and closes the old keys
                rk = null;
                Rekeyed rekeyed = rekeyVersion4(uk, oldDk, oldRk, loaded);
                byte[] sealedManifest = sealManifest(rekeyed.recordKey(), rekeyed.manifest());
                if (!commitMigration(VaultRepository.DATA_KEY_VERSION, rekeyed, sealedManifest)) {
                    done = true; // installed read-only
                    return;
                }
                dk = rekeyed.dataKey();
                rk = rekeyed.recordKey();
                loaded = rekeyed.loaded();
                entryRows = rekeyed.entryRecords();
                secretRows = rekeyed.secretRows();
                manifestRecord = sealedManifest;
            }
            done = true; // updateToSlots owns the keys from here on
            updateToSlots(uk, dk, rk, loaded, entryRows, secretRows, manifestRecord, fromFormat, backup);
        } finally {
            closeAll(uk);
            if (!done) { // wrong master, corrupted data, or an Error
                closeAll(dk, rk);
            }
        }
    }

    /**
     * Writes the migration of format 2, 3 or 4 to 5 (one transaction). If it fails, the migrated
     * state is installed read-only in memory (the file keeps its format) and false is returned.
     * Takes ownership of the re-keyed keys either way.
     */
    private boolean commitMigration(int fromFormat, Rekeyed rekeyed, byte[] sealedManifest) {
        try {
            repository.migrate(fromFormat, rekeyed.metadata(), rekeyed.keyring(), rekeyed.entryRecords(),
                    rekeyed.secretRows(), sealedManifest);
        } catch (VaultStorageException e) {
            this.metadata = rekeyed.metadata();
            install(rekeyed.dataKey(), rekeyed.recordKey(), rekeyed.loaded());
            unlockReadOnly = updateFailed(fromFormat, e);
            return false;
        } catch (RuntimeException | Error e) {
            closeAll(rekeyed.dataKey(), rekeyed.recordKey());
            throw e;
        }
        this.stored = rekeyed.metadata();
        this.metadata = rekeyed.metadata();
        return true;
    }

    /**
     * Why an unlock may not update an older format: a copy, a read-only medium, or not
     * interactive. Null if it may try.
     */
    private ReadOnly updateBlocker() {
        if (locationReadOnly != null) {
            return locationReadOnly;
        }
        if (!interactive) {
            return notInteractive(stored.version());
        }
        return null;
    }

    /**
     * The 5 → 6 transaction (docs/vault-format-6.md, section 15), then the new state is installed. Takes
     * ownership of {@code dk} and {@code rk}; if the transaction fails, the vault is installed
     * read-only in format 5 with them.
     */
    private void updateToSlots(Secret uk, Secret dk, Secret rk, Loaded loaded, Map<String, byte[]> entryRows,
                               Map<String, byte[]> secretRows, byte[] manifestRecord, int fromFormat, Path backup) {
        boolean done = false;
        try {
            Instant now = Instant.now();
            byte[] id = randomBytes(Slot.ID_LENGTH);
            byte[] params = new SlotParams.Master(metadata.kekSalt(), metadata.kdf(), metadata.keyFileId()).encode();
            byte[] wrapped = RecordCipher.seal(uk, Slot.aad(SlotKind.MASTER, id, params), dk.bytes(), random);
            SlotMeta meta = new SlotMeta("", now, null);
            Slot master = new Slot(id, SlotKind.MASTER.code(), params, wrapped,
                    RecordCipher.seal(rk, Slot.metaAad(id), meta.encode(), random));
            VaultState migrated = VaultState.empty().migrated(fromFormat, now,
                    new VaultState.Backup(backup.toString(), fromFormat, now));
            byte[] sealedState = RecordCipher.seal(rk, VaultState.AAD, migrated.encode(), random);
            Metadata updated = Metadata.format6(metadata.tokenSalt(), metadata.kdf(), metadata.created(), List.of(master));
            SlotPolicy.check(updated.slots(), true);
            Manifest next = Manifest.ofSlots(Math.addExact(loaded.manifest().generation(), 1), updated.tokenHeaderDigest(),
                    loaded.keyring(), sealedState, updated.slots(), entryRows, secretRows);
            try {
                repository.migrateToSlots(manifestRecord, entryRows.size(), secretRows.size(), updated, loaded.keyring(), sealedState,
                        sealManifest(rk, next));
            } catch (VaultStorageException e) {
                install(dk, rk, loaded); // format 5 as it is on disk, read-only
                done = true;
                unlockReadOnly = updateFailed(VaultRepository.FORMAT_5, e);
                return;
            }
            this.stored = updated;
            this.metadata = updated;
            install(dk, rk, new Loaded(next, loaded.entries(), loaded.secrets(), loaded.keyring(), loaded.keyringIds(),
                    updated.slots(), Map.of(master.idHex(), meta), sealedState, migrated));
            done = true;
            unlockReadOnly = null;
            formatUpdate = new FormatUpdate(fromFormat, backup);
            repository.settleJournal();
        } finally {
            if (!done) {
                closeAll(dk, rk);
            }
        }
    }

    /** The backup before an update: verified, next to the vault (or where the user chose). */
    private Path backupBeforeUpdate(int format, long generation, byte[] manifestRecord, Consumer<VaultRepository> verifier) {
        repository.settleJournalOrFail(); // no hot journal: the copy is read through a read-only connection
        Path folder = backupFolderOverride != null ? backupFolderOverride
                : repository.file().resolveSibling(VaultDirectory.BACKUP_FOLDER);
        String fileName = repository.file().getFileName().toString();
        String name = fileName.endsWith(VaultDirectory.SUFFIX)
                ? fileName.substring(0, fileName.length() - VaultDirectory.SUFFIX.length()) : fileName;
        return PreUpdateBackup.ensure(repository, folder, name, format, generation, manifestRecord, verifier);
    }

    /** A copy of a format 4 or 5 vault opens with the keys in hand and its manifest verifies. */
    private static void verifyFormat5Copy(VaultRepository copy, int format, Secret uk, Secret dk, Secret rk) {
        Metadata copied = copy.loadMetadata().orElseThrow(() -> new VaultCorruptedException("The backup has no vault data"));
        if (copied.version() != format) {
            throw new VaultCorruptedException("The backup has another format");
        }
        try (Secret opened = openDataKey(uk, DATA_KEY_AAD, copied.wrappedDataKey())) {
            if (!MessageDigest.isEqual(opened.bytes(), dk.bytes())) {
                throw new VaultCorruptedException("The data key of the backup differs");
            }
        } catch (WrongMasterException e) {
            throw new VaultCorruptedException("The data key of the backup does not open", e);
        }
        Snapshot snapshot = copy.loadSnapshot();
        byte[] plaintext = openRecord(rk, Manifest.AAD, snapshot.manifest(), "The manifest of the backup");
        Manifest.of(0, copied.headerDigest(), snapshot.keyring(), snapshot.entries(), snapshot.secrets()).verify(plaintext);
    }

    /** A copy of a format 2 or 3 vault: its check record opens with the old record key and its manifest verifies. */
    private static void verifyLegacyCopy(VaultRepository copy, int format, Secret oldRecordKey) {
        Metadata copied = copy.loadMetadata().orElseThrow(() -> new VaultCorruptedException("The backup has no vault data"));
        if (copied.version() != format) {
            throw new VaultCorruptedException("The backup has another format");
        }
        byte[] check = openRecord(oldRecordKey, LEGACY_CHECK_AAD, copied.legacyCheckRecord(), "The check record of the backup");
        try {
            if (!MessageDigest.isEqual(check, LEGACY_CHECK_PLAINTEXT)) {
                throw new VaultCorruptedException("The check record of the backup differs");
            }
        } finally {
            wipe(check);
        }
        Snapshot snapshot = copy.loadSnapshot();
        Manifest.verifyLegacy(openRecord(oldRecordKey, Manifest.AAD, snapshot.manifest(), "The manifest of the backup"),
                snapshot.entries());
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
        closeAll(dataKey, recordKey);
        dataKey = null;
        recordKey = null;
        slots.clear();
        slotMetas.clear();
        stateRecord = null;
        state = null;
        entries.clear();
        secretRecords.clear();
        keyringRecord = null;
        keyringIds.clear();
        manifest = null;
        metadata = stored;
        unlockReadOnly = null;
        formatUpdate = null;
        recovering = false; // an unfinished recover flow is abandoned: nothing was written
        unlockedAt = null;
        discardPendingCode();
    }

    /** Everything read and verified on unlock; slots, metas and state only for format 6 (else empty and null). */
    private record Loaded(Manifest manifest, Map<UUID, StoredEntry> entries, Map<UUID, byte[]> secrets,
                          byte[] keyring, Set<KeyId> keyringIds, List<Slot> slots, Map<String, SlotMeta> metas,
                          byte[] stateRecord, VaultState state) {

        static Loaded format5(Manifest manifest, Map<UUID, StoredEntry> entries, Map<UUID, byte[]> secrets,
                              byte[] keyring, Set<KeyId> keyringIds) {
            return new Loaded(manifest, entries, secrets, keyring, keyringIds, List.of(), Map.of(), null, null);
        }
    }

    private void install(Secret dk, Secret rk, Loaded loaded) {
        this.unlockedAt = Instant.now();
        this.dataKey = dk;
        this.recordKey = rk;
        this.manifest = loaded.manifest();
        this.entries.putAll(loaded.entries());
        this.secretRecords.putAll(loaded.secrets());
        this.keyringRecord = loaded.keyring();
        this.keyringIds.addAll(loaded.keyringIds());
        this.slots.addAll(loaded.slots());
        this.slotMetas.putAll(loaded.metas());
        this.stateRecord = loaded.stateRecord();
        this.state = loaded.state();
    }

    /** Format 6: verifies the manifest over every record, then the slots, metas, state and entries. */
    private Loaded loadSlots(Secret rk, Snapshot snapshot) {
        requireCanonicalIds(snapshot.entries().keySet(), "Entry");
        requireCanonicalIds(snapshot.secrets().keySet(), "Secret");
        byte[] plaintext = openRecord(rk, Manifest.AAD, snapshot.manifest(), "The vault manifest");
        Manifest actual = Manifest.ofSlots(0, snapshot.metadata().tokenHeaderDigest(), snapshot.keyring(), snapshot.state(),
                snapshot.slots(), snapshot.entries(), snapshot.secrets());
        Manifest verified = actual.withGeneration(actual.verify(plaintext));
        int masters = 0;
        int recoveries = 0;
        Map<String, SlotMeta> metas = new HashMap<>();
        for (Slot slot : snapshot.slots()) {
            if (slot.knownKind().isPresent()) {
                try {
                    slot.decodedParams();
                } catch (IllegalArgumentException e) {
                    throw new VaultCorruptedException("A slot of the vault is malformed", e);
                }
                masters += slot.knownKind().get() == SlotKind.MASTER ? 1 : 0;
                recoveries += slot.knownKind().get() == SlotKind.RECOVERY ? 1 : 0;
            }
            byte[] meta = openRecord(rk, slot.metaAad(), slot.meta(), "The meta record of a slot");
            try {
                metas.put(slot.idHex(), SlotMeta.parse(meta));
            } catch (IllegalArgumentException e) {
                throw new VaultCorruptedException("The meta record of a slot cannot be read", e);
            } finally {
                wipe(meta);
            }
        }
        if (masters > 1 || recoveries > 1) {
            throw new VaultCorruptedException("The vault has more than one master or recovery slot");
        }
        byte[] stateJson = openRecord(rk, VaultState.AAD, snapshot.state(), "The vault state");
        VaultState vaultState;
        try {
            vaultState = VaultState.parse(stateJson);
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("The vault state cannot be read", e);
        } finally {
            wipe(stateJson);
        }
        Loaded records = loadEntries(rk, snapshot, snapshot.metadata(), verified);
        return new Loaded(verified, records.entries(), records.secrets(), records.keyring(), records.keyringIds(),
                snapshot.slots(), metas, snapshot.state(), vaultState);
    }

    /** Formats 4 and 5: verifies the manifest against the snapshot, then the entries. */
    private Loaded load5(Secret rk, Snapshot snapshot, Metadata header) {
        requireCanonicalIds(snapshot.entries().keySet(), "Entry");
        requireCanonicalIds(snapshot.secrets().keySet(), "Secret");
        byte[] plaintext = openRecord(rk, Manifest.AAD, snapshot.manifest(), "The vault manifest");
        Manifest actual = Manifest.of(0, header.headerDigest(), snapshot.keyring(), snapshot.entries(), snapshot.secrets());
        Manifest verified = actual.withGeneration(actual.verify(plaintext));
        return loadEntries(rk, snapshot, header, verified);
    }

    /** Decodes the entries (the manifest is verified already) and checks every reference. */
    private Loaded loadEntries(Secret rk, Snapshot snapshot, Metadata header, Manifest verified) {
        Map<UUID, StoredEntry> loaded = new HashMap<>();
        for (Map.Entry<String, byte[]> row : snapshot.entries().entrySet()) {
            UUID id = UUID.fromString(row.getKey()); // checked by the caller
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
            if (!ids.containsAll(foreignKeys(entry, header))) {
                throw new VaultCorruptedException("The keyring lacks the key of an imported token of entry " + entry.id());
            }
        }
        return Loaded.format5(verified, loaded, secrets, snapshot.keyring(), ids);
    }

    // ------------------------------------------------------------------ migration of formats 2 to 4

    /**
     * Migrates a version 2 or 3 vault on its first unlock. Nothing is written unless the master
     * (and key file) open the old check record, the old manifest verifies, every entry decrypts
     * and the backup verified; without an update (read-only) the migrated state is used in memory.
     */
    private void unlockLegacy(Secret master, KeyFile keyFile) throws WrongMasterException {
        boolean withKeyFile = requiresKeyFile();
        int fromFormat = metadata.version();
        Secret vaultKey = kdf.deriveKey(master, metadata.kekSalt(), metadata.kdf());
        Secret oldRecordKey = null;
        Secret uk = null;
        byte[] keys = new byte[0];
        Rekeyed rekeyed = null;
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
            ReadOnly blocked = updateBlocker();
            byte[] kekSalt;
            if (blocked == null) {
                kekSalt = randomBytes(Token.SALT_LENGTH); // fresh: KEK != VK in the file
                try (Secret kek = kdf.deriveKey(master, kekSalt, metadata.kdf())) {
                    uk = withKeyFile ? keyFile.unlockKey(kek) : copyOf(kek);
                }
            } else {
                // read-only: the migrated state exists in memory only and is never written, so the old
                // salt may stay the kek salt (KEK = VK): no further Argon2id run on every read-only unlock
                kekSalt = oldSalt;
                uk = withKeyFile ? keyFile.unlockKey(vaultKey) : copyOf(vaultKey);
            }
            rekeyed = rekey(kekSalt, uk, migrated, null, Map.of(), keys, vaultKey, oldSalt, generation);

            Path backup = null;
            if (blocked == null) {
                try {
                    Secret checkKey = oldRecordKey;
                    backup = backupBeforeUpdate(fromFormat, generation, snapshot.manifest(),
                            copy -> verifyLegacyCopy(copy, fromFormat, checkKey));
                } catch (VaultStorageException e) {
                    blocked = updateFailed(fromFormat, e);
                }
            }
            if (blocked != null) { // read-only: the migrated state in memory, nothing written
                this.metadata = rekeyed.metadata();
                install(rekeyed.dataKey(), rekeyed.recordKey(), rekeyed.loaded());
                done = true;
                unlockReadOnly = locationReadOnly == null ? blocked : null;
                return;
            }
            byte[] sealedManifest = sealManifest(rekeyed.recordKey(), rekeyed.manifest());
            done = true; // commitMigration and updateToSlots own the keys from here on
            if (!commitMigration(fromFormat, rekeyed, sealedManifest)) {
                return; // installed read-only
            }
            updateToSlots(uk, rekeyed.dataKey(), rekeyed.recordKey(), rekeyed.loaded(), rekeyed.entryRecords(),
                    rekeyed.secretRows(), sealedManifest, fromFormat, backup);
        } finally {
            closeAll(vaultKey, oldRecordKey, uk);
            wipe(keys);
            if (!done && rekeyed != null) {
                closeAll(rekeyed.dataKey(), rekeyed.recordKey());
            }
        }
    }

    /**
     * Re-keys a version 4 vault after it was unlocked and verified: its data key may be VK of
     * an earlier migration, i.e. derivable from the old master and the token salt that was
     * stored in plain text. Takes ownership of {@code oldDataKey} and {@code oldRecordKey}.
     * No Argon2id run; nothing is written.
     */
    private Rekeyed rekeyVersion4(Secret uk, Secret oldDataKey, Secret oldRecordKey, Loaded loaded) {
        byte[] keys = null;
        try {
            keys = Keyring.open(oldRecordKey, loaded.keyring());
            return rekey(metadata.kekSalt(), uk, loaded.entries(), oldRecordKey, loaded.secrets(), keys,
                    oldDataKey, metadata.tokenSalt(), loaded.manifest().generation());
        } finally {
            wipe(keys);
            closeAll(oldDataKey, oldRecordKey);
        }
    }

    /** A vault sealed under new keys (format 5), ready to be written; nothing is written yet. */
    private record Rekeyed(Metadata metadata, Secret dataKey, Secret recordKey, Map<UUID, StoredEntry> entries,
                           Map<String, byte[]> entryRecords, Map<UUID, byte[]> secretRecords, byte[] keyring,
                           Set<KeyId> keyringIds, Manifest manifest) {

        Map<String, byte[]> secretRows() {
            return rowsOf(secretRecords);
        }

        Loaded loaded() {
            return Loaded.format5(manifest, entries, secretRecords, keyring, keyringIds);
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
            Metadata next = Metadata.format5(kekSalt, metadata.kdf(), wrapped, randomBytes(Token.SALT_LENGTH),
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

    // ------------------------------------------------------------------ slots, re-entry, master and key file

    /** The master slot of a slot list; empty if there is none or its parameters are not understood. */
    private static Optional<SlotParams.Master> masterParamsOf(List<Slot> list) {
        for (Slot slot : list) {
            if (slot.kind() == SlotKind.MASTER.code()) {
                try {
                    return slot.decodedParams().map(SlotParams.Master.class::cast);
                } catch (IllegalArgumentException e) {
                    return Optional.empty();
                }
            }
        }
        return Optional.empty();
    }

    /**
     * @throws NoMasterException       if the vault has no master slot
     * @throws VaultCorruptedException if it has more than one
     */
    private static Slot masterSlotOf(List<Slot> list) {
        Slot found = null;
        for (Slot slot : list) {
            if (slot.kind() == SlotKind.MASTER.code()) {
                if (found != null) {
                    throw new VaultCorruptedException("The vault has more than one master slot");
                }
                found = slot;
            }
        }
        if (found == null) {
            throw new NoMasterException();
        }
        return found;
    }

    private static SlotParams.Master masterParams(Slot slot) {
        try {
            return slot.decodedParams().map(SlotParams.Master.class::cast).orElseThrow(() -> new IllegalStateException(
                    "The master passphrase of this vault was set by a newer Hatchlock; install the latest version."));
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("The master slot of the vault is malformed", e);
        }
    }

    @Override
    public synchronized void verifyReEntry(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        switch (Objects.requireNonNull(reEntry, "reEntry")) {
            case ReEntry.Master master -> verifyMaster(master.passphrase(), master.keyFile());
        }
    }

    /**
     * The master (and key file) must open the vault's master slot, or in an older format its
     * wrapped data key, to the data key held: one Argon2id run, compared in constant time.
     */
    private void verifyMaster(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        Objects.requireNonNull(master, "master");
        Secret opened;
        if (metadata.hasSlots()) {
            Slot slot = masterSlotOf(slots);
            SlotParams.Master params = masterParams(slot);
            requireMatchingKeyFile(params, keyFile);
            opened = openMasterSlot(master, keyFile, slot, params);
        } else {
            requireMatchingKeyFile(keyFile);
            try (Secret kek = kdf.deriveKey(master, metadata.kekSalt(), metadata.kdf());
                 Secret uk = SlotKeys.master(kek, requiresKeyFile() ? keyFile : null)) {
                opened = openDataKey(uk, DATA_KEY_AAD, metadata.wrappedDataKey());
            }
        }
        try (opened) {
            if (!MessageDigest.isEqual(opened.bytes(), dataKey.bytes())) {
                throw new WrongMasterException(); // another vault's slot, or tampering
            }
        }
    }

    @Override
    public synchronized void setMaster(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(newMaster, "newMaster");
        ReEntry.Master entry = switch (Objects.requireNonNull(reEntry, "reEntry")) {
            case ReEntry.Master master -> master;
        };
        Slot old = masterSlotOf(slots);
        SlotParams.Master oldParams = masterParams(old);
        boolean sameMaster = MasterPassphrase.same(entry.passphrase(), newMaster);
        boolean sameKeyFile = oldParams.hasKeyFile()
                ? newKeyFile != null && MessageDigest.isEqual(newKeyFile.id(), oldParams.keyFileId())
                : newKeyFile == null;
        // Before any Argon2id run, on the canonical (NFC, UTF-8) encoding the KDF receives. Says
        // nothing about the stored master: refused whether or not the re-entry is the right one.
        if (sameMaster && sameKeyFile) {
            throw new SameMasterException();
        }
        requireMatchingKeyFile(oldParams, entry.keyFile());
        Secret kek = kdf.deriveKey(entry.passphrase(), oldParams.kekSalt(), oldParams.kdf());
        Secret newKek = null;
        try {
            try (Secret sk = SlotKeys.master(kek, oldParams.hasKeyFile() ? entry.keyFile() : null);
                 Secret opened = openDataKey(sk, old.aad(), old.wrapped())) {
                if (!MessageDigest.isEqual(opened.bytes(), dataKey.bytes())) {
                    throw new WrongMasterException();
                }
            }
            byte[] salt;
            KdfParameters parameters;
            if (sameMaster && oldParams.kdf().equals(metadata.kdf())) {
                // only the key file changes: KEK of this master and salt is the one just derived
                salt = oldParams.kekSalt();
                parameters = oldParams.kdf();
                newKek = Secret.wrap(kek.bytes().clone());
            } else {
                salt = randomBytes(Token.SALT_LENGTH);
                parameters = metadata.kdf();
                newKek = kdf.deriveKey(newMaster, salt, parameters);
            }
            Slot replacement = newMasterSlot(newKek, salt, parameters, newKeyFile, dataKey, recordKey);
            Change change = new Change();
            change.removeSlot(old);
            change.addSlot(replacement, new SlotMeta("", Instant.now(), null));
            change.commit();
        } finally {
            closeAll(kek, newKek);
        }
    }

    /** Before Argon2id: the key file given must be the vault's (its id), if the vault has one. */
    private void requireMatchingKeyFile(KeyFile keyFile) throws WrongKeyFileException {
        if (metadata.hasSlots()) {
            Optional<SlotParams.Master> params = masterParamsOf(metadata.slots());
            if (params.isPresent()) {
                requireMatchingKeyFile(params.get(), keyFile);
            }
            return;
        }
        if (metadata.keyFileId() == null) {
            return; // ignored, as documented
        }
        if (keyFile == null) {
            throw new KeyFileRequiredException();
        }
        if (!MessageDigest.isEqual(keyFile.id(), metadata.keyFileId())) {
            throw new WrongKeyFileException();
        }
    }

    private static void requireMatchingKeyFile(SlotParams.Master params, KeyFile keyFile) throws WrongKeyFileException {
        if (!params.hasKeyFile()) {
            return; // ignored, as documented
        }
        if (keyFile == null) {
            throw new KeyFileRequiredException();
        }
        if (!MessageDigest.isEqual(keyFile.id(), params.keyFileId())) {
            throw new WrongKeyFileException();
        }
    }

    // ------------------------------------------------------------------ recovery code

    /** The recovery slot of a slot list; empty if there is none. */
    private static Optional<Slot> recoverySlotOf(List<Slot> list) {
        Slot found = null;
        for (Slot slot : list) {
            if (slot.kind() == SlotKind.RECOVERY.code()) {
                if (found != null) {
                    throw new VaultCorruptedException("The vault has more than one recovery slot");
                }
                found = slot;
            }
        }
        return Optional.ofNullable(found);
    }

    private static SlotParams.Recovery recoveryParams(Slot slot) {
        try {
            return slot.decodedParams().map(SlotParams.Recovery.class::cast).orElseThrow(() -> new IllegalStateException(
                    "The recovery code of this vault was set by a newer Hatchlock; install the latest version."));
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("The recovery slot of the vault is malformed", e);
        }
    }

    /** The sequence number of the next recovery code: one more than the current one, 1 for the first. */
    private long nextRecoverySequence(List<Slot> list) {
        long current = recoverySlotOf(list).map(slot -> recoveryParams(slot).sequence()).orElse(0L);
        if (current >= 0xFFFF_FFFFL) {
            throw new IllegalStateException("The recovery code cannot be replaced any more (sequence number exhausted)");
        }
        return current + 1;
    }

    /**
     * A new recovery slot for {@code dk}: SK_R = HKDF-Expand(Argon2id(the code's 32 raw bytes, a new
     * salt, {@code parameters}), "…/vault/slot/recovery", 64); meta sealed under {@code rk}.
     */
    private Slot newRecoverySlot(RecoveryCode code, KdfParameters parameters, long sequence, Secret dk, Secret rk) {
        byte[] id = randomBytes(Slot.ID_LENGTH);
        SlotParams.Recovery params = new SlotParams.Recovery(randomBytes(Token.SALT_LENGTH), parameters, sequence);
        byte[] encoded = params.encode();
        byte[] wrapped;
        try (Secret sk = SlotKeys.recovery(kdf, code.secret(), params)) {
            wrapped = RecordCipher.seal(sk, Slot.aad(SlotKind.RECOVERY, id, encoded), dk.bytes(), random);
        }
        byte[] meta = RecordCipher.seal(rk, Slot.metaAad(id), new SlotMeta("", Instant.now(), null).encode(), random);
        return new Slot(id, SlotKind.RECOVERY.code(), encoded, wrapped, meta);
    }

    /** Offers a new code for {@code purpose}, replacing any offered before; the caller gets its text. */
    private RecoveryCodeOffer offer(Purpose purpose, long sequence) {
        discardPendingCode();
        RecoveryCode code = RecoveryCode.generate(random);
        int first = 1 + random.nextInt(RecoveryCode.GROUPS);
        int second;
        do {
            second = 1 + random.nextInt(RecoveryCode.GROUPS);
        } while (second == first);
        pendingCode = code;
        pendingPurpose = purpose;
        pendingFirstGroup = Math.min(first, second);
        pendingSecondGroup = Math.max(first, second);
        pendingSequence = sequence;
        return new RecoveryCodeOffer(code.text(), pendingFirstGroup, pendingSecondGroup, sequence);
    }

    private void discardPendingCode() {
        if (pendingCode != null) {
            pendingCode.close();
        }
        pendingCode = null;
        pendingPurpose = null;
    }

    /**
     * The code offered for {@code purpose}, confirmed by {@code confirmation} (the two groups, compared
     * as typed with the aliases); it stays offered until the caller commits or discards it.
     */
    private RecoveryCode confirmedCode(RecoveryConfirmation confirmation, Purpose... purposes) {
        Objects.requireNonNull(confirmation, "confirmation");
        if (pendingCode == null || !List.of(purposes).contains(pendingPurpose)) {
            throw new RecoveryCodeExpiredException();
        }
        switch (confirmation) {
            case RecoveryConfirmation.Printed printed -> {
                if (pendingPurpose != Purpose.CREATE) {
                    throw new IllegalArgumentException("Confirm the recovery code by typing two of its groups");
                }
            }
            case RecoveryConfirmation.Groups groups -> {
                boolean first = pendingCode.groupMatches(pendingFirstGroup, groups.first());
                boolean second = pendingCode.groupMatches(pendingSecondGroup, groups.second());
                if (!(first & second)) {
                    List<Integer> wrong = new ArrayList<>();
                    if (!first) {
                        wrong.add(pendingFirstGroup);
                    }
                    if (!second) {
                        wrong.add(pendingSecondGroup);
                    }
                    throw new RecoveryConfirmationException(wrong);
                }
            }
        }
        return pendingCode;
    }

    @Override
    public synchronized RecoveryCodeOffer offerRecoveryCode(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        requireKnownFormat();
        switch (state()) {
            case UNINITIALIZED -> {
                if (locationReadOnly != null) {
                    throw new VaultReadOnlyException(locationReadOnly);
                }
                return offer(Purpose.CREATE, 1);
            }
            case UNLOCKED -> {
                requireWritable();
                boolean due = recoveryCodeDue().isPresent();
                if (reEntry != null) {
                    verifyReEntry(reEntry);
                } else if (!due) {
                    throw new ReEntryRequiredException("A new recovery code replaces the current one: confirm it with your"
                            + " master passphrase.");
                } else if (unlockedAt == null || Instant.now().isAfter(unlockedAt.plus(MANDATORY_WITHOUT_REENTRY))) {
                    throw new ReEntryRequiredException("The vault was unlocked a while ago: confirm with your master"
                            + " passphrase to create its recovery code.");
                }
                return offer(due ? Purpose.MANDATORY : Purpose.REGENERATE, nextRecoverySequence(slots));
            }
            default -> throw new IllegalStateException("The vault is " + state().name().toLowerCase(java.util.Locale.ROOT));
        }
    }

    @Override
    public synchronized void commitRecoveryCode(RecoveryConfirmation confirmation) {
        requireUnlocked();
        requireWritable();
        RecoveryCode code = confirmedCode(confirmation, Purpose.MANDATORY, Purpose.REGENERATE);
        Purpose purpose = pendingPurpose;
        Slot old = recoverySlotOf(slots).orElse(null);
        Slot slot = newRecoverySlot(code, metadata.kdf(), pendingSequence, dataKey, recordKey);
        Change change = new Change();
        if (old != null) {
            change.removeSlot(old);
        }
        change.addSlot(slot, new SlotMeta("", Instant.now(), null));
        if (state.recoveryCodeRequiredSince().isPresent()) {
            change.setState(state.recoveryCodeCommitted());
        }
        try {
            change.commit();
        } catch (VaultStorageException e) {
            discardPendingCode(); // never stored: it opens nothing
            String cause = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            if (purpose == Purpose.MANDATORY) {
                unlockReadOnly = recoveryCodeNotSaved(cause);
                throw new RecoveryCodeNotSavedException("The recovery code could not be saved (" + cause + "). The code"
                        + " shown was not stored and opens nothing. Destroy the sheet you just wrote; it does not open the"
                        + " vault. The vault is open read-only for now;"
                        + " unlock it again to create its recovery code.", e);
            }
            throw new RecoveryCodeNotSavedException("The new recovery code could not be saved (" + cause + "). The code"
                    + " shown was not stored and opens nothing: destroy the sheet you just wrote. Your previous recovery"
                    + " code stays valid.", e);
        }
        discardPendingCode();
    }

    private static ReadOnly recoveryCodeNotSaved(String cause) {
        return new ReadOnly(ReadOnly.Reason.RECOVERY_CODE_NOT_SAVED, "The recovery code of this vault could not be saved ("
                + cause + "), so it is open read-only for now. Lock it and unlock it again to create its recovery code.");
    }

    @Override
    public synchronized RecoveryCodeOffer startRecovery(char[] code) throws WrongRecoveryCodeException {
        requireKnownFormat();
        Objects.requireNonNull(code, "code");
        if (metadata == null) {
            throw new IllegalStateException("The vault has not been created yet");
        }
        if (dataKey != null) {
            throw new IllegalStateException("Lock the vault before you recover it");
        }
        Optional<ReadOnly> readOnly = readOnly();
        if (readOnly.isPresent()) {
            throw new VaultReadOnlyException(readOnly.get()); // the flow ends with a write
        }
        if (!metadata.hasSlots() || recoverySlotOf(metadata.slots()).isEmpty()) {
            throw new NoRecoveryCodeException();
        }
        Secret dk = null;
        Secret rk = null;
        boolean done = false;
        try (RecoveryCode typed = RecoveryCode.parse(code)) { // the checksum before any Argon2id run
            Snapshot snapshot = repository.loadSnapshot();
            Slot slot = recoverySlotOf(snapshot.slots()).orElseThrow(NoRecoveryCodeException::new);
            SlotParams.Recovery params = recoveryParams(slot); // Argon2id parameters within bounds
            try (Secret sk = SlotKeys.recovery(kdf, typed.secret(), params)) {
                dk = openDataKey(sk, slot.aad(), slot.wrapped());
            } catch (WrongMasterException e) {
                throw new WrongRecoveryCodeException();
            }
            rk = recordKeyOf(dk);
            Loaded loaded = loadSlots(rk, snapshot);
            this.stored = snapshot.metadata();
            this.metadata = snapshot.metadata();
            install(dk, rk, loaded);
            done = true;
            recovering = true;
            unlockReadOnly = slots.stream().allMatch(SqliteVault::understood) ? null : newerSlot();
            if (unlockReadOnly != null) {
                ReadOnly refused = unlockReadOnly;
                lockVault();
                throw new VaultReadOnlyException(refused);
            }
            return offer(Purpose.RECOVER, nextRecoverySequence(slots));
        } finally {
            if (!done) {
                closeAll(dk, rk);
            }
        }
    }

    @Override
    public synchronized void finishRecovery(Secret newMaster, KeyFile newKeyFile, RecoveryConfirmation confirmation) {
        if (state() != State.RECOVERING) {
            throw new IllegalStateException("The vault is not being recovered");
        }
        Objects.requireNonNull(newMaster, "newMaster");
        RecoveryCode code = confirmedCode(confirmation, Purpose.RECOVER); // typed groups only; before any Argon2id run
        byte[] salt = randomBytes(Token.SALT_LENGTH);
        KdfParameters parameters = metadata.kdf();
        try (Secret kek = kdf.deriveKey(newMaster, salt, parameters)) {
            Slot master = newMasterSlot(kek, salt, parameters, newKeyFile, dataKey, recordKey);
            Slot recovery = newRecoverySlot(code, parameters, pendingSequence, dataKey, recordKey);
            Change change = new Change();
            for (Slot slot : slots) {
                if (slot.kind() == SlotKind.MASTER.code() || slot.kind() == SlotKind.RECOVERY.code()) {
                    change.removeSlot(slot);
                }
            }
            change.addSlot(master, new SlotMeta("", Instant.now(), null));
            change.addSlot(recovery, new SlotMeta("", Instant.now(), null));
            if (state.recoveryCodeRequiredSince().isPresent()) {
                change.setState(state.recoveryCodeCommitted());
            }
            change.commit(); // one transaction; on failure nothing changed and the flow can be retried or abandoned
        }
        recovering = false;
        discardPendingCode();
    }

    @Override
    public synchronized Optional<Instant> recoveryCodeDue() {
        if (state() != State.UNLOCKED || !metadata.hasSlots() || readOnly().isPresent()
                || recoverySlotOf(slots).isPresent()) {
            return Optional.empty();
        }
        // a vault without recovery slot always has the date (the slot policy); without it, the grace period is over
        return Optional.of(state == null ? Instant.EPOCH : state.recoveryCodeRequiredSince().orElse(Instant.EPOCH));
    }

    @Override
    public synchronized Optional<RecoveryCodeInfo> recoveryCode() {
        if (state() != State.UNLOCKED || !metadata.hasSlots()) {
            return Optional.empty();
        }
        return recoverySlotOf(slots).flatMap(slot -> {
            try {
                return slot.decodedParams().map(params -> new RecoveryCodeInfo(((SlotParams.Recovery) params).sequence(),
                        slotMetas.get(slot.idHex()) == null ? null : slotMetas.get(slot.idHex()).created()));
            } catch (IllegalArgumentException e) {
                return Optional.empty();
            }
        });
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
        requireWritable();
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
        requireWritable();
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
        requireWritable();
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

    /** Names the item by its 1-based position and source line; the message never contains a password. */
    private static IllegalArgumentException itemFailed(int index, ImportItem item, IllegalArgumentException cause) {
        String where = "Item " + (index + 1) + (item.line() > 0 ? " (line " + item.line() + ")" : "");
        return new IllegalArgumentException(where + ": " + cause.getMessage(), cause);
    }

    @Override
    public synchronized Entry importToken(EntryDraft draft, Token token) {
        try {
            return importToken(draft, token, null);
        } catch (WrongMasterException | WrongKeyFileException e) {
            throw new IllegalStateException("unreachable without a master", e);
        }
    }

    @Override
    public synchronized Entry importToken(EntryDraft draft, Token token, ReEntry.Master reEntry)
            throws WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(draft, "draft");
        Objects.requireNonNull(token, "token");
        KeyId keyId = KeyId.of(token);
        if (isOwn(token, metadata) || keyringIds.contains(keyId)) {
            Change change = new Change();
            Entry entry = change.insertGenerated(draft, token);
            change.commit();
            return entry;
        }
        requireNoSlotSalt(token);
        if (reEntry == null) {
            throw new MasterRequiredException();
        }
        Set<KeyId> needed = new HashSet<>();
        entries.values().forEach(entry -> needed.addAll(foreignKeys(entry, metadata)));
        needed.retainAll(keyringIds);
        if (needed.size() >= Keyring.MAX_IMPORTED_KEYS) {
            throw new IllegalStateException(Keyring.fullMessage());
        }
        // a mistyped master must not put a wrong key into the vault: the master slot confirms it first
        verifyMaster(reEntry.passphrase(), reEntry.keyFile());
        byte[] opened = Keyring.open(recordKey, keyringRecord);
        byte[] keys = null;
        byte[] extended = null;
        try (Secret key = kdf.deriveKey(reEntry.passphrase(), token.salt(), token.kdf())) {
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

    /**
     * A token whose salt and parameters are those of a slot's Argon2id (the master slot's kek salt,
     * a recovery slot's salt) would make the import derive that slot's key from the master and store
     * it in the keyring, where it no longer depends on the master: refused (a crafted token; real
     * tokens have random salts of their own).
     */
    private void requireNoSlotSalt(Token token) {
        for (Slot slot : slots) {
            Optional<SlotParams> params;
            try {
                params = slot.decodedParams();
            } catch (IllegalArgumentException e) {
                continue;
            }
            boolean clash = switch (params.orElse(null)) {
                case SlotParams.Master master -> Arrays.equals(master.kekSalt(), token.salt());
                case SlotParams.Recovery recovery -> Arrays.equals(recovery.salt(), token.salt());
                case null, default -> false;
            };
            if (clash) {
                throw new IllegalArgumentException("This token cannot be imported: its salt is one of the vault's own keys.");
            }
        }
        if (!metadata.hasSlots() && metadata.kekSalt() != null && Arrays.equals(metadata.kekSalt(), token.salt())) {
            throw new IllegalArgumentException("This token cannot be imported: its salt is one of the vault's own keys.");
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
        requireWritable();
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
        requireWritable();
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
        requireWritable();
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
        requireWritable();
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
    private static Set<KeyId> foreignKeys(StoredEntry entry, Metadata vault) {
        Set<KeyId> ids = new HashSet<>();
        for (Token token : tokensOf(entry.entry())) {
            if (!isOwn(token, vault)) {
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
        private final List<Slot> addedSlots = new ArrayList<>();
        private final Map<String, SlotMeta> addedMetas = new HashMap<>();
        private final Set<String> removedSlots = new HashSet<>();
        private VaultState newState;
        private byte[] newStateRecord;
        /** tests only ({@link #addRawSlotForTest}) */
        private boolean skipPolicy;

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

        void addSlot(Slot slot, SlotMeta meta) {
            write.insertedSlots.add(slot);
            next = next.withSlot(slot);
            addedSlots.add(slot);
            addedMetas.put(slot.idHex(), meta);
        }

        void removeSlot(Slot slot) {
            write.deletedSlots.add(slot.id());
            next = next.withoutSlot(slot.idHex());
            removedSlots.add(slot.idHex());
        }

        /** Rewrites the state record; keys this version does not know stay as they are ({@link VaultState}). */
        void setState(VaultState value) {
            newState = value;
            newStateRecord = RecordCipher.seal(recordKey, VaultState.AAD, value.encode(), random);
            write.state = newStateRecord;
            next = next.withState(newStateRecord);
        }

        void commit() {
            requireWritable();
            pruneKeyring();
            List<Slot> nextSlots = slots;
            if (!addedSlots.isEmpty() || !removedSlots.isEmpty()) {
                nextSlots = new ArrayList<>();
                for (Slot slot : slots) {
                    if (!removedSlots.contains(slot.idHex())) {
                        nextSlots.add(slot);
                    }
                }
                nextSlots.addAll(addedSlots);
                VaultState effective = newState != null ? newState : state;
                if (!skipPolicy) {
                    SlotPolicy.check(nextSlots, effective.recoveryCodeRequiredSince().isPresent());
                }
            }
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
            if (nextSlots != slots) {
                List<Slot> copy = List.copyOf(nextSlots);
                slots.clear();
                slots.addAll(copy);
                removedSlots.forEach(slotMetas::remove);
                slotMetas.putAll(addedMetas);
                stored = stored.withSlots(copy);
                metadata = stored;
            }
            if (newState != null) {
                state = newState;
                stateRecord = newStateRecord;
            }
            manifest = committed;
        }

        /** Removes keys no entry needs any more (deleted entries, tokens dropped from the history). */
        private void pruneKeyring() {
            Set<KeyId> current = newKeyringIds != null ? newKeyringIds : keyringIds;
            Set<KeyId> needed = new HashSet<>();
            for (Map.Entry<UUID, StoredEntry> entry : entries.entrySet()) {
                if (!removedEntries.contains(entry.getKey()) && !putEntries.containsKey(entry.getKey())) {
                    needed.addAll(foreignKeys(entry.getValue(), metadata));
                }
            }
            putEntries.values().forEach(entry -> needed.addAll(foreignKeys(entry, metadata)));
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

    /**
     * @throws VaultReadOnlyException if the vault is read-only
     */
    private void requireWritable() {
        Optional<ReadOnly> readOnly = readOnly();
        if (readOnly.isPresent()) {
            throw new VaultReadOnlyException(readOnly.get());
        }
        if (stored == null || !stored.hasSlots() || !metadata.hasSlots()) {
            throw new VaultReadOnlyException(notInteractive(stored == null ? 0 : stored.version()));
        }
    }

    // ------------------------------------------------------------------ test hooks

    /** Test hook: the write generation of the manifest, -1 while not unlocked. */
    synchronized long generationForTest() {
        return manifest == null ? -1 : manifest.generation();
    }

    /** Test hook: all keys currently held (DK, RK); the master and the key encryption key are never kept. */
    synchronized List<Secret> secretsForTest() {
        List<Secret> secrets = new ArrayList<>();
        for (Secret secret : new Secret[] {dataKey, recordKey}) {
            if (secret != null) {
                secrets.add(secret);
            }
        }
        return secrets;
    }

    /**
     * Test hook: runs inside the migration transactions right before their commit (fault
     * injection), with the format they write: 5 (from 2 to 4) or 6.
     */
    synchronized void beforeMigrationCommitForTest(java.util.function.IntConsumer hook) {
        repository.beforeMigrationCommitForTest(hook);
    }

    /** Test hook: the verified state record's content while unlocked (format 6). */
    synchronized VaultState stateForTest() {
        return state;
    }

    /** Test hook: rewrites the state record through the ordinary write path (concept 15.7, rule 3). */
    synchronized void rewriteStateForTest(VaultState next) {
        requireUnlocked();
        Change change = new Change();
        change.setState(next);
        change.commit();
    }

    /**
     * Test hook: adds a slot as a later version could write it, through the ordinary write path
     * (manifest included) but without the slot policy, which refuses kinds this version does not know.
     */
    synchronized Slot addRawSlotForTest(byte[] id, int kind, byte[] params, byte[] wrapped) {
        requireUnlocked();
        SlotMeta meta = new SlotMeta("from a later version", null, null);
        Slot slot = new Slot(id, kind, params, wrapped, RecordCipher.seal(recordKey, Slot.metaAad(id), meta.encode(), random));
        Change change = new Change();
        change.addSlot(slot, new SlotMeta("", null, null));
        change.skipPolicy = true;
        change.commit();
        return slot;
    }

    /**
     * Test hook: a slot of {@code kind} with these parameters that wraps nothing usable (its wrap is
     * sealed under a random key) and a meta record under this vault's record key.
     */
    synchronized Slot slotForTest(SlotKind kind, byte[] params) {
        requireUnlocked();
        byte[] id = randomBytes(Slot.ID_LENGTH);
        byte[] wrapped;
        try (Secret key = Secret.wrap(randomBytes(DATA_KEY_LENGTH))) {
            wrapped = RecordCipher.seal(key, Slot.aad(kind, id, params), randomBytes(DATA_KEY_LENGTH), random);
        }
        byte[] meta = RecordCipher.seal(recordKey, Slot.metaAad(id), new SlotMeta("test", Instant.now(), null).encode(), random);
        return new Slot(id, kind.code(), params, wrapped, meta);
    }

    /** Test hook: removes and adds slots in one transaction through the ordinary write path, with the slot policy. */
    synchronized void changeSlotsForTest(List<Slot> removed, List<Slot> added) {
        requireUnlocked();
        Change change = new Change();
        removed.forEach(change::removeSlot);
        for (Slot slot : added) {
            change.addSlot(slot, SlotMeta.parse(openRecord(recordKey, slot.metaAad(), slot.meta(), "The slot meta")));
        }
        change.commit();
    }

    /** Test hook: pretends the last unlock happened at {@code when}. */
    synchronized void unlockedAtForTest(Instant when) {
        requireUnlocked();
        unlockedAt = when;
    }

    /** Test hook: the verified slots while unlocked. */
    synchronized List<Slot> slotsForTest() {
        return List.copyOf(slots);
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
        State current = state();
        if (current != State.UNLOCKED) {
            throw new IllegalStateException("The vault is " + current.name().toLowerCase());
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
