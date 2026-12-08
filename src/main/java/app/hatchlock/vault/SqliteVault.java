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
import app.hatchlock.token.TokenCodec;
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
import java.util.LinkedHashSet;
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
 * {@link VaultService} backed by a SQLite file in vault format 7 (docs/vault-format-7.md).
 * <pre>
 *   DK        = 64 random bytes, created once per vault                 data key
 *   slot      = seal(SK, "vault-slot/…", DK), one per key slot           see {@link Slot}, {@link SlotKeys}
 *   SK_M      = Argon2id(master, kek salt, parameters), with the key file mixed in if the slot has one
 *   RK        = HKDF-Expand(DK, "seed-perm-pw-mgr/v1/vault/record-key", 64)
 *   entry     = RecordCipher.seal(RK, entry id, entry JSON version 2)              see {@link EntryV2Codec}, {@link LoginView}
 *   secret    = RecordCipher.seal(RK, entry id + "/secret/" + secret id, UTF-8(stored password or hidden value))
 *   tombstone = RecordCipher.seal(RK, "tombstone/" + entry id, JSON)               see {@link Tombstone}
 *   header    = RecordCipher.seal(RK, "attachment/" + entry id + "/" + id, JSON)  see {@link AttachmentHeader}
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
 * <b>Entries.</b> The public API speaks of logins ({@link Entry}, {@link EntryDraft}); in format 7 each
 * is a view of an entry JSON version 2 ({@link LoginView}): the title is the site, the first URL the url.
 * A write through this API changes only those values and keeps every other value of the entry
 * (further URLs, fields, tags, {@code ext}, {@code crit}, ...); {@code rev} and {@code updated} change
 * exactly when the content does. Entries this version must not change (an unknown kind, a non-empty
 * {@code crit}, and for now every kind but {@code login}) are listed, but changing them throws
 * {@link EntryReadOnlyException}. Deleting an entry purges it at once (<i>delete for good</i>): its
 * secrets and attachments go, and a tombstone takes its id (docs/vault-format-7.md, 13.2).
 * {@link #moveToTrash} keeps an entry but hides it from the list, search and duplicate checks; an
 * interactive unlock purges the entries trashed more than 30 days before, in one transaction.
 * <p>
 * <b>Older formats.</b> Vaults of formats 2 to 6 are updated to 7 by an unlock that may do so
 * (interactive, a file that is neither a copy under {@code backups/} or {@code .trash/} nor on a
 * read-only medium): first a verified backup ({@link PreUpdateBackup}), then the existing
 * migration of formats 2 and 3 (and the re-key of format 4) to format 5 in one transaction, then
 * 5 to 6 in a second one, then 6 to 7 (after a verified backup of the format 6 file) in a third
 * one; a vault of format 6 takes only the last step. Otherwise, or if any step fails, the vault is
 * opened read-only in the format it has then ({@link #readOnly()}); the next unlock tries again. Formats 2 to 4 are then read
 * through the migrated state in memory, nothing of which is written. Vaults of versions 2 and 3
 * get a <em>new random</em> DK on that migration, and version 4 is re-keyed once, so that no
 * plain-text salt leads to a key that verifies a record (DESIGN.md 9.9).
 * <p>
 * <b>Recovery of a format 6 vault.</b> The recover flow updates a format 6 vault first, as an unlock
 * does. If that update fails, the flow still goes on and writes the new master and recovery slots in
 * format 6, the one exception to "format 6 is never written" (losing access is worse); the vault then
 * opens read-only in format 6 and the next interactive unlock tries the update again.
 * <p>
 * <b>Rollback and deletion.</b> Every write replaces the changed records and the
 * {@link Manifest} in one SQLite transaction and increments the generation. The manifest
 * covers every record of the file: slots (id, kind, parameters, wrap, meta), state, keyring,
 * entries, secrets, tombstones, attachment headers, chunk ids and the plain token parameters. Every
 * write transaction begins with {@code BEGIN IMMEDIATE} and is aborted if the file's manifest record
 * is not the one this instance last verified or wrote (another writer). On unlock it must verify and describe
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
    /** format 7, while unlocked: the manifest record as last verified or written, which every write expects */
    private byte[] manifestRecord;
    /** format 7, while unlocked: sealed tombstones and attachment headers by id, and the chunk count of each attachment */
    private final Map<String, byte[]> tombstoneRecords = new HashMap<>();
    private final Map<String, byte[]> attachmentRecords = new HashMap<>();
    private final Map<String, AttachmentHeader> attachmentHeaders = new HashMap<>();
    /** the update of the format done by the last unlock; null if none */
    private FormatUpdate formatUpdate;
    /** a folder the user chose for the backup before the update ({@link #updateFormat}); null: next to the vault */
    private Path backupFolderOverride;
    /** the recover flow: the data key was opened with the recovery code; only finishRecovery and lock are possible */
    private boolean recovering;
    /**
     * the recover flow of a format 6 vault whose update to 7 failed: why (the vault is read-only in format 6
     * once the flow is finished); null otherwise
     */
    private ReadOnly recoveryUpdateFailure;
    /** when the keys were installed by the last unlock (or creation); null while locked */
    private Instant unlockedAt;
    /**
     * How long after the unlock the mandatory recovery code needs no re-entry: right after the unlock
     * the master was just typed; later someone at an unattended session could create a code they keep.
     */
    static final java.time.Duration MANDATORY_WITHOUT_REENTRY = java.time.Duration.ofMinutes(5);
    /** The wall clock of the re-prompt window ({@link #REPROMPT_WINDOW}); replaceable in tests. */
    private java.time.InstantSource wallClock = java.time.InstantSource.system();
    /** When the last re-entry opened the entries with the re-prompt flag; null: closed (also after every lock). */
    private Instant repromptOpened;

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
        if (stored != null && stored.version() < VaultRepository.SCHEMA_VERSION && !interactive) {
            return Optional.of(notInteractive(stored.version()));
        }
        if (metadata != null && metadata.hasSlots() && metadata.slots().stream().anyMatch(slot -> !understood(slot))) {
            return Optional.of(newerSlot());
        }
        return Optional.empty();
    }

    /** The copies saved before an update of the format that the state record lists (unlocked format 6 or 7). */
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
            Metadata created = Metadata.format7(tokenSalt, parameters, now, List.of(masterSlot, recoverySlot));
            SlotPolicy.check(created.slots(), false);
            Manifest initialManifest = Manifest.of7(0, created.tokenHeaderDigest(), keyring, sealedState,
                    created.slots(), Map.of(), Map.of(), Map.of(), Map.of(), List.of());
            byte[] sealedManifest = sealManifest(rk, initialManifest);
            repository.create(created, keyring, sealedState, sealedManifest);
            this.stored = created;
            this.metadata = created;
            Map<String, SlotMeta> metas = new HashMap<>();
            for (Slot slot : created.slots()) {
                metas.put(slot.idHex(), SlotMeta.parse(openRecord(rk, slot.metaAad(), slot.meta(), "The slot meta")));
            }
            install(dk, rk, new Loaded(initialManifest, Map.of(), Map.of(), keyring, Set.of(), created.slots(), metas,
                    sealedState, initial, Map.of(), Map.of(), Map.of(), sealedManifest));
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
        if (metadata.version() == VaultRepository.SCHEMA_VERSION && stored.version() == VaultRepository.SCHEMA_VERSION) {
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

    /**
     * Formats 6 and 7: opens the master slot, then reads and verifies every record (format 7: the
     * bounds in SQL first, docs/vault-format-7.md 18.2). A vault of format 6 is then updated to 7 if
     * it may be ({@link #updateFrom6}).
     */
    private void unlockSlots(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        boolean current = metadata.version() == VaultRepository.SCHEMA_VERSION;
        Snapshot snapshot = current ? null : repository.loadSnapshot();
        Slot masterSlot = masterSlotOf(current ? currentSlots() : snapshot.slots());
        SlotParams.Master params = masterParams(masterSlot);
        requireMatchingKeyFile(params, keyFile);
        Secret dk = openMasterSlot(master, keyFile, masterSlot, params);
        Secret rk = null;
        boolean done = false;
        try {
            rk = recordKeyOf(dk);
            if (!current) {
                Loaded loaded = loadSlots(rk, snapshot);
                this.stored = snapshot.metadata();
                this.metadata = snapshot.metadata();
                done = true; // updateFrom6 owns the keys from here on
                updateFrom6(dk, rk, loaded, snapshot.manifest(), VaultRepository.FORMAT_6, null);
                return;
            }
            Snapshot read = loadSnapshot7(rk);
            Loaded loaded = verify7(rk, read);
            requireSlotRead(loaded.slots(), masterSlot);
            this.stored = read.metadata();
            this.metadata = read.metadata();
            install(dk, rk, loaded);
            done = true;
            unlockReadOnly = slots.stream().allMatch(SqliteVault::understood) ? null : newerSlot();
            if (readOnly().isEmpty()) {
                repository.settleJournal(); // no unfinished transaction is left behind (rename, delete)
                if (interactive) {
                    purgeTrash(Instant.now()); // never on a non-interactive unlock (docs/vault-format-7.md, section 5)
                }
            }
        } finally {
            if (!done) {
                closeAll(dk, rk);
            }
        }
    }

    /**
     * Format 7: the slot that opened the data key is one of the slots the verifying transaction read
     * (and uses from then on); else the file changed in between (another writer), and the unlock fails.
     */
    private static void requireSlotRead(List<Slot> verified, Slot opened) {
        if (!verified.contains(opened)) {
            throw new VaultStorageException("The vault changed while it was being unlocked; try again.");
        }
    }

    /** Format 7: the slots as the file has them now, read after their bounds (and the vault row's) were checked in SQL. */
    private List<Slot> currentSlots() {
        return repository.loadSlots7();
    }

    /** Format 7: every row, read in one transaction after the bounds of step 0 (the manifest opened with {@code rk}). */
    private Snapshot loadSnapshot7(Secret rk) {
        return repository.loadSnapshot7(record -> Manifest.counts7(openRecord(rk, Manifest.AAD, record, "The vault manifest")));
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
        continueTo7(fromFormat, backup);
    }

    /**
     * After the update of an older format to 6 (installed): reads the format 6 file again, verifies it
     * as an unlock of format 6 would, and updates it to 7 ({@link #updateFrom6}) in a transaction of its
     * own. The verified backup of the original file, made before the first step, is the backup of the
     * whole update: the format 6 file in between is made from it by this version and verified, so no
     * second copy is written (and the state record lists the first one only). The update reported is
     * the whole one, from {@code fromFormat}.
     */
    private void continueTo7(int fromFormat, Path firstBackup) {
        Secret dk = dataKey;
        Secret rk = recordKey;
        dataKey = null; // the installed format 6 state is replaced; the keys go on
        recordKey = null;
        clearLoaded();
        boolean done = false;
        try {
            Snapshot snapshot = repository.loadSnapshot();
            Loaded loaded = loadSlots(rk, snapshot);
            this.stored = snapshot.metadata();
            this.metadata = snapshot.metadata();
            done = true; // updateFrom6 owns the keys from here on
            updateFrom6(dk, rk, loaded, snapshot.manifest(), fromFormat, firstBackup);
        } finally {
            if (!done) {
                closeAll(dk, rk);
                formatUpdate = null;
            }
        }
    }

    /**
     * The update of a verified format 6 vault to format 7 (docs/vault-format-7.md, section 20): only by
     * an interactive unlock of a writable vault whose slots this version all understands; a verified
     * backup ({@code <name>-before-format-7-…}; none if {@code firstBackup} is given), then one
     * transaction ({@link #commitUpdate7}). If it
     * may not or cannot be done, nothing is written and the vault is installed read-only in format 6;
     * the next unlock tries again. Takes ownership of {@code dk} and {@code rk}.
     *
     * @param fromFormat  the format the vault had before this unlock (6, or older if it was updated to 6 just now)
     * @param firstBackup the backup of an update to 6 just now (of the original file), else null
     */
    private void updateFrom6(Secret dk, Secret rk, Loaded loaded, byte[] manifestRecord6, int fromFormat, Path firstBackup) {
        boolean done = false;
        try {
            ReadOnly blocked = updateBlocker();
            if (blocked == null && !loaded.slots().stream().allMatch(SqliteVault::understood)) {
                blocked = newerSlot(); // a newer version's vault: never updated by this one (19)
            }
            if (blocked != null) {
                install(dk, rk, loaded);
                done = true;
                unlockReadOnly = locationReadOnly == null ? blocked : null;
                return;
            }
            Updated7 updated;
            Path backup;
            try {
                backup = firstBackup != null ? firstBackup : backupBeforeUpdate(VaultRepository.FORMAT_6,
                        loaded.manifest().generation(), manifestRecord6, copy -> verifyFormat6Copy(copy, rk));
                updated = commitUpdate7(rk, loaded, manifestRecord6, firstBackup != null ? null : backup, Instant.now());
            } catch (RuntimeException e) { // nothing was written: format 6 as it is on disk, read-only
                install(dk, rk, loaded);
                done = true;
                unlockReadOnly = updateFailed(VaultRepository.FORMAT_6, e);
                return;
            }
            this.stored = updated.metadata();
            this.metadata = updated.metadata();
            install(dk, rk, updated.loaded());
            done = true;
            unlockReadOnly = null;
            formatUpdate = new FormatUpdate(fromFormat, backup, updated.movedNotes());
            repository.settleJournal();
        } finally {
            if (!done) {
                closeAll(dk, rk);
            }
        }
    }

    /** The result of {@link #commitUpdate7}: the vault as written and verified, and the entries whose notes moved. */
    private record Updated7(Metadata metadata, Loaded loaded, List<String> movedNotes) {
    }

    /**
     * Above this byte count, counted with the largest password references an entry can ever get, the
     * update moves the notes into a hidden field: the record limit less 125 bytes for the changes that
     * the byte limit does not refuse (docs/vault-format-7.md, section 20, step 3).
     */
    static final int MAX_UPDATED_LENGTH = RecordCipher.MAX_PLAINTEXT_LENGTH - 125;

    /** The canonical length of an entry with a token as current password and a full history of tokens (20, step 3). */
    static int worstCaseLength(EntryV2 entry) {
        List<EntryV2.PasswordRef> history = java.util.Collections.nCopies(EntryV2Codec.MAX_HISTORY,
                EntryV2.PasswordRef.token(LoginView.SAMPLE_TOKEN));
        return EntryV2Codec.encode(new EntryV2(entry.kind(), entry.title(), entry.username(), entry.urls(),
                LoginView.SAMPLE_TOKEN, null, history, entry.notes(), entry.fields(), entry.attachments(), entry.tags(),
                entry.favorite(), entry.expires(), entry.reprompt(), entry.trashed(), entry.rev(), entry.created(),
                entry.updated(), entry.ext(), entry.crit())).length;
    }

    /** An entry of format 6 as format 7 writes it (section 20, step 2), before the notes rule of step 3. */
    static EntryV2 format7Entry(StoredEntry six) {
        Entry entry = six.entry();
        EntryDraft draft = entry.draft();
        List<EntryV2.PasswordRef> history = new ArrayList<>();
        for (int i = 0; i < entry.history().size(); i++) {
            Token token = entry.history().get(i).token();
            history.add(token != null ? EntryV2.PasswordRef.token(TokenCodec.encode(token))
                    : EntryV2.PasswordRef.secret(six.previousSecrets().get(i)));
        }
        return new EntryV2(EntryV2.LOGIN, draft.site(), draft.username(),
                draft.url().isEmpty() ? List.of() : List.of(new EntryV2.Url(draft.url())),
                entry.token() == null ? null : TokenCodec.encode(entry.token()), six.secret(), history, draft.notes(),
                List.of(), List.of(), List.of(), false, null, false, null, 1, entry.created(), entry.updated(),
                JsonValue.Obj.EMPTY, List.of());
    }

    /**
     * Section 20, steps 1 to 7: rewrites every entry (notes moved where the rule says so), keeps the
     * state record with the backup and the update appended, and writes the format 7 manifest
     * (generation + 1), all in one transaction ({@link VaultRepository#updateTo7}), which reads the
     * result back and verifies it as an unlock of format 7 does before it commits.
     *
     * @throws IllegalArgumentException naming the entry by its title if an entry cannot be written in
     *                                  format 7, or if the state record cannot be kept; nothing was written
     */
    private Updated7 commitUpdate7(Secret rk, Loaded six, byte[] manifestRecord6, Path backup, Instant now) {
        Map<String, byte[]> entryRows = new LinkedHashMap<>();
        Map<String, byte[]> movedSecrets = new LinkedHashMap<>();
        List<String> moved = new ArrayList<>();
        List<StoredEntry> ordered = new ArrayList<>(six.entries().values());
        ordered.sort(Comparator.comparing(StoredEntry::entry, ORDER));
        for (StoredEntry entry : ordered) {
            String title = entry.entry().draft().site();
            EntryV2 v2;
            try {
                v2 = format7Entry(entry);
                EntryDraft.encodedLength(v2.notes()); // valid UTF-16, also if the notes move
                if (worstCaseLength(v2) > MAX_UPDATED_LENGTH) {
                    UUID secretId = UUID.randomUUID();
                    byte[] utf8 = v2.notes().getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    try {
                        movedSecrets.put(secretId.toString(), RecordCipher.seal(rk, secretAad(entry.id(), secretId), utf8,
                                random));
                    } finally {
                        wipe(utf8);
                    }
                    EntryV2.Field notes = EntryV2.Field.hidden(UUID.randomUUID(), MOVED_NOTES_LABEL, "", secretId, "");
                    v2 = new EntryV2(v2.kind(), v2.title(), v2.username(), v2.urls(), v2.token(), v2.secret(),
                            v2.history(), "", List.of(notes), v2.attachments(), v2.tags(), v2.favorite(), v2.expires(),
                            v2.reprompt(), v2.trashed(), v2.rev(), v2.created(), v2.updated(), v2.ext(), v2.crit());
                    moved.add(title);
                }
                EntryV2Codec.checkReaderRules(v2); // step 7, with the title for the user
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("The entry \"" + title + "\" cannot be written in format "
                        + VaultRepository.SCHEMA_VERSION + " (" + e.getMessage() + ").", e);
            }
            entryRows.put(entry.id().toString(), sealEntry(rk, new StoredEntry(entry.entry(), entry.secret(),
                    entry.previousSecrets(), v2)));
            if (entry.id().equals(damageOnUpdate)) { // test hook: a record that does not open with its aad
                entryRows.put(entry.id().toString(), RecordCipher.seal(rk, aad(UUID.randomUUID()), EntryV2Codec.encode(v2),
                        random));
            }
        }
        byte[] stateJson = openRecord(rk, VaultState.AAD, six.stateRecord(), "The vault state");
        VaultState state;
        try {
            state = VaultState.parse(stateJson); // the literals of unknown keys as they were read
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("The state record of the vault cannot be kept in format "
                    + VaultRepository.SCHEMA_VERSION + " (" + e.getMessage() + ").", e);
        } finally {
            wipe(stateJson);
        }
        VaultState next = state.formatUpdated(VaultRepository.FORMAT_6, VaultRepository.SCHEMA_VERSION, now,
                backup == null ? null : new VaultState.Backup(backup.toString(), VaultRepository.FORMAT_6, now));
        byte[] stateRecord = RecordCipher.seal(rk, VaultState.AAD, next.encode(), random);
        Map<String, byte[]> secretRows = rowsOf(six.secrets());
        secretRows.putAll(movedSecrets);
        Metadata seven = stored.asFormat7();
        Manifest manifest7 = Manifest.of7(Math.addExact(six.manifest().generation(), 1), seven.tokenHeaderDigest(),
                six.keyring(), stateRecord, six.slots(), entryRows, secretRows, Map.of(), Map.of(), List.of());
        Loaded[] verified = new Loaded[1];
        Metadata[] written = new Metadata[1];
        repository.updateTo7(manifestRecord6, six.entries().size(), six.secrets().size(), six.slots().size(), entryRows,
                movedSecrets, stateRecord, sealManifest(rk, manifest7),
                record -> Manifest.counts7(openRecord(rk, Manifest.AAD, record, "The vault manifest")),
                snapshot -> {
                    try {
                        verified[0] = verify7(rk, snapshot);
                    } catch (VaultCorruptedException e) {
                        throw namingTheEntry(e, six.entries().values());
                    }
                    written[0] = snapshot.metadata();
                });
        return new Updated7(written[0], verified[0], moved);
    }

    /**
     * Step 7 of the update: a failure of the check before commit that concerns an entry names it by its
     * title, so that the user knows which one (section 20); other failures as they are.
     */
    private static RuntimeException namingTheEntry(VaultCorruptedException failure, java.util.Collection<StoredEntry> entries) {
        String message = failure.getMessage() == null ? "" : failure.getMessage();
        for (StoredEntry entry : entries) {
            if (message.contains(entry.id().toString())) {
                return new IllegalArgumentException("The entry \"" + entry.entry().draft().site() + "\" cannot be written"
                        + " in format " + VaultRepository.SCHEMA_VERSION + " (" + message + ").", failure);
            }
        }
        return failure;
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

    /** A copy of a format 6 vault: its manifest opens with the record key in hand and verifies over its rows. */
    private static void verifyFormat6Copy(VaultRepository copy, Secret rk) {
        Metadata copied = copy.loadMetadata().orElseThrow(() -> new VaultCorruptedException("The backup has no vault data"));
        if (copied.version() != VaultRepository.FORMAT_6) {
            throw new VaultCorruptedException("The backup has another format");
        }
        Snapshot snapshot = copy.loadSnapshot();
        byte[] plaintext = openRecord(rk, Manifest.AAD, snapshot.manifest(), "The manifest of the backup");
        Manifest.ofSlots(0, snapshot.metadata().tokenHeaderDigest(), snapshot.keyring(), snapshot.state(), snapshot.slots(),
                snapshot.entries(), snapshot.secrets()).verify(plaintext);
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
        clearLoaded();
        metadata = stored;
        unlockReadOnly = null;
        formatUpdate = null;
        recovering = false; // an unfinished recover flow is abandoned: nothing was written
        recoveryUpdateFailure = null;
        unlockedAt = null;
        repromptOpened = null; // any lock ends the re-prompt window
        discardPendingCode();
    }

    /** Everything that {@link #install} sets, back to the locked state (the keys are the caller's). */
    private void clearLoaded() {
        slots.clear();
        slotMetas.clear();
        stateRecord = null;
        state = null;
        entries.clear();
        secretRecords.clear();
        keyringRecord = null;
        keyringIds.clear();
        manifest = null;
        manifestRecord = null;
        tombstoneRecords.clear();
        attachmentRecords.clear();
        attachmentHeaders.clear();
    }

    /**
     * Everything read and verified on unlock; slots, metas and state only for formats 6 and 7 (else
     * empty and null); tombstones, attachment headers with their chunk counts and the manifest record
     * only for format 7 (else empty and null).
     */
    private record Loaded(Manifest manifest, Map<UUID, StoredEntry> entries, Map<UUID, byte[]> secrets,
                          byte[] keyring, Set<KeyId> keyringIds, List<Slot> slots, Map<String, SlotMeta> metas,
                          byte[] stateRecord, VaultState state, Map<String, byte[]> tombstones,
                          Map<String, byte[]> attachments, Map<String, AttachmentHeader> attachmentHeaders, byte[] manifestRecord) {

        Loaded(Manifest manifest, Map<UUID, StoredEntry> entries, Map<UUID, byte[]> secrets, byte[] keyring,
               Set<KeyId> keyringIds, List<Slot> slots, Map<String, SlotMeta> metas, byte[] stateRecord, VaultState state) {
            this(manifest, entries, secrets, keyring, keyringIds, slots, metas, stateRecord, state, Map.of(), Map.of(),
                    Map.of(), null);
        }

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
        this.tombstoneRecords.putAll(loaded.tombstones());
        this.attachmentRecords.putAll(loaded.attachments());
        this.attachmentHeaders.putAll(loaded.attachmentHeaders());
        this.manifestRecord = loaded.manifestRecord();
    }

    /** Format 6: verifies the manifest over every record, then the slots, metas, state and entries. */
    private Loaded loadSlots(Secret rk, Snapshot snapshot) {
        requireCanonicalIds(snapshot.entries().keySet(), "Entry");
        requireCanonicalIds(snapshot.secrets().keySet(), "Secret");
        byte[] plaintext = openRecord(rk, Manifest.AAD, snapshot.manifest(), "The vault manifest");
        Manifest actual = Manifest.ofSlots(0, snapshot.metadata().tokenHeaderDigest(), snapshot.keyring(), snapshot.state(),
                snapshot.slots(), snapshot.entries(), snapshot.secrets());
        Manifest verified = actual.withGeneration(actual.verify(plaintext));
        Map<String, SlotMeta> metas = slotMetas(rk, snapshot.slots(), false);
        byte[] stateJson = openRecord(rk, VaultState.AAD, snapshot.state(), "The vault state");
        VaultState vaultState;
        try {
            vaultState = VaultState.parseFormat6(stateJson);
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("The vault state cannot be read", e);
        } finally {
            wipe(stateJson);
        }
        Loaded records = loadEntries(rk, snapshot, snapshot.metadata(), verified);
        return new Loaded(verified, records.entries(), records.secrets(), records.keyring(), records.keyringIds(),
                snapshot.slots(), metas, snapshot.state(), vaultState);
    }

    /**
     * Formats 6 and 7: the parameters of every slot of a defined kind, at most one master and one
     * recovery slot, and every meta record opened and decoded (format 7: also by the JSON rules of 8.1).
     */
    private static Map<String, SlotMeta> slotMetas(Secret rk, List<Slot> list, boolean format7) {
        int masters = 0;
        int recoveries = 0;
        Map<String, SlotMeta> metas = new HashMap<>();
        for (Slot slot : list) {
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
                if (format7) {
                    JsonValue.parse(meta, 1 + EntryV2Codec.MAX_EXT_DEPTH); // 8.1: unknown keys at most 32 deep
                }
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
        return metas;
    }

    /**
     * Format 7 (docs/vault-format-7.md, 18.2 steps 1 to 11, step 0 and the schema were checked when
     * the rows were read): the ids, the manifest over every row, the slots and their metas, the state,
     * every entry by the reader rules of section 9, the tombstones, the secret and attachment
     * references (each record named exactly once, headers opened with the aad of their entry), the
     * chunk ids of every attachment, the attachment limit of the vault and the keyring.
     */
    private Loaded verify7(Secret rk, Snapshot snapshot) {
        requireUuidIds(snapshot.entries().keySet(), "Entry");
        requireUuidIds(snapshot.secrets().keySet(), "Secret");
        requireUuidIds(snapshot.tombstones().keySet(), "Tombstone");
        requireUuidIds(snapshot.attachments().keySet(), "Attachment");
        for (String id : snapshot.chunkIds()) {
            if (!AttachmentHeader.CHUNK_ID.matcher(id).matches()) {
                throw new VaultCorruptedException("Chunk id " + id + " is not canonical");
            }
        }
        byte[] plaintext = openRecord(rk, Manifest.AAD, snapshot.manifest(), "The vault manifest");
        Manifest actual = Manifest.of7(0, snapshot.metadata().tokenHeaderDigest(), snapshot.keyring(), snapshot.state(),
                snapshot.slots(), snapshot.entries(), snapshot.secrets(), snapshot.tombstones(), snapshot.attachments(),
                snapshot.chunkIds());
        Manifest verified = actual.withGeneration(actual.verify(plaintext));
        Map<String, SlotMeta> metas = slotMetas(rk, snapshot.slots(), true);
        byte[] stateJson = openRecord(rk, VaultState.AAD, snapshot.state(), "The vault state");
        VaultState vaultState;
        try {
            vaultState = VaultState.parse(stateJson);
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("The vault state cannot be read: " + e.getMessage(), e);
        } finally {
            wipe(stateJson);
        }
        Map<UUID, StoredEntry> loaded = new HashMap<>();
        for (Map.Entry<String, byte[]> row : snapshot.entries().entrySet()) {
            UUID id = UUID.fromString(row.getKey());
            byte[] json = openRecord(rk, aad(id), row.getValue(), "Entry " + id);
            try {
                loaded.put(id, LoginView.view(id, EntryV2Codec.decode(id, json)));
            } finally {
                wipe(json);
            }
        }
        for (Map.Entry<String, byte[]> row : snapshot.tombstones().entrySet()) {
            byte[] json = openRecord(rk, Tombstone.aad(row.getKey()), row.getValue(), "A tombstone");
            try {
                Tombstone.parse(json);
            } catch (IllegalArgumentException e) {
                throw new VaultCorruptedException("A tombstone cannot be read: " + e.getMessage(), e);
            }
            if (loaded.containsKey(UUID.fromString(row.getKey()))) {
                throw new VaultCorruptedException("Entry " + row.getKey() + " is also a tombstone");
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
        Map<String, AttachmentHeader> chunksOf = new HashMap<>();
        long total = 0;
        for (StoredEntry entry : loaded.values()) {
            for (UUID attachment : entry.v2().attachments()) {
                String id = attachment.toString();
                byte[] record = snapshot.attachments().get(id);
                if (record == null || chunksOf.containsKey(id)) {
                    throw new VaultCorruptedException("Entry " + entry.id() + " refers to a missing or shared attachment");
                }
                byte[] json = openRecord(rk, AttachmentHeader.aad(entry.id(), id), record,
                        "An attachment header of entry " + entry.id());
                AttachmentHeader header;
                try {
                    header = AttachmentHeader.parse(json);
                } catch (IllegalArgumentException e) {
                    throw new VaultCorruptedException("An attachment header cannot be read: " + e.getMessage(), e);
                }
                chunksOf.put(id, header);
                total += header.size();
            }
        }
        if (!chunksOf.keySet().equals(snapshot.attachments().keySet())) {
            throw new VaultCorruptedException("The vault contains attachments that belong to no entry");
        }
        Map<String, Set<Integer>> chunks = new HashMap<>();
        for (String id : snapshot.chunkIds()) {
            java.util.regex.Matcher m = AttachmentHeader.CHUNK_ID.matcher(id);
            m.matches();
            AttachmentHeader of = chunksOf.get(m.group(1));
            Integer count = of == null ? null : of.chunks();
            int n = Integer.parseInt(m.group(2), 16);
            if (count == null || n >= count || !chunks.computeIfAbsent(m.group(1), key -> new HashSet<>()).add(n)) {
                throw new VaultCorruptedException("Chunk " + id + " belongs to no attachment");
            }
        }
        for (Map.Entry<String, AttachmentHeader> header : chunksOf.entrySet()) {
            if (chunks.getOrDefault(header.getKey(), Set.of()).size() != header.getValue().chunks()) {
                throw new VaultCorruptedException("Attachment " + header.getKey() + " lacks a chunk");
            }
        }
        if (total > AttachmentHeader.MAX_VAULT_SIZE) {
            throw new VaultCorruptedException("The attachments of the vault exceed " + AttachmentHeader.MAX_VAULT_SIZE
                    + " bytes");
        }
        Set<KeyId> ids = Keyring.ids(rk, snapshot.keyring());
        for (StoredEntry entry : loaded.values()) {
            if (!ids.containsAll(foreignKeys(entry, snapshot.metadata()))) {
                throw new VaultCorruptedException("The keyring lacks the key of an imported token of entry " + entry.id());
            }
        }
        return new Loaded(verified, loaded, secrets, snapshot.keyring(), ids, snapshot.slots(), metas, snapshot.state(),
                vaultState, snapshot.tombstones(), snapshot.attachments(), chunksOf, snapshot.manifest());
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
        repromptOpened = wallClock.instant(); // one re-entry opens every re-prompt entry (concept 4.2)
    }

    @Override
    public synchronized Optional<Instant> repromptOpenUntil() {
        if (repromptOpened == null || dataKey == null) {
            return Optional.empty();
        }
        Instant now = wallClock.instant();
        Instant until = repromptOpened.plus(REPROMPT_WINDOW);
        // a clock set back before the re-entry closes the window rather than stretching it
        return now.isBefore(repromptOpened) || !now.isBefore(until) ? Optional.empty() : Optional.of(until);
    }

    /**
     * Refuses an operation on an entry with the re-prompt flag unless a re-entry opened it
     * (concept entry-model-2 4.2); entries without the flag pass at once.
     */
    private void requireReprompt(StoredEntry entry, String what) {
        EntryV2 v2 = entry.v2();
        if (v2 != null && v2.reprompt() && repromptOpenUntil().isEmpty()) {
            throw new ReEntryRequiredException("\"" + entry.entry().draft().site() + "\" asks for the master passphrase"
                    + " again before " + what + ".");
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
            boolean current = metadata.version() == VaultRepository.SCHEMA_VERSION;
            Snapshot snapshot = current ? null : repository.loadSnapshot();
            Slot slot = recoverySlotOf(current ? currentSlots() : snapshot.slots()).orElseThrow(NoRecoveryCodeException::new);
            SlotParams.Recovery params = recoveryParams(slot); // Argon2id parameters within bounds
            try (Secret sk = SlotKeys.recovery(kdf, typed.secret(), params)) {
                dk = openDataKey(sk, slot.aad(), slot.wrapped());
            } catch (WrongMasterException e) {
                throw new WrongRecoveryCodeException();
            }
            rk = recordKeyOf(dk);
            if (current) {
                Snapshot read = loadSnapshot7(rk);
                Loaded loaded = verify7(rk, read);
                requireSlotRead(loaded.slots(), slot);
                this.stored = read.metadata();
                this.metadata = read.metadata();
                install(dk, rk, loaded);
                done = true;
                unlockReadOnly = slots.stream().allMatch(SqliteVault::understood) ? null : newerSlot();
            } else { // the flow ends with a write: a vault of format 6 is updated first, as by an unlock
                Loaded loaded = loadSlots(rk, snapshot);
                this.stored = snapshot.metadata();
                this.metadata = snapshot.metadata();
                done = true; // updateFrom6 owns the keys from here on
                updateFrom6(dk, rk, loaded, snapshot.manifest(), VaultRepository.FORMAT_6, null);
                if (stored.version() == VaultRepository.FORMAT_6 && unlockReadOnly != null
                        && unlockReadOnly.reason() == ReadOnly.Reason.UPDATE_FAILED) {
                    // The update failed (it can fail again and again): recovery must stay possible, so the flow
                    // goes on in format 6 and writes its slots in format 6 (finishRecovery); the next unlock tries
                    // the update again. Blocked updates (a copy, a read-only medium, a newer slot, not interactive)
                    // were refused above: such a vault is not written at all.
                    recoveryUpdateFailure = unlockReadOnly;
                    unlockReadOnly = null;
                    manifestRecord = snapshot.manifest(); // the format 6 record the write expects
                }
            }
            recovering = true;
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
            List<Slot> replaced = new ArrayList<>();
            for (Slot slot : slots) {
                if (slot.kind() == SlotKind.MASTER.code() || slot.kind() == SlotKind.RECOVERY.code()) {
                    replaced.add(slot);
                }
            }
            VaultState next = state.recoveryCodeRequiredSince().isPresent() ? state.recoveryCodeCommitted() : null;
            if (recoveryUpdateFailure != null) {
                commitRecoveryFormat6(replaced, List.of(master, recovery), next);
            } else {
                Change change = new Change();
                replaced.forEach(change::removeSlot);
                change.addSlot(master, new SlotMeta("", Instant.now(), null));
                change.addSlot(recovery, new SlotMeta("", Instant.now(), null));
                if (next != null) {
                    change.setState(next);
                }
                change.commit(); // one transaction; on failure nothing changed and the flow can be retried or abandoned
            }
        }
        recovering = false;
        if (recoveryUpdateFailure != null) {
            unlockReadOnly = recoveryUpdateFailure; // format 6: read-only until an unlock updates it
            recoveryUpdateFailure = null;
        }
        discardPendingCode();
    }

    /**
     * The end of the recover flow of a format 6 vault whose update to format 7 failed: the new master
     * and recovery slots (and the state, if the recovery code was due) and the format 6 manifest
     * (generation + 1) in one transaction, as Hatchlock 2.0 wrote them (docs/vault-format-6.md, 14).
     * This is the one exception to "format 6 is never written": a user who lost the master must never
     * be locked out because the update keeps failing. The next interactive unlock tries the update again.
     */
    private void commitRecoveryFormat6(List<Slot> removed, List<Slot> added, VaultState nextState) {
        List<Slot> nextSlots = new ArrayList<>(slots);
        nextSlots.removeAll(removed);
        nextSlots.addAll(added);
        SlotPolicy.check(nextSlots, (nextState != null ? nextState : state).recoveryCodeRequiredSince().isPresent());
        Manifest next = manifest;
        for (Slot slot : removed) {
            next = next.withoutSlot(slot.idHex());
        }
        for (Slot slot : added) {
            next = next.withSlot(slot);
        }
        byte[] stateRecordNext = null;
        if (nextState != null) {
            stateRecordNext = RecordCipher.seal(recordKey, VaultState.AAD, nextState.encode(), random);
            next = next.withState(stateRecordNext);
        }
        Manifest committed = next.next();
        byte[] sealedManifest = sealManifest(recordKey, committed);
        repository.recoverFormat6(manifestRecord, removed.stream().map(Slot::id).toList(), added, stateRecordNext,
                sealedManifest);
        // committed: the memory state follows
        removed.forEach(slot -> slotMetas.remove(slot.idHex()));
        for (Slot slot : added) {
            slotMetas.put(slot.idHex(), new SlotMeta("", Instant.now(), null));
        }
        slots.clear();
        slots.addAll(nextSlots);
        stored = stored.withSlots(List.copyOf(nextSlots));
        metadata = stored;
        if (nextState != null) {
            state = nextState;
            stateRecord = stateRecordNext;
        }
        manifest = committed;
        manifestRecord = sealedManifest;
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
        entries.values().forEach(entry -> {
            if (!inTrash(entry)) { // a trashed entry is not listed, searched or offered (docs/vault-format-7.md 13.1)
                sorted.add(entry.entry());
            }
        });
        sorted.sort(ORDER);
        return List.copyOf(sorted);
    }

    /** Whether the entry is in the trash (format 7: {@code trashed} is set). */
    private static boolean inTrash(StoredEntry entry) {
        return entry.v2() != null && entry.v2().trashed() != null;
    }

    @Override
    public synchronized List<Entry> trash() {
        requireUnlocked();
        List<Entry> sorted = new ArrayList<>();
        entries.values().forEach(entry -> {
            if (inTrash(entry)) {
                sorted.add(entry.entry());
            }
        });
        sorted.sort(ORDER);
        return List.copyOf(sorted);
    }

    @Override
    public synchronized Entry moveToTrash(UUID id) {
        requireUnlocked();
        requireWritable();
        StoredEntry old = trashable(id);
        if (inTrash(old)) {
            throw new IllegalStateException("The entry is in the trash already");
        }
        Change change = new Change();
        Instant now = Instant.now();
        StoredEntry trashed = LoginView.view(id, LoginView.withTrashed(old.v2(), now, now));
        change.updateEntry(trashed);
        change.commit();
        return trashed.entry();
    }

    @Override
    public synchronized Entry restore(UUID id) {
        requireUnlocked();
        requireWritable();
        StoredEntry old = trashable(id);
        if (!inTrash(old)) {
            throw new IllegalStateException("The entry is not in the trash");
        }
        Change change = new Change();
        StoredEntry restored = LoginView.view(id, LoginView.withTrashed(old.v2(), null, Instant.now()));
        change.updateEntry(restored);
        change.commit();
        return restored.entry();
    }

    /** How long an entry stays in the trash before an interactive unlock purges it (docs/vault-format-7.md 13.2). */
    static final java.time.Duration PURGE_AFTER = java.time.Duration.ofSeconds(2_592_000);

    /**
     * The purge of an interactive unlock (docs/vault-format-7.md 13.2 a): every entry trashed more than
     * {@link #PURGE_AFTER} before {@code now} (wall clock), all in one transaction; entries that are
     * read-only for this version or at the largest revision are skipped and stay in the trash. A
     * failure changes nothing and never fails the unlock: the next interactive unlock tries again.
     *
     * @return the number of entries purged
     */
    private int purgeTrash(Instant now) {
        Instant limit = now.minus(PURGE_AFTER);
        List<StoredEntry> due = new ArrayList<>();
        for (StoredEntry entry : entries.values()) {
            EntryV2 v2 = entry.v2();
            if (inTrash(entry) && v2.trashed().isBefore(limit) && !v2.readOnly() && v2.rev() < EntryV2Codec.MAX_REV) {
                due.add(entry);
            }
        }
        if (due.isEmpty()) {
            return 0;
        }
        try {
            Change change = new Change();
            due.forEach(change::deleteEntry);
            change.commit();
            return due.size();
        } catch (RuntimeException e) {
            return 0; // nothing was written (one transaction); housekeeping never keeps a vault from opening
        }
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
            if (!inTrash(entry) && AccountKey.of(entry.entry().draft()).equals(account)) {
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
                if (!item.checked()) {
                    item.check(); // every rule of format 7, so that a bad item fails before anything is sealed
                }
            } catch (IllegalArgumentException e) {
                throw itemFailed(i, item, e);
            }
        }
        ImportDuplicates existing = ImportDuplicates.of(entries.values().stream().filter(entry -> !inTrash(entry))
                .map(entry -> entry.entry().draft()).toList());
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
                if (item.content() != null) {
                    boolean generated = item.password() != null && derives(item.token(), item.password());
                    imported.add(change.insertImported(item, generated));
                    continue;
                }
                imported.add(derives(item.token(), item.password())
                        ? change.insertGenerated(item.draft(), item.token(), false)
                        : change.insertStored(item.draft(), item.password(), false));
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
            Entry entry = change.insertGenerated(draft, token, false);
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
        StoredEntry old = editable(id);
        Change change = new Change();
        Entry updated = change.updateDraft(old, draft);
        change.commit();
        return updated;
    }

    @Override
    public synchronized Entry rotate(UUID id, PasswordPolicy policy) {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(policy, "policy");
        StoredEntry old = editable(id);
        Change change = new Change();
        Entry rotated = change.replacePassword(old, newToken(policy), null);
        change.commit();
        return rotated;
    }

    @Override
    public synchronized Entry setStoredPassword(UUID id, char[] password) {
        requireUnlocked();
        requireWritable();
        StoredEntry old = editable(id);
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
        StoredEntry old = trashable(id); // delete for good: any entry this version may write, of every kind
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
        if (token == null && entry.secret() == null) {
            throw new IllegalStateException("This entry has no password");
        }
        requireReprompt(entry, "its password is shown or copied");
        return token != null ? derive(token) : openSecret(id, entry.secret());
    }

    @Override
    public synchronized Password previousPassword(UUID id, int index) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        List<Entry.Previous> history = entry.entry().history();
        Objects.checkIndex(index, history.size());
        requireReprompt(entry, "a previous password of it is shown or copied");
        Token token = history.get(index).token();
        return token != null ? derive(token) : openSecret(id, entry.previousSecrets().get(index));
    }

    @Override
    public synchronized boolean hasMovedNotes(UUID id) {
        requireUnlocked();
        return movedNotesField(existing(id)) != null;
    }

    @Override
    public synchronized Optional<Password> movedNotes(UUID id) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        EntryV2.Field field = movedNotesField(entry);
        if (field == null) {
            return Optional.empty();
        }
        requireReprompt(entry, "its notes are shown");
        return Optional.of(openText(id, field.secret()));
    }

    @Override
    public synchronized EntryExport exportOf(UUID id) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        EntryV2 v2 = entry.v2();
        if (v2 == null) {
            return EntryExport.login();
        }
        EntryV2.Field moved = movedNotesField(entry);
        if (entry.hasPassword() || v2.fields().stream().anyMatch(field -> field.secret() != null || field.secrets() != null)) {
            requireReprompt(entry, "its password and hidden values are exported");
        }
        List<Password> opened = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        boolean done = false;
        try {
            Password notes = moved == null ? null : openForExport(id, moved.secret(), MOVED_NOTES_LABEL, skipped);
            if (notes != null) {
                opened.add(notes);
            }
            List<EntryExport.Field> fields = new ArrayList<>();
            for (EntryV2.Field field : v2.fields()) {
                if (field == moved) {
                    continue;
                }
                List<Password> values = new ArrayList<>();
                if (field.value() != null) {
                    values.add(new Password(field.value().toCharArray()));
                }
                if (field.secret() != null) {
                    Password value = openForExport(id, field.secret(), field.label(), skipped);
                    if (value != null) {
                        values.add(value);
                    }
                }
                if (field.secrets() != null) { // a field of a later kind
                    for (UUID secret : field.secrets()) {
                        Password value = openForExport(id, secret, field.label(), skipped);
                        if (value != null) {
                            values.add(value);
                        }
                    }
                }
                opened.addAll(values);
                values.forEach(value -> fields.add(new EntryExport.Field(field.label(), field.kind(), field.role(), value)));
            }
            EntryExport export = new EntryExport(v2.kind(), entry.hasPassword(), notes, fields, skipped);
            done = true;
            return export;
        } finally {
            if (!done) {
                opened.forEach(Password::close);
            }
        }
    }

    /**
     * The hidden field "Notes" into which the update to format 7 moved the notes of this entry
     * (docs/vault-format-7.md, section 20, step 3); null if none. A vault that was updated from format 6
     * (its state records the update) and a field exactly as step 3 writes it: kind hidden, label "Notes",
     * no role and no hint, with nothing in {@code ext} and {@code crit}. Cheap for the many entries
     * without fields; the state is only looked at for an entry that has such a field.
     */
    private EntryV2.Field movedNotesField(StoredEntry entry) {
        EntryV2 v2 = entry.v2();
        if (v2 == null || v2.fields().isEmpty()) {
            return null;
        }
        for (EntryV2.Field field : v2.fields()) {
            if (field.kind().equals(EntryV2.Field.HIDDEN) && field.label().equals(MOVED_NOTES_LABEL) && field.role().isEmpty()
                    && "".equals(field.hint()) && field.secret() != null && field.ext().equals(JsonValue.Obj.EMPTY)
                    && field.crit().isEmpty()) {
                boolean updated = state != null && state.formatUpdates().stream()
                        .anyMatch(change -> change.from() == VaultRepository.FORMAT_6 && change.to() == VaultRepository.SCHEMA_VERSION);
                return updated ? field : null;
            }
        }
        return null;
    }

    /**
     * A secret record as text for an export; null, with {@code label} added to {@code skipped}, if it cannot be
     * opened (missing, its tag fails, not UTF-8): one damaged value never fails the whole export.
     */
    private Password openForExport(UUID entryId, UUID secretId, String label, List<String> skipped) {
        try {
            return openText(entryId, secretId);
        } catch (VaultCorruptedException e) {
            skipped.add(label);
            return null;
        }
    }

    /** The label of the hidden field into which the update to format 7 moves notes (section 20, step 3). */
    static final String MOVED_NOTES_LABEL = "Notes";

    /** Opens a secret record that holds text (a hidden value, moved notes) straight into a char[]. */
    private Password openText(UUID entryId, UUID secretId) {
        byte[] record = secretRecords.get(secretId);
        if (record == null) {
            throw new VaultCorruptedException("A secret of entry " + entryId + " is missing");
        }
        byte[] utf8 = openRecord(recordKey, secretAad(entryId, secretId), record, "A secret of entry " + entryId);
        try {
            return new Password(Utf8.decode(utf8));
        } catch (Utf8.InvalidUtf8Exception e) {
            throw new VaultCorruptedException("A secret of entry " + entryId + " is not valid UTF-8", e);
        } finally {
            wipe(utf8);
        }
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
            char[] chars = Utf8.decode(utf8);
            if (chars.length == 0 || chars.length > MAX_STORED_PASSWORD_LENGTH) { // 1 to 4 096 code units (section 10)
                Arrays.fill(chars, '\0');
                throw new VaultCorruptedException("The stored password of entry " + entryId + " has an invalid length");
            }
            return new Password(chars);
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
    static void requireValidStoredPassword(char[] password) {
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

    // ------------------------------------------------------------------ kinds and fields (format 7)

    /** Role of the hidden field that holds the body of a secret note (9.6). */
    static final String NOTE_BODY = "note.body";
    /** Longest body of a secret note, in bytes of UTF-8 (section 10). */
    static final int MAX_NOTE_BODY_BYTES = 16_000;

    @Override
    public synchronized EntryDetails details(UUID id) {
        requireUnlocked();
        return EntryDetails.of(existing(id));
    }

    @Override
    public synchronized EntryDetails createEntry(EntryContent content, List<FieldDraft> fields) {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(content, "content");
        if (content.kind().equals(EntryV2.LOGIN)) {
            throw new IllegalArgumentException("A login is created with its password (hatch add, or the login form)");
        }
        requireWritableKind(content);
        UUID id = UUID.randomUUID();
        Instant now = Instant.now();
        Change change = new Change();
        List<EntryV2.Field> written = new ArrayList<>();
        for (FieldDraft draft : fields) {
            written.add(change.writeField(id, Objects.requireNonNull(draft, "field"), null));
        }
        EntryV2 v2 = new EntryV2(content.kind(), content.title(), content.username(), urls(List.of(), content.urls()),
                null, null, List.of(), content.notes(), written, List.of(), content.tags(), content.favorite(),
                content.expires(), Boolean.TRUE.equals(content.reprompt()), null, 1, now, now, JsonValue.Obj.EMPTY,
                List.of());
        StoredEntry entry = LoginView.view(id, v2);
        change.insertEntry(entry);
        change.commit();
        return EntryDetails.of(entry);
    }

    @Override
    public synchronized Entry createLogin(EntryContent content, List<FieldDraft> fields, PasswordPolicy policy) {
        requireUnlocked();
        requireWritable();
        requireNewLogin(content, fields);
        Token token = newToken(Objects.requireNonNull(policy, "policy"));
        Change change = new Change();
        Entry entry = change.insertLogin(content, fields, token, null);
        change.commit();
        return entry;
    }

    @Override
    public synchronized Entry createStoredLogin(EntryContent content, List<FieldDraft> fields, char[] password) {
        requireUnlocked();
        requireWritable();
        requireNewLogin(content, fields);
        requireValidStoredPassword(password);
        Change change = new Change();
        Entry entry = change.insertLogin(content, fields, null, password);
        change.commit();
        return entry;
    }

    /** The checks of a new login that need no record: kind, title, the field list. */
    private static void requireNewLogin(EntryContent content, List<FieldDraft> fields) {
        Objects.requireNonNull(content, "content");
        Objects.requireNonNull(fields, "fields");
        if (!content.kind().equals(EntryV2.LOGIN)) {
            throw new IllegalArgumentException("Only a login is created with a password; a " + content.kind()
                    + " has none");
        }
        if (content.title().isEmpty()) {
            throw new IllegalArgumentException("Site is required");
        }
        requireWritableKind(content);
    }

    @Override
    public synchronized EntryDetails editEntry(UUID id, EntryContent content) {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(content, "content");
        StoredEntry old = fieldEditable(id);
        requireWritableKind(content);
        EntryV2 b = old.v2();
        boolean reprompt = content.reprompt() == null ? b.reprompt() : content.reprompt();
        if (b.reprompt() && !reprompt) {
            requireReprompt(old, "its re-prompt is turned off");
        }
        if (b.reprompt() && !content.kind().equals(b.kind())) {
            requireReprompt(old, "its kind is changed");
        }
        EntryV2 next = new EntryV2(content.kind(), content.title(), content.username(), urls(b.urls(), content.urls()),
                b.token(), b.secret(), b.history(), content.notes(), b.fields(), b.attachments(), content.tags(),
                content.favorite(), content.expires(), reprompt, b.trashed(), b.rev(), b.created(), b.updated(),
                b.ext(), b.crit());
        return commitEntry(new Change(), old, next);
    }

    @Override
    public synchronized EntryDetails addField(UUID id, FieldDraft field) {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(field, "field");
        StoredEntry old = fieldEditable(id);
        Change change = new Change();
        List<EntryV2.Field> fields = new ArrayList<>(old.v2().fields());
        fields.add(change.writeField(id, field, null));
        return commitEntry(change, old, withFields(old.v2(), fields));
    }

    @Override
    public synchronized EntryDetails updateField(UUID id, UUID fieldId, FieldDraft field) {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(field, "field");
        StoredEntry old = fieldEditable(id);
        List<EntryV2.Field> fields = new ArrayList<>(old.v2().fields());
        int index = indexOfField(old.v2(), fieldId);
        EntryV2.Field previous = fields.get(index);
        requireKnownField(previous);
        if (previous.secret() != null && !field.secretKind()) {
            requireReprompt(old, "a hidden value of it is turned into text");
        }
        Change change = new Change();
        fields.set(index, change.writeField(id, field, previous));
        return commitEntry(change, old, withFields(old.v2(), fields));
    }

    @Override
    public synchronized EntryDetails removeField(UUID id, UUID fieldId) {
        requireUnlocked();
        requireWritable();
        StoredEntry old = fieldEditable(id);
        List<EntryV2.Field> fields = new ArrayList<>(old.v2().fields());
        // also a field of a later kind (section 12, rule 4): a field whose own crit names a key this version does
        // not know makes the whole entry read-only (rule 3), refused by fieldEditable already
        EntryV2.Field removed = fields.remove(indexOfField(old.v2(), fieldId));
        Change change = new Change();
        if (removed.secret() != null) {
            change.deleteSecret(removed.secret()); // no orphan: in the same transaction (section 19)
        }
        if (removed.secrets() != null) {
            for (UUID secret : new LinkedHashSet<>(removed.secrets())) {
                if (!secret.equals(removed.secret())) {
                    change.deleteSecret(secret);
                }
            }
        }
        return commitEntry(change, old, withFields(old.v2(), fields));
    }

    @Override
    public synchronized EntryDetails reorderFields(UUID id, List<UUID> order) {
        requireUnlocked();
        requireWritable();
        StoredEntry old = fieldEditable(id);
        List<EntryV2.Field> current = old.v2().fields();
        if (order.size() != current.size() || new HashSet<>(order).size() != order.size()) {
            throw new IllegalArgumentException("The new order must name every field of the entry once");
        }
        List<EntryV2.Field> fields = new ArrayList<>();
        for (UUID fieldId : order) {
            fields.add(current.get(indexOfField(old.v2(), fieldId)));
        }
        return commitEntry(new Change(), old, withFields(old.v2(), fields));
    }

    @Override
    public synchronized Password fieldValue(UUID id, UUID fieldId) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        EntryV2.Field field = entry.v2() == null ? null : entry.v2().fields().get(indexOfField(entry.v2(), fieldId));
        if (field == null) {
            throw new NoSuchElementException("The entry has no such field");
        }
        if (field.kind().equals(EntryV2.Field.HIDDEN)) {
            requireReprompt(entry, "a hidden value of it is shown or copied");
            return new Password(openHidden(id, field));
        }
        if (field.kind().equals(EntryV2.Field.TOTP)) {
            requireReprompt(entry, "the key of its one-time code is shown");
            byte[] uri = openTotp(id, field);
            try {
                return new Password(Utf8.decode(uri));
            } catch (Utf8.InvalidUtf8Exception e) {
                throw new IllegalStateException("The one-time code \"" + field.label() + "\" is not valid text", e);
            } finally {
                wipe(uri);
            }
        }
        throw new IllegalArgumentException("The field \"" + field.label() + "\" is not hidden: its value is shown with"
                + " the entry");
    }

    @Override
    public synchronized app.hatchlock.otp.Totp.Code oneTimeCode(UUID id, UUID fieldId, Instant at) {
        requireUnlocked();
        Objects.requireNonNull(at, "at");
        StoredEntry entry = existing(id);
        if (entry.v2() == null) {
            throw new NoSuchElementException("The entry has no such field");
        }
        EntryV2.Field field = entry.v2().fields().get(indexOfField(entry.v2(), fieldId));
        if (!field.kind().equals(EntryV2.Field.TOTP)) {
            throw new IllegalArgumentException("The field \"" + field.label() + "\" is not a one-time code");
        }
        requireReprompt(entry, "its one-time code is shown or copied");
        byte[] uri = openTotp(id, field);
        try (app.hatchlock.otp.OtpUri.Parameters parameters = app.hatchlock.otp.OtpUri.read(uri)) {
            return app.hatchlock.otp.Totp.at(parameters, at.getEpochSecond());
        } catch (app.hatchlock.otp.InvalidOtpException e) {
            // the reader rules of 11.1: an error for this field, never for the vault
            throw new IllegalStateException("The one-time code \"" + field.label() + "\" cannot be computed: "
                    + e.getMessage(), e);
        } finally {
            wipe(uri);
        }
    }

    @Override
    public synchronized boolean cardNumberHint() {
        requireUnlocked();
        return state == null || state.cardNumberHint();
    }

    @Override
    public synchronized CardNumberHintChange setCardNumberHint(boolean enabled) {
        requireUnlocked();
        requireWritable();
        Change change = new Change();
        change.setState(state.withCardNumberHint(enabled));
        List<String> skipped = new ArrayList<>();
        int changed = 0;
        Instant now = Instant.now();
        List<StoredEntry> all = new ArrayList<>(entries.values());
        all.sort(Comparator.comparing(StoredEntry::entry, ORDER));
        for (StoredEntry entry : all) {
            EntryV2 v2 = entry.v2();
            if (v2 == null || v2.fields().stream().noneMatch(field -> hintMayChange(field, enabled))) {
                continue;
            }
            String title = entry.entry().draft().site();
            if (v2.readOnly()) {
                skipped.add(title); // section 12, rule 3
                continue;
            }
            try {
                List<EntryV2.Field> fields = new ArrayList<>(v2.fields());
                boolean differs = false;
                for (int i = 0; i < fields.size(); i++) {
                    EntryV2.Field field = fields.get(i);
                    if (!hintMayChange(field, enabled)) {
                        continue;
                    }
                    String hint = "";
                    if (enabled) {
                        char[] value = openHidden(entry.id(), field); // a damaged secret skips the entry
                        try {
                            hint = EntryV2Codec.cardNumberHint(java.nio.CharBuffer.wrap(value));
                        } finally {
                            Arrays.fill(value, '\0');
                        }
                    }
                    if (!hint.equals(field.hint())) {
                        fields.set(i, new EntryV2.Field(field.id(), field.kind(), field.label(), field.role(), null,
                                field.secret(), null, hint, field.ext(), field.crit()));
                        differs = true;
                    }
                }
                if (differs) {
                    EntryV2 next = LoginView.revised(v2, withFields(v2, fields), now); // refused at the largest rev
                    change.updateEntry(LoginView.view(entry.id(), next)); // refused by the byte limit
                    changed++;
                }
            } catch (IllegalArgumentException | VaultCorruptedException e) {
                skipped.add(title);
            }
        }
        change.commit();
        return new CardNumberHintChange(enabled, changed, skipped);
    }

    @Override
    public synchronized PasswordHealth passwordHealth(app.hatchlock.health.BreachList breaches) {
        requireUnlocked();
        List<StoredEntry> all = new ArrayList<>(entries.values());
        all.sort(Comparator.comparing(StoredEntry::entry, ORDER));
        record Rated(StoredEntry entry, boolean generated, int bits, String sameAs, long breached) {
        }
        List<Rated> rated = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        Map<String, Integer> counts = new HashMap<>();
        byte[] key = new byte[64];
        Randomness.drbg().nextBytes(key);
        // equal passwords have equal MACs under a key that exists only for this call: compared in memory, never
        // stored, and of no use once the key is gone
        try (app.hatchlock.crypto.Hmac mac = new app.hatchlock.crypto.Hmac(
                new org.bouncycastle.crypto.digests.SHA512Digest(), key)) {
            Arrays.fill(key, (byte) 0);
            for (StoredEntry entry : all) {
                Token token = entry.entry().token();
                if (inTrash(entry) || (token == null && entry.secret() == null)) {
                    continue;
                }
                try (Password password = token != null ? derive(token) : openSecret(entry.id(), entry.secret())) {
                    char[] chars = password.characters();
                    double bits = token != null ? token.policy().entropyBits()
                            : app.hatchlock.health.StrengthEstimate.bits(chars);
                    byte[] utf8 = Utf8.encode(chars);
                    byte[] digest;
                    long breached;
                    try {
                        mac.update(utf8);
                        digest = mac.doFinal();
                        breached = breaches == null ? 0 : breaches.count(utf8);
                    } finally {
                        Arrays.fill(utf8, (byte) 0);
                    }
                    String sameAs = java.util.HexFormat.of().formatHex(digest, 0, 16);
                    Arrays.fill(digest, (byte) 0);
                    counts.merge(sameAs, 1, Integer::sum);
                    rated.add(new Rated(entry, token != null, (int) Math.floor(bits), sameAs, breached));
                } catch (VaultCorruptedException | IllegalStateException | IllegalArgumentException e) {
                    skipped.add(entry.entry().draft().site());
                }
            }
        }
        Map<String, Integer> groups = new HashMap<>();
        List<PasswordHealth.Issue> issues = new ArrayList<>();
        // leaked first (the most often first), then weakest first; the sort is stable, so ties keep ORDER
        rated.sort(Comparator.comparingLong((Rated r) -> -r.breached()).thenComparingInt(Rated::bits));
        Instant oldBefore = Instant.now().minus(PasswordHealth.OLD_AFTER);
        for (Rated r : rated) {
            boolean weak = app.hatchlock.health.StrengthEstimate.weak(r.bits());
            int count = counts.get(r.sameAs());
            EntryV2 v2 = r.entry().v2();
            Instant setAt = v2 == null ? null : PasswordAge.setAt(v2);
            boolean old = setAt != null && setAt.isBefore(oldBefore);
            if (!weak && count == 1 && r.breached() == 0 && !old) {
                continue;
            }
            int group = count == 1 ? 0 : groups.computeIfAbsent(r.sameAs(), g -> groups.size() + 1);
            EntryDraft draft = r.entry().entry().draft();
            issues.add(new PasswordHealth.Issue(r.entry().id(), draft.site(), draft.username(), r.generated(),
                    r.bits(), weak, group, count, r.breached(), setAt, old));
        }
        return new PasswordHealth(rated.size(), issues, skipped, breaches != null);
    }

    @Override
    public synchronized TagRename renameTag(String from, String to) {
        requireUnlocked();
        String old = tagName(from, "The tag to rename");
        String renamed = tagName(to, "The new name");
        requireWritable();
        Change change = new Change();
        List<String> skipped = new ArrayList<>();
        int changed = 0;
        Instant now = Instant.now();
        List<StoredEntry> all = new ArrayList<>(entries.values());
        all.sort(Comparator.comparing(StoredEntry::entry, ORDER));
        for (StoredEntry entry : all) {
            EntryV2 v2 = entry.v2();
            if (v2 == null || v2.tags().stream().noneMatch(tag -> tag.equalsIgnoreCase(old))) {
                continue;
            }
            String title = entry.entry().draft().site();
            if (v2.readOnly()) {
                skipped.add(title); // section 12, rule 3
                continue;
            }
            List<String> tags = new ArrayList<>();
            for (String tag : v2.tags()) {
                String next = tag.equalsIgnoreCase(old) ? renamed : tag;
                if (tags.stream().noneMatch(t -> t.equalsIgnoreCase(next))) {
                    tags.add(next);
                }
            }
            if (tags.equals(v2.tags())) {
                continue;
            }
            try {
                EntryV2 next = new EntryV2(v2.kind(), v2.title(), v2.username(), v2.urls(), v2.token(), v2.secret(),
                        v2.history(), v2.notes(), v2.fields(), v2.attachments(), tags, v2.favorite(), v2.expires(),
                        v2.reprompt(), v2.trashed(), v2.rev(), v2.created(), v2.updated(), v2.ext(), v2.crit());
                // refused at the largest rev, or by the byte limit
                change.updateEntry(LoginView.view(entry.id(), LoginView.revised(v2, next, now)));
                changed++;
            } catch (IllegalArgumentException e) {
                skipped.add(title);
            }
        }
        if (changed > 0) {
            change.commit();
        }
        return new TagRename(renamed, changed, skipped);
    }

    /** A tag as given, by the rules of the format (9.1): trimmed, NFC, 1 to 50 characters, no comma or control. */
    private static String tagName(String raw, String what) {
        String tag = java.text.Normalizer.normalize(raw == null ? "" : raw.strip(), java.text.Normalizer.Form.NFC);
        if (tag.isEmpty()) {
            throw new IllegalArgumentException(what + " is empty.");
        }
        if (tag.length() > EntryV2Codec.MAX_TAG) {
            throw new IllegalArgumentException("A tag can have at most " + EntryV2Codec.MAX_TAG + " characters.");
        }
        if (tag.indexOf(',') >= 0 || tag.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("A tag cannot contain a comma or a control character.");
        }
        return tag;
    }

    /** Whether turning the hint on or off may change this field: a card number (on), any non-empty hint (off). */
    private static boolean hintMayChange(EntryV2.Field field, boolean enabled) {
        if (!field.kind().equals(EntryV2.Field.HIDDEN)) {
            return false;
        }
        return enabled ? field.role().equals(EntryV2Codec.CARD_NUMBER) : !field.hint().isEmpty();
    }

    /** The hint a writer writes for a hidden value with this role (9.3.1). */
    private String hintFor(String role, char[] value) {
        boolean enabled = state == null || state.cardNumberHint();
        return enabled && role.equals(EntryV2Codec.CARD_NUMBER) ? EntryV2Codec.cardNumberHint(java.nio.CharBuffer.wrap(value))
                : "";
    }

    // ------------------------------------------------------------------ attachments (format 7, section 14)

    @Override
    public synchronized List<AttachmentInfo> attachments(UUID id) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        if (entry.v2() == null) {
            return List.of();
        }
        List<AttachmentInfo> list = new ArrayList<>(entry.v2().attachments().size());
        for (UUID attachment : entry.v2().attachments()) {
            String key = attachment.toString();
            list.add(AttachmentInfo.of(key, attachmentHeaders.get(key)));
        }
        return List.copyOf(list);
    }

    @Override
    public synchronized AttachmentInfo attach(UUID id, String name, byte[] content) {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(content, "content");
        StoredEntry old = attachable(id);
        String written = AttachmentHeader.writerName(name);
        requireRoomFor(old, content.length);
        List<UUID> current = old.v2().attachments();
        for (UUID attachment : current) {
            if (attachmentHeaders.get(attachment.toString()).name().equals(written)) {
                throw new IllegalArgumentException("The entry has an attachment named \"" + written + "\" already");
            }
        }
        HeapCheck.require(content.length);
        Change change = new Change();
        String attachmentId = change.insertAttachment(id, written, content);
        List<UUID> attachments = new ArrayList<>(current);
        attachments.add(UUID.fromString(attachmentId));
        commitEntry(change, old, withAttachments(old.v2(), attachments));
        return AttachmentInfo.of(attachmentId, attachmentHeaders.get(attachmentId));
    }

    @Override
    public synchronized void checkAttach(UUID id, long minSize) {
        requireUnlocked();
        requireWritable();
        requireRoomFor(attachable(id), minSize);
    }

    /** The limits of 14.1 for a file of {@code size} bytes: 1 MiB, 10 per entry, 32 MiB per vault with the trash. */
    private void requireRoomFor(StoredEntry entry, long size) {
        if (size > AttachmentHeader.MAX_SIZE) {
            throw new IllegalArgumentException("A file may have at most 1 MiB (" + AttachmentHeader.MAX_SIZE
                    + " bytes); this one has " + size + " bytes");
        }
        if (entry.v2().attachments().size() >= EntryV2Codec.MAX_ATTACHMENTS) {
            throw new IllegalArgumentException("An entry may have at most " + EntryV2Codec.MAX_ATTACHMENTS + " attachments");
        }
        long total = 0;
        for (AttachmentHeader header : attachmentHeaders.values()) { // trashed entries included (13.1)
            total += header.size();
        }
        if (total + size > AttachmentHeader.MAX_VAULT_SIZE) {
            throw new IllegalArgumentException("The attachments of a vault may have at most 32 MiB together, those in"
                    + " the trash included; " + (AttachmentHeader.MAX_VAULT_SIZE - total) + " bytes are left");
        }
    }

    @Override
    public synchronized byte[] attachment(UUID id, UUID attachmentId) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        String key = attachmentOf(entry, attachmentId);
        requireReprompt(entry, "an attachment of it is saved"); // owner decision: attachments as hidden values
        AttachmentHeader header = attachmentHeaders.get(key);
        HeapCheck.require(header.size());
        byte[] content = new byte[(int) header.size()];
        boolean verified = false;
        try {
            int[] filled = {0};
            repository.readChunks(key, header.chunks(), (n, record) -> {
                // every chunk but the last has 16 000 bytes, the last 1 to 16 000; together size (14.4 step 1)
                int expected = n < header.chunks() - 1 ? AttachmentHeader.CHUNK_SIZE
                        : (int) (header.size() - (long) AttachmentHeader.CHUNK_SIZE * n);
                if (record.length != RecordCipher.OVERHEAD + expected || filled[0] != n * AttachmentHeader.CHUNK_SIZE) {
                    throw new VaultCorruptedException("Chunk " + n + " has the wrong length", null);
                }
                try {
                    filled[0] += RecordCipher.openInto(recordKey, AttachmentHeader.chunkAad(key, n, header.chunks()),
                            record, content, filled[0]);
                } catch (InvalidRecordException e) {
                    throw new VaultCorruptedException("Chunk " + n + " was modified or is damaged", e);
                }
            });
            if (filled[0] != content.length) {
                throw new VaultCorruptedException("The chunks do not add up to the size", null);
            }
            // 14.4 step 2: the SHA-512 of the plaintext against the digest, in constant time
            byte[] digest = Manifest.sha512(content);
            if (!java.security.MessageDigest.isEqual(digest, java.util.HexFormat.of().parseHex(header.digest()))) {
                throw new VaultCorruptedException("The content does not match its digest", null);
            }
            verified = true;
            return content;
        } catch (VaultCorruptedException e) {
            throw new AttachmentDamagedException(header.name(), e);
        } finally {
            if (!verified) {
                wipe(content);
            }
        }
    }

    @Override
    public synchronized void detach(UUID id, UUID attachmentId) {
        requireUnlocked();
        requireWritable();
        StoredEntry old = attachable(id);
        String key = attachmentOf(old, attachmentId);
        Change change = new Change();
        change.deleteAttachment(key); // header and chunks in the same transaction (section 19)
        List<UUID> attachments = new ArrayList<>(old.v2().attachments());
        attachments.remove(attachmentId);
        commitEntry(change, old, withAttachments(old.v2(), attachments));
    }

    /** An entry whose attachments this version may change: format 7, not read-only, not in the trash. */
    private StoredEntry attachable(UUID id) {
        StoredEntry entry = trashable(id);
        if (entry.v2() == null) {
            throw new IllegalStateException("Attachments need vault format 7");
        }
        if (inTrash(entry)) {
            throw new IllegalStateException("The entry \"" + entry.entry().draft().site() + "\" is in the trash: restore"
                    + " it to change it.");
        }
        return entry;
    }

    /** The id of an attachment of the entry. */
    private static String attachmentOf(StoredEntry entry, UUID attachmentId) {
        Objects.requireNonNull(attachmentId, "attachmentId");
        if (entry.v2() == null || !entry.v2().attachments().contains(attachmentId)) {
            throw new NoSuchElementException("The entry has no such attachment");
        }
        return attachmentId.toString();
    }

    /** {@code old} with other attachments; everything else kept. */
    private static EntryV2 withAttachments(EntryV2 old, List<UUID> attachments) {
        return new EntryV2(old.kind(), old.title(), old.username(), old.urls(), old.token(), old.secret(), old.history(),
                old.notes(), old.fields(), attachments, old.tags(), old.favorite(), old.expires(), old.reprompt(),
                old.trashed(), old.rev(), old.created(), old.updated(), old.ext(), old.crit());
    }

    /**
     * Writes a changed entry: 9.8 for {@code rev} and {@code updated}, the reader and writer rules, one
     * transaction with the secrets the change inserted and deleted. An unchanged entry is not written.
     */
    private EntryDetails commitEntry(Change change, StoredEntry old, EntryV2 next) {
        EntryV2 revised = LoginView.revised(old.v2(), next, Instant.now());
        if (revised == old.v2() && change.isEmpty()) {
            return EntryDetails.of(old);
        }
        StoredEntry updated = LoginView.view(old.id(), revised);
        change.updateEntry(updated);
        change.commit();
        return EntryDetails.of(updated);
    }

    /**
     * An entry whose content this version may change through the API of kinds and fields: of format 7,
     * not read-only (section 12, rule 3) and not in the trash. Logins included.
     */
    private StoredEntry fieldEditable(UUID id) {
        StoredEntry entry = trashable(id);
        if (entry.v2() == null) {
            throw new IllegalStateException("Fields need vault format 7");
        }
        if (inTrash(entry)) {
            throw new IllegalStateException("The entry \"" + entry.entry().draft().site() + "\" is in the trash: restore"
                    + " it to change it.");
        }
        return entry;
    }

    /** The kinds a writer writes (9.1); only a login has a username. */
    static void requireWritableKind(EntryContent content) {
        if (!EntryV2.KINDS.contains(content.kind())) {
            throw new IllegalArgumentException("An entry is a login, note, card, identity or other, not \""
                    + content.kind() + "\"");
        }
        if (!content.kind().equals(EntryV2.LOGIN) && !content.username().isEmpty()) {
            throw new IllegalArgumentException("Only a login has a username; use a field for it");
        }
    }

    private static void requireKnownField(EntryV2.Field field) {
        if (!field.knownKind()) {
            throw new EntryReadOnlyException("The field \"" + field.label() + "\" was written by a newer Hatchlock and"
                    + " cannot be changed or removed here.");
        }
    }

    private static int indexOfField(EntryV2 entry, UUID fieldId) {
        Objects.requireNonNull(fieldId, "fieldId");
        List<EntryV2.Field> fields = entry.fields();
        for (int i = 0; i < fields.size(); i++) {
            if (fields.get(i).id().equals(fieldId)) {
                return i;
            }
        }
        throw new NoSuchElementException("The entry has no such field");
    }

    /** {@code old} with other fields; everything else kept. */
    private static EntryV2 withFields(EntryV2 old, List<EntryV2.Field> fields) {
        return new EntryV2(old.kind(), old.title(), old.username(), old.urls(), old.token(), old.secret(), old.history(),
                old.notes(), fields, old.attachments(), old.tags(), old.favorite(), old.expires(), old.reprompt(),
                old.trashed(), old.rev(), old.created(), old.updated(), old.ext(), old.crit());
    }

    /**
     * The websites a user wants, in their order: a URL that was there keeps its URL object (with
     * {@code ext} and {@code crit}); each old object is used at most once.
     */
    private static List<EntryV2.Url> urls(List<EntryV2.Url> old, List<String> wanted) {
        List<EntryV2.Url> available = new ArrayList<>(old);
        List<EntryV2.Url> urls = new ArrayList<>();
        for (String url : wanted) {
            EntryV2.Url kept = null;
            for (EntryV2.Url candidate : available) {
                if (candidate.url().equals(url)) {
                    kept = candidate;
                    break;
                }
            }
            if (kept != null) {
                available.remove(kept);
                urls.add(kept);
            } else {
                urls.add(new EntryV2.Url(url));
            }
        }
        return urls;
    }

    /**
     * Opens the secret of a hidden field and checks the length rule of section 10: 1 to 4 096 code units,
     * or 1 to 16 000 bytes for the body of a secret note; valid UTF-8 either way.
     *
     * @return an owned array the caller wipes
     */
    private char[] openHidden(UUID entryId, EntryV2.Field field) {
        String what = "The field \"" + field.label() + "\" of entry " + entryId;
        byte[] utf8 = openSecretBytes(entryId, field.secret(), what);
        try {
            boolean noteBody = field.role().equals(NOTE_BODY);
            if (noteBody && (utf8.length < 1 || utf8.length > MAX_NOTE_BODY_BYTES)) {
                throw new VaultCorruptedException(what + " has an invalid length");
            }
            char[] chars = Utf8.decode(utf8);
            if (!noteBody && (chars.length < 1 || chars.length > MAX_STORED_PASSWORD_LENGTH)) {
                Arrays.fill(chars, '\0');
                throw new VaultCorruptedException(what + " has an invalid length");
            }
            return chars;
        } catch (Utf8.InvalidUtf8Exception e) {
            throw new VaultCorruptedException(what + " is not valid UTF-8", e);
        } finally {
            wipe(utf8);
        }
    }

    /** Opens the secret of a TOTP field: 1 to 2 048 bytes (section 10). An owned array the caller wipes. */
    private byte[] openTotp(UUID entryId, EntryV2.Field field) {
        String what = "The one-time code \"" + field.label() + "\" of entry " + entryId;
        byte[] uri = openSecretBytes(entryId, field.secret(), what);
        if (uri.length < 1 || uri.length > app.hatchlock.otp.OtpUri.MAX_LENGTH) {
            wipe(uri);
            // sealed and verified, but against the rules of section 10: an error for this field, never for the vault
            throw new IllegalStateException("The one-time code \"" + field.label() + "\" is damaged: its stored value"
                    + " has an invalid length");
        }
        return uri;
    }

    private byte[] openSecretBytes(UUID entryId, UUID secretId, String what) {
        byte[] record = secretId == null ? null : secretRecords.get(secretId);
        if (record == null) {
            throw new VaultCorruptedException(what + " is missing");
        }
        return openRecord(recordKey, secretAad(entryId, secretId), record, what);
    }

    /**
     * A hidden value as section 10 allows it: not empty, valid UTF-16, at most 4 096 code units, or for
     * the body of a secret note at most 16 000 bytes of UTF-8.
     */
    static void requireValidHiddenValue(char[] value, String role) {
        if (value.length == 0) {
            throw new IllegalArgumentException("A hidden value must not be empty");
        }
        long bytes = 0;
        for (int i = 0; i < value.length; i++) {
            char c = value[i];
            if (Character.isHighSurrogate(c) && i + 1 < value.length && Character.isLowSurrogate(value[i + 1])) {
                bytes += 4;
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new IllegalArgumentException("The value contains an invalid character");
            } else {
                bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
            }
        }
        if (role.equals(NOTE_BODY)) {
            if (bytes > MAX_NOTE_BODY_BYTES) {
                throw new IllegalArgumentException("A secret note may have at most " + MAX_NOTE_BODY_BYTES + " bytes");
            }
        } else if (value.length > MAX_STORED_PASSWORD_LENGTH) {
            throw new IllegalArgumentException("A hidden value may have at most " + MAX_STORED_PASSWORD_LENGTH
                    + " characters");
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
        /**
         * Entry and secret records added (a record) or removed (null) since the last {@link #flushed()}: applied to
         * the manifest in one copy, so that a change of n entries copies its maps once, not n times (an import of
         * thousands of entries would otherwise allocate n² map nodes, and Epsilon never frees them).
         */
        private final Map<String, byte[]> pendingEntries = new LinkedHashMap<>();
        private final Map<String, byte[]> pendingSecrets = new LinkedHashMap<>();

        /** The manifest with every pending entry and secret record applied. */
        Manifest flushed() {
            if (!pendingEntries.isEmpty() || !pendingSecrets.isEmpty()) {
                next = next.withRecords(pendingEntries, pendingSecrets);
                pendingEntries.clear();
                pendingSecrets.clear();
            }
            return next;
        }
        private final Map<UUID, StoredEntry> putEntries = new LinkedHashMap<>();
        private final Set<UUID> removedEntries = new HashSet<>();
        private final Map<UUID, byte[]> putSecrets = new HashMap<>();
        private final Set<UUID> removedSecrets = new HashSet<>();
        private final Map<String, byte[]> putTombstones = new HashMap<>();
        private final Map<String, byte[]> putAttachments = new HashMap<>();
        private final Map<String, AttachmentHeader> putAttachmentHeaders = new HashMap<>();
        private final Set<String> removedAttachments = new HashSet<>();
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
            return insertGenerated(draft, token, true);
        }

        /** {@code setNow} false for an imported password: it exists already, since a time nobody knows. */
        Entry insertGenerated(EntryDraft draft, Token token, boolean setNow) {
            UUID id = UUID.randomUUID();
            StoredEntry entry = LoginView.view(id, LoginView.newLogin(draft, token, null, Instant.now()));
            if (setNow) {
                insertEntry(entry);
            } else {
                insertUnstamped(entry);
            }
            return entry.entry();
        }

        Entry insertStored(EntryDraft draft, char[] password) {
            return insertStored(draft, password, true);
        }

        /** {@code setNow} as for {@link #insertGenerated(EntryDraft, Token, boolean)}. */
        Entry insertStored(EntryDraft draft, char[] password, boolean setNow) {
            UUID id = UUID.randomUUID();
            UUID secret = insertSecret(id, password);
            StoredEntry entry = LoginView.view(id, LoginView.newLogin(draft, null, secret, Instant.now()));
            if (setNow) {
                insertEntry(entry);
            } else {
                insertUnstamped(entry);
            }
            return entry.entry();
        }

        /**
         * A full import item ({@link ImportItem#entry}) as a new entry with new ids for the entry, its fields
         * and its secrets, nothing in {@code ext} or {@code crit}: the password a token ({@code generated}) or a
         * secret record, every previous password a secret record, fields written as {@link #writeField} writes
         * a new one (TOTP normalised, card number hint by the vault setting).
         */
        Entry insertImported(ImportItem item, boolean generated) {
            UUID id = UUID.randomUUID();
            EntryContent content = item.content();
            String token = null;
            UUID secret = null;
            if (item.password() != null) {
                if (generated) {
                    token = TokenCodec.encode(item.token());
                } else {
                    secret = insertSecret(id, item.password());
                }
            }
            List<EntryV2.PasswordRef> history = new ArrayList<>();
            for (char[] previous : item.history()) {
                history.add(EntryV2.PasswordRef.secret(insertSecret(id, previous)));
            }
            List<EntryV2.Field> fields = new ArrayList<>();
            for (FieldDraft field : item.fields()) {
                fields.add(writeField(id, field, null));
            }
            Instant now = Instant.now();
            EntryV2 v2 = new EntryV2(content.kind(), ImportItem.titleOf(content), content.username(),
                    urls(List.of(), content.urls()), token, secret, history, content.notes(), fields, List.of(),
                    content.tags(), content.favorite(), content.expires(), Boolean.TRUE.equals(content.reprompt()), null,
                    1, now, now, JsonValue.Obj.EMPTY, List.of());
            StoredEntry entry = LoginView.view(id, v2);
            insertUnstamped(entry);
            return entry.entry();
        }

        /**
         * A new login with its full content and fields: the password a new token or, with {@code password}, a
         * secret record; fields written as {@link #writeField} writes a new one. The password is recorded as set
         * now ({@link #insertEntry}).
         */
        Entry insertLogin(EntryContent content, List<FieldDraft> fields, Token token, char[] password) {
            UUID id = UUID.randomUUID();
            UUID secret = password == null ? null : insertSecret(id, password);
            List<EntryV2.Field> written = new ArrayList<>();
            for (FieldDraft field : fields) {
                written.add(writeField(id, Objects.requireNonNull(field, "field"), null));
            }
            Instant now = Instant.now();
            EntryV2 v2 = new EntryV2(EntryV2.LOGIN, content.title(), content.username(), urls(List.of(), content.urls()),
                    token == null ? null : TokenCodec.encode(token), secret, List.of(), content.notes(), written,
                    List.of(), content.tags(), content.favorite(), content.expires(),
                    Boolean.TRUE.equals(content.reprompt()), null, 1, now, now, JsonValue.Obj.EMPTY, List.of());
            StoredEntry entry = LoginView.view(id, v2);
            insertEntry(entry);
            return entry.entry();
        }

        /** The login values of the draft; everything else of the entry kept ({@link LoginView#withDraft}). */
        Entry updateDraft(StoredEntry old, EntryDraft draft) {
            StoredEntry updated = LoginView.view(old.id(), LoginView.withDraft(old.v2(), draft, Instant.now()));
            updateEntry(updated);
            return updated.entry();
        }

        /**
         * Makes the current password the most recent previous one and sets the new current
         * password: a token (GENERATED) or a secret record (STORED). Previous passwords beyond
         * {@link Entry#MAX_HISTORY} are dropped, their secret records deleted.
         */
        Entry replacePassword(StoredEntry old, Token token, UUID secret) {
            EntryV2 before = old.v2();
            List<EntryV2.PasswordRef> history = new ArrayList<>(Entry.MAX_HISTORY + 1);
            history.add(before.token() != null ? EntryV2.PasswordRef.token(before.token())
                    : EntryV2.PasswordRef.secret(before.secret()));
            history.addAll(before.history());
            while (history.size() > Entry.MAX_HISTORY) {
                EntryV2.PasswordRef dropped = history.removeLast();
                if (dropped.secret() != null) {
                    deleteSecret(dropped.secret());
                }
            }
            StoredEntry replaced = LoginView.view(old.id(), LoginView.withPasswords(before, token, secret, history,
                    Instant.now()));
            updateEntry(replaced);
            return replaced.entry();
        }

        /** The entry as this change leaves it so far; null if there is none. */
        private StoredEntry current(UUID id) {
            return putEntries.containsKey(id) ? putEntries.get(id) : entries.get(id);
        }

        /**
         * A new entry: the reader and writer rules of section 9 (docs/vault-format-7.md, 19); a password it has
         * is recorded as set now ({@link PasswordAge}).
         */
        void insertEntry(StoredEntry entry) {
            if (entry.v2() != null && PasswordAge.ref(entry.v2()) != null) {
                entry = LoginView.view(entry.id(), PasswordAge.afterPasswordChange(null, entry.v2()));
            }
            insertUnstamped(entry);
        }

        /** A new entry as given: imports, whose passwords were set at a time nobody knows. */
        private void insertUnstamped(StoredEntry entry) {
            EntryV2Codec.checkWrite(null, entry.v2());
            putEntry(entry, write.insertedEntries);
        }

        /**
         * A changed entry: the reader and writer rules of section 9 against the entry as it was, 9.8 for rev; if
         * its current password changed, the time is recorded ({@link PasswordAge}).
         */
        void updateEntry(StoredEntry entry) {
            EntryV2 before = current(entry.id()).v2();
            if (before != null && entry.v2() != null
                    && !java.util.Objects.equals(PasswordAge.ref(before), PasswordAge.ref(entry.v2()))) {
                entry = LoginView.view(entry.id(), PasswordAge.afterPasswordChange(before, entry.v2()));
            }
            EntryV2Codec.checkWrite(before, entry.v2());
            putEntry(entry, write.updatedEntries);
        }

        private void putEntry(StoredEntry entry, Map<String, byte[]> rows) {
            byte[] record = sealEntry(recordKey, entry);
            rows.put(entry.id().toString(), record);
            pendingEntries.put(entry.id().toString(), record);
            putEntries.put(entry.id(), entry);
        }

        /**
         * Purges an entry (docs/vault-format-7.md, 13.2): the entry row, every secret it refers to,
         * every attachment it refers to with its chunks, and a tombstone with its id and {@code rev + 1}.
         */
        void deleteEntry(StoredEntry entry) {
            EntryV2 v2 = entry.v2();
            if (v2.rev() >= EntryV2Codec.MAX_REV) {
                throw new IllegalArgumentException("The entry has been changed too often to be deleted");
            }
            String id = entry.id().toString();
            write.deletedEntries.add(id);
            pendingEntries.put(id, null);
            removedEntries.add(entry.id());
            entry.allSecrets().forEach(this::deleteSecret);
            v2.attachments().forEach(attachment -> deleteAttachment(attachment.toString()));
            byte[] tombstone = RecordCipher.seal(recordKey, Tombstone.aad(id),
                    new Tombstone(Instant.now(), v2.rev() + 1, JsonValue.Obj.EMPTY).encode(), random);
            write.insertedTombstones.put(id, tombstone);
            next = flushed().withTombstone(id, tombstone);
            putTombstones.put(id, tombstone);
        }

        /** An attachment header with its chunks. */
        private void deleteAttachment(String id) {
            int chunks = attachmentHeaders.get(id).chunks();
            for (int n = 0; n < chunks; n++) {
                String chunk = AttachmentHeader.chunkId(id, n);
                write.deletedChunks.add(chunk);
                next = flushed().withoutChunk(chunk);
            }
            write.deletedAttachments.add(id);
            next = flushed().withoutAttachment(id);
            removedAttachments.add(id);
        }

        /** A new attachment of {@code entryId} (header and chunks); the caller adds its id to the entry. */
        String insertAttachment(UUID entryId, String name, byte[] content) {
            String id = UUID.randomUUID().toString();
            int chunks = AttachmentHeader.chunksFor(content.length);
            for (int n = 0; n < chunks; n++) {
                int from = n * AttachmentHeader.CHUNK_SIZE; // sealed in place: no plaintext copy per chunk
                int length = Math.min(content.length - from, AttachmentHeader.CHUNK_SIZE);
                String chunk = AttachmentHeader.chunkId(id, n);
                write.insertedChunks.put(chunk, RecordCipher.seal(recordKey, AttachmentHeader.chunkAad(id, n, chunks),
                        content, from, length, random));
                next = flushed().withChunk(chunk);
            }
            AttachmentHeader header = new AttachmentHeader(name, content.length, chunks,
                    java.util.HexFormat.of().formatHex(Manifest.sha512(content)), Instant.now(), JsonValue.Obj.EMPTY);
            byte[] record = RecordCipher.seal(recordKey, AttachmentHeader.aad(entryId, id), header.encode(), random);
            write.insertedAttachments.put(id, record);
            next = flushed().withAttachment(id, record);
            putAttachments.put(id, record);
            putAttachmentHeaders.put(id, header);
            return id;
        }

        UUID insertSecret(UUID entryId, char[] password) {
            UUID secretId = UUID.randomUUID();
            byte[] utf8 = Secret.encodeUtf8(password); // valid UTF-16 was checked: nothing is replaced
            try {
                byte[] record = RecordCipher.seal(recordKey, secretAad(entryId, secretId), utf8, random);
                write.insertedSecrets.put(secretId.toString(), record);
                pendingSecrets.put(secretId.toString(), record);
                putSecrets.put(secretId, record);
                return secretId;
            } finally {
                wipe(utf8);
            }
        }

        /** A new secret record of {@code entryId} with these bytes; the caller wipes them. */
        UUID insertSecretBytes(UUID entryId, byte[] plaintext) {
            UUID secretId = UUID.randomUUID();
            byte[] record = RecordCipher.seal(recordKey, secretAad(entryId, secretId), plaintext, random);
            write.insertedSecrets.put(secretId.toString(), record);
            pendingSecrets.put(secretId.toString(), record);
            putSecrets.put(secretId, record);
            return secretId;
        }

        /**
         * The field as it is to be written: a new one ({@code previous} null) gets a new id, a changed one
         * keeps its id, {@code ext} and {@code crit}. A new hidden or TOTP value becomes a new secret record
         * and the one it replaces is deleted (section 10: secrets are immutable); a null value keeps the
         * current secret of a field of the same kind. A TOTP value is normalised (11.1), the card number
         * hint written (9.3.1).
         */
        EntryV2.Field writeField(UUID entryId, FieldDraft draft, EntryV2.Field previous) {
            UUID fieldId = previous == null ? UUID.randomUUID() : previous.id();
            JsonValue.Obj ext = previous == null ? JsonValue.Obj.EMPTY : previous.ext();
            List<String> crit = previous == null ? List.of() : previous.crit();
            UUID oldSecret = previous == null ? null : previous.secret();
            if (!draft.secretKind()) {
                if (oldSecret != null) {
                    deleteSecret(oldSecret);
                }
                return new EntryV2.Field(fieldId, draft.kind(), draft.label(), draft.role(), draft.value(), null, null,
                        null, ext, crit);
            }
            boolean hidden = draft.kind().equals(FieldDraft.HIDDEN);
            UUID secret;
            String hint = null;
            if (draft.secret() == null) {
                if (previous == null || !previous.kind().equals(draft.kind()) || oldSecret == null) {
                    throw new IllegalArgumentException("A " + draft.kind() + " field needs a value");
                }
                secret = oldSecret;
                if (hidden) {
                    if (previous.role().equals(draft.role())) {
                        hint = previous.hint();
                    } else {
                        char[] value = openHidden(entryId, previous);
                        try {
                            hint = hintFor(draft.role(), value);
                        } finally {
                            Arrays.fill(value, '\0');
                        }
                    }
                }
            } else if (hidden) {
                requireValidHiddenValue(draft.secret(), draft.role());
                secret = insertSecret(entryId, draft.secret());
                hint = hintFor(draft.role(), draft.secret());
            } else {
                requireValidHiddenValue(draft.secret(), ""); // valid UTF-16; the URI rules follow
                byte[] utf8 = Utf8.encode(draft.secret());
                byte[] uri = null;
                try {
                    uri = app.hatchlock.otp.OtpUri.normalise(utf8);
                    secret = insertSecretBytes(entryId, uri);
                } finally {
                    wipe(utf8);
                    wipe(uri);
                }
            }
            if (oldSecret != null && !oldSecret.equals(secret)) {
                deleteSecret(oldSecret);
            }
            return new EntryV2.Field(fieldId, draft.kind(), draft.label(), draft.role(), null, secret, null, hint, ext,
                    crit);
        }

        /** Whether nothing has been changed yet. */
        boolean isEmpty() {
            return write.insertedSecrets.isEmpty() && write.deletedSecrets.isEmpty() && putEntries.isEmpty()
                    && removedEntries.isEmpty() && newState == null;
        }

        void deleteSecret(UUID secretId) {
            write.deletedSecrets.add(secretId.toString());
            pendingSecrets.put(secretId.toString(), null);
            removedSecrets.add(secretId);
        }

        void setKeyring(byte[] sealed, Set<KeyId> ids) {
            write.keyring = sealed;
            next = flushed().withKeyring(sealed);
            newKeyring = sealed;
            newKeyringIds = ids;
        }

        void addSlot(Slot slot, SlotMeta meta) {
            write.insertedSlots.add(slot);
            next = flushed().withSlot(slot);
            addedSlots.add(slot);
            addedMetas.put(slot.idHex(), meta);
        }

        void removeSlot(Slot slot) {
            write.deletedSlots.add(slot.id());
            next = flushed().withoutSlot(slot.idHex());
            removedSlots.add(slot.idHex());
        }

        /** Rewrites the state record; keys this version does not know stay as they are ({@link VaultState}). */
        void setState(VaultState value) {
            newState = value;
            newStateRecord = RecordCipher.seal(recordKey, VaultState.AAD, value.encode(), random);
            write.state = newStateRecord;
            next = flushed().withState(newStateRecord);
        }

        void commit() {
            requireWritable();
            write.expectedManifest = manifestRecord;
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
            Manifest committed = flushed().next();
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
            tombstoneRecords.putAll(putTombstones);
            for (String id : removedAttachments) {
                attachmentRecords.remove(id);
                attachmentHeaders.remove(id);
            }
            attachmentRecords.putAll(putAttachments);
            attachmentHeaders.putAll(putAttachmentHeaders);
            manifest = committed;
            manifestRecord = write.manifest;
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
        if (stored == null || stored.version() != VaultRepository.SCHEMA_VERSION
                || metadata.version() != VaultRepository.SCHEMA_VERSION) {
            throw new VaultReadOnlyException(notInteractive(stored == null ? 0 : stored.version()));
        }
    }

    /**
     * The entry, if this version may change it: a login that is not read-only (docs/vault-format-7.md,
     * section 12, rule 3). The other kinds are shown and copied but not changed until the app knows them.
     *
     * @throws EntryReadOnlyException otherwise
     */
    private StoredEntry editable(UUID id) {
        StoredEntry entry = changeable(id);
        if (inTrash(entry)) {
            throw new IllegalStateException("The entry \"" + entry.entry().draft().site() + "\" is in the trash: restore"
                    + " it to change it.");
        }
        return entry;
    }

    /** {@link #editable}, also in the trash (delete for good). */
    private StoredEntry changeable(UUID id) {
        StoredEntry entry = trashable(id);
        EntryV2 v2 = entry.v2();
        if (v2 != null && !v2.kind().equals(EntryV2.LOGIN)) {
            throw new EntryReadOnlyException("The entry \"" + entry.entry().draft().site() + "\" is of the kind \""
                    + v2.kind() + "\", not a login: its login values and passwords cannot be changed this way.");
        }
        return entry;
    }

    /**
     * The entry, if this version may move it to the trash, restore it or purge it from there: any entry
     * of format 7 that is not read-only (section 12, rule 3).
     *
     * @throws EntryReadOnlyException otherwise
     * @throws IllegalStateException  for a vault of an older format (it has no trash)
     */
    private StoredEntry trashable(UUID id) {
        StoredEntry entry = existing(id);
        EntryV2 v2 = entry.v2();
        if (v2 != null && v2.readOnly()) {
            throw new EntryReadOnlyException("The entry \"" + entry.entry().draft().site() + "\" was written by a newer"
                    + " Hatchlock with properties this version does not know, so it can be read but not changed here."
                    + " Install the latest Hatchlock to change it.");
        }
        return entry;
    }

    // ------------------------------------------------------------------ test hooks

    /** Test hook: records the entry's current password as set at {@code at}, as if that were long ago. */
    synchronized void backdatePasswordForTest(UUID id, Instant at) {
        requireUnlocked();
        StoredEntry entry = entries.get(id);
        Change change = new Change();
        change.updateEntry(LoginView.view(id, LoginView.revised(entry.v2(), PasswordAge.stamped(entry.v2(), at),
                Instant.now())));
        change.commit();
    }

    /** Test hook: when the entry's current password was set, as the report reads it. */
    synchronized Instant passwordSetForTest(UUID id) {
        requireUnlocked();
        return PasswordAge.setAt(entries.get(id).v2());
    }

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

    /** Test hook: runs in the update to format 7 after the format 6 vault was verified, before its transaction. */
    synchronized void beforeUpdateTransactionForTest(Runnable hook) {
        repository.beforeUpdateTransactionForTest(hook);
    }

    /** Test hook: called with each named step of the update to format 7 ({@link VaultRepository#UPDATE_STEPS}). */
    synchronized void updateStepsForTest(java.util.function.Consumer<String> hook) {
        repository.updateStepsForTest(hook);
    }

    /** Test hook: the update to format 7 writes the record of this entry damaged (sealed with another aad). */
    synchronized void damageEntryOnUpdateForTest(UUID id) {
        damageOnUpdate = id;
    }

    /** test hook ({@link #damageEntryOnUpdateForTest}); null: none */
    private UUID damageOnUpdate;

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
    /** Test hook: another wall clock for the re-prompt window. */
    synchronized void wallClockForTest(java.time.InstantSource clock) {
        wallClock = Objects.requireNonNull(clock, "clock");
    }

    synchronized void unlockedAtForTest(Instant when) {
        requireUnlocked();
        unlockedAt = when;
    }

    /**
     * Test hook: inserts an entry with this JSON (docs/vault-format-7.md, section 9; checked by the reader
     * rules only, so that entries of other kinds, with {@code ext} and {@code crit}, can be written as a
     * later version would) and the secret records it refers to, through the ordinary write path.
     */
    synchronized UUID insertRawEntryForTest(byte[] json, Map<UUID, byte[]> secrets) {
        requireUnlocked();
        UUID id = UUID.randomUUID();
        Change change = new Change();
        secrets.forEach((secretId, value) -> {
            byte[] record = RecordCipher.seal(recordKey, secretAad(id, secretId), value, random);
            change.write.insertedSecrets.put(secretId.toString(), record);
            change.next = change.flushed().withSecret(secretId.toString(), record);
            change.putSecrets.put(secretId, record);
        });
        StoredEntry entry = LoginView.view(id, EntryV2Codec.decode(id, json));
        change.putEntry(entry, change.write.insertedEntries);
        change.commit();
        return id;
    }

    /** Test hook: adds an attachment to an entry (header, chunks, the reference) through the ordinary write path. */
    synchronized String addAttachmentForTest(UUID entryId, String name, byte[] content) {
        requireUnlocked();
        StoredEntry old = existing(entryId);
        Change change = new Change();
        String id = change.insertAttachment(entryId, name, content);
        List<UUID> attachments = new ArrayList<>(old.v2().attachments());
        attachments.add(UUID.fromString(id));
        change.updateEntry(LoginView.view(entryId, LoginView.withAttachments(old.v2(), attachments, Instant.now())));
        change.commit();
        return id;
    }

    /** A row of {@code tombstones}, {@code attachments} or {@code chunks} for {@link #insertRawRowsForTest}. */
    record RawRow(String table, String id, byte[] aad, byte[] plaintext) {
    }

    /**
     * Test hook: seals rows as given (no rule checked) into the tables of format 7, the manifest
     * included, in one transaction: what a buggy or hostile writer with the keys could leave behind.
     */
    synchronized void insertRawRowsForTest(List<RawRow> rows) {
        requireUnlocked();
        Change change = new Change();
        for (RawRow row : rows) {
            byte[] record = RecordCipher.seal(recordKey, row.aad(), row.plaintext(), random);
            switch (row.table()) {
                case "tombstones" -> {
                    change.write.insertedTombstones.put(row.id(), record);
                    change.next = change.flushed().withTombstone(row.id(), record);
                }
                case "attachments" -> {
                    change.write.insertedAttachments.put(row.id(), record);
                    change.next = change.flushed().withAttachment(row.id(), record);
                }
                case "chunks" -> {
                    change.write.insertedChunks.put(row.id(), record);
                    change.next = change.flushed().withChunk(row.id());
                }
                default -> throw new IllegalArgumentException(row.table());
            }
        }
        change.commit();
    }

    /** Test hook: the plaintext of a secret record, opened with the aad of its entry. */
    synchronized byte[] openSecretForTest(UUID entryId, UUID secretId) {
        requireUnlocked();
        return openRecord(recordKey, secretAad(entryId, secretId), secretRecords.get(secretId), "A secret");
    }

    /** Test hook: the entry JSON version 2 of an entry while unlocked (format 7). */
    synchronized EntryV2 entryV2ForTest(UUID id) {
        return existing(id).v2();
    }

    /** Test hook: the ids of the tombstones while unlocked (format 7). */
    synchronized Set<String> tombstonesForTest() {
        return Set.copyOf(tombstoneRecords.keySet());
    }

    /** Test hook: a tombstone while unlocked (format 7); null if there is none with this id. */
    synchronized Tombstone tombstoneForTest(String id) {
        byte[] record = tombstoneRecords.get(id);
        return record == null ? null : Tombstone.parse(openRecord(recordKey, Tombstone.aad(id), record, "A tombstone"));
    }

    /** Test hook: the number of keys in the keyring while unlocked. */
    synchronized int keyringSizeForTest() {
        return keyringIds.size();
    }

    /** Test hook: the verified slots while unlocked. */
    synchronized List<Slot> slotsForTest() {
        return List.copyOf(slots);
    }

    // ------------------------------------------------------------------ helpers

    private Token newToken(PasswordPolicy policy) {
        return new Token(metadata.kdf(), metadata.tokenSalt(), randomBytes(Token.SEED_LENGTH), policy);
    }

    /** Format 7: the canonical entry JSON version 2; older formats (re-keyed in a migration): the JSON of format 5. */
    private byte[] sealEntry(Secret key, StoredEntry entry) {
        byte[] json = entry.v2() != null ? EntryV2Codec.encode(entry.v2()) : EntryCodec.encode(entry);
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

    /** Format 7: canonical UUIDs, lower-case hex only (section 1). */
    private static void requireUuidIds(Set<String> ids, String what) {
        for (String text : ids) {
            if (!Format7Json.canonicalId(text)) {
                throw new VaultCorruptedException(what + " id " + text + " is not canonical");
            }
        }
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
