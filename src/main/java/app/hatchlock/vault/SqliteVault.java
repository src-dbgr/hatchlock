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
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.DeviceCounters;
import app.hatchlock.sync.CatchUp;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.Epochs;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.FolderSetup;
import app.hatchlock.sync.LiveState;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.sync.SlotChanges;
import app.hatchlock.sync.SyncHashes;
import app.hatchlock.sync.SyncMeta;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.sync.LocalRecord;
import app.hatchlock.sync.WaitingMaster;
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
 * created with a master and a recovery code ({@code {M, R}}, concept 5.1). While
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
 * <b>Other formats.</b> Only format 7 is read and written. A file of an older format is refused
 * ({@link VaultStorageException}, nothing is written); a file of a newer format is opened in the
 * state {@link State#TOO_NEW} and never touched.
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
 * All public methods are {@code synchronized}. Note that an unlock and the
 * import of a foreign token run Argon2id while holding the lock.
 * <p>
 * Unknown entry ids throw {@link NoSuchElementException}; an invalid history index throws
 * {@link IndexOutOfBoundsException}; database failures throw {@link VaultStorageException},
 * records that fail authentication although the master is right throw
 * {@link VaultCorruptedException}; writes to a read-only vault throw {@link VaultReadOnlyException}.
 */
public final class SqliteVault implements VaultService, AutoCloseable {

    // format identifier from the original name; never change
    static final byte[] RECORD_KEY_LABEL = "seed-perm-pw-mgr/v1/vault/record-key".getBytes(US_ASCII);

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
    /** whether an unlock may purge the trash (web app; hatch with a terminal) */
    private final boolean interactive;
    /** read-only because of where the file is (a copy under backups/ or .trash/, a read-only medium); else null */
    private final ReadOnly locationReadOnly;

    /** what the file holds; null while UNINITIALIZED or TOO_NEW */
    private Metadata metadata;
    /** the format of a file that this build cannot read ({@link State#TOO_NEW}), else 0 */
    private final int tooNewFormat;
    /** why the last unlock left the vault read-only (a newer slot); else null */
    private ReadOnly unlockReadOnly;
    /** both null while not UNLOCKED */
    private Secret dataKey;
    private Secret recordKey;
    /** while unlocked: the verified slots and their meta records */
    private final List<Slot> slots = new ArrayList<>();
    private final Map<String, SlotMeta> slotMetas = new HashMap<>();
    /** while unlocked: the sealed state record and its content */
    private byte[] stateRecord;
    private VaultState state;
    private final Map<UUID, StoredEntry> entries = new HashMap<>();
    /** while unlocked: the logins by host for the browser bridge, built on first use; null after any change of entries */
    private HostIndex hostIndex;
    /**
     * while unlocked: the bridge's last ready flags of the password report (only logins with one, and when each
     * password was set), built on the health thread after the unlock and every change, or by the user's check;
     * null before the first. Flags only: no password, hash or strength of one is kept.
     */
    private volatile HealthSnapshot health;
    /** while unlocked: entries changed since the ready flags (none for them until the next pass) */
    private final Set<UUID> healthStale = new HashSet<>();
    /** while unlocked: a pass is due */
    private boolean healthPending;
    /** while unlocked: the last pass had no room (budget or heap) */
    private boolean healthUnavailable;
    /** while unlocked: logins whose password the bridge set since the user's last check (never flagged or a partner) */
    private final Set<UUID> bridgeWritten = new HashSet<>();
    /** where the passes run; tests run them when they ask */
    private java.util.concurrent.Executor healthExecutor = HEALTH_EXECUTOR;
    /**
     * while unlocked: the logins the user's last check with a Pwned Passwords file found, less those whose password
     * changed (or that were removed) since; empty after every unlock
     */
    private final Set<UUID> breachedIds = new HashSet<>();
    /** while unlocked: what the passes of {@link #bridgeHealth} may have allocated in this unlock, estimated */
    private long healthSpent;
    /** {@link #HEALTH_BUDGET_PER_UNLOCK}; tests make it smaller */
    private long healthBudget = HEALTH_BUDGET_PER_UNLOCK;
    /** Unlock numbers of every vault of this process ({@link #unlockSerial}). */
    private static final java.util.concurrent.atomic.AtomicLong UNLOCKS = new java.util.concurrent.atomic.AtomicLong();
    /** the number of the current unlock; 0 while locked */
    private long unlockSerial;
    /** sealed secret records by secret id (ciphertext only) */
    private final Map<UUID, byte[]> secretRecords = new HashMap<>();
    /** sealed keyring record and the (public) ids of the keys in it */
    private byte[] keyringRecord;
    private final Set<KeyId> keyringIds = new HashSet<>();
    /** the manifest of the stored records; null while not UNLOCKED */
    private Manifest manifest;
    /** while unlocked: the manifest record as last verified or written, which every write expects */
    private byte[] manifestRecord;
    /** while unlocked: sealed tombstones and attachment headers by id, and the chunk count of each attachment */
    private final Map<String, byte[]> tombstoneRecords = new HashMap<>();
    private final Map<String, byte[]> attachmentRecords = new HashMap<>();
    private final Map<String, AttachmentHeader> attachmentHeaders = new HashMap<>();
    /** the recover flow: the data key was opened with the recovery code; only finishRecovery and lock are possible */
    private boolean recovering;
    /** The wall clock of the re-prompt window ({@link #REPROMPT_WINDOW}); replaceable in tests. */
    private java.time.InstantSource wallClock = java.time.InstantSource.system();
    /** When the last re-entry opened the entries with the re-prompt flag; null: closed (also after every lock). */
    private Instant repromptOpened;
    /**
     * This device's id for this vault ({@link DeviceIdentity}), resolved at the first write; null: entries are
     * written as a version without sync writes them (no {@code ext.sync}), which a later merge materialises.
     */
    private String deviceId;
    /** The local file {@link #deviceId} is from, with the counters given out; null: an id of this session only. */
    private DeviceIdentity identity;
    private boolean deviceResolved;
    /** The local file as it was found while the vault was locked, if a master slot waits in it ({@link #recordedMaster}). */
    private LocalRecord local;
    private boolean localRead;
    private MasterAtUnlock masterAtUnlock;
    /** The slot of another device that the last unlock used. */
    private Slot typedMaster;
    /** The unlock methods that the sync index holds, by the device that brought them; null: not read since the unlock. */
    private java.util.SortedMap<String, SyncIndexFile.Held> heldKnown;
    /** The last answer of {@link #waitingMaster}, and the copy that it is about. */
    private Waiting hint;
    private WaitingMaster hintFor;
    private Runnable beforeTakeOver = () -> {
    };

    /** What {@link SyncSchedule} learns; called under this vault's monitor, so it must not wait or call back. */
    interface SyncEvents {
        void unlocked();

        void committed();

        /** A sync cycle merged something that the user can see, whatever becomes of the rest of the cycle. */
        void merged();

        /** {@link #heldSlotChanges} or {@link #newDevices} may answer something else now. */
        void slotChanges();

        void locked();
    }

    /** Whether this computer syncs the vault through a folder. */
    enum SyncMode {
        OFF, READ_ONLY, ON
    }

    private volatile SyncEvents syncEvents;
    /** Whether there are keys that a lock would wipe; read without the monitor. */
    private volatile boolean open;
    /** A lock waits for the monitor, or is about to: a merge or a snapshot of a sync cycle gives way. */
    private volatile boolean lockAnnounced;

    /** What an offered recovery code is for. */
    private enum Purpose {
        /** a new vault ({@link #create}) */
        CREATE,
        /** a new code that replaces the current one */
        REGENERATE,
        /** the new code of the recover flow ({@link #finishRecovery}) */
        RECOVER,
        /** the new code of a re-key ({@link #rekey}) */
        REKEY
    }

    /** the recovery code offered last and not committed yet (null if none), what it is for, its groups to confirm */
    private RecoveryCode pendingCode;
    private Purpose pendingPurpose;
    private int pendingFirstGroup;
    private int pendingSecondGroup;
    private long pendingSequence;

    /**
     * An interactive vault (an unlock may purge the trash), as the web app opens it.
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
     * @param interactive whether an unlock may purge the trash: true for the web app and for
     *                    {@code hatch} with a terminal, false for scripts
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
     * is never changed (concept 15.4), and a file or folder that cannot be written is
     * never written (not even a journal).
     */
    private static ReadOnly locationReadOnly(Path file) {
        Path folder = file.getParent();
        if (VaultDirectory.isCopy(file)) {
            return new ReadOnly(ReadOnly.Reason.BACKUP_COPY, "This file is a copy that Hatchlock saved (in "
                    + folder.getFileName() + "/), which is opened read-only. To use it as a vault, take it"
                    + " in under a new name: hatch vaults restore " + file + " <name>",
                    Map.of("folder", folder.getFileName().toString(), "file", file.toString()));
        }
        boolean fileReadOnly = Files.exists(file) && !Files.isWritable(file);
        boolean folderReadOnly = folder != null && Files.isDirectory(folder) && !Files.isWritable(folder);
        if (fileReadOnly || folderReadOnly) {
            return new ReadOnly(ReadOnly.Reason.NOT_WRITABLE, "The vault " + (fileReadOnly ? "file" : "folder")
                    + " cannot be written (a read-only medium or folder), so the vault is opened read-only.",
                    Map.of("what", fileReadOnly ? "file" : "folder"));
        }
        return null;
    }

    /** Locks the vault (wiping all keys) and releases the file lock. */
    @Override
    public void close() {
        announceLock();
        synchronized (this) {
            lockNow();
            if (fileLock != null) {
                fileLock.close();
                fileLock = null;
            }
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

    /** {@link #detachFileLock} if this vault is not created yet, else null: in one step, or it could be created in between. */
    synchronized VaultLock detachIfNotCreated() {
        return state() == State.UNINITIALIZED ? detachFileLock() : null;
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
        return metadata == null ? 0 : metadata.version();
    }

    /** The Argon2id parameters an unlock with the master costs: those of the master slot. */
    @Override
    public synchronized KdfParameters kdfParameters() {
        if (metadata == null) {
            return KdfParameters.DEFAULT;
        }
        return masterParamsOf(metadata.slots()).map(SlotParams.Master::kdf).orElse(metadata.kdf());
    }

    @Override
    public synchronized boolean requiresKeyFile() {
        if (metadata == null) {
            return false;
        }
        return masterParamsOf(metadata.slots()).map(SlotParams.Master::hasKeyFile).orElse(false);
    }

    @Override
    public synchronized SlotSummary slots() {
        if (metadata == null) {
            return SlotSummary.NONE;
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
        if (metadata != null && metadata.slots().stream().anyMatch(slot -> !understood(slot))) {
            return Optional.of(newerSlot());
        }
        return Optional.empty();
    }

    private static ReadOnly newerSlot() {
        return new ReadOnly(ReadOnly.Reason.NEWER_SLOT, "This vault has a way to unlock it that only a newer Hatchlock"
                + " knows, so this version opens it read-only. Install the latest Hatchlock to change it.", Map.of());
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
            throw new RefusedException(Code.VAULT_ALREADY_CREATED, "The vault already exists");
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
            SlotPolicy.check(created.slots());
            Manifest initialManifest = Manifest.of7(0, created.tokenHeaderDigest(), keyring, sealedState,
                    created.slots(), Map.of(), Map.of(), Map.of(), Map.of(), List.of());
            byte[] sealedManifest = sealManifest(rk, initialManifest);
            repository.create(created, keyring, sealedState, sealedManifest);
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
            throw new RefusedException(Code.NO_VAULT, "The vault has not been created yet");
        }
        if (dataKey != null) { // already unlocked: only a check of the master
            verifyReEntry(new ReEntry.Master(master, keyFile));
            return;
        }
        try {
            // checked before Argon2id: a missing or wrong key file is reported as such, quickly
            requireMatchingKeyFile(keyFile);
            unlockSlots(master, keyFile);
        } catch (WrongMasterException | WrongKeyFileException e) {
            if (!unlockWaiting(master, keyFile)) {
                throw e;
            }
        }
    }

    /**
     * Opens the master slot, then reads and verifies every record (the bounds in SQL first,
     * docs/vault-format-7.md 18.2).
     */
    private void unlockSlots(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        Slot masterSlot = masterSlotOf(currentSlots());
        SlotParams.Master params = masterParams(masterSlot);
        requireMatchingKeyFile(params, keyFile);
        unlockWith(openMasterSlot(master, keyFile, masterSlot, params), masterSlot, null);
    }

    /**
     * Reads and verifies every record with this data key, which this method owns, and opens the vault.
     *
     * @param own     the vault's master slot as it was read before
     * @param waiting null if {@code own} was opened; otherwise the copy that was, which the sync index must confirm
     * @return false if it does not: the vault stays locked
     */
    private boolean unlockWith(Secret dk, Slot own, WaitingMaster waiting) {
        Secret rk = null;
        boolean done = false;
        try {
            rk = recordKeyOf(dk);
            if (waiting != null && !opensMeta(rk, own)) {
                return false; // the key of another vault, never a sign of damage
            }
            Snapshot read = loadSnapshot7(rk);
            Loaded loaded = verify7(rk, read);
            requireSlotRead(loaded.slots(), own);
            Slot confirmed = waiting == null ? null : confirmedMaster(rk, read.metadata(), loaded, waiting);
            if (waiting != null && confirmed == null) {
                local = null; // not tried again before the next lock: reading a whole vault costs memory that is never freed
                return false;
            }
            this.metadata = read.metadata();
            install(dk, rk, loaded);
            done = true;
            unlockReadOnly = slots.stream().allMatch(SqliteVault::understood) ? null : newerSlot();
            try {
                if (readOnly().isEmpty()) {
                    repository.settleJournal(); // no unfinished transaction is left behind (rename, delete)
                    if (interactive) {
                        purgeTrash(Instant.now()); // never on a non-interactive unlock (docs/vault-format-7.md, section 5)
                    }
                }
            } finally {
                try {
                    if (confirmed != null) {
                        takeOverTyped(confirmed);
                    }
                } finally {
                    tellUnlocked(); // also if that failed: the vault is open
                }
            }
            return true;
        } finally {
            if (!done) {
                closeAll(dk, rk);
            }
        }
    }

    // ---- the master passphrase that another device set and that waits for the user (concept folder-sync 5.8 step 4)

    /** Whether a master passphrase of another device may open this vault too. */
    enum Waiting {
        NONE, WAITS, WAITS_WITH_KEY_FILE
    }

    /** What an unlock with a master passphrase of another device led to. */
    enum MasterAtUnlock {
        /** It is this vault's now. */
        TAKEN_OVER,
        /**
         * It could not be taken over now, or this is an unlock without a user: it goes on waiting. The vault is open, but
         * every re-entry asks for the master passphrase that the vault still has.
         */
        WAITS
    }

    /**
     * For the locked vault, to be shown there. Only a hint: it comes from a file that is not sealed. What opens the vault
     * is decided by the sync index.
     */
    synchronized Waiting waitingMaster() {
        if (metadata == null || dataKey != null || tooNewFormat != 0) {
            return Waiting.NONE;
        }
        WaitingMaster waiting = recordedMaster();
        if (waiting == null) {
            return Waiting.NONE;
        }
        if (waiting != hintFor) { // asked with every look at the state, and decoding costs memory
            hint = masterParamsOf(List.of(slotOf(waiting)))
                    .map(p -> p.hasKeyFile() ? Waiting.WAITS_WITH_KEY_FILE : Waiting.WAITS).orElse(Waiting.NONE);
            hintFor = waiting;
        }
        return hint;
    }

    /** After an unlock with a master passphrase of another device; null after any other, or once the master changed again. */
    synchronized MasterAtUnlock masterAtUnlock() {
        return masterAtUnlock;
    }

    /** The copy in the local configuration. Read once while the vault is locked: its memory is never freed. */
    private WaitingMaster recordedMaster() {
        if (identity != null) {
            return identity.record().waiting();
        }
        if (!localRead) {
            LocalRecord found = fileLock == null ? null : DeviceIdentity.recorded(fileLock.syncConfig());
            local = found == null || found.waiting() == null ? null : found;
            localRead = true;
        }
        return local == null ? null : local.waiting();
    }

    private static Slot slotOf(WaitingMaster waiting) {
        java.util.HexFormat hex = java.util.HexFormat.of();
        return new Slot(hex.parseHex(waiting.slot()), SlotKind.MASTER.code(), hex.parseHex(waiting.params()),
                hex.parseHex(waiting.wrapped()), new byte[0]);
    }

    private static WaitingMaster copyOf(Slot slot) {
        java.util.HexFormat hex = java.util.HexFormat.of();
        return slot == null ? null
                : new WaitingMaster(slot.idHex(), hex.formatHex(slot.params()), hex.formatHex(slot.wrapped()));
    }

    /**
     * Tries the passphrase on the master slot that waits, after the vault's own did not open.
     *
     * @return false if the vault stays locked; the caller then reports why its own slot did not open. That is also so if
     *         the right one was typed and the sync index cannot be read now: the one that the vault has still opens it. The
     *         copy is then not tried again, and {@link #waitingMaster} says so, until the vault was open and locked again
     */
    private boolean unlockWaiting(Secret master, KeyFile keyFile) {
        WaitingMaster waiting = recordedMaster();
        if (waiting == null) {
            return false;
        }
        Slot own = masterSlotOf(currentSlots());
        Slot slot = slotOf(waiting);
        SlotParams.Master params = masterParamsOf(List.of(slot)).orElse(null);
        if (params == null || !params.hasKeyFile() && masterParams(own).hasKeyFile()) {
            return false; // nobody gets around the key file of this vault
        }
        Secret dk;
        try {
            requireMatchingKeyFile(params, keyFile);
            dk = openMasterSlot(master, keyFile, slot, params);
        } catch (WrongMasterException | WrongKeyFileException | RuntimeException | OutOfMemoryError e) {
            return false; // nothing about a file that is not sealed is an error of the vault
        }
        return unlockWith(dk, own, waiting);
    }

    /** Whether this record key opens the meta record of a slot of the vault. */
    private static boolean opensMeta(Secret rk, Slot slot) {
        try {
            wipe(RecordCipher.open(rk, slot.metaAad(), slot.meta()));
            return true;
        } catch (InvalidRecordException e) {
            return false;
        }
    }

    /**
     * The slot that the sealed sync index holds, if it is this copy and may open the vault; else null. A former master
     * from a backup wraps the same data key, so a copy proves nothing by opening.
     */
    private Slot confirmedMaster(Secret rk, Metadata read, Loaded loaded, WaitingMaster waiting) {
        LiveState live = LiveState.of(loaded.state().json(), LocalMerge.epoch(read.tokenSalt()),
                loaded.manifest().generation());
        if (local == null || !local.syncs(live)) {
            return null;
        }
        SyncIndexFile.Index index;
        try {
            index = new SyncIndexFile(DeviceIdentity.indexFile(fileLock.syncConfig()), live.syncId()).read(rk);
        } catch (VaultStorageException | HeapCheck.Refused e) {
            return null;
        }
        Slot held = index == null ? null
                : masterForUnlock(index.held(), loaded.slots(), loaded.state().json(), live.epoch());
        return waiting.equals(copyOf(held)) ? held : null;
    }

    /**
     * The only rule for which master slot of another device may open this vault at the unlock: the vault's own is recorded
     * as removed, and exactly one waits to take its place, which was not removed since and does not do without the key file
     * that the own one needs. In every other case the user decides in the open vault, where the choice is shown.
     */
    private static Slot masterForUnlock(Map<String, SyncIndexFile.Held> held, List<Slot> slots, JsonValue.Obj state,
                                        String epoch) {
        Set<String> live = new HashSet<>();
        slots.forEach(slot -> live.add(slot.idHex()));
        Set<String> removed = LocalMerge.removedSlots(state, epoch, live);
        List<Slot> added = held.values().stream().flatMap(brought -> brought.added().stream())
                .filter(slot -> slot.kind() == SlotKind.MASTER.code() && !live.contains(slot.idHex())
                        && !removed.contains(slot.idHex())).distinct().toList();
        Optional<Slot> own = slots.stream().filter(slot -> slot.kind() == SlotKind.MASTER.code()).findFirst();
        if (added.size() != 1 || own.isEmpty() || !removed.contains(own.get().idHex())) {
            return null;
        }
        Optional<SlotParams.Master> next = masterParamsOf(added);
        boolean needsKeyFile = masterParamsOf(slots).map(SlotParams.Master::hasKeyFile).orElse(true);
        return next.isEmpty() || needsKeyFile && !next.get().hasKeyFile() ? null : added.getFirst();
    }

    /** Brings the copy for the next unlock up to date with what is held now. After a commit, so it never fails. */
    private void copyWaitingMaster(Map<String, SyncIndexFile.Held> held) {
        try {
            if (identity != null && identity.record().syncs(liveState())) {
                identity.waitFor(copyOf(masterForUnlock(held, slots, state.json(), LocalMerge.epoch(metadata.tokenSalt()))));
            }
        } catch (RuntimeException e) {
            // the copy stays as it is: what opens the vault is decided by the index
        }
    }

    /** The user typed it, which is the confirmation. Whatever exception that ends in, the vault is open and the change waits. */
    private void takeOverTyped(Slot slot) {
        masterAtUnlock = MasterAtUnlock.WAITS;
        typedMaster = slot;
        if (!interactive || readOnly().isPresent()) {
            return;
        }
        try {
            beforeTakeOver.run();
            requireSyncing(); // also finds this computer's files
            String token = heldRows().stream().filter(row -> row.change().added() && row.slot().equals(slot)).findFirst()
                    .orElseThrow().change().token();
            heldForChange(token, false); // before a merge that would be for nothing
            takeOver(token);
            masterAtUnlock = MasterAtUnlock.TAKEN_OVER;
        } catch (RuntimeException e) {
            // it waits
        }
    }

    /**
     * The slot that opened the data key is one of the slots the verifying transaction read
     * (and uses from then on); else the file changed in between (another writer), and the unlock fails.
     */
    private static void requireSlotRead(List<Slot> verified, Slot opened) {
        if (!verified.contains(opened)) {
            throw new VaultStorageException("The vault changed while it was being unlocked; try again.");
        }
    }

    /** The slots as the file has them now, read after their bounds (and the vault row's) were checked in SQL. */
    private List<Slot> currentSlots() {
        return repository.loadSlots7();
    }

    /** Every row, read in one transaction after the bounds of step 0 (the manifest opened with {@code rk}). */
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
    public void announceLock() {
        if (open) {
            lockAnnounced = true;
        }
    }

    /** Ends a merge or a snapshot of a sync cycle before a step that a waiting lock would have to wait for. */
    private void giveWayToLock() {
        if (lockAnnounced) {
            lockAnnounced = false; // if no lock follows, the next cycle does not end as well
            throw new RefusedException(Code.VAULT_STATE, "The vault is about to be locked",
                    Map.of("state", State.LOCKED.name()));
        }
    }

    /** Who runs the sync cycles of this vault; null for nobody. */
    void syncEvents(SyncEvents events) {
        syncEvents = events;
    }

    /** Whether the vault may sync at all: vaults without a device registry never cost a thread. */
    private boolean hasDevices() {
        return state() == State.UNLOCKED && !liveState().devices().isEmpty();
    }

    private void tellUnlocked() {
        if (syncEvents != null && hasDevices()) {
            syncEvents.unlocked();
        }
    }

    @Override
    public void lockVault() {
        announceLock();
        lockNow();
    }

    private synchronized void lockNow() {
        closeAll(dataKey, recordKey);
        open = false;
        lockAnnounced = false;
        dataKey = null;
        recordKey = null;
        clearLoaded();
        unlockReadOnly = null;
        recovering = false; // an unfinished recover flow is abandoned: nothing was written
        repromptOpened = null; // any lock ends the re-prompt window
        deviceResolved = false; // read again at the next write: the file may have been replaced meanwhile
        unreported = null; // of the file as it was
        deviceId = null;
        identity = null;
        syncToken = TOKENS.incrementAndGet();
        local = null;
        localRead = false;
        masterAtUnlock = null;
        typedMaster = null;
        hintFor = null;
        heldKnown = null;
        unlockSerial = 0;
        discardPendingCode();
        if (syncEvents != null) {
            syncEvents.locked();
        }
    }

    /** Everything that {@link #install} sets, back to the locked state (the keys are the caller's). */
    private void clearLoaded() {
        slots.clear();
        slotMetas.clear();
        stateRecord = null;
        state = null;
        entries.clear();
        hostIndex = null;
        health = null;
        healthStale.clear();
        healthPending = false;
        healthUnavailable = false;
        bridgeWritten.clear();
        breachedIds.clear();
        healthSpent = 0;
        secretRecords.clear();
        keyringRecord = null;
        keyringIds.clear();
        manifest = null;
        manifestRecord = null;
        nothingNew = null;
        tombstoneRecords.clear();
        attachmentRecords.clear();
        attachmentHeaders.clear();
    }

    /** Everything read and verified on unlock. */
    private record Loaded(Manifest manifest, Map<UUID, StoredEntry> entries, Map<UUID, byte[]> secrets,
                          byte[] keyring, Set<KeyId> keyringIds, List<Slot> slots, Map<String, SlotMeta> metas,
                          byte[] stateRecord, VaultState state, Map<String, byte[]> tombstones,
                          Map<String, byte[]> attachments, Map<String, AttachmentHeader> attachmentHeaders, byte[] manifestRecord) {
    }

    private void install(Secret dk, Secret rk, Loaded loaded) {
        this.dataKey = dk;
        this.recordKey = rk;
        this.lockAnnounced = false; // of a lock that came before this unlock
        this.open = true;
        this.unlockSerial = UNLOCKS.incrementAndGet();
        this.manifest = loaded.manifest();
        this.entries.putAll(loaded.entries());
        this.hostIndex = null;
        this.health = null;
        this.healthStale.clear();
        this.healthUnavailable = false;
        this.bridgeWritten.clear();
        this.breachedIds.clear();
        this.healthSpent = 0;
        scheduleHealth(); // the health thread waits for this unlock to finish (the vault's lock), then runs it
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

    /**
     * The parameters of every slot of a defined kind, at most one master and one recovery slot, and
     * every meta record opened and decoded (also by the JSON rules of 8.1).
     */
    private static Map<String, SlotMeta> slotMetas(Secret rk, List<Slot> list) {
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
     * Docs/vault-format-7.md, 18.2 steps 1 to 11 ( step 0 and the schema were checked when
     * the rows were read): the ids, the manifest over every row, the slots and their metas, the state,
     * every entry by the reader rules of section 9, the tombstones, the secret and attachment
     * references (each record named exactly once, headers opened with the aad of their entry), the
     * chunk ids of every attachment, the attachment limit of the vault and the keyring.
     */
    private static Loaded verify7(Secret rk, Snapshot snapshot) {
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
        Map<String, SlotMeta> metas = slotMetas(rk, snapshot.slots());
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
            return slot.decodedParams().map(SlotParams.Master.class::cast).orElseThrow(() -> new RefusedException(
                    Code.NEWER_SLOT, "The master passphrase of this vault was set by a newer Hatchlock; install the latest"
                    + " version.", Map.of("slot", "master")));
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
        if (v2.reprompt() && repromptOpenUntil().isEmpty()) {
            throw new ReEntryRequiredException("\"" + entry.entry().draft().site() + "\" asks for the master passphrase"
                    + " again before " + what + ".", Map.of("purpose", "reprompt", "title", entry.entry().draft().site()));
        }
    }

    /**
     * The master (and key file) must open the vault's master slot to the data key held: one Argon2id
     * run, compared in constant time.
     */
    private void verifyMaster(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        Objects.requireNonNull(master, "master");
        Slot slot = masterSlotOf(slots);
        SlotParams.Master params = masterParams(slot);
        requireMatchingKeyFile(params, keyFile);
        try (Secret opened = openMasterSlot(master, keyFile, slot, params)) {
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
            change.addSlot(replacement, metaOf(replacement));
            change.commit();
        } finally {
            closeAll(kek, newKek);
        }
    }

    /** Before Argon2id: the key file given must be the vault's (its id), if the vault has one. */
    private void requireMatchingKeyFile(KeyFile keyFile) throws WrongKeyFileException {
        Optional<SlotParams.Master> params = masterParamsOf(metadata.slots());
        if (params.isPresent()) {
            requireMatchingKeyFile(params.get(), keyFile);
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
            return slot.decodedParams().map(SlotParams.Recovery.class::cast).orElseThrow(() -> new RefusedException(
                    Code.NEWER_SLOT, "The recovery code of this vault was set by a newer Hatchlock; install the latest"
                    + " version.", Map.of("slot", "recovery")));
        } catch (IllegalArgumentException e) {
            throw new VaultCorruptedException("The recovery slot of the vault is malformed", e);
        }
    }

    /** The sequence number of the next recovery code: one more than the current one, 1 for the first. */
    private long nextRecoverySequence(List<Slot> list) {
        long current = recoverySlotOf(list).map(slot -> recoveryParams(slot).sequence()).orElse(0L);
        if (current >= 0xFFFF_FFFFL) {
            throw new RefusedException(Code.RECOVERY_CODE_EXHAUSTED,
                    "The recovery code cannot be replaced any more (sequence number exhausted)");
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
        wipe(pendingRekeyBinding);
        wipe(pendingRekeyNonce);
        pendingRekeyBinding = null;
        pendingRekeyNonce = null;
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
                    throw new InvalidInputException(Code.RECOVERY_CONFIRMATION_REQUIRED,
                            "Confirm the recovery code by typing two of its groups");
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
                if (reEntry == null) {
                    throw new ReEntryRequiredException("A new recovery code replaces the current one: confirm it with your"
                            + " master passphrase.", Map.of("purpose", "recoveryCode"));
                }
                verifyReEntry(reEntry);
                return offer(Purpose.REGENERATE, nextRecoverySequence(slots));
            }
            default -> throw new RefusedException(Code.VAULT_STATE, "The vault is "
                    + state().name().toLowerCase(java.util.Locale.ROOT), Map.of("state", state().name()));
        }
    }

    @Override
    public synchronized void commitRecoveryCode(RecoveryConfirmation confirmation) {
        requireUnlocked();
        requireWritable();
        RecoveryCode code = confirmedCode(confirmation, Purpose.REGENERATE);
        Slot old = recoverySlotOf(slots).orElse(null);
        Slot slot = newRecoverySlot(code, metadata.kdf(), pendingSequence, dataKey, recordKey);
        Change change = new Change();
        if (old != null) {
            change.removeSlot(old);
        }
        change.addSlot(slot, metaOf(slot));
        try {
            change.commit();
        } catch (VaultStorageException e) {
            discardPendingCode(); // never stored: it opens nothing
            String cause = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            throw new RecoveryCodeNotSavedException("The new recovery code could not be saved (" + cause + "). The code"
                    + " shown was not stored and opens nothing: destroy the sheet you just wrote. Your previous recovery"
                    + " code stays valid.", e);
        }
        discardPendingCode();
    }

    @Override
    public synchronized RecoveryCodeOffer startRecovery(char[] code) throws WrongRecoveryCodeException {
        requireKnownFormat();
        Objects.requireNonNull(code, "code");
        if (metadata == null) {
            throw new RefusedException(Code.NO_VAULT, "The vault has not been created yet");
        }
        if (dataKey != null) {
            throw new RefusedException(Code.LOCK_FIRST, "Lock the vault before you recover it");
        }
        Optional<ReadOnly> readOnly = readOnly();
        if (readOnly.isPresent()) {
            throw new VaultReadOnlyException(readOnly.get()); // the flow ends with a write
        }
        if (recoverySlotOf(metadata.slots()).isEmpty()) {
            throw new NoRecoveryCodeException();
        }
        Secret dk = null;
        Secret rk = null;
        boolean done = false;
        try (RecoveryCode typed = RecoveryCode.parse(code)) { // the checksum before any Argon2id run
            Slot slot = recoverySlotOf(currentSlots()).orElseThrow(NoRecoveryCodeException::new);
            SlotParams.Recovery params = recoveryParams(slot); // Argon2id parameters within bounds
            try (Secret sk = SlotKeys.recovery(kdf, typed.secret(), params)) {
                dk = openDataKey(sk, slot.aad(), slot.wrapped());
            } catch (WrongMasterException e) {
                throw new WrongRecoveryCodeException();
            }
            rk = recordKeyOf(dk);
            Snapshot read = loadSnapshot7(rk);
            Loaded loaded = verify7(rk, read);
            requireSlotRead(loaded.slots(), slot);
            this.metadata = read.metadata();
            install(dk, rk, loaded);
            done = true;
            unlockReadOnly = slots.stream().allMatch(SqliteVault::understood) ? null : newerSlot();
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
            throw new RefusedException(Code.NOT_RECOVERING, "The vault is not being recovered");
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
            Change change = new Change();
            replaced.forEach(change::removeSlot);
            change.addSlot(master, metaOf(master));
            change.addSlot(recovery, metaOf(recovery));
            change.commit(); // one transaction; on failure nothing changed and the flow can be retried or abandoned
        }
        recovering = false;
        discardPendingCode();
        tellUnlocked();
    }

    @Override
    public synchronized Optional<RecoveryCodeInfo> recoveryCode() {
        if (state() != State.UNLOCKED) {
            return Optional.empty();
        }
        return recoveryCodeOf(slots, slotMetas);
    }

    private static Optional<RecoveryCodeInfo> recoveryCodeOf(List<Slot> slots, Map<String, SlotMeta> metas) {
        return recoverySlotOf(slots).flatMap(slot -> {
            try {
                return slot.decodedParams().map(params -> new RecoveryCodeInfo(((SlotParams.Recovery) params).sequence(),
                        metas.get(slot.idHex()) == null ? null : metas.get(slot.idHex()).created()));
            } catch (IllegalArgumentException e) {
                return Optional.empty();
            }
        });
    }

    @Override
    public synchronized List<SlotInfo> slotList() {
        requireUnlocked();
        return listOf(slots, slotMetas);
    }

    private static List<SlotInfo> listOf(List<Slot> slots, Map<String, SlotMeta> metas) {
        List<SlotInfo> list = new ArrayList<>();
        for (Slot slot : slots) {
            list.add(SlotInfo.of(slot, metas.get(slot.idHex())));
        }
        list.sort(SLOT_ORDER);
        return List.copyOf(list);
    }

    /** Master, passkeys, recovery, devices, kinds of newer versions; within a kind the oldest first, then by id. */
    private static final java.util.Comparator<SlotInfo> SLOT_ORDER = java.util.Comparator
            .comparingInt((SlotInfo info) -> info.kindCode() == SlotKind.RECOVERY.code() ? SlotKind.PASSKEY.code() * 2 + 1
                    : info.kindCode() * 2)
            .thenComparing(SlotInfo::created, java.util.Comparator.nullsLast(java.util.Comparator.naturalOrder()))
            .thenComparing(SlotInfo::id);

    @Override
    public synchronized SlotInfo removeDeviceSlot(ReEntry reEntry, String id) throws WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        Objects.requireNonNull(id, "id");
        Slot slot = null;
        for (Slot candidate : slots) {
            if (candidate.idHex().equals(id.toLowerCase(java.util.Locale.ROOT))) {
                slot = candidate;
            }
        }
        if (slot == null) {
            throw new RefusedException(Code.SLOT_NOT_FOUND, "The vault has no slot with this id (it may have been removed"
                    + " meanwhile). Nothing was changed.");
        }
        SlotInfo info = SlotInfo.of(slot, slotMetas.get(slot.idHex()));
        if (!info.removable()) {
            // master and recovery slots have their own flows; a slot of a newer version is never dropped (F7 section 19)
            throw new RefusedException(Code.SLOT_NOT_REMOVABLE, switch (info.kind()) {
                case "master" -> "The master passphrase is not removed here: change it with a new master passphrase.";
                case "recovery" -> "The recovery code is never removed, only replaced by a new one.";
                case "passkey" -> "This version does not remove passkeys.";
                default -> "This way to unlock the vault was added by a newer Hatchlock; this version keeps it as it is.";
            } + " Nothing was changed.", Map.of("kind", info.newer() ? "newer" : info.kind()));
        }
        requireWritable();
        verifyReEntryOnly(reEntry);
        Change change = new Change();
        change.removeSlot(slot);
        change.commit(); // one transaction; the slot policy holds, as device slots count for no part of it
        return info;
    }

    /** A re-entry for a change of the slot set: the master opens the master slot to the data key held. */
    private void verifyReEntryOnly(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        switch (Objects.requireNonNull(reEntry, "reEntry")) {
            case ReEntry.Master master -> verifyMaster(master.passphrase(), master.keyFile());
        }
    }

    // ------------------------------------------------------------------ re-key (concept unlock-and-recovery, section 9)

    /**
     * The checks of a re-key that need no key derivation, in the order the API reports them: the vault unlocked
     * and writable, a new master that is not the re-entry's, the passkey and device slots it would remove
     * acknowledged, room in the keyring for the former data key, and, if the vault syncs, a local record of it that can be
     * kept. The other devices take the re-key over when their users say so (concept folder-sync 7.2). A mark that this device was removed, or is
     * leaving, stops nothing: whoever has the leaked key can forge both.
     */
    private ReEntry.Master rekeyPreflight(ReEntry reEntry, Secret newMaster, boolean removeOtherSlots) {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(newMaster, "newMaster");
        ReEntry.Master entry = switch (Objects.requireNonNull(reEntry, "reEntry")) {
            case ReEntry.Master master -> master;
        };
        if (MasterPassphrase.same(entry.passphrase(), newMaster)) {
            // a suspected leak may include the master (concept 9.2 step 3): a re-key always sets a new one
            throw new SameMasterException("A re-key needs a new master passphrase: the one you typed is the current one.");
        }
        int passkeys = countSlots(SlotKind.PASSKEY);
        int devices = countSlots(SlotKind.DEVICE);
        if ((passkeys > 0 || devices > 0) && !removeOtherSlots) {
            throw new RefusedException(Code.REKEY_REMOVES_SLOTS, "A re-key removes the " + passkeys + " passkey(s) and "
                    + devices + " device(s) that open this vault; this version cannot keep them. Confirm that they"
                    + " are removed (add them again afterwards).", Map.of("passkeys", passkeys, "devices", devices));
        }
        if (rekeyKeyringIds().size() > Keyring.MAX_KEYS) {
            throw new RefusedException(Code.REKEY_KEYRING_FULL, "The vault cannot keep the key of the passwords from"
                    + " before the re-key: its keyring is full (" + Keyring.MAX_KEYS + " keys). Finish the rotation of"
                    + " the previous re-key (\"Forget passwords from before the re-key\"), or delete entries with tokens"
                    + " made outside the vault, then re-key.", Map.of("max", Keyring.MAX_KEYS));
        }
        // without a readable local configuration only the vault can tell, by its device registry
        if (device() == null && LocalMerge.hasActiveDevices(state.json())) {
            String file = fileLock == null ? "" : fileLock.syncConfig().toString();
            throw new RefusedException(Code.REKEY_WHILE_SYNCING, "The vault syncs through a folder, and Hatchlock cannot read or write its own"
                    + " file " + file + ". Without it the other computers could not follow a re-key. Check the free space and your permissions."
                    + " If that does not help, move the file away. Then lock the vault and unlock it again, re-key it, and set up the sync"
                    + " again through the same folder.", Map.of("problem", "LOCAL_FILES", "file", file));
        }
        return entry;
    }

    /**
     * The {@code since} of a new rotation list: 1 ms after the latest of now, every entry's {@code created} (the trash
     * included) and every check mark, so that every entry of the vault is on the list whatever the clocks of the
     * devices that wrote it said (docs/vault-format-7.md 16). Never after the latest instant of the format: a vault with a
     * later one would not open again. What was checked off at that very instant, as everything is while
     * a list starts there, is then not on the list.
     */
    private Instant rotationStart() {
        Instant latest = Instant.now();
        for (StoredEntry stored : entries.values()) {
            Instant created = stored.v2().created();
            Instant done = RotationDone.at(stored.v2());
            if (created.isAfter(latest)) {
                latest = created;
            }
            if (done != null && done.isAfter(latest)) {
                latest = done;
            }
        }
        Instant start = latest.plusMillis(1);
        return start.isAfter(SlotChanges.LAST) ? SlotChanges.LAST : start;
    }

    private int countSlots(SlotKind kind) {
        int count = 0;
        for (Slot slot : slots) {
            if (slot.kind() == kind.code()) {
                count++;
            }
        }
        return count;
    }

    /** Whether some token of some entry (current or previous) is the vault's own: then the former data key is needed. */
    private boolean anyOwnToken() {
        for (StoredEntry entry : entries.values()) {
            for (Token token : tokensOf(entry.entry())) {
                if (isOwn(token, metadata)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The keys the keyring holds after a re-key: those of imported tokens still needed, and the former data key. */
    private Set<KeyId> rekeyKeyringIds() {
        Set<KeyId> needed = new HashSet<>();
        for (StoredEntry entry : entries.values()) {
            needed.addAll(foreignKeys(entry, metadata));
        }
        if (anyOwnToken()) {
            needed.add(KeyId.of(metadata.tokenSalt(), metadata.kdf()));
        }
        return needed;
    }

    @Override
    public synchronized RecoveryCodeOffer offerRekey(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile,
                                                     boolean removeOtherSlots)
            throws WrongMasterException, WrongKeyFileException {
        ReEntry.Master entry = rekeyPreflight(reEntry, newMaster, removeOtherSlots);
        long start = System.nanoTime();
        verifyMaster(entry.passphrase(), entry.keyFile());
        long one = System.nanoTime() - start;
        requireNotFormer(newMaster, newKeyFile, entry.keyFile(), () -> isTimeForOneMore(System.nanoTime() - start, one));
        RecoveryCodeOffer offer = offer(Purpose.REKEY, nextRecoverySequence(slots));
        pendingRekeyNonce = randomBytes(32);
        pendingRekeyBinding = rekeyBinding(pendingRekeyNonce, newMaster, newKeyFile, removeOtherSlots);
        return offer;
    }

    /**
     * The web server waits only 10 s for an answer: another key derivation begins only if it would end within 8 s even if it took twice as long as
     * that of the re-entry did.
     */
    static boolean isTimeForOneMore(long sinceStartNanos, long oneNanos) {
        return sinceStartNanos + 2 * oneNanos < 8_000_000_000L;
    }

    /**
     * The other computers refuse a re-key whose master passphrase opens what this vault had before, or what waits for the user: somebody with the
     * former secrets could have made it (concept folder-sync 7.2 step 3). So that is told before, as far as this computer knows them.
     */
    private void requireNotFormer(Secret newMaster, KeyFile newKeyFile, KeyFile keyFile, java.util.function.BooleanSupplier goesOn) {
        LiveState live = liveState();
        if (identity == null || !identity.record().syncs(live)) {
            return;
        }
        // the likeliest first, since the time is limited: what waits, then the former ones, the latest first
        List<Envelope.UnlockSlot> known = new ArrayList<>(formerMasters(live).reversed().stream().map(FormerMasters.Former::slot).toList());
        try {
            known.addAll(0, waitingMasters().stream().limit(SyncCatchUp.MAX_WAITING).toList());
        } catch (VaultStorageException | HeapCheck.Refused e) {
            // not known: the other computers ask again
        }
        if (SyncCatchUp.isFormer(known, newMaster, newKeyFile, keyFile, kdf, goesOn)) {
            throw new RefusedException(Code.REKEY_FORMER_MASTER, "This master passphrase was used for this vault before, here or on another"
                    + " computer. Your other computers would refuse the re-key as a possible forgery. Choose one that you never used for it.");
        }
    }

    /**
     * What a re-key's code was offered for: SHA-512 over a random nonce of the offer, the new master (NFC, UTF-8), the
     * new key file's id (or none), the consent and the numbers of passkey and device slots it removes. The re-key
     * itself must bring the same, so that a code confirmed for one choice cannot commit another. The nonce keeps the
     * digest from being a fixed function of the master; it lives only while the code is offered and is wiped with it.
     */
    private byte[] rekeyBinding(byte[] nonce, Secret newMaster, KeyFile newKeyFile, boolean removeOtherSlots) {
        java.security.MessageDigest sha = Manifest.newSha512();
        sha.update(nonce);
        byte[] length = java.nio.ByteBuffer.allocate(4).putInt(newMaster.bytes().length).array();
        sha.update(length);
        sha.update(newMaster.bytes());
        sha.update(newKeyFile == null ? new byte[] {0} : new byte[] {1});
        if (newKeyFile != null) {
            sha.update(newKeyFile.id());
        }
        sha.update(java.nio.ByteBuffer.allocate(9).put((byte) (removeOtherSlots ? 1 : 0))
                .putInt(countSlots(SlotKind.PASSKEY)).putInt(countSlots(SlotKind.DEVICE)).array());
        return sha.digest();
    }

    /** The binding of the offered re-key code (see {@link #rekeyBinding}) and its nonce; null when none is offered. */
    private byte[] pendingRekeyBinding;
    private byte[] pendingRekeyNonce;

    @Override
    public synchronized RekeyOutcome rekey(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile,
                                           boolean removeOtherSlots, RecoveryConfirmation confirmation)
            throws WrongMasterException, WrongKeyFileException {
        ReEntry.Master entry = rekeyPreflight(reEntry, newMaster, removeOtherSlots);
        RecoveryCode code = confirmedCode(confirmation, Purpose.REKEY); // the typed groups; before any Argon2id run
        if (pendingRekeyBinding == null || !MessageDigest.isEqual(pendingRekeyBinding,
                rekeyBinding(pendingRekeyNonce, newMaster, newKeyFile, removeOtherSlots))) {
            throw new RefusedException(Code.REKEY_OFFER_MISMATCH, "The re-key asks for another new master passphrase,"
                    + " key file or removal of slots than the recovery code was offered for. Nothing was changed; start"
                    + " the re-key again.");
        }
        // what a re-key allocates (DESIGN.md 9.20, measured): about 1.2 times the attachments, as SQLite hands out each
        // chunk record in an array of its own, and about 4 KiB per other record; HeapCheck asks for 4 times this
        HeapCheck.require(attachmentBytesUsed() / 2
                + 2048L * (entries.size() + secretRecords.size() + tombstoneRecords.size() + attachmentRecords.size()));
        verifyMaster(entry.passphrase(), entry.keyFile());
        int removedPasskeys = countSlots(SlotKind.PASSKEY);
        int removedDevices = countSlots(SlotKind.DEVICE);
        long sequence = pendingSequence;
        Instant since = rotationStart();
        KdfParameters parameters = metadata.kdf();
        byte[] tokenSalt = randomBytes(Token.SALT_LENGTH);
        byte[] kekSalt = randomBytes(Token.SALT_LENGTH);
        Secret newDk = null;
        Secret newRk = null;
        boolean done = false;
        try (Secret kek = kdf.deriveKey(newMaster, kekSalt, parameters)) {
            newDk = Secret.wrap(randomBytes(DATA_KEY_LENGTH));
            newRk = recordKeyOf(newDk);
            Slot masterSlot = newMasterSlot(kek, kekSalt, parameters, newKeyFile, newDk, newRk);
            Slot recoverySlot = newRecoverySlot(code, parameters, sequence, newDk, newRk);
            List<Slot> newSlots = List.of(masterSlot, recoverySlot);
            SlotPolicy.check(newSlots);

            // keyring: the keys of imported tokens still needed, and the former data key under the former token salt
            Set<KeyId> keyIds = rekeyKeyringIds();
            KeyId former = KeyId.of(metadata.tokenSalt(), metadata.kdf());
            byte[] oldKeys = Keyring.open(recordKey, keyringRecord);
            byte[] kept = null;
            byte[] nextKeys = null;
            byte[] sealedKeyring;
            try {
                kept = Keyring.retain(oldKeys, keyIds);
                nextKeys = keyIds.contains(former) ? Keyring.append(kept, former, dataKey) : kept.clone();
                sealedKeyring = Keyring.seal(newRk, nextKeys, random);
            } finally {
                wipe(oldKeys);
                wipe(kept);
                wipe(nextKeys);
            }

            VaultState nextState = afterRekey(since, tokenSalt, newSlots);
            byte[] sealedState = RecordCipher.seal(newRk, VaultState.AAD, nextState.encode(), random);

            Map<String, byte[]> secretAads = new HashMap<>();
            Map<String, byte[]> headerAads = new HashMap<>();
            for (StoredEntry stored : entries.values()) {
                for (UUID secret : stored.allSecrets()) {
                    secretAads.put(secret.toString(), secretAad(stored.id(), secret));
                }
                for (UUID attachment : stored.v2().attachments()) {
                    headerAads.put(attachment.toString(), AttachmentHeader.aad(stored.id(), attachment.toString()));
                }
            }
            List<byte[]> removedSlots = new ArrayList<>();
            slots.forEach(slot -> removedSlots.add(slot.id()));
            Resealing resealing = new Resealing(recordKey, newRk, secretAads, headerAads);
            long generation = manifest.generation() + 1;
            byte[] headerDigest = Manifest.tokenHeaderDigest(tokenSalt, parameters);
            Manifest[] committed = new Manifest[1];
            byte[][] sealedManifests = new byte[1][];
            VaultRepository.Resealed[] rows = new VaultRepository.Resealed[1];
            Secret sealingKey = newRk;
            java.util.concurrent.atomic.AtomicBoolean written = new java.util.concurrent.atomic.AtomicBoolean();
            String formerMasters = null;
            try {
                if (device() != null && identity != null) {
                    identity.reserve(List.of()); // counts nothing, but refuses while the local files cannot be kept
                    formerMasters = rekeyLikeAnOldVersion ? null : rememberMasters(newRk, LocalMerge.epoch(tokenSalt));
                }
                repository.rekey(manifestRecord, tokenSalt, removedSlots, newSlots, sealedKeyring,
                        sealedState, resealing, resealed -> {
                            rows[0] = resealed;
                            committed[0] = Manifest.of7(generation, headerDigest, sealedKeyring, sealedState, newSlots,
                                    resealed.entries(), resealed.secrets(), resealed.tombstones(), resealed.attachments(),
                                    resealed.chunkIds());
                            sealedManifests[0] = sealManifest(sealingKey, committed[0]);
                            return sealedManifests[0];
                        }, written);
            } catch (RuntimeException | Error e) {
                if (!written.get()) {
                    // rolled back: nothing of the re-key is in the file, and the code shown was never stored
                    discardPendingCode();
                    if (e instanceof Error error) {
                        throw error;
                    }
                    String cause = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                    throw new RecoveryCodeNotSavedException("The re-key could not be completed (" + cause + "). Nothing"
                            + " was changed: the vault keeps its data key, master passphrase and recovery code. The new"
                            + " recovery code shown opens nothing: destroy the sheet you just wrote.", e);
                }
                // committed, and only closing the connection failed: the file is re-keyed, so the memory follows
            } finally {
                resealing.close();
            }
            byte[] sealedManifest = sealedManifests[0];

            // committed: the memory state follows, under the new keys
            Map<String, SlotMeta> metas = new HashMap<>();
            try {
                for (Slot slot : newSlots) {
                    metas.put(slot.idHex(), SlotMeta.parse(openRecord(newRk, slot.metaAad(), slot.meta(), "The slot meta")));
                }
            } catch (RuntimeException e) {
                // never "nothing changed" here: the file is re-keyed; lock, so that the next unlock reads it as it is
                discardPendingCode();
                lockVault();
                throw new VaultStorageException("The vault was re-keyed, but Hatchlock could not continue with it ("
                        + e.getMessage() + "). Unlock it with the new master passphrase; the recovery code you confirmed"
                        + " is valid.", e);
            }
            closeAll(dataKey, recordKey);
            dataKey = newDk;
            recordKey = newRk;
            done = true;
            metadata = Metadata.format7(tokenSalt, parameters, metadata.created(), newSlots);
            slots.clear();
            slots.addAll(newSlots);
            slotMetas.clear();
            slotMetas.putAll(metas);
            keyringRecord = sealedKeyring;
            keyringIds.clear();
            keyringIds.addAll(keyIds);
            state = nextState;
            stateRecord = sealedState;
            secretRecords.clear();
            rows[0].secrets().forEach((id, record) -> secretRecords.put(UUID.fromString(id), record));
            tombstoneRecords.clear();
            tombstoneRecords.putAll(rows[0].tombstones());
            attachmentRecords.clear();
            attachmentRecords.putAll(rows[0].attachments());
            manifest = committed[0];
            manifestRecord = sealedManifest;
            repromptOpened = null;
            // a new unlock number: the browser bridge ends every session opened under the former key (its pairings stay)
            unlockSerial = UNLOCKS.incrementAndGet();
            discardPendingCode();
            heldKnown = null; // of the former epoch
            masterAtUnlock = null;
            rememberCommit();
            copyWaitingMaster(Map.of());
            SyncIndexFile index = syncIndex();
            if (index != null) {
                index.putBack(null); // sealed under the former key: it says nothing any more
            }
            keepFormerMasters(formerMasters, List.of());
            tellSlotChanges();
            int open = 0;
            for (StoredEntry stored : entries.values()) {
                open += RotationDone.open(stored.v2(), since) ? 1 : 0; // every entry, unless its clock was ahead
            }
            return new RekeyOutcome(since, open, removedPasskeys, removedDevices, sequence);
        } finally {
            if (!done) {
                closeAll(newDk, newRk);
            }
        }
    }

    /**
     * Opens each record of a re-key with the former record key and the aad of its place, and seals the same
     * plaintext under the new one. Chunks go through one reused plaintext buffer and, for full chunks, one reused
     * record array, so that 32 MiB of attachments cost about one array per chunk as SQLite hands it out.
     */
    private final class Resealing implements VaultRepository.Resealer, AutoCloseable {
        private final Secret oldKey;
        private final Secret newKey;
        private final Map<String, byte[]> secretAads;
        private final Map<String, byte[]> headerAads;
        private final byte[] chunkPlaintext = new byte[AttachmentHeader.CHUNK_SIZE];
        private final byte[] fullChunk = new byte[RecordCipher.OVERHEAD + AttachmentHeader.CHUNK_SIZE];
        private int chunks;

        Resealing(Secret oldKey, Secret newKey, Map<String, byte[]> secretAads, Map<String, byte[]> headerAads) {
            this.oldKey = oldKey;
            this.newKey = newKey;
            this.secretAads = secretAads;
            this.headerAads = headerAads;
        }

        @Override
        public byte[] reseal(String table, String id, byte[] record) {
            if (table.equals("chunks")) {
                return resealChunk(id, record);
            }
            byte[] aad = switch (table) {
                case "entries" -> aad(UUID.fromString(id));
                case "secrets" -> secretAads.get(id);
                case "tombstones" -> Tombstone.aad(id);
                case "attachments" -> headerAads.get(id);
                default -> throw new IllegalArgumentException("Not a record table: " + table);
            };
            if (aad == null) {
                throw new VaultCorruptedException("A record of " + table + " is not named by any entry");
            }
            byte[] plaintext = openRecord(oldKey, aad, record, "A record of " + table);
            try {
                return RecordCipher.seal(newKey, aad, plaintext, random);
            } finally {
                wipe(plaintext);
            }
        }

        private byte[] resealChunk(String id, byte[] record) {
            int colon = id.indexOf(':');
            String attachmentId = colon < 0 ? id : id.substring(0, colon);
            AttachmentHeader header = attachmentHeaders.get(attachmentId);
            if (header == null || colon < 0) {
                throw new VaultCorruptedException("A chunk belongs to no attachment");
            }
            int n = Integer.parseInt(id.substring(colon + 1), 16);
            byte[] aad = AttachmentHeader.chunkAad(attachmentId, n, header.chunks());
            int length;
            try {
                length = RecordCipher.openInto(oldKey, aad, record, chunkPlaintext, 0);
            } catch (InvalidRecordException e) {
                throw new AttachmentDamagedException(header.name(), e);
            }
            try {
                byte[] out = length == AttachmentHeader.CHUNK_SIZE ? fullChunk : new byte[RecordCipher.OVERHEAD + length];
                RecordCipher.sealInto(newKey, aad, chunkPlaintext, 0, length, random, out);
                rekeyChunkHook.accept(++chunks);
                return out;
            } finally {
                Arrays.fill(chunkPlaintext, 0, length, (byte) 0);
            }
        }

        @Override
        public void close() {
            wipe(chunkPlaintext);
        }
    }

    /** Tests only: called after each re-sealed chunk with their number so far (to abort or stop a re-key half-way). */
    private java.util.function.IntConsumer rekeyChunkHook = n -> { };

    /** The state record of a re-key: its rotation list and, if the vault has a sync state, its epoch. */
    private VaultState afterRekey(Instant since, byte[] tokenSalt, List<Slot> newSlots) {
        JsonValue.Obj next = rekeyLikeAnOldVersion ? null : LocalMerge.rekeyed(state.json(),
                LocalMerge.epoch(metadata.tokenSalt()), slots.stream().map(Slot::idHex).toList(), device(),
                LocalMerge.epoch(tokenSalt), newSlots.stream().map(Slot::idHex).sorted().toList(), since.toString());
        return next == null ? state.withRotation(since) : VaultState.parse(next.canonical());
    }

    private boolean rekeyLikeAnOldVersion;

    /** Test hook: a re-key by a version that knows no folder sync, which leaves the vault's sync state as it is. */
    synchronized void rekeyLikeAnOldVersionForTest() {
        rekeyLikeAnOldVersion = true;
    }

    synchronized void rekeyChunkHookForTest(java.util.function.IntConsumer hook) {
        rekeyChunkHook = hook;
    }

    /** Tests only: a copy of the data key, to show that the former one opens nothing of the file after a re-key. */
    synchronized byte[] dataKeyForTest() {
        requireUnlocked();
        return dataKey.bytes().clone();
    }

    @Override
    public synchronized Optional<RotationList> rotation() {
        if (state() != State.UNLOCKED) {
            return Optional.empty();
        }
        return state.rotation().map(rotation -> new RotationList(rotation.since(), rotationItems(rotation.since(), state)));
    }

    @Override
    public synchronized Optional<RotationList.Summary> rotationSummary() {
        if (state() != State.UNLOCKED) {
            return Optional.empty();
        }
        return state.rotation().map(rotation -> {
            int open = 0;
            for (StoredEntry stored : entries.values()) {
                if (RotationDone.open(stored.v2(), rotation.since())
                        || rotation.listed().contains(stored.id().toString()) && RotationDone.at(stored.v2()) == null) {
                    open++;
                }
            }
            return new RotationList.Summary(rotation.since(), open);
        });
    }

    /** The open entries of a re-key made at {@code since}, sorted by title (case-insensitive), then username. */
    private List<RotationList.Item> rotationItems(Instant since, VaultState in) {
        Set<String> listed = in.rotation().map(VaultState.Rotation::listed).orElse(Set.of());
        List<RotationList.Item> items = new ArrayList<>();
        for (StoredEntry stored : entries.values()) {
            EntryV2 v2 = stored.v2();
            if (!RotationDone.open(v2, since) && !(listed.contains(stored.id().toString()) && RotationDone.at(v2) == null)) {
                continue;
            }
            Instant set = PasswordAge.setAt(v2);
            items.add(new RotationList.Item(stored.id(), v2.kind(), v2.title(), v2.username(),
                    v2.urls().isEmpty() ? "" : v2.urls().getFirst().url(), stored.hasPassword(), v2.token() != null,
                    set != null && set.isAfter(java.util.Objects.requireNonNullElse(RotationDone.knownUntil(v2, since), since)), v2.trashed() != null, v2.readOnly()));
        }
        items.sort(Comparator.comparing(RotationList.Item::title, String.CASE_INSENSITIVE_ORDER)
                .thenComparing(RotationList.Item::username, String.CASE_INSENSITIVE_ORDER)
                .thenComparing(item -> item.id().toString()));
        return items;
    }

    private Instant rotationSince() {
        return state.rotation().map(VaultState.Rotation::since).orElseThrow(() -> new RefusedException(Code.NO_ROTATION,
                "There is no rotation list: the vault has not been re-keyed, or its list was closed."));
    }

    @Override
    public synchronized void rotationDone(UUID id) {
        requireUnlocked();
        requireWritable();
        Instant since = rotationSince();
        StoredEntry entry = trashable(id); // any writable entry, in the trash too
        if (!RotationDone.open(entry.v2(), since)) {
            return; // checked off already, or made after the re-key
        }
        Instant now = Instant.now();
        Instant known = RotationDone.knownUntil(entry.v2(), since);
        Instant at = now.isBefore(known) ? known : now; // a clock set back still marks it for this re-key
        EntryV2 next = LoginView.revised(entry.v2(), RotationDone.marked(entry.v2(), at), now);
        Change change = new Change();
        change.updateEntry(LoginView.view(id, next));
        change.commit();
    }

    @Override
    public synchronized ForgetOutcome forgetBeforeRekey(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        requireWritable();
        Instant since = rotationSince();
        long open = rotationItems(since, state).stream().filter(item -> !item.readOnly()).count();
        if (open > 0) {
            throw new RefusedException(Code.ROTATION_OPEN, open + " entries are still on the rotation list: change"
                    + " their passwords at the sites and check them off first.", Map.of("open", open));
        }
        // it removes passwords for good: a re-entry, like an export (nobody at an unattended screen can do it)
        switch (Objects.requireNonNull(reEntry, "reEntry")) {
            case ReEntry.Master master -> verifyMaster(master.passphrase(), master.keyFile());
        }
        Change change = new Change();
        int removed = 0;
        int stillOld = 0;
        for (StoredEntry stored : List.copyOf(entries.values())) {
            EntryV2 v2 = stored.v2();
            Instant known = RotationDone.knownUntil(v2, since);
            if (v2.readOnly() || known == null) {
                continue;
            }
            Instant set = PasswordAge.setAt(v2);
            if (stored.hasPassword() && (set == null || !set.isAfter(known))) {
                stillOld++;
            }
            EntryV2 cleared = RotationDone.without(v2);
            if (!v2.history().isEmpty()) {
                for (EntryV2.PasswordRef previous : v2.history()) {
                    if (previous.secret() != null) {
                        change.deleteSecret(previous.secret());
                    }
                }
                removed += v2.history().size();
                cleared = LoginView.withHistory(cleared, List.of());
            }
            if (cleared != v2) {
                change.updateEntry(LoginView.view(stored.id(), LoginView.revised(v2, cleared, Instant.now())));
            }
        }
        change.setState(state.withoutRotation());
        change.commit(); // the keyring keeps only the keys some token still needs (Change.pruneKeyring)
        return new ForgetOutcome(removed, stillOld, keyringIds.size());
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

    /**
     * The logins of the vault by the hosts of their websites, for the browser bridge (DESIGN.md 9.17): built
     * on the first call after an unlock or a change of entries, then reused, so a lookup costs the same
     * whatever the size of the vault. Trashed entries and other kinds are not in it.
     */
    public synchronized HostIndex hostIndex() {
        requireUnlocked();
        if (hostIndex == null) {
            hostIndex = HostIndex.of(entries.values());
        }
        return hostIndex;
    }

    @Override
    public synchronized long unlockSerial() {
        return state() == State.UNLOCKED ? unlockSerial : 0;
    }

    @Override
    public synchronized boolean browserAccess() {
        requireUnlocked();
        return state == null || state.browserAccess();
    }

    /** A changed setting with the record that lets a merge keep it ({@link LocalMerge#settingChanged}). */
    private VaultState recorded(VaultState before, VaultState after, String key, Instant now) {
        JsonValue.Obj next = LocalMerge.settingChanged(before.json(), after.json(), key,
                LocalMerge.epoch(metadata.tokenSalt()), slots.stream().map(Slot::idHex).toList(), device(), now.toString());
        return next == after.json() ? after : VaultState.parse(next.canonical());
    }

    @Override
    public synchronized void setBrowserAccess(boolean enabled) {
        requireUnlocked();
        requireWritable();
        Change change = new Change();
        VaultState before = state == null ? VaultState.empty() : state;
        change.setState(recorded(before, before.withBrowserAccess(enabled), VaultState.BROWSER_ACCESS, Instant.now()));
        change.commit();
    }

    @Override
    public synchronized BridgeLogin bridgeLogin(UUID id) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        EntryV2 v2 = entry.v2();
        return new BridgeLogin(entry.entry().draft().site(), v2.username(), v2.reprompt(), firstTotp(v2) != null);
    }

    @Override
    public synchronized boolean bridgeHistoryFull(UUID id) {
        requireUnlocked();
        return existing(id).v2().history().size() >= Entry.MAX_HISTORY;
    }

    @Override
    public synchronized boolean bridgeGenerated(UUID id) {
        requireUnlocked();
        return existing(id).entry().kind() == Entry.Kind.GENERATED;
    }

    @Override
    public synchronized Password bridgePassword(UUID id, boolean granted) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        Token token = entry.entry().token();
        if (token == null && entry.secret() == null) {
            throw new RefusedException(Code.NO_PASSWORD, "This entry has no password");
        }
        requireBridgeGrant(entry, granted);
        return token != null ? derive(token) : openSecret(id, entry.secret());
    }

    @Override
    public synchronized Password bridgeCode(UUID id, boolean granted, Instant at) {
        return bridgeTotp(id, granted, at).digits();
    }

    @Override
    public synchronized BridgeCode bridgeTotp(UUID id, boolean granted, Instant at) {
        requireUnlocked();
        Objects.requireNonNull(at, "at");
        StoredEntry entry = existing(id);
        EntryV2.Field field = firstTotp(entry.v2());
        if (field == null) {
            throw new NoSuchElementException("The entry has no one-time code");
        }
        requireBridgeGrant(entry, granted);
        byte[] uri = openTotp(id, field);
        try (app.hatchlock.otp.OtpUri.Parameters parameters = app.hatchlock.otp.OtpUri.read(uri)) {
            return new BridgeCode(new Password(app.hatchlock.otp.Totp.digits(parameters, at.getEpochSecond())),
                    parameters.period());
        } catch (app.hatchlock.otp.InvalidOtpException e) {
            throw otpFailed(field, e);
        } finally {
            wipe(uri);
        }
    }

    /** The order of {@link #bridgeItems}: favourites first, then by title ignoring case, then by id. */
    private static final java.util.Comparator<StoredEntry> BRIDGE_ITEM_ORDER = java.util.Comparator
            .comparing((StoredEntry entry) -> !entry.v2().favorite())
            .thenComparing(entry -> entry.v2().title(), String.CASE_INSENSITIVE_ORDER)
            .thenComparing(StoredEntry::id);
    /** A card number hint as lists show it: four ASCII digits. */
    private static final java.util.regex.Pattern LAST4 = java.util.regex.Pattern.compile("[0-9]{4}");

    @Override
    public synchronized List<BridgeItem> bridgeItems(String kind, int limit) {
        requireUnlocked();
        requireBridgeKind(kind);
        // the entries of the kind are filtered and ordered first; only the ones returned are built
        List<StoredEntry> found = new ArrayList<>();
        for (StoredEntry entry : entries.values()) {
            if (!inTrash(entry) && entry.v2().kind().equals(kind)) {
                found.add(entry);
            }
        }
        found.sort(BRIDGE_ITEM_ORDER);
        List<BridgeItem> items = new ArrayList<>(Math.min(found.size(), Math.max(limit, 0)));
        for (StoredEntry entry : found.subList(0, Math.min(found.size(), Math.max(limit, 0)))) {
            items.add(bridgeItemOf(entry));
        }
        return List.copyOf(items);
    }

    @Override
    public synchronized BridgeItem bridgeItem(UUID id, String kind) {
        requireUnlocked();
        return bridgeItemOf(bridgeEntry(id, kind));
    }

    @Override
    public synchronized BridgeFields bridgeFields(UUID id, String kind, java.util.Set<String> roles, boolean granted) {
        requireUnlocked();
        StoredEntry entry = bridgeEntry(id, kind);
        requireBridgeGrant(entry, granted);
        java.util.LinkedHashMap<String, char[]> values = new java.util.LinkedHashMap<>();
        try {
            for (EntryV2.Field field : entry.v2().fields()) {
                String role = field.role();
                if (!roles.contains(role) || values.containsKey(role)) {
                    continue; // the first field of each role, as the app shows it
                }
                switch (field.kind()) {
                    case EntryV2.Field.TEXT, EntryV2.Field.DATE -> {
                        if (field.value() != null) {
                            values.put(role, field.value().toCharArray());
                        }
                    }
                    case EntryV2.Field.HIDDEN -> values.put(role, openHidden(id, field));
                    default -> {
                        // a one-time code or a field of a later kind is never a value of a form
                    }
                }
            }
            return new BridgeFields(values);
        } catch (RuntimeException e) {
            values.values().forEach(v -> Arrays.fill(v, '\0'));
            throw e;
        }
    }

    private static void requireBridgeKind(String kind) {
        if (!EntryV2.CARD.equals(kind) && !EntryV2.IDENTITY.equals(kind)) {
            throw new IllegalArgumentException("Only cards and identities are items of the bridge");
        }
    }

    /** A card or an identity outside the trash, of exactly this kind. */
    private StoredEntry bridgeEntry(UUID id, String kind) {
        requireBridgeKind(kind);
        StoredEntry entry = existing(id);
        if (inTrash(entry) || !entry.v2().kind().equals(kind)) {
            throw new NoSuchElementException("No " + kind + " with id " + id);
        }
        return entry;
    }

    private static BridgeItem bridgeItemOf(StoredEntry entry) {
        EntryV2 v2 = entry.v2();
        String brand = "";
        String last4 = "";
        if (v2.kind().equals(EntryV2.CARD)) {
            for (EntryV2.Field field : v2.fields()) {
                if (brand.isEmpty() && field.role().equals("card.brand") && field.kind().equals(EntryV2.Field.TEXT)
                        && field.value() != null) {
                    String trimmed = field.value().strip();
                    brand = trimmed.length() <= BridgeItem.MAX_BRAND ? trimmed : "";
                }
                if (last4.isEmpty() && field.role().equals("card.number") && field.kind().equals(EntryV2.Field.HIDDEN)
                        && field.hint() != null && LAST4.matcher(field.hint()).matches()) {
                    last4 = field.hint(); // what the app's lists show; empty while the vault's hint is off
                }
            }
        }
        return new BridgeItem(entry.id(), v2.kind(), v2.title(), brand, last4, v2.reprompt(), v2.favorite());
    }

    /** The first one-time code field of an entry, or null. */
    private static EntryV2.Field firstTotp(EntryV2 v2) {
        for (EntryV2.Field field : v2.fields()) {
            if (field.kind().equals(EntryV2.Field.TOTP)) {
                return field;
            }
        }
        return null;
    }

    /**
     * The bridge's re-prompt rule (docs/concepts/browser-extension.md 5.4): the app's window is not honoured, only
     * the bridge's own grant for this entry.
     */
    private static void requireBridgeGrant(StoredEntry entry, boolean granted) {
        if (entry.v2().reprompt() && !granted) {
            throw new ReEntryRequiredException("\"" + entry.entry().draft().site() + "\" asks for the master passphrase"
                    + " in the app before the browser gets it.", Map.of("purpose", "browser", "title", entry.entry().draft().site()));
        }
    }

    /** Whether the entry is in the trash (format 7: {@code trashed} is set). */
    private static boolean inTrash(StoredEntry entry) {
        return entry.v2().trashed() != null;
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
            throw new RefusedException(Code.ENTRY_IN_TRASH_ALREADY, "The entry is in the trash already");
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
            throw new RefusedException(Code.ENTRY_NOT_IN_TRASH, "The entry is not in the trash");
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
        boolean[] skip = new boolean[items.size()];
        long attachmentBytes = 0;
        int skipped = 0;
        for (int i = 0; i < items.size(); i++) {
            skip[i] = mode == DuplicateMode.SKIP && existing.matches(items.get(i).draft());
            if (skip[i]) {
                skipped++;
            } else {
                attachmentBytes += items.get(i).attachmentBytes();
            }
        }
        if (attachmentBytes > 0) { // the room of the vault (14.1), before anything is sealed
            requireAttachmentRoom(attachmentBytes);
            HeapCheck.require(attachmentBytes); // sealed chunks of the same size, until the commit
        }
        Change change = new Change();
        List<Entry> imported = new ArrayList<>(items.size());
        for (int i = 0; i < items.size(); i++) {
            ImportItem item = items.get(i);
            if (skip[i]) {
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
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("item", index + 1);
        if (item.line() > 0) {
            data.put("line", item.line());
        }
        Coded.of(cause).ifPresent(coded -> data.put("cause", Coded.nested(coded)));
        return new InvalidInputException(Code.IMPORT_ITEM_FAILED, where + ": " + cause.getMessage(), data, cause);
    }

    /** A stored one-time code that cannot be computed: its URI was written by another program and is not valid. */
    private static RefusedException otpFailed(EntryV2.Field field, app.hatchlock.otp.InvalidOtpException e) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("label", field.label());
        Coded.of(e).ifPresent(coded -> data.put("cause", Coded.nested(coded)));
        return new RefusedException(Code.OTP_NOT_COMPUTABLE, "The one-time code \"" + field.label()
                + "\" cannot be computed: " + e.getMessage(), data, e);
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
            throw new RefusedException(Code.KEYRING_FULL, Keyring.fullMessage(), Map.of("max", Keyring.MAX_IMPORTED_KEYS));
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
                throw new InvalidInputException(Code.TOKEN_OWN_SALT,
                        "This token cannot be imported: its salt is one of the vault's own keys.");
            }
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
    public synchronized Entry update(UUID id, EntryDraft draft, EntryDraft was) {
        return VaultService.super.update(id, draft, was);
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
            throw new RefusedException(Code.GENERATED_PASSWORD,
                    "Only a stored password can be replaced; use rotate for a generated one");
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
            throw new RefusedException(Code.NO_PASSWORD, "This entry has no password");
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
    public synchronized EntryExport exportOf(UUID id) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        EntryV2 v2 = entry.v2();
        if (entry.hasPassword() || v2.fields().stream().anyMatch(field -> field.knownKind() && field.secret() != null)) {
            requireReprompt(entry, "its password and hidden values are exported");
        }
        List<Password> opened = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        List<String> newer = new ArrayList<>();
        boolean done = false;
        try {
            List<EntryExport.Field> fields = new ArrayList<>();
            for (EntryV2.Field field : v2.fields()) {
                if (!field.knownKind()) {
                    // a field kind of a later version: its value and secret records are defined there, not here
                    // (docs/vault-format-7.md, 10 and 12.3), so nothing of them is opened or exported; it is named
                    newer.add(field.label());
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
                opened.addAll(values);
                values.forEach(value -> fields.add(new EntryExport.Field(field.label(), field.kind(), field.role(), value)));
            }
            EntryExport export = new EntryExport(v2.kind(), entry.hasPassword(), fields, skipped, newer);
            done = true;
            return export;
        } finally {
            if (!done) {
                opened.forEach(Password::close);
            }
        }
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

    /** Opens a secret record that holds text (a hidden value) straight into a char[]. */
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
                throw new RefusedException(Code.NO_KEY_FOR_TOKEN, "The vault has no key for this token");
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
            throw new InvalidInputException(Code.PASSWORD_EMPTY, "The password must not be empty");
        }
        if (password.length > MAX_STORED_PASSWORD_LENGTH) {
            throw new InvalidInputException(Code.PASSWORD_TOO_LONG, "The password must not be longer than "
                    + MAX_STORED_PASSWORD_LENGTH + " characters", Map.of("max", MAX_STORED_PASSWORD_LENGTH));
        }
        for (int i = 0; i < password.length; i++) {
            char c = password[i];
            if (Character.isHighSurrogate(c) && i + 1 < password.length && Character.isLowSurrogate(password[i + 1])) {
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new InvalidInputException(Code.PASSWORD_INVALID_CHARACTER, "The password contains an invalid character");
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
        return EntryDetails.of(existing(id), entries::get);
    }

    @Override
    public synchronized EntryDetails createEntry(EntryContent content, List<FieldDraft> fields) {
        requireUnlocked();
        requireWritable();
        Objects.requireNonNull(content, "content");
        if (content.kind().equals(EntryV2.LOGIN)) {
            throw new InvalidInputException(Code.LOGIN_NEEDS_PASSWORD,
                    "A login is created with its password (hatch add, or the login form)");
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
        return EntryDetails.of(entry, entries::get);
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
            throw new InvalidInputException(Code.ONLY_LOGIN_HAS_PASSWORD, "Only a login is created with a password; a "
                    + content.kind() + " has none", Map.of("kind", content.kind()));
        }
        if (content.title().isEmpty()) {
            throw new InvalidInputException(Code.TITLE_REQUIRED, "Site is required");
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
    public synchronized EntryDetails editEntry(UUID id, EntryContent content,
                                               java.util.function.Predicate<EntryDetails> unchanged) {
        return VaultService.super.editEntry(id, content, unchanged);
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
    public synchronized EntryDetails updateField(UUID id, UUID fieldId, FieldDraft field,
                                                 java.util.function.Predicate<EntryField> unchanged) {
        requireFieldsEditable(id);
        return VaultService.super.updateField(id, fieldId, field, unchanged);
    }

    @Override
    public synchronized EntryDetails removeField(UUID id, UUID fieldId,
                                                 java.util.function.Predicate<EntryField> unchanged) {
        requireFieldsEditable(id);
        return VaultService.super.removeField(id, fieldId, unchanged);
    }

    @Override
    public synchronized EntryDetails reorderFields(UUID id, List<UUID> order, List<UUID> was) {
        requireFieldsEditable(id);
        return VaultService.super.reorderFields(id, order, was);
    }

    /** What every change of a field needs, before the field is compared with the one the change began with. */
    private void requireFieldsEditable(UUID id) {
        requireUnlocked();
        requireWritable();
        fieldEditable(id);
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
            throw new InvalidInputException(Code.FIELD_ORDER_INVALID, "The new order must name every field of the entry once");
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
        EntryV2.Field field = entry.v2().fields().get(indexOfField(entry.v2(), fieldId));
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
                throw new RefusedException(Code.OTP_NOT_COMPUTABLE, "The one-time code \"" + field.label()
                        + "\" is not valid text", Map.of("label", field.label()), e);
            } finally {
                wipe(uri);
            }
        }
        throw new InvalidInputException(Code.FIELD_NOT_HIDDEN, "The field \"" + field.label()
                + "\" is not hidden: its value is shown with the entry", Map.of("label", field.label()));
    }

    @Override
    public synchronized app.hatchlock.otp.Totp.Code oneTimeCode(UUID id, UUID fieldId, Instant at) {
        requireUnlocked();
        Objects.requireNonNull(at, "at");
        StoredEntry entry = existing(id);
        EntryV2.Field field = entry.v2().fields().get(indexOfField(entry.v2(), fieldId));
        if (!field.kind().equals(EntryV2.Field.TOTP)) {
            throw new InvalidInputException(Code.FIELD_NOT_OTP, "The field \"" + field.label() + "\" is not a one-time code",
                    Map.of("label", field.label()));
        }
        requireReprompt(entry, "its one-time code is shown or copied");
        byte[] uri = openTotp(id, field);
        try (app.hatchlock.otp.OtpUri.Parameters parameters = app.hatchlock.otp.OtpUri.read(uri)) {
            return app.hatchlock.otp.Totp.at(parameters, at.getEpochSecond());
        } catch (app.hatchlock.otp.InvalidOtpException e) {
            // the reader rules of 11.1: an error for this field, never for the vault
            throw otpFailed(field, e);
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
        Instant now = Instant.now();
        change.setState(recorded(state, state.withCardNumberHint(enabled), VaultState.CARD_NUMBER_HINT, now));
        List<String> skipped = new ArrayList<>();
        int changed = 0;
        List<StoredEntry> all = new ArrayList<>(entries.values());
        all.sort(Comparator.comparing(StoredEntry::entry, ORDER));
        for (StoredEntry entry : all) {
            EntryV2 v2 = entry.v2();
            if (v2.fields().stream().noneMatch(field -> hintMayChange(field, enabled))) {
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

    /**
     * The user's own check (*Check passwords*, {@code hatch health}): the report, and the bridge's flags renewed from
     * it. It also ends the bridge's silence about passwords set through the bridge ({@link #markBridgeWritten}): from
     * now on they are flagged and compared like any other.
     */
    @Override
    public synchronized PasswordHealth passwordHealth(app.hatchlock.health.BreachList breaches) {
        requireUnlocked();
        bridgeWritten.clear();
        return report(breaches, true);
    }

    /**
     * The report; with {@code forBridge} also the bridge's flags, installed as the ready ones. {@code breaches} null:
     * no file read; logins the user's last check with a file found are then listed as leaked "earlier".
     */
    private PasswordHealth report(app.hatchlock.health.BreachList breaches, boolean forBridge) {
        List<StoredEntry> all = new ArrayList<>(entries.values());
        all.sort(Comparator.comparing(StoredEntry::entry, ORDER));
        record Rated(StoredEntry entry, boolean generated, int bits, String sameAs, long breached) {
        }
        List<Rated> rated = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        Map<String, Integer> counts = new HashMap<>();
        List<StoredEntry> logins = new ArrayList<>();
        for (StoredEntry entry : all) {
            // possible duplicates: logins outside the trash with a username
            if (!inTrash(entry) && entry.v2().kind().equals(EntryV2.LOGIN) && !entry.entry().draft().username().isEmpty()) {
                logins.add(entry);
            }
        }
        List<List<Integer>> duplicateGroups = DuplicateGroups.of(logins.stream()
                .map(e -> new DuplicateGroups.Candidate(e.entry().draft().site(), e.entry().draft().url(),
                        e.entry().draft().username()))
                .toList());
        Set<UUID> duplicateIds = new HashSet<>();
        duplicateGroups.forEach(group -> group.forEach(i -> duplicateIds.add(logins.get(i).id())));
        // the MACs of the passwords of possible duplicates, to tell whether a group shares one; wiped below
        Map<UUID, byte[]> duplicateMacs = new HashMap<>();
        byte[] key = new byte[64];
        Randomness.drbg().nextBytes(key);
        // equal passwords have equal MACs under a key that exists only for this call: compared in memory, never
        // stored, and of no use once the key is gone
        List<PasswordHealth.Duplicate> duplicates = new ArrayList<>();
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
                    if (duplicateIds.contains(entry.id())) {
                        duplicateMacs.put(entry.id(), digest.clone());
                    }
                    Arrays.fill(digest, (byte) 0);
                    counts.merge(sameAs, 1, Integer::sum);
                    rated.add(new Rated(entry, token != null, (int) Math.floor(bits), sameAs, breached));
                } catch (VaultCorruptedException | IllegalStateException | IllegalArgumentException e) {
                    skipped.add(entry.entry().draft().site());
                }
            }
            for (List<Integer> group : duplicateGroups) {
                duplicates.add(duplicate(group.stream().map(logins::get).toList(), duplicateMacs));
            }
        } finally {
            duplicateMacs.values().forEach(m -> Arrays.fill(m, (byte) 0));
        }
        duplicates.sort(Comparator.comparing((PasswordHealth.Duplicate d) -> d.entries().stream()
                .map(PasswordHealth.Member::title).min(String.CASE_INSENSITIVE_ORDER).orElse(""),
                String.CASE_INSENSITIVE_ORDER));
        Map<String, Integer> groups = new HashMap<>();
        List<PasswordHealth.Issue> issues = new ArrayList<>();
        // leaked first (the most often first), then weakest first; the sort is stable, so ties keep ORDER
        rated.sort(Comparator.comparingLong((Rated r) -> -r.breached()).thenComparingInt(Rated::bits));
        Instant oldBefore = Instant.now().minus(PasswordHealth.OLD_AFTER);
        // the bridge's reuse counts only logins it may flag: a re-prompt login, another kind or a password the
        // bridge set since the user's last check is never a partner, so a browser cannot test a password it saved
        // against them
        Map<String, Integer> bridgeCounts = new HashMap<>();
        if (forBridge) {
            for (Rated r : rated) {
                if (bridgeFlaggable(r.entry())) {
                    bridgeCounts.merge(r.sameAs(), 1, Integer::sum);
                }
            }
        }
        Map<UUID, Integer> masks = new HashMap<>();
        Map<UUID, Long> setAts = new HashMap<>();
        for (Rated r : rated) {
            boolean weak = app.hatchlock.health.StrengthEstimate.weak(r.bits());
            int count = counts.get(r.sameAs());
            EntryV2 v2 = r.entry().v2();
            Instant setAt = PasswordAge.setAt(v2);
            boolean old = setAt != null && setAt.isBefore(oldBefore);
            if (forBridge && bridgeFlaggable(r.entry())) {
                int mask = (weak ? HealthFlag.WEAK.bit() : 0)
                        | (bridgeCounts.get(r.sameAs()) > 1 ? HealthFlag.REUSED.bit() : 0);
                if (mask != 0) {
                    masks.put(r.entry().id(), mask);
                }
                if (setAt != null) {
                    setAts.put(r.entry().id(), setAt.toEpochMilli()); // old is decided at each lookup
                }
            }
            boolean earlier = breaches == null && breachedIds.contains(r.entry().id());
            if (!weak && count == 1 && r.breached() == 0 && !old && !earlier) {
                continue;
            }
            int group = count == 1 ? 0 : groups.computeIfAbsent(r.sameAs(), g -> groups.size() + 1);
            EntryDraft draft = r.entry().entry().draft();
            issues.add(new PasswordHealth.Issue(r.entry().id(), draft.site(), draft.username(), r.generated(),
                    r.bits(), weak, group, count, r.breached(), setAt, old, earlier));
        }
        if (forBridge) {
            health = new HealthSnapshot(masks, setAts);
            healthStale.clear();
            healthPending = false;
            healthUnavailable = false;
        }
        if (breaches != null) {
            breachedIds.clear();
            issues.stream().filter(i -> i.breached() > 0).forEach(i -> breachedIds.add(i.id()));
        }
        return new PasswordHealth(rated.size(), issues, skipped, breaches != null, duplicates);
    }

    /** A login out of the trash without re-prompt whose password the bridge did not set since the user's check. */
    private boolean bridgeFlaggable(StoredEntry entry) {
        return entry.v2().kind().equals(EntryV2.LOGIN) && !entry.v2().reprompt() && !bridgeWritten.contains(entry.id());
    }

    /** The bridge's flags of one pass: WEAK and REUSED masks, and when each password was set (epoch ms). */
    private record HealthSnapshot(Map<UUID, Integer> masks, Map<UUID, Long> setAt) {
    }

    /**
     * What a pass may allocate per entry before its password, at most; and per character of a sealed password
     * record, and per byte of the keyring for a token of another vault (opened once per such entry). Measured by
     * {@code BridgeHealthTest} (about 5 KB per short password), with a margin.
     */
    static final long HEALTH_BYTES_PER_ENTRY = 6 * 1024;
    static final long HEALTH_BYTES_PER_SECRET_BYTE = 16;
    static final long HEALTH_BYTES_PER_KEYRING_BYTE = 8;
    /**
     * What the passes of the bridge may allocate together in one unlock: under the Epsilon GC nothing is freed, so
     * the flags are computed again after a change only while this lasts (5 passes over 2 000 logins, none over
     * 11 000 or more); then, until the next unlock, only the user's own check renews them.
     */
    static final long HEALTH_BUDGET_PER_UNLOCK = 64L * 1024 * 1024;

    /** One thread for the passes of every vault of the process: off the request threads, one pass at a time. */
    private static final java.util.concurrent.Executor HEALTH_EXECUTOR = java.util.concurrent.Executors
            .newSingleThreadExecutor(task -> {
                Thread thread = new Thread(task, "hatchlock-health");
                thread.setDaemon(true);
                return thread;
            });

    /** What one pass over the vault as it is now may allocate, by {@link #HEALTH_BYTES_PER_ENTRY} and its siblings. */
    @Override
    public synchronized long healthPassCost() {
        long cost = HEALTH_BYTES_PER_ENTRY;
        long keyring = keyringRecord == null ? 0 : keyringRecord.length;
        for (StoredEntry entry : entries.values()) {
            cost += HEALTH_BYTES_PER_ENTRY;
            byte[] secret = entry.secret() == null ? null : secretRecords.get(entry.secret());
            if (secret != null) {
                cost += HEALTH_BYTES_PER_SECRET_BYTE * secret.length;
            }
            Token token = entry.entry().token();
            if (token != null && metadata != null && !isOwn(token, metadata)) {
                cost += HEALTH_BYTES_PER_KEYRING_BYTE * keyring;
            }
        }
        return cost;
    }

    /** After an unlock or a change of entries: a pass on the health thread, never on a request's. */
    private void scheduleHealth() {
        healthPending = true;
        try {
            healthExecutor.execute(this::computePendingHealth);
        } catch (java.util.concurrent.RejectedExecutionException e) {
            // computed by the next schedule
        }
    }

    /**
     * The pending pass, if any, within the budget of the unlock and the heap check; without room the bridge says the
     * flags are unavailable ({@link #bridgeHealthUnavailable}) until the user's own check or the next unlock.
     */
    synchronized void computePendingHealth() {
        if (!healthPending || state() != State.UNLOCKED) {
            return;
        }
        healthPending = false;
        long cost = healthPassCost();
        try {
            if (healthSpent + cost > healthBudget) {
                throw new HeapCheck.Refused();
            }
            HeapCheck.require(cost); // the room for one pass, as an upload checks
        } catch (HeapCheck.Refused e) {
            health = null;
            healthUnavailable = true;
            return;
        }
        healthSpent += cost;
        report(null, true);
    }

    @Override
    public synchronized int bridgeHealth(UUID id) {
        requireUnlocked();
        StoredEntry entry = entries.get(id);
        if (entry == null || inTrash(entry) || bridgeWritten.contains(id)) {
            return 0; // a password the bridge set is not flagged until the user's own check
        }
        int mask = breachedIds.contains(id) ? HealthFlag.BREACHED.bit() : 0;
        HealthSnapshot ready = health;
        if (ready == null || healthStale.contains(id)) {
            return mask; // the last ready flags, or none: a lookup never waits for a pass
        }
        Long setAt = ready.setAt().get(id);
        if (setAt != null && setAt < System.currentTimeMillis() - PasswordHealth.OLD_AFTER.toMillis()) {
            mask |= HealthFlag.OLD.bit();
        }
        return mask | ready.masks().getOrDefault(id, 0);
    }

    @Override
    public synchronized boolean bridgeHealthUnavailable() {
        return healthUnavailable;
    }

    @Override
    public synchronized void markBridgeWritten(UUID id) {
        requireUnlocked();
        bridgeWritten.add(id);
        healthStale.add(id);
        scheduleHealth(); // it is no longer a partner of the others' reuse
    }

    /** Whether two versions of an entry have the same password: the same secret record, or the same token. */
    private static boolean samePassword(StoredEntry a, StoredEntry b) {
        if (!Objects.equals(a.secret(), b.secret())) {
            return false;
        }
        Token x = a.entry().token();
        Token y = b.entry().token();
        if (x == null || y == null) {
            return x == y;
        }
        return Arrays.equals(x.seed(), y.seed()) && Arrays.equals(x.salt(), y.salt()) && x.policy().equals(y.policy())
                && x.kdf().equals(y.kdf());
    }

    /**
     * A group of possible duplicates for the report: the most recently changed first, and whether all of them have
     * the same password (their MACs compared in constant time).
     */
    private static PasswordHealth.Duplicate duplicate(List<StoredEntry> group, Map<UUID, byte[]> macs) {
        List<PasswordHealth.Member> members = new ArrayList<>();
        for (StoredEntry entry : group) {
            EntryDraft draft = entry.entry().draft();
            members.add(new PasswordHealth.Member(entry.id(), draft.site(), draft.username(), draft.url(),
                    entry.entry().kind(), entry.entry().updated()));
        }
        members.sort(Comparator.comparing(PasswordHealth.Member::updated).reversed());
        byte[] first = macs.get(group.getFirst().id());
        boolean same = first != null;
        for (StoredEntry entry : group) {
            byte[] other = macs.get(entry.id());
            same &= other != null && first != null && java.security.MessageDigest.isEqual(first, other);
        }
        return new PasswordHealth.Duplicate(members, same);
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
            if (v2.tags().stream().noneMatch(tag -> tag.equalsIgnoreCase(old))) {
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
            throw new InvalidInputException(Code.TAG_EMPTY, what + " is empty.",
                    Map.of("what", what.equals("The new name") ? "newName" : "tag"));
        }
        if (tag.length() > EntryV2Codec.MAX_TAG) {
            throw new InvalidInputException(Code.TAG_TOO_LONG, "A tag can have at most " + EntryV2Codec.MAX_TAG
                    + " characters.", Map.of("max", EntryV2Codec.MAX_TAG));
        }
        if (tag.indexOf(',') >= 0 || tag.chars().anyMatch(Character::isISOControl)) {
            throw new InvalidInputException(Code.TAG_INVALID_CHARACTER, "A tag cannot contain a comma or a control character.");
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
                throw new InvalidInputException(Code.ATTACHMENT_EXISTS, "The entry has an attachment named \"" + written
                        + "\" already", Map.of("name", written));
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

    @Override
    public synchronized long attachmentRoom() {
        requireUnlocked();
        return AttachmentHeader.MAX_VAULT_SIZE - attachmentBytesUsed();
    }

    private long attachmentBytesUsed() {
        long total = 0;
        for (AttachmentHeader header : attachmentHeaders.values()) { // trashed entries included (13.1)
            total += header.size();
        }
        return total;
    }

    /** The limit of 14.1 for the vault: {@code size} more bytes of attachments, 32 MiB with the trash. */
    private void requireAttachmentRoom(long size) {
        long total = attachmentBytesUsed();
        if (total + size > AttachmentHeader.MAX_VAULT_SIZE) {
            throw new InvalidInputException(Code.ATTACHMENTS_FULL, "The attachments of a vault may have at most 32 MiB"
                    + " together, those in the trash included; " + (AttachmentHeader.MAX_VAULT_SIZE - total) + " bytes are left",
                    Map.of("left", AttachmentHeader.MAX_VAULT_SIZE - total));
        }
    }

    /** The limits of 14.1 for a file of {@code size} bytes: 1 MiB, 10 per entry, 32 MiB per vault with the trash. */
    private void requireRoomFor(StoredEntry entry, long size) {
        if (size > AttachmentHeader.MAX_SIZE) {
            throw new InvalidInputException(Code.ATTACHMENT_TOO_LARGE, "A file may have at most 1 MiB ("
                    + AttachmentHeader.MAX_SIZE + " bytes); this one has " + size + " bytes",
                    Map.of("max", AttachmentHeader.MAX_SIZE, "size", size));
        }
        if (entry.v2().attachments().size() >= EntryV2Codec.MAX_ATTACHMENTS) {
            throw new InvalidInputException(Code.TOO_MANY_ATTACHMENTS, "An entry may have at most "
                    + EntryV2Codec.MAX_ATTACHMENTS + " attachments", Map.of("max", EntryV2Codec.MAX_ATTACHMENTS));
        }
        requireAttachmentRoom(size);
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
        readAttachment(key, header, content);
        return content;
    }

    @Override
    public synchronized int attachmentInto(UUID id, UUID attachmentId, byte[] buffer) {
        requireUnlocked();
        StoredEntry entry = existing(id);
        String key = attachmentOf(entry, attachmentId);
        requireReprompt(entry, "an attachment of it is saved");
        AttachmentHeader header = attachmentHeaders.get(key);
        if (header.size() > buffer.length) {
            throw new IllegalArgumentException("The buffer is too short for the attachment");
        }
        readAttachment(key, header, buffer);
        return (int) header.size();
    }

    /**
     * Opens the chunks of an attachment into {@code content} (from 0, {@code header.size()} bytes) and checks them
     * (14.4); on a failure the bytes are wiped and {@link AttachmentDamagedException} is thrown.
     */
    private void readAttachment(String key, AttachmentHeader header, byte[] content) {
        readAttachment(repository, recordKey, key, header, content);
    }

    /** {@link #readAttachment(String, AttachmentHeader, byte[])} from another file sealed under the same record key. */
    private static void readAttachment(VaultRepository from, Secret rk, String key, AttachmentHeader header, byte[] content) {
        int size = (int) header.size();
        boolean verified = false;
        try {
            int[] filled = {0};
            from.readChunks(key, header.chunks(), (n, record) -> {
                // every chunk but the last has 16 000 bytes, the last 1 to 16 000; together size (14.4 step 1)
                int expected = n < header.chunks() - 1 ? AttachmentHeader.CHUNK_SIZE
                        : (int) (header.size() - (long) AttachmentHeader.CHUNK_SIZE * n);
                if (record.length != RecordCipher.OVERHEAD + expected || filled[0] != n * AttachmentHeader.CHUNK_SIZE) {
                    throw new VaultCorruptedException("Chunk " + n + " has the wrong length", null);
                }
                try {
                    filled[0] += RecordCipher.openInto(rk, AttachmentHeader.chunkAad(key, n, header.chunks()),
                            record, content, filled[0]);
                } catch (InvalidRecordException e) {
                    throw new VaultCorruptedException("Chunk " + n + " was modified or is damaged", e);
                }
            });
            if (filled[0] != size) {
                throw new VaultCorruptedException("The chunks do not add up to the size", null);
            }
            // 14.4 step 2: the SHA-512 of the plaintext against the digest, in constant time
            java.security.MessageDigest sha512 = java.security.MessageDigest.getInstance("SHA-512");
            sha512.update(content, 0, size);
            if (!java.security.MessageDigest.isEqual(sha512.digest(), java.util.HexFormat.of().parseHex(header.digest()))) {
                throw new VaultCorruptedException("The content does not match its digest", null);
            }
            verified = true;
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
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
        if (inTrash(entry)) {
            throw new RefusedException(Code.ENTRY_IN_TRASH, "The entry \"" + entry.entry().draft().site()
                    + "\" is in the trash: restore it to change it.", Map.of("title", entry.entry().draft().site()));
        }
        return entry;
    }

    /** The id of an attachment of the entry. */
    private static String attachmentOf(StoredEntry entry, UUID attachmentId) {
        Objects.requireNonNull(attachmentId, "attachmentId");
        if (!entry.v2().attachments().contains(attachmentId)) {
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
            return EntryDetails.of(old, entries::get);
        }
        StoredEntry updated = LoginView.view(old.id(), revised);
        change.updateEntry(updated);
        change.commit();
        return EntryDetails.of(updated, entries::get);
    }

    /**
     * An entry whose content this version may change through the API of kinds and fields: of format 7,
     * not read-only (section 12, rule 3) and not in the trash. Logins included.
     */
    private StoredEntry fieldEditable(UUID id) {
        StoredEntry entry = trashable(id);
        if (inTrash(entry)) {
            throw new RefusedException(Code.ENTRY_IN_TRASH, "The entry \"" + entry.entry().draft().site()
                    + "\" is in the trash: restore it to change it.", Map.of("title", entry.entry().draft().site()));
        }
        return entry;
    }

    /** The kinds a writer writes (9.1); only a login has a username. */
    static void requireWritableKind(EntryContent content) {
        if (!EntryV2.KINDS.contains(content.kind())) {
            throw new InvalidInputException(Code.UNKNOWN_KIND, "An entry is a login, note, card, identity or other, not \""
                    + content.kind() + "\"", Map.of("kind", content.kind()));
        }
        if (!content.kind().equals(EntryV2.LOGIN) && !content.username().isEmpty()) {
            throw new InvalidInputException(Code.USERNAME_ONLY_LOGIN, "Only a login has a username; use a field for it");
        }
    }

    private static void requireKnownField(EntryV2.Field field) {
        if (!field.knownKind()) {
            throw new EntryReadOnlyException(Code.FIELD_READ_ONLY, "The field \"" + field.label() + "\" was written by a"
                    + " newer Hatchlock and cannot be changed or removed here.", Map.of("label", field.label()));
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
            throw new RefusedException(Code.OTP_DAMAGED, "The one-time code \"" + field.label()
                    + "\" is damaged: its stored value has an invalid length", Map.of("label", field.label()));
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
            throw new InvalidInputException(Code.HIDDEN_VALUE_EMPTY, "A hidden value must not be empty");
        }
        long bytes = 0;
        for (int i = 0; i < value.length; i++) {
            char c = value[i];
            if (Character.isHighSurrogate(c) && i + 1 < value.length && Character.isLowSurrogate(value[i + 1])) {
                bytes += 4;
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new InvalidInputException(Code.VALUE_INVALID_CHARACTER, "The value contains an invalid character");
            } else {
                bytes += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
            }
        }
        if (role.equals(NOTE_BODY)) {
            if (bytes > MAX_NOTE_BODY_BYTES) {
                throw new InvalidInputException(Code.NOTE_TOO_LARGE, "A secret note may have at most " + MAX_NOTE_BODY_BYTES
                        + " bytes", Map.of("max", MAX_NOTE_BODY_BYTES));
            }
        } else if (value.length > MAX_STORED_PASSWORD_LENGTH) {
            throw new InvalidInputException(Code.HIDDEN_VALUE_TOO_LONG, "A hidden value may have at most "
                    + MAX_STORED_PASSWORD_LENGTH + " characters", Map.of("max", MAX_STORED_PASSWORD_LENGTH));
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
        /** the sync index that this change writes along; null: none */
        private java.util.SortedMap<String, SyncIndexFile.Held> heldSlots;
        private SyncIndexFile.Index oldIndex;
        private boolean indexRequired;
        /** a merge: the file as this change would leave it is verified as an unlock verifies it before the commit */
        private boolean verifyFirst;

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
         * a new one (TOTP normalised, card number hint by the vault setting), every attachment a header with its
         * chunks.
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
            List<UUID> attachments = new ArrayList<>(item.attachments().size());
            for (ImportItem.Attachment attachment : item.attachments()) { // checked by ImportItem.check
                attachments.add(UUID.fromString(insertAttachment(id, AttachmentHeader.writerName(attachment.name()),
                        attachment.content())));
            }
            Instant now = Instant.now();
            EntryV2 v2 = new EntryV2(content.kind(), ImportItem.titleOf(content), content.username(),
                    urls(List.of(), content.urls()), token, secret, history, content.notes(), fields, attachments,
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
            if (PasswordAge.ref(entry.v2()) != null) {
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
            if (before != null
                    && !java.util.Objects.equals(PasswordAge.ref(before), PasswordAge.ref(entry.v2()))) {
                entry = LoginView.view(entry.id(), PasswordAge.afterPasswordChange(before, entry.v2()));
            }
            EntryV2Codec.checkWrite(before, entry.v2());
            putEntry(entry, write.updatedEntries);
        }

        private void putEntry(StoredEntry entry, Map<String, byte[]> rows) {
            entry = withSyncAfterEdit(entry);
            byte[] record = sealEntry(recordKey, entry);
            rows.put(entry.id().toString(), record);
            pendingEntries.put(entry.id().toString(), record);
            putEntries.put(entry.id(), entry);
        }

        /**
         * An edited entry with its {@code ext.sync} (concept folder-sync 4.1): one more edit of this device on
         * the vector of the entry as it was, {@code rev} the new one. Written only if the content changed (a new
         * {@code rev}); a new entry has none (its vector is empty, which is what a merge would make of it).
         */
        private StoredEntry withSyncAfterEdit(StoredEntry entry) {
            StoredEntry before = current(entry.id());
            if (before == null || before.v2().rev() == entry.v2().rev() || device() == null) {
                return entry;
            }
            JsonValue.Obj ext = LocalMerge.extAfterEdit(entryJson(before.v2()), entryJson(entry.v2()), device());
            return LoginView.view(entry.id(), entry.v2().withExt(ext));
        }

        /**
         * Purges an entry (docs/vault-format-7.md, 13.2): the entry row, every secret it refers to,
         * every attachment it refers to with its chunks, and a tombstone with its id and {@code rev + 1}.
         */
        void deleteEntry(StoredEntry entry) {
            EntryV2 v2 = entry.v2();
            if (v2.rev() >= EntryV2Codec.MAX_REV) {
                throw new InvalidInputException(Code.ENTRY_CHANGED_TOO_OFTEN, "The entry has been changed too often to be"
                        + " deleted");
            }
            String id = entry.id().toString();
            write.deletedEntries.add(id);
            pendingEntries.put(id, null);
            removedEntries.add(entry.id());
            entry.allSecrets().forEach(this::deleteSecret);
            v2.attachments().forEach(attachment -> deleteAttachment(attachment.toString()));
            JsonValue.Obj ext = device() == null ? JsonValue.Obj.EMPTY
                    : LocalMerge.tombstoneExt(entryJson(v2), v2.rev() + 1, device());
            byte[] tombstone = RecordCipher.seal(recordKey, Tombstone.aad(id),
                    new Tombstone(Instant.now(), v2.rev() + 1, ext).encode(), random);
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
            List<String> chunkIds = new ArrayList<>(chunks);
            for (int n = 0; n < chunks; n++) {
                int from = n * AttachmentHeader.CHUNK_SIZE; // sealed in place: no plaintext copy per chunk
                int length = Math.min(content.length - from, AttachmentHeader.CHUNK_SIZE);
                String chunk = AttachmentHeader.chunkId(id, n);
                write.insertedChunks.put(chunk, RecordCipher.seal(recordKey, AttachmentHeader.chunkAad(id, n, chunks),
                        content, from, length, random));
                chunkIds.add(chunk);
            }
            next = flushed().withChunks(chunkIds); // one copy of the set of chunk ids per attachment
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
                    throw new InvalidInputException(Code.FIELD_NEEDS_VALUE, "A " + draft.kind() + " field needs a value",
                            Map.of("kind", draft.kind()));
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

        /**
         * A merge or a publish: the sync index is written with it (concept folder-sync 5.5), and always a new state
         * record, whose random nonce ties the index to this commit. Called last, only while the vault syncs.
         *
         * @param old      the index that is replaced; null if there is none
         * @param held     the unlock methods it is to hold
         * @param required whether nothing is committed if it cannot be written. Otherwise the old one stays, which names
         *                 the state record before this commit, so that its vectors are not used any more
         */
        void writeIndex(SyncIndexFile.Index old, java.util.SortedMap<String, SyncIndexFile.Held> held, boolean required) {
            oldIndex = old;
            heldSlots = held;
            indexRequired = required;
            sealState();
        }

        /** The state record sealed anew also if the state stays the same: an index written before does not name it. */
        void sealState() {
            if (newState == null) {
                setState(state);
            }
        }

        /** The vectors of the vault as this change leaves it. */
        private SyncIndexFile.Index nextIndex() {
            SyncIndexFile.Vectors vectors = new SyncIndexFile.Vectors();
            entries.forEach((id, entry) -> {
                if (!removedEntries.contains(id) && !putEntries.containsKey(id)) {
                    vectors.add(id, vectorOf(entry));
                }
            });
            putEntries.forEach((id, entry) -> vectors.add(id, vectorOf(entry)));
            return SyncIndexFile.Index.of(deviceId, sha256(newStateRecord), vectors.encoded(), heldSlots);
        }

        // ---- a merge (concept folder-sync 8.4): records the merge computed, written as they are

        /** An entry row removed (its secrets and attachments are the caller's). */
        void removeEntryRow(UUID id) {
            write.deletedEntries.add(id.toString());
            pendingEntries.put(id.toString(), null);
            removedEntries.add(id);
        }

        /** An entry JSON of a merge result, checked by the reader rules and sealed as it is. */
        void putMergedEntry(UUID id, byte[] json, boolean update) {
            EntryV2 v2 = EntryV2Codec.decode(id, json);
            byte[] record = RecordCipher.seal(recordKey, aad(id), json, random);
            (update ? write.updatedEntries : write.insertedEntries).put(id.toString(), record);
            pendingEntries.put(id.toString(), record);
            putEntries.put(id, LoginView.view(id, v2));
        }

        /** A tombstone JSON of a merge result: new, or an existing one with another {@code ext.sync}. */
        void putMergedTombstone(String id, byte[] json, boolean update) {
            try {
                Tombstone.parse(json);
            } catch (IllegalArgumentException e) {
                throw new VaultCorruptedException("A merged tombstone cannot be written: " + e.getMessage(), e);
            }
            byte[] record = RecordCipher.seal(recordKey, Tombstone.aad(id), json, random);
            (update ? write.updatedTombstones : write.insertedTombstones).put(id, record);
            next = flushed().withTombstone(id, record);
            if (!update) {
                putTombstones.put(id, record);
            }
        }

        /** A secret of a merge result that the vault does not hold yet, sealed for its entry. */
        void putMergedSecret(UUID entryId, UUID secretId, byte[] plaintext) {
            byte[] record = RecordCipher.seal(recordKey, secretAad(entryId, secretId), plaintext, random);
            write.insertedSecrets.put(secretId.toString(), record);
            pendingSecrets.put(secretId.toString(), record);
            putSecrets.put(secretId, record);
        }

        /** An attachment of a merge result with its id, header JSON and content (checked against its digest). */
        void putMergedAttachment(UUID entryId, String id, byte[] headerJson, AttachmentHeader header, byte[] content) {
            int chunks = header.chunks();
            List<String> chunkIds = new ArrayList<>(chunks);
            for (int n = 0; n < chunks; n++) {
                int from = n * AttachmentHeader.CHUNK_SIZE;
                int length = (int) Math.min(header.size() - from, AttachmentHeader.CHUNK_SIZE);
                String chunk = AttachmentHeader.chunkId(id, n);
                write.insertedChunks.put(chunk, RecordCipher.seal(recordKey, AttachmentHeader.chunkAad(id, n, chunks),
                        content, from, length, random));
                chunkIds.add(chunk);
            }
            next = flushed().withChunks(chunkIds);
            byte[] record = RecordCipher.seal(recordKey, AttachmentHeader.aad(entryId, id), headerJson, random);
            write.insertedAttachments.put(id, record);
            next = flushed().withAttachment(id, record);
            putAttachments.put(id, record);
            putAttachmentHeaders.put(id, header);
        }

        /** An attachment header sealed anew for another entry (its chunks stay: their aad names only the attachment). */
        void resealAttachmentHeader(UUID entryId, String id, byte[] headerJson) {
            write.deletedAttachments.add(id);
            byte[] record = RecordCipher.seal(recordKey, AttachmentHeader.aad(entryId, id), headerJson, random);
            write.insertedAttachments.put(id, record);
            next = flushed().withAttachment(id, record);
            putAttachments.put(id, record);
        }

        /**
         * Purges a conflict copy whose attachments moved to the entry it was split from: the entry row, its secrets
         * and a tombstone (13.2), not its attachments.
         */
        void purgeKeepingAttachments(StoredEntry entry) {
            EntryV2 v2 = entry.v2();
            String id = entry.id().toString();
            write.deletedEntries.add(id);
            pendingEntries.put(id, null);
            removedEntries.add(entry.id());
            entry.allSecrets().forEach(this::deleteSecret);
            JsonValue.Obj ext = device() == null ? JsonValue.Obj.EMPTY
                    : LocalMerge.tombstoneExt(entryJson(v2), v2.rev() + 1, device());
            byte[] tombstone = RecordCipher.seal(recordKey, Tombstone.aad(id),
                    new Tombstone(Instant.now(), v2.rev() + 1, ext).encode(), random);
            write.insertedTombstones.put(id, tombstone);
            next = flushed().withTombstone(id, tombstone);
            putTombstones.put(id, tombstone);
        }

        /** An attachment of the vault removed, with its chunks. */
        void removeAttachment(String id) {
            deleteAttachment(id);
        }

        /** Whether this change writes nothing at all. */
        boolean writesNothing() {
            return write.insertedEntries.isEmpty() && write.updatedEntries.isEmpty() && write.deletedEntries.isEmpty()
                    && write.insertedSecrets.isEmpty() && write.deletedSecrets.isEmpty()
                    && write.insertedTombstones.isEmpty() && write.updatedTombstones.isEmpty()
                    && write.insertedAttachments.isEmpty() && write.deletedAttachments.isEmpty()
                    && write.insertedChunks.isEmpty() && write.deletedChunks.isEmpty() && write.keyring == null
                    && write.state == null && write.insertedSlots.isEmpty() && write.deletedSlots.isEmpty();
        }

        void commit() {
            requireWritable();
            device(); // also for a change that counts nothing: it raises the generation, which may show that the vault went back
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
                if (!skipPolicy) {
                    SlotPolicy.check(nextSlots);
                }
            }
            Manifest committed = flushed().next();
            write.manifest = sealManifest(recordKey, committed);
            if (verifyFirst) {
                verifyWrite(write);
            }
            DeviceCounters counters = identity == null ? null : identity.reserve(writtenVersions());
            SyncIndexFile index = heldSlots == null ? null : syncIndex();
            boolean indexed = false;
            boolean slotsChange = nextSlots != slots;
            boolean masterChanges = slotsChange && masterChanges(nextSlots);
            java.util.SortedMap<String, SyncIndexFile.Held> knownBefore = heldKnown;
            if (index != null) {
                heldKnown = null; // read again if this fails halfway
            }
            try {
                if (index != null) {
                    try {
                        index.write(nextIndex(), recordKey, random);
                        indexed = true;
                    } catch (VaultStorageException e) {
                        if (indexRequired) {
                            throw e;
                        }
                    }
                }
                repository.apply(write);
            } catch (RuntimeException | Error e) {
                if (identity != null && !write.committing) {
                    identity.restore(counters);
                }
                if (indexed && !write.committing) {
                    index.putBack(oldIndex);
                }
                throw e;
            }
            // the transaction is committed: now the memory state follows
            if (!breachedIds.isEmpty()) {
                // a leak found for a password says nothing about the next one: kept only while it is the same
                removedEntries.forEach(breachedIds::remove);
                putEntries.forEach((id, next) -> {
                    StoredEntry before = entries.get(id);
                    if (before == null || !samePassword(before, next)) {
                        breachedIds.remove(id);
                    }
                });
            }
            removedEntries.forEach(entries::remove);
            entries.putAll(putEntries);
            if (!removedEntries.isEmpty() || !putEntries.isEmpty()) {
                hostIndex = null;
                healthStale.addAll(removedEntries);
                healthStale.addAll(putEntries.keySet());
                scheduleHealth();
            }
            removedSecrets.forEach(secretRecords::remove);
            secretRecords.putAll(putSecrets);
            if (newKeyring != null) {
                keyringRecord = newKeyring;
                keyringIds.clear();
                keyringIds.addAll(newKeyringIds);
            }
            if (slotsChange) {
                List<Slot> copy = List.copyOf(nextSlots);
                slots.clear();
                slots.addAll(copy);
                removedSlots.forEach(slotMetas::remove);
                slotMetas.putAll(addedMetas);
                metadata = metadata.withSlots(copy);
            }
            boolean devicesChange = newState != null && state != null && !LocalMerge.sameDevices(state.json(), newState.json());
            if (newState != null) {
                state = newState;
                stateRecord = newStateRecord;
            }
            tombstoneRecords.putAll(putTombstones);
            tombstoneRecords.putAll(write.updatedTombstones);
            for (String id : removedAttachments) {
                attachmentRecords.remove(id);
                attachmentHeaders.remove(id);
            }
            attachmentRecords.putAll(putAttachments);
            attachmentHeaders.putAll(putAttachmentHeaders);
            manifest = committed;
            manifestRecord = write.manifest;
            if (indexed) {
                know(heldSlots);
            }
            if (masterChanges) {
                masterAtUnlock = null;
            }
            rememberCommit();
            if (slotsChange || devicesChange || indexed && !heldSlots.equals(knownBefore)) {
                tellSlotChanges();
            }
            if (heldSlots != null) {
                copyWaitingMaster(heldSlots);
            } else if (addedSlots.stream().anyMatch(slot -> slot.kind() == SlotKind.MASTER.code())) {
                copyWaitingMaster(Map.of()); // the user set one here
            }
        }

        private boolean masterChanges(List<Slot> nextSlots) {
            return !masterSlots(slots).equals(masterSlots(nextSlots));
        }

        private static List<Slot> masterSlots(List<Slot> of) {
            return of.stream().filter(slot -> slot.kind() == SlotKind.MASTER.code()).toList();
        }

        /** The entries and tombstones this change writes, for the counters in them. */
        private List<DeviceCounters.Held> writtenVersions() {
            List<DeviceCounters.Held> written = new ArrayList<>();
            putEntries.values().forEach(entry -> written.add(held(entry)));
            putTombstones.forEach((id, record) -> written.add(heldTombstone(id, record)));
            write.updatedTombstones.forEach((id, record) -> written.add(heldTombstone(id, record)));
            return written;
        }

        /** The keys that the entries as this change leaves them need from the keyring. */
        private Set<KeyId> neededKeys() {
            Set<KeyId> needed = new HashSet<>();
            for (Map.Entry<UUID, StoredEntry> entry : entries.entrySet()) {
                if (!removedEntries.contains(entry.getKey()) && !putEntries.containsKey(entry.getKey())) {
                    needed.addAll(foreignKeys(entry.getValue(), metadata));
                }
            }
            putEntries.values().forEach(entry -> needed.addAll(foreignKeys(entry, metadata)));
            return needed;
        }

        /** Removes keys no entry needs any more (deleted entries, tokens dropped from the history). */
        private void pruneKeyring() {
            Set<KeyId> current = newKeyringIds != null ? newKeyringIds : keyringIds;
            Set<KeyId> needed = neededKeys();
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
            throw new RefusedException(Code.ENTRY_IN_TRASH, "The entry \"" + entry.entry().draft().site()
                    + "\" is in the trash: restore it to change it.", Map.of("title", entry.entry().draft().site()));
        }
        return entry;
    }

    /** {@link #editable}, also in the trash (delete for good). */
    private StoredEntry changeable(UUID id) {
        StoredEntry entry = trashable(id);
        EntryV2 v2 = entry.v2();
        if (!v2.kind().equals(EntryV2.LOGIN)) {
            throw new EntryReadOnlyException(Code.NOT_A_LOGIN, "The entry \"" + entry.entry().draft().site()
                    + "\" is of the kind \"" + v2.kind() + "\", not a login: its login values and passwords cannot be"
                    + " changed this way.", Map.of("title", entry.entry().draft().site(), "kind", v2.kind()));
        }
        return entry;
    }

    /**
     * The entry, if this version may move it to the trash, restore it or purge it from there: any entry
     * of format 7 that is not read-only (section 12, rule 3).
     *
     * @throws EntryReadOnlyException otherwise
     */
    private StoredEntry trashable(UUID id) {
        StoredEntry entry = existing(id);
        EntryV2 v2 = entry.v2();
        if (v2.readOnly()) {
            throw new EntryReadOnlyException(Code.ENTRY_READ_ONLY, "The entry \"" + entry.entry().draft().site()
                    + "\" was written by a newer Hatchlock with properties this version does not know, so it can be read"
                    + " but not changed here. Install the latest Hatchlock to change it.",
                    Map.of("title", entry.entry().draft().site()));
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

    /** Test hook: rewrites an entry as another writer might (its clock, its marks), without the writer rules. */
    synchronized void rewriteEntryForTest(UUID id, java.util.function.UnaryOperator<EntryV2> change) {
        requireUnlocked();
        Change write = new Change();
        write.putEntry(LoginView.view(id, change.apply(entries.get(id).v2())), write.write.updatedEntries);
        write.commit();
    }

    /** Test hook: the {@code ext} of an entry, of a tombstone, as canonical JSON text; null if there is none. */
    synchronized String extForTest(UUID id) {
        requireUnlocked();
        StoredEntry entry = entries.get(id);
        if (entry != null) {
            return new String(entry.v2().ext().canonical(), java.nio.charset.StandardCharsets.UTF_8);
        }
        byte[] tombstone = tombstoneRecords.get(id.toString());
        if (tombstone == null) {
            return null;
        }
        return new String(JsonValue.parse(openRecord(recordKey, Tombstone.aad(id), tombstone, "A tombstone"), 64)
                .get("ext").canonical(), java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * Test hook: every entry as a logical version: its JSON without {@code ext.sync}, every secret reference
     * replaced by the SHA-256 of the secret and every attachment reference by the attachment's digest, so that a
     * conflict copy (other ids) and the version it keeps compare equal.
     */
    synchronized java.util.Map<UUID, String> logicalEntriesForTest() {
        requireUnlocked();
        java.util.Map<UUID, String> out = new java.util.TreeMap<>();
        for (StoredEntry entry : entries.values()) {
            EntryV2 v2 = entry.v2().withExt(EntryV2Codec.withoutSync(entry.v2().ext()));
            String json = new String(EntryV2Codec.encode(v2), java.nio.charset.StandardCharsets.UTF_8);
            for (UUID secret : entry.allSecrets()) {
                byte[] plaintext = openRecord(recordKey, secretAad(entry.id(), secret), secretRecords.get(secret), "A secret");
                json = json.replace(secret.toString(), "S:" + java.util.HexFormat.of().formatHex(sha256(plaintext)));
                wipe(plaintext);
            }
            for (UUID attachment : v2.attachments()) {
                json = json.replace(attachment.toString(), "A:" + attachmentHeaders.get(attachment.toString()).digest());
            }
            out.put(entry.id(), json);
        }
        return out;
    }

    /** Test hook: a secret sealed anew under its id with other content (a crafted copy), manifest included. */
    synchronized void replaceSecretForTest(UUID secretId, byte[] plaintext) {
        requireUnlocked();
        UUID owner = null;
        for (StoredEntry entry : entries.values()) {
            if (entry.allSecrets().contains(secretId)) {
                owner = entry.id();
            }
        }
        Change change = new Change();
        change.deleteSecret(secretId);
        byte[] record = RecordCipher.seal(recordKey, secretAad(owner, secretId), plaintext, random);
        change.write.insertedSecrets.put(secretId.toString(), record);
        change.pendingSecrets.put(secretId.toString(), record);
        change.putSecrets.put(secretId, record);
        change.removedSecrets.remove(secretId);
        change.commit();
    }

    /** REV: moves an entry's secrets to a new entry id, no tombstone. */
    synchronized void moveSecretToNewEntryForTest(UUID id) {
        StoredEntry entry = entries.get(id);
        UUID fresh = UUID.randomUUID();
        Change change = new Change();
        change.removeEntryRow(id);
        change.putMergedEntry(fresh, EntryV2Codec.encode(entry.v2()), false);
        for (UUID s : entry.allSecrets()) {
            byte[] plain = openRecord(recordKey, secretAad(id, s), secretRecords.get(s), "x");
            change.deleteSecret(s);
            change.putMergedSecret(fresh, s, plain);
            change.removedSecrets.remove(s);
        }
        change.commit();
    }

    /** Test hook: an entry with its secrets under another id and without a tombstone (a crafted copy). */
    synchronized void moveEntryForTest(UUID id) {
        StoredEntry entry = existing(id);
        UUID fresh = UUID.randomUUID();
        Change change = new Change();
        change.removeEntryRow(id);
        change.putMergedEntry(fresh, EntryV2Codec.encode(entry.v2()), false);
        for (UUID secret : entry.allSecrets()) {
            byte[] plaintext = openRecord(recordKey, secretAad(id, secret), secretRecords.get(secret), "A secret");
            change.deleteSecret(secret);
            change.putMergedSecret(fresh, secret, plaintext);
            change.removedSecrets.remove(secret);
        }
        change.commit();
    }

    /** Test hook: the secret ids an entry refers to. */
    synchronized List<UUID> secretIdsForTest(UUID id) {
        requireUnlocked();
        return entries.get(id).allSecrets();
    }

    /** Test hook: what the passes of {@link #bridgeHealth} may allocate per unlock. */
    synchronized void healthBudgetForTest(long bytes) {
        healthBudget = bytes;
    }

    /** Test hook: passes run only when the test asks ({@link #computePendingHealth}). */
    synchronized void manualHealthForTest() {
        healthExecutor = task -> {
        };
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

    /** Test hook: the verified state record's content while unlocked. */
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

    /** Test hook: this slot as a snapshot of another device, whose version knows more, would have brought it. */
    synchronized void holdSlotForTest(String device, Slot slot) {
        SyncIndexFile file = syncIndex();
        file.write(file.read(recordKey).with(new java.util.TreeMap<>(Map.of(device,
                new SyncIndexFile.Held(null, List.of(slot), List.of())))), recordKey, random);
        heldKnown = null;
    }

    /** Test hook: {@link #heldSlotChanges} as the index on disk says it. */
    synchronized List<HeldSlotChange> heldInIndexForTest() {
        java.util.SortedMap<String, SyncIndexFile.Held> known = heldKnown;
        heldKnown = null;
        try {
            return heldSlotChanges();
        } finally {
            heldKnown = known;
        }
    }

    /** Test hook: a master slot that this passphrase opens to {@code key} instead of the vault's data key. */
    synchronized Slot masterSlotForTest(Secret master, Secret key) {
        requireUnlocked();
        byte[] salt = randomBytes(Token.SALT_LENGTH);
        try (Secret kek = kdf.deriveKey(master, salt, metadata.kdf())) {
            return newMasterSlot(kek, salt, metadata.kdf(), null, key, recordKey);
        }
    }

    /**
     * Test hook: adds a slot whose meta record is this JSON as a native app (or a buggy writer) could write it, sealed
     * under this vault's record key, through the ordinary write path with the slot policy.
     */
    synchronized Slot addSlotWithMetaForTest(byte[] id, SlotKind kind, byte[] params, byte[] wrapped, byte[] metaJson) {
        requireUnlocked();
        Slot slot = new Slot(id, kind.code(), params, wrapped, RecordCipher.seal(recordKey, Slot.metaAad(id), metaJson, random));
        Change change = new Change();
        change.addSlot(slot, SlotMeta.parse(metaJson));
        change.commit();
        return slot;
    }

    /** Test hook: as {@link #addSlotWithMetaForTest}, but the meta JSON is sealed as it is, past every reader rule. */
    synchronized Slot addRawSlotWithMetaForTest(byte[] id, SlotKind kind, byte[] params, byte[] wrapped, byte[] metaJson) {
        requireUnlocked();
        Slot slot = new Slot(id, kind.code(), params, wrapped, RecordCipher.seal(recordKey, Slot.metaAad(id), metaJson, random));
        Change change = new Change();
        change.addSlot(slot, new SlotMeta("", null, null));
        change.commit();
        return slot;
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

    /** Test hook: another wall clock for the re-prompt window. */
    synchronized void wallClockForTest(java.time.InstantSource clock) {
        wallClock = Objects.requireNonNull(clock, "clock");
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

    /** Test hook: what this computer remembers of the vault, resolved as at the first write. */
    synchronized DeviceIdentity identityForTest() {
        device();
        return identity;
    }

    /** Test hook: the key of this vault's snapshots. */
    synchronized byte[] snapshotKeyForTest() {
        return SyncHashes.snapshotKey(recordKey.bytes());
    }

    /** Test hook: what the vault says of folder sync. */
    synchronized LiveState liveStateForTest() {
        return liveState();
    }

    /** Test hook: the local sync configuration, whether it exists or not. */
    synchronized Path syncConfigForTest() {
        return fileLock.syncConfig();
    }

    /** Test hook: runs before a master passphrase that was typed at the unlock is taken over. */
    synchronized void beforeTakeOverForTest(Runnable hook) {
        beforeTakeOver = hook;
    }

    /** Test hook: the sync index as it is on disk. */
    synchronized SyncIndexFile.Index syncIndexForTest() {
        return syncIndex().read(recordKey);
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

    /** The canonical entry JSON version 2. */
    // ------------------------------------------------------------------ sync: this device, the manual merge

    /** This device's id for this vault ({@link DeviceIdentity}); null for an instance without a lock (tests). */
    private String device() {
        if (!deviceResolved && manifest != null) {
            use(fileLock == null ? null : DeviceIdentity.of(fileLock.syncConfig(),
                    heldVersions(entries.values(), tombstoneRecords), liveState(), random));
        }
        return deviceId;
    }

    /** What the vault says of folder sync, as it is in the file. */
    private LiveState liveState() {
        return LiveState.of(state.json(), LocalMerge.epoch(metadata.tokenSalt()), manifest.generation());
    }

    /**
     * Sets this vault up to sync through a folder, or through another one (concept folder-sync 3.1, 8.1), under a new id
     * of this computer: the vault gets a sync id if it has none, and its registry names this computer. The first sync
     * cycle does the rest (a vector for every entry, the first snapshot).
     * <p>
     * The local configuration is written before the vault. If the vault then cannot be saved, a first set-up is dropped
     * at the next unlock and can be repeated at once; a move to another folder is completed by {@link #registerDevice}.
     * <p>
     * Waits for the folder under this vault's monitor: only for a vault that nobody else can lock yet (a join). The app
     * uses {@link SwitchableVault#setUpSync}.
     *
     * @param syncFolder an existing folder that a sync service or a network share takes to the other computers
     * @param exchange   the name of this vault's folder in it, made if it is missing; a valid vault name
     * @param label      this computer's name for the user
     * @throws SyncSetupException    if the folder, the label or the vault does not allow it; the vault was not changed
     * @throws VaultStorageException if it cannot be saved
     */
    synchronized void setUpSync(Path syncFolder, String exchange, String label) {
        SetUp setUp = beginSetUp(exchange, label);
        setUpSync(setUp, setUp.checkFolder(syncFolder));
    }

    /**
     * What a set-up needs to know to look at the folder without the vault.
     *
     * @param token            {@link #syncToken}: the set-up is for this unlock only
     * @param vault            the file, for its place
     * @param local            the folder of this computer's sync files
     * @param mayHoldSnapshots whether snapshots in the exchange folder can be those of this vault's own devices
     * @param present          the folder that the vault syncs through with this exchange name already; else null
     * @param refusal          why there is no place for another set-up, which does not matter for the present folder; else null
     */
    record SetUp(long token, String exchange, String label, Path vault, Path local, boolean mayHoldSnapshots,
                 String present, SyncSetupException refusal) {

        /** The real path of the sync folder, with the exchange folder in it. The folder may hang, so no monitor is held. */
        Path checkFolder(Path syncFolder) {
            Path folder = SyncFolderCheck.requireSyncFolder(syncFolder, vault, local);
            if (refusal != null && !folder.toString().equals(present)) { // before a folder is made for nothing
                throw refusal;
            }
            SyncFolderCheck.requireExchange(folder, exchange, vault, local, mayHoldSnapshots);
            return folder;
        }
    }

    /** Refuses a set-up for every reason that needs no look at the folder; changes nothing. */
    synchronized SetUp beginSetUp(String exchange, String label) {
        requireUnlocked();
        requireWritable();
        requireLocalFiles();
        LocalMerge.requireLabel(label);
        VaultDirectory.requireValidName(exchange);
        LiveState now = liveState();
        FolderSetup own = identity.record().syncs(now) ? identity.record().folder() : null;
        String present = own != null && own.exchange().equals(exchange) ? own.folder() : null;
        SyncSetupException refusal = null;
        try {
            withSetUp(now, identity.newId(heldVersions(entries.values(), tombstoneRecords), now, random), label);
        } catch (SyncSetupException e) {
            if (present == null) {
                throw e;
            }
            refusal = e;
        }
        // a manual merge gives a vault a sync id as well, another one on each computer, but no registry of another id
        return new SetUp(syncToken, exchange, label, repository.file(), fileLock.syncConfig().getParent(),
                !now.devices().isEmpty(), present, refusal);
    }

    private void requireLocalFiles() {
        if (device() == null || identity == null) {
            throw new VaultStorageException("Cannot write the local sync configuration");
        }
    }

    /** The state with this computer in the registry under a new id. */
    private JsonValue.Obj withSetUp(LiveState before, String device, String label) {
        // marked at once only if the vault holds all that was published under it; otherwise registerDevice does it later
        Set<String> merged = before.devices().contains(deviceId) && identity.record().holdsLastPublish(before)
                ? Set.of(deviceId) : Set.of();
        return LocalMerge.registered(LocalMerge.setUp(state.json(), before.epoch(),
                slots.stream().map(Slot::idHex).toList(), java.util.HexFormat.of().formatHex(randomBytes(32)), device),
                device, label, merged, Instant.now().toString());
    }

    /**
     * Writes the set-up, with the vault as it is by now; does not touch the folder.
     *
     * @param folder what {@link SetUp#checkFolder} found
     * @throws RefusedException if the vault was locked or set up anew since {@link #beginSetUp}
     */
    synchronized void setUpSync(SetUp setUp, Path folder) {
        requireSyncToken(setUp.token());
        requireWritable();
        requireLocalFiles(); // they may have failed since
        LiveState before = liveState();
        boolean anew = !identity.record().syncs(before);
        String given = deviceId;
        String device = identity.newId(heldVersions(entries.values(), tombstoneRecords), before, random);
        JsonValue.Obj next = withSetUp(before, device, setUp.label());
        unreported = null;
        syncToken = TOKENS.incrementAndGet();
        JsonValue.Obj own = LocalMerge.seenNothing(state.json(), given, device);
        if (own != state.json()) { // before the set-up exists: after a crash in between, no cycle may skip a file for it
            Change alone = new Change();
            alone.setState(VaultState.parse(own.canonical()));
            alone.commit();
            next = LocalMerge.seenNothing(next, given, device);
        }
        betweenSetUp.run();
        use(identity.syncThrough(device, folder.toString(), setUp.exchange(), setUp.label(),
                LiveState.of(next, before.epoch(), manifest.generation())));
        Change change = new Change();
        change.setState(VaultState.parse(next.canonical()));
        change.commit();
        if (anew) { // who was removed by now is history, not news
            try {
                seenDevices(LocalMerge.removedSince(state.json()).keySet());
            } catch (VaultStorageException e) {
                // then they are announced
            }
        }
    }

    /**
     * Brings the registry up to date before a snapshot is made (concept folder-sync 3.3, 4.2): this computer is in
     * it, also after it took a new id, and the ids it used before are marked as removed. Writes nothing if nothing changes.
     *
     * @param merged ids whose last snapshot this vault has merged. The others ignore the files of a removed device, so an
     *               id is never marked because its file is <em>missing</em>: it may only not have arrived yet, and hold
     *               the only copy of an edit. Ids that this computer did not use are left alone
     * @throws SyncSetupException    if this computer was removed on another device, or the registry has no room
     * @throws IllegalStateException if the vault does not sync through a folder
     */
    synchronized void registerDevice(Set<String> merged) {
        requireUnlocked();
        requireWritable();
        FolderSetup setup = requireSyncing();
        Set<String> marked = new HashSet<>(setup.retire());
        marked.retainAll(merged);
        requireNotRemoved(setup);
        JsonValue.Obj next = LocalMerge.registered(state.json(), deviceId,
                LocalMerge.labelOf(state.json(), setup.retire(), setup.label()), marked, Instant.now().toString());
        if (next != state.json()) {
            Change change = new Change();
            change.setState(VaultState.parse(next.canonical()));
            change.commit();
        }
    }

    /**
     * Marks another computer as removed from the sync, for good (concept folder-sync 7.4): every device ignores its files from
     * then on, and it stops syncing once it takes the mark in. What it changed and nobody merged stays on it alone, so the
     * caller syncs first. It keeps its copies of the vault and the data key: against someone who has it, only a re-key
     * helps. Its file stays in the folder. The mark goes out with the next cycle.
     *
     * @param id as in {@link SyncDetails.Device}
     * @throws java.util.NoSuchElementException if no other computer that syncs the vault has this id
     * @throws SyncSetupException               if this computer itself was removed, or is leaving
     */
    synchronized void removeDevice(ReEntry reEntry, String id) throws WrongMasterException, WrongKeyFileException {
        requireRemovable(id);
        FolderSetup setup = requireSyncing();
        verifyReEntryOnly(reEntry);
        bringUpToDate();
        Change change = new Change();
        change.setState(VaultState.parse(LocalMerge.removed(state.json(), id, Instant.now().toString()).canonical()));
        carryIndex(change, findIndex());
        change.commit();
        try {
            Set<String> seen = new HashSet<>(setup.known());
            seen.add(id);
            seenDevices(seen); // whoever removes it knows it
        } catch (VaultStorageException e) {
            // then it is announced as removed
        }
    }

    /** Refuses {@link #removeDevice} for every reason but the re-entry. */
    synchronized void requireRemovable(String id) {
        requireUnlocked();
        requireWritable();
        FolderSetup setup = requireSyncing();
        requireNotRemoved(setup);
        // an id that this computer used before is marked by registerDevice, once its snapshot was merged
        if (id.equals(deviceId) || setup.retire().contains(id)
                || LocalMerge.activeDevices(state.json()).stream().noneMatch(d -> d.id().equals(id))) {
            throw new java.util.NoSuchElementException("No other computer that syncs this vault has the id " + id);
        }
    }

    /** A computer that another device removed stops syncing, also under a new id, until the user sets it up again. */
    private boolean isRemovedHere(FolderSetup setup) {
        // every idle cycle asks: what costs memory comes last
        return LocalMerge.isRemoved(state.json(), deviceId) || !setup.retire().isEmpty()
                && !liveState().devices().contains(deviceId) && LocalMerge.isRemoved(state.json(), setup.retire().getLast());
    }

    private Runnable betweenSetUp = () -> {
    };

    /** Test hook: runs in {@link #setUpSync} right before the set-up is written. */
    synchronized void betweenSetUpForTest(Runnable hook) {
        betweenSetUp = hook;
    }

    private void requireNotRemoved(FolderSetup setup) {
        if (isRemovedHere(setup)) { // every cycle asks, and each look at the state record costs memory
            throw isLeaving(setup) ? new SyncSetupException(SyncSetupException.Problem.LEAVING,
                    "Stopping the sync on this computer is not finished") : removedElsewhere();
        }
    }

    private void requireNotRemovedElsewhere(FolderSetup setup) {
        if (isRemovedHere(setup) && !isLeaving(setup)) {
            throw removedElsewhere();
        }
    }

    private static SyncSetupException removedElsewhere() {
        return new SyncSetupException(SyncSetupException.Problem.REMOVED, "This computer was removed from sync");
    }

    // ------------------------------------------------------------------ sync: this computer leaves (concept folder-sync 8.3)

    private static final java.util.concurrent.atomic.AtomicLong TOKENS = new java.util.concurrent.atomic.AtomicLong();
    /** Another one after every set-up, end of the sync and lock: a leave that hung must not end what came after it. */
    private long syncToken = TOKENS.incrementAndGet();

    /** Names the present set-up in this unlock, for a leave. */
    synchronized long syncToken() {
        return syncToken;
    }

    synchronized boolean isSyncToken(long token) {
        return token == syncToken;
    }

    synchronized void requireSyncToken(long token) {
        requireUnlocked();
        if (!isSyncToken(token)) {
            throw new RefusedException(Code.VAULT_STATE, "The vault was locked or its sync set up anew meanwhile",
                    Map.of("state", state().name()));
        }
    }

    /** Whether this computer marked itself as removed and still has its set-up: a leave did not end. */
    private boolean isLeaving(FolderSetup setup) {
        return isRemovedHere(setup) && LocalMerge.isLeaving(state.json(), LocalMerge.isRemoved(state.json(), deviceId)
                ? deviceId : setup.retire().getLast());
    }

    synchronized boolean isLeaving() {
        return state() == State.UNLOCKED && identity != null && identity.record().syncs(liveState())
                && isLeaving(identity.record().folder());
    }

    /** {@link #syncView} for the cycle that ends the sync here, also if an earlier one did not get to its end. */
    synchronized SyncView syncViewToLeave(long token) {
        requireSyncToken(token);
        requireWritable();
        FolderSetup setup = requireSyncing();
        requireNotRemovedElsewhere(setup);
        return viewOf(setup);
    }

    /**
     * This device's last snapshot, in which it is marked as removed: the others take the edits and the mark from it
     * together, and nothing more from this id. If an earlier leave did not end, whether its snapshot got out is not known:
     * the same content goes out under the same id again, a changed vault under a new one.
     * <p>
     * If this fails and no such snapshot can be out, the mark is taken back and the sync goes on as before.
     *
     * @param token {@link #syncToken} when the user asked for it
     * @throws SyncSetupException if another device removed this computer, or the registry has no room
     */
    synchronized SnapshotFile makeLastSnapshot(long token) throws ExchangeFolder.TooLargeException {
        return makeLastSnapshot(token, Envelope.MAX_PAYLOAD, new SnapshotSteps() {
        });
    }

    synchronized SnapshotFile makeLastSnapshot(long token, long maxPayload, SnapshotSteps steps)
            throws ExchangeFolder.TooLargeException {
        requireSyncToken(token);
        requireWritable();
        FolderSetup setup = requireSyncing();
        requireNotRemovedElsewhere(setup);
        boolean again = isLeaving(setup);
        // without a snapshot on record none can be out under this id: it stays, or every failure would use up another one
        if (LocalMerge.isRemoved(state.json(), deviceId) && isUnpublished() && !setup.publishes().isEmpty()) {
            use(identity.renewed(heldVersions(entries.values(), tombstoneRecords), liveState(), random));
            requireSyncing();
        }
        String id = deviceId;
        JsonValue.Obj before = LocalMerge.deviceRecord(state.json(), id);
        boolean done = false;
        try {
            SnapshotFile snapshot = makeSnapshot(maxPayload, steps, true);
            done = true;
            return snapshot;
        } finally {
            if (!done && !again && LocalMerge.isRemoved(state.json(), id)) {
                takeMarkBack(id, before);
            }
        }
    }

    private void takeMarkBack(String id, JsonValue.Obj before) {
        try {
            Change change = new Change();
            change.setState(VaultState.parse(LocalMerge.withDevice(state.json(), id, before).canonical()));
            carryIndex(change, findIndex());
            change.commit();
        } catch (RuntimeException e) {
            // the leave stays unfinished, and says so
        }
    }

    /**
     * After the last snapshot got into the folder: ends the sync here, unless the vault was changed meanwhile.
     *
     * @return false if it was: what changed is in no snapshot yet
     * @throws VaultStorageException if that cannot be recorded; the leave stays unfinished
     */
    synchronized boolean finishLeaving(long token) {
        requireSyncToken(token);
        requireSyncing();
        if (isUnpublished()) {
            return false;
        }
        forgetSync(token);
        return true;
    }

    /**
     * This computer stops syncing and forgets how it did, whether the others know it or not. The vault is not changed.
     *
     * @throws VaultStorageException if that cannot be recorded; nothing has changed
     */
    synchronized void forgetSync(long token) {
        requireSyncToken(token);
        if (device() == null || identity == null) {
            throw new VaultStorageException("Cannot write the local sync configuration");
        }
        if (identity.record().folder() == null) {
            return;
        }
        use(identity.withoutFolder(heldVersions(entries.values(), tombstoneRecords), liveState(), random));
        syncToken = TOKENS.incrementAndGet();
        nothingNew = null;
        unreported = null;
        masterAtUnlock = null; // nothing waits any more
    }

    /** How this device syncs this vault; a setup that was made for a sync id that was never saved does not count. */
    private FolderSetup requireSyncing() {
        if (device() == null || identity == null) {
            throw new VaultStorageException("Cannot write the local sync configuration");
        }
        if (!identity.record().syncs(liveState())) {
            throw new IllegalStateException("The vault does not sync through a folder");
        }
        return identity.record().folder();
    }

    /** @throws RefusedException {@link Code#VAULT_STATE} if the vault is locked, {@link Code#SYNC_OFF} if this computer does not sync it */
    synchronized void requireSynced() {
        if (!isSyncing()) {
            throw new RefusedException(Code.SYNC_OFF, "This computer does not sync the vault");
        }
    }

    /** Whether this computer syncs the open vault through a folder, also if it may not write it. */
    synchronized boolean isSyncing() {
        requireUnlocked();
        if (fileLock == null || !hasDevices()) {
            return false; // without making the local files of a vault that never synced
        }
        if (device() == null || identity == null) {
            throw new VaultStorageException("Cannot write the local sync configuration");
        }
        return identity.record().syncs(liveState());
    }

    /**
     * Whether sync cycles are to run while the vault is open. Resolves this computer's id, as the first write would.
     *
     * @throws VaultStorageException if the local files cannot be read or written
     */
    synchronized SyncMode syncMode() {
        if (fileLock == null || !hasDevices()) {
            return SyncMode.OFF;
        }
        if (readOnly().isPresent()) {
            return SyncMode.READ_ONLY;
        }
        if (device() == null || identity == null) {
            throw new VaultStorageException("Cannot write the local sync configuration");
        }
        return identity.record().syncs(liveState()) ? SyncMode.ON : SyncMode.OFF;
    }

    /** Whether the vault syncs through this folder already, and this computer was neither removed nor began to leave. */
    synchronized boolean syncsWellThrough(Path folder, String exchange) {
        if (device() == null || identity == null || !identity.record().syncs(liveState())) {
            return false;
        }
        FolderSetup setup = identity.record().folder();
        return setup.folder().equals(folder.toString()) && setup.exchange().equals(exchange) && !isRemovedHere(setup);
    }

    /**
     * How this computer syncs the vault, for the user. Each call reads the whole state record, which costs memory that is
     * not freed: for a dialog that opens, not to be asked again and again.
     *
     * @throws VaultStorageException if the local files cannot be read or written
     */
    synchronized SyncDetails syncDetails() {
        requireUnlocked();
        if (fileLock == null || !hasDevices()) {
            return SyncDetails.OFF;
        }
        if (device() == null || identity == null) {
            throw new VaultStorageException("Cannot write the local sync configuration");
        }
        if (!identity.record().syncs(liveState())) {
            return SyncDetails.OFF;
        }
        FolderSetup setup = identity.record().folder();
        List<LocalMerge.Device> active = LocalMerge.activeDevices(state.json());
        List<String> ids = new ArrayList<>(setup.retire()); // this computer's, the present one last
        ids.add(deviceId);
        String epoch = liveState().epoch();
        Map<String, Long> seen = LocalMerge.seenIn(state.json(), epoch);
        // with a new id it is in the registry under an earlier one until the next cycle; one line stands for all of them
        String self = ids.reversed().stream().filter(id -> active.stream().anyMatch(d -> d.id().equals(id))).findFirst()
                .orElse(null);
        return new SyncDetails(setup.folder(), setup.exchange(), LocalMerge.labelOf(state.json(), ids, setup.label()),
                active.stream().filter(d -> d.id().equals(self) || !ids.contains(d.id()))
                        .map(d -> new SyncDetails.Device(d.id(), d.label(), d.added(), d.id().equals(self),
                                d.id().equals(self) ? null : heardOf(d.id(), setup, epoch, seen), null)).toList(), null, false, List.of(), List.of());
    }

    /**
     * When another device made the latest state that this vault holds of it; null if that is not on record. What this computer
     * remembers counts only for exactly the snapshot that the vault names: the vault may have been restored from a backup.
     */
    private static Instant heardOf(String device, FolderSetup setup, String epoch, Map<String, Long> seen) {
        FolderSetup.Heard heard = setup.heard().get(device);
        return heard != null && heard.epoch().equals(epoch) && seen.getOrDefault(device, 0L) == heard.seq() ? heard.at() : null;
    }

    private Runnable beforeHear = () -> {
    };

    /** Test hook: runs before {@link #hear} writes, and may fail. */
    synchronized void beforeHearForTest(Runnable hook) {
        beforeHear = hook;
    }

    /** After a commit, so it never fails: remembers when the devices made what was merged just now. */
    private void hear(java.util.Collection<Arrived> merged, SnapshotsOutcome.File[] files) {
        try {
            beforeHear.run();
            LiveState live = liveState();
            Instant now = Instant.now();
            java.util.TreeMap<String, FolderSetup.Heard> heard = new java.util.TreeMap<>(identity.record().folder().heard());
            heard.keySet().retainAll(live.devices());
            merged.stream().filter(one -> files[one.index].verdict() != SnapshotsOutcome.Verdict.MERGED_IMPLAUSIBLE)
                    .filter(one -> live.devices().contains(one.header().devHex()))
                    .sorted(java.util.Comparator.comparingLong(one -> one.header().seq())).forEach(one -> {
                        String at = LocalMerge.publishedAt(one.rows.state().json());
                        if (at == null) {
                            heard.remove(one.header().devHex());
                            return;
                        }
                        Instant made = Instant.parse(at);
                        heard.put(one.header().devHex(), new FolderSetup.Heard(live.epoch(), one.header().seq(),
                                made.isAfter(now) ? now : made));
                    });
            identity.hear(heard);
        } catch (RuntimeException e) {
            // it is not on record then, which the vault's own record shows
        }
    }

    /** The name of this computer's file in the sync folder. */
    synchronized String ownFile() {
        return app.hatchlock.sync.ExchangeFolder.nameOf(String.valueOf(deviceId));
    }

    /** The ids in the registry that are marked as removed. */
    synchronized Set<String> removedDevices() {
        requireUnlocked();
        return Set.copyOf(LocalMerge.removedSince(state.json()).keySet());
    }

    /** The names of the other computers in the registry that were not removed, also if this one does not sync the vault. */
    synchronized List<String> otherDevices() {
        requireUnlocked();
        if (!hasDevices()) {
            return List.of();
        }
        Set<String> own = new HashSet<>();
        if (device() != null) {
            own.add(deviceId);
        }
        if (identity != null && identity.record().folder() != null) {
            own.addAll(identity.record().folder().retire());
        }
        return LocalMerge.activeDevices(state.json()).stream().filter(d -> !own.contains(d.id()))
                .map(LocalMerge.Device::label).toList();
    }

    /**
     * The other devices in the registry that the user of this computer has not seen yet ({@link #seenDevices}), the
     * earliest first, then those that are marked as removed (concept folder-sync 5.8). They follow from the registry and what is recorded here, not from the merge
     * that brought them: nothing that happens in between hides one, and without the record all of them are new. An id
     * that this computer used before is none. Reads the whole state record, as {@link #syncDetails};
     * {@link SyncEvents#slotChanges} says when to ask again.
     *
     * @throws IllegalStateException if the vault does not sync through a folder
     * @throws VaultStorageException if the local files cannot be read or written
     */
    synchronized List<SyncDetails.NewDevice> newDevices() {
        requireUnlocked();
        FolderSetup setup = requireSyncing();
        Set<String> own = new HashSet<>(setup.retire());
        own.add(deviceId);
        List<SyncDetails.NewDevice> found = new ArrayList<>();
        LocalMerge.activeDevices(state.json()).forEach(d -> found.add(new SyncDetails.NewDevice(d.id(), d.label(), d.added(), null)));
        LocalMerge.removedSince(state.json()).forEach((id, at) -> found.add(new SyncDetails.NewDevice(id, null, null, at)));
        found.removeIf(d -> own.contains(d.id()) || setup.known().contains(d.id()));
        return List.copyOf(found);
    }

    /**
     * Ends the announcement of these devices on this computer; the vault does not change, and nothing is allowed by it.
     *
     * @param ids those that the user was shown, so that one that joined meanwhile is still announced. Others than those in
     *            the registry are ignored
     * @throws IllegalStateException if the vault does not sync through a folder
     * @throws VaultStorageException if it cannot be recorded
     */
    synchronized void seenDevices(java.util.Collection<String> ids) {
        requireUnlocked();
        Set<String> known = new java.util.TreeSet<>(requireSyncing().known());
        known.addAll(ids);
        known.retainAll(liveState().devices());
        List<String> next = List.copyOf(known);
        if (!next.equals(identity.record().folder().known())) {
            identity.know(next);
            tellSlotChanges();
        }
    }

    /**
     * What a sync cycle has to know of this vault. A moment later it may be different.
     *
     * @param unlocked     which unlock this is: while it was locked, the vault file may have been replaced
     * @param device       this device's id
     * @param epoch        the current epoch, 16 hex digits
     * @param devices      the ids in the registry, removed ones included
     * @param exchange     the exchange folder
     * @param publishes    this device's last snapshots in this epoch, the latest last. That one may never have reached the
     *                     folder
     * @param publishedAt  when it was made; null if the vault does not say
     * @param unpublished  whether the vault may hold anything that the last snapshot lacks and the others want
     */
    record SyncView(long unlocked, String device, String epoch, Set<String> devices, Path exchange,
                    List<app.hatchlock.sync.Sequences.Publish> publishes, String publishedAt, boolean unpublished,
                    List<app.hatchlock.sync.Stranger> strangers) {

        /** The latest of them; null if there is none. */
        app.hatchlock.sync.Sequences.Publish last() {
            return publishes.isEmpty() ? null : publishes.getLast();
        }
    }

    /**
     * @throws SyncSetupException    if this computer was removed on another device
     * @throws IllegalStateException if the vault does not sync through a folder
     */
    synchronized SyncView syncView() {
        requireUnlocked();
        requireWritable();
        FolderSetup setup = requireSyncing();
        requireNotRemoved(setup);
        return viewOf(setup);
    }

    private SyncView viewOf(FolderSetup setup) {
        LiveState live = liveState();
        return new SyncView(unlockSerial, deviceId, live.epoch(), live.devices(),
                Path.of(setup.folder()).resolve(setup.exchange()),
                setup.epoch().equals(live.epoch()) ? setup.publishes() : List.of(),
                deviceId.equals(live.publisher()) ? LocalMerge.publishedAt(state.json()) : null, isUnpublished(),
                strangers(setup, live));
    }

    /**
     * The manifest record after a merge that took nothing over from the others but which snapshots were seen, in a vault
     * whose content was published: no reason to publish again (concept folder-sync 3.4 step 4). Null if there is none.
     */
    private byte[] nothingNew;

    /**
     * Whether the vault differs from this device's last snapshot by more than that. The last snapshot is on record on this
     * computer with the hash of its manifest record, which every commit changes: whatever wrote the vault since, also in
     * an earlier session or by a version without sync, counts as unpublished. It is on record from the moment it was made:
     * whether it reached the folder, only the folder tells.
     */
    private boolean isUnpublished() {
        FolderSetup setup = identity.record().folder();
        return setup.publishes().isEmpty() || !Arrays.equals(manifestRecord, nothingNew)
                && !setup.publishes().getLast().ident().equals(java.util.HexFormat.of().formatHex(sha256(manifestRecord)));
    }

    /**
     * The key of this vault's snapshots (sync-1, 14.1); the caller's to wipe, before it waits for the folder.
     *
     * @param token {@link #syncToken} when the cycle began: one whose file came only after a lock gets no key
     * @param epoch the key epoch of the file: the key of another one would make a good file look damaged
     */
    synchronized byte[] snapshotKey(long token, String epoch) {
        requireSyncToken(token);
        if (!liveState().epoch().equals(epoch)) {
            throw new RefusedException(Code.VAULT_STATE, "The vault was re-keyed meanwhile", Map.of("state", state().name()));
        }
        return SyncHashes.snapshotKey(recordKey.bytes());
    }

    /** Whether a snapshot may still be published: the vault is open, and neither this device's id nor the epoch changed. */
    synchronized boolean isCurrent(SnapshotFile snapshot) {
        return state() == State.UNLOCKED && snapshot.device().equals(deviceId)
                && snapshot.epoch().equals(liveState().epoch());
    }

    /**
     * A private local folder for the snapshots that a cycle reads, empty: what a killed run left in it is deleted. It is
     * this vault's alone, whose lock this instance holds.
     */
    synchronized Path pullFolder() {
        requireUnlocked();
        return pullFolder(fileLock.syncConfig());
    }

    /** {@link #pullFolder()} of the vault with this local configuration, whose lock the caller holds. */
    static Path pullFolder(Path syncConfig) {
        return emptyFolder(syncConfig, "pull-");
    }

    private static Path emptyFolder(Path syncConfig, String purpose) {
        String config = syncConfig.getFileName().toString();
        Path temporary = syncConfig.resolveSibling("tmp");
        createPrivate(temporary);
        Path folder = temporary.resolve(purpose + config.substring(0, config.length() - ".json".length()));
        createPrivate(folder);
        try (java.util.stream.Stream<Path> files = Files.list(folder)) {
            files.forEach(SqliteVault::deleteQuietly);
        } catch (java.io.IOException | java.io.UncheckedIOException e) {
            throw new VaultStorageException("Cannot read the folder " + folder + ": " + e.getMessage(), e);
        }
        return folder;
    }

    /**
     * This device's snapshot, ready for {@link ExchangeFolder#publish}: a local file, the caller's to delete.
     *
     * @param device   the id it is published under
     * @param epoch    the epoch it belongs to, 16 hex digits
     * @param sequence its number, which no other snapshot of this device has
     */
    record SnapshotFile(String device, String epoch, long sequence, Path file) {
    }

    /** What a test does between the steps of {@link #makeSnapshot(long, SnapshotSteps)}. */
    interface SnapshotSteps {
        default void beforeCopy(Path payload) throws Exception {
        }

        default void beforeEnvelope(Path file) throws Exception {
        }
    }

    /**
     * Makes the snapshot of this vault for the other devices (concept folder-sync 3.4 step 4, 3.5 steps 1 and 2): writes
     * the publisher block with the next sequence number, copies the vault, checks the copy against the vault's manifest,
     * wraps it in its envelope, and records number and ident on this computer. A failure costs a sequence number at most.
     * <p>
     * The caller has merged first, so that the vault's state is up to date. It publishes the file, which may take long
     * and is not done under this vault's monitor, while this vault is still open (its file lock keeps another process
     * from publishing meanwhile), one at a time, and only if this device's id and the epoch are still those of the
     * snapshot.
     *
     * @throws IllegalStateException              if the vault does not sync through a folder, or its state does not
     *                                            allow a snapshot ({@link LocalMerge#published}); nothing was written
     * @throws HeapCheck.Refused                  if the app has too little memory for it; nothing was written
     * @throws ExchangeFolder.TooLargeException   if the others would refuse it for its size
     * @throws VaultCorruptedException            if the vault file is not what this instance wrote
     * @throws VaultStorageException              if a file cannot be written
     */
    synchronized SnapshotFile makeSnapshot() throws ExchangeFolder.TooLargeException {
        return makeSnapshot(Envelope.MAX_PAYLOAD, new SnapshotSteps() {
        });
    }

    synchronized SnapshotFile makeSnapshot(long maxPayload, SnapshotSteps steps) throws ExchangeFolder.TooLargeException {
        return makeSnapshot(maxPayload, steps, false);
    }

    private SnapshotFile makeSnapshot(long maxPayload, SnapshotSteps steps, boolean last)
            throws ExchangeFolder.TooLargeException {
        requireUnlocked();
        requireWritable();
        requireSyncing();
        LiveState before = liveState();
        giveWayToLock();
        long sequence = identity.nextSequence(before);
        // again under a marked id: with the same instant, since a merge keeps the earliest and the others may have it
        String now = last && LocalMerge.isRemoved(state.json(), deviceId)
                ? ((JsonValue.Str) LocalMerge.deviceRecord(state.json(), deviceId).get("removed")).value()
                : Instant.now().toString();
        JsonValue.Obj next = LocalMerge.published(last ? LocalMerge.left(state.json(), deviceId, now) : state.json(),
                before.epoch(), deviceId, sequence, now, last);
        VaultRepository.Records records = repository.records();
        requireHeap(snapshotCost(records.count(), records.bytes()));
        Path payload = temporary("snapshot");
        String name = payload.getFileName().toString();
        Path file = payload.resolveSibling(name.substring(0, name.length() - ".tmp".length()) + ".hlsync");
        Change change = new Change();
        change.setState(VaultState.parse(next.canonical()));
        carryIndex(change, findIndex());
        change.commit();
        boolean done = false;
        byte[] snapshotKey = null;
        try {
            steps.beforeCopy(payload);
            repository.backupTo(payload);
            giveWayToLock(); // costs the sequence number
            if (Files.size(payload) > maxPayload) {
                throw new ExchangeFolder.TooLargeException();
            }
            Snapshot rows = requireCopyOfThisVault(new VaultRepository(payload, true));
            byte[] ident = sha256(rows.manifest());
            snapshotKey = SyncHashes.snapshotKey(recordKey.bytes());
            steps.beforeEnvelope(file);
            giveWayToLock();
            Envelope.write(snapshotKey, java.util.HexFormat.of().parseHex(deviceId), sequence, ident, unlockBlock(rows),
                    payload, file);
            identity.publishing(liveState(), java.util.HexFormat.of().formatHex(ident));
            SnapshotFile snapshot = new SnapshotFile(deviceId, before.epoch(), sequence, file);
            done = true;
            return snapshot;
        } catch (ExchangeFolder.TooLargeException | RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new VaultStorageException("Cannot write the snapshot: " + e.getMessage(), e);
        } finally {
            wipe(snapshotKey);
            deleteQuietly(payload);
            deleteQuietly(payload.resolveSibling(name + "-journal"));
            if (!done) {
                deleteQuietly(file);
            }
        }
    }

    /**
     * What {@link #makeSnapshot} allocates to compare the copy with the manifest: every record is read once and none is
     * opened, and the hashes and maps of the rows are built twice (the commit's and the copy's). And to write the sync
     * index, for which an entry without a vector is parsed once more. Measured without the optimising compiler, which
     * allocates the most.
     */
    static long snapshotCost(long records, long bytes) {
        return (4L << 20) + 4L * 1024 * records + 26 * bytes;
    }

    /**
     * The rows of a fresh copy of the vault file, which must be exactly the vault that this instance last wrote: the same
     * manifest record, and the manifest computed anew over the rows. So no row that another program or a bad disk
     * changed gets this device's tag. (Of the chunks the manifest covers the ids; the others check their content.)
     */
    private Snapshot requireCopyOfThisVault(VaultRepository copy) {
        copy.requireIntact();
        Snapshot rows = copy.loadSnapshot7(record -> {
            if (!Arrays.equals(record, manifestRecord)) {
                throw new VaultCorruptedException("Another program changed the vault file");
            }
            return Manifest.counts7(openRecord(recordKey, Manifest.AAD, record, "The vault manifest"));
        });
        Manifest.of7(0, rows.metadata().tokenHeaderDigest(), rows.keyring(), rows.state(), rows.slots(), rows.entries(),
                rows.secrets(), rows.tombstones(), rows.attachments(), rows.chunkIds())
                .verify(openRecord(recordKey, Manifest.AAD, rows.manifest(), "The vault manifest"));
        return rows;
    }

    /** The envelope's unlock block for these rows: the vault row's parameters, the master and passkey slots by id. */
    private static Envelope.Unlock unlockBlock(Snapshot rows) {
        List<Envelope.UnlockSlot> unlock = new ArrayList<>();
        for (Slot slot : rows.slots()) {
            if (slot.kind() == SlotKind.MASTER.code() || slot.kind() == SlotKind.PASSKEY.code()) {
                unlock.add(new Envelope.UnlockSlot(slot.id(), slot.kind(), slot.params(), slot.wrapped()));
            }
        }
        unlock.sort((a, b) -> Arrays.compareUnsigned(a.id(), b.id()));
        KdfParameters kdfParameters = rows.metadata().kdf();
        return new Envelope.Unlock(rows.metadata().tokenSalt(), kdfParameters.memoryKiB(), kdfParameters.iterations(),
                kdfParameters.parallelism(), unlock);
    }

    // ------------------------------------------------------------------ sync: the snapshots of the others

    /** A snapshot of another device on its way into the vault; {@code rows} once they are verified. */
    private static final class Arrived {
        private final int index;
        private final ExchangeFolder.Pulled pulled;
        private VaultRepository file;
        private VaultRepository.Records records;
        private Loaded rows;

        Arrived(int index, ExchangeFolder.Pulled pulled) {
            this.index = index;
            this.pulled = pulled;
        }

        Envelope.Header header() {
            return pulled.header();
        }

        /** What only one content may have: the device with its sequence number. */
        String number() {
            return header().devHex() + "/" + header().seq();
        }

        String ident() {
            return java.util.HexFormat.of().formatHex(header().ident());
        }
    }

    /** One file does not take part; the others do. */
    private static final class LeftOut extends Exception {
        @java.io.Serial
        private static final long serialVersionUID = 1L;

        private final SnapshotsOutcome.Verdict verdict;

        LeftOut(SnapshotsOutcome.Verdict verdict, String reason, Throwable cause) {
            super(reason, cause);
            this.verdict = verdict;
        }

        static LeftOut damaged(String reason, Throwable cause) {
            return new LeftOut(SnapshotsOutcome.Verdict.DAMAGED, reason, cause);
        }
    }

    /** This device took a new id and no outcome has told the caller yet: a merge may fail after it. */
    private boolean newIdUnreported;
    /** What merges did that no outcome has told the caller yet: a later file of the same call may fail. */
    private SnapshotsOutcome unreported;

    /**
     * Merges snapshots of the other devices into this vault (concept folder-sync 3.4 step 3, 3.6 steps 4 to 7): decides
     * by the authenticated header what each file is, verifies the payload of those to merge exactly as an unlock verifies
     * the vault and against its header, checks every attachment that this vault lacks, and merges all of them at once in
     * one transaction, which is verified before it commits. The slots stay as they are. With no file to merge it still
     * brings the vault's own vectors and state up to date (5.2).
     * <p>
     * A file that fails is left out, never the others: those that cannot be merged together (a limit, two files that
     * contradict each other or the vault, too little memory for all) are merged one by one, each in a transaction of its
     * own. That may leave a conflict copy more. Edits of a device that was
     * removed from sync are taken as long as the removal is not in this vault yet, and first where that is known.
     *
     * @param pulled files that {@link ExchangeFolder#read} verified, in any order. The payloads stay the caller's
     * @throws SyncSetupException       if this computer was removed on another device; nothing was written
     * @throws IllegalStateException    if the vault does not sync through a folder
     * @throws RefusedException         {@link Code#MERGE_REFUSED} if this vault alone breaks a limit or is damaged
     *                                  (docs/sync-1.md 5.4); nothing was written
     * @throws HeapCheck.Refused        if the app has too little memory even without any of the files
     * @throws VaultStorageException    if a file on this computer cannot be read or written; some may be merged by then
     */
    synchronized SnapshotsOutcome mergeSnapshots(List<ExchangeFolder.Pulled> pulled) {
        requireUnlocked();
        requireWritable();
        requireNotRemoved(requireSyncing());
        return mergeAll(pulled);
    }

    /** {@link #mergeSnapshots} for a cycle: one that a lock or another set-up overtook merges nothing. */
    synchronized SnapshotsOutcome mergeSnapshots(long token, List<ExchangeFolder.Pulled> pulled) {
        requireSyncToken(token);
        return mergeSnapshots(pulled);
    }

    /** {@link #mergeSnapshots} for the cycle that ends the sync here ({@link #syncViewToLeave}). */
    synchronized SnapshotsOutcome mergeToLeave(long token, List<ExchangeFolder.Pulled> pulled) {
        syncViewToLeave(token);
        return mergeAll(pulled);
    }

    private SnapshotsOutcome mergeAll(List<ExchangeFolder.Pulled> pulled) {
        boolean unpublished = isUnpublished();
        SnapshotsOutcome.File[] files = new SnapshotsOutcome.File[pulled.size()];
        List<Arrived> arrived = new ArrayList<>();
        for (int i = 0; i < files.length; i++) {
            ExchangeFolder.Pulled file = pulled.get(i);
            if (file.status() != ExchangeFolder.Status.VERIFIED) {
                throw new IllegalArgumentException("not a verified file");
            }
            Arrived one = new Arrived(i, file);
            if (toMerge(one, files)) {
                arrived.add(one);
            }
        }
        each(arrived, files, SqliteVault::openSnapshot);
        List<Arrived> left;
        RuntimeException why = null;
        SnapshotsOutcome earlier = unreported;
        try {
            remember(mergeTogether(arrived, files));
            left = arrived.stream().filter(one -> files[one.index].verdict() == SnapshotsOutcome.Verdict.CONTRADICTS
                    || files[one.index].verdict() == SnapshotsOutcome.Verdict.NO_ROOM).toList();
        } catch (RefusedException | HeapCheck.Refused e) {
            if (arrived.isEmpty() || isLock(e)) {
                throw e;
            }
            left = arrived.stream().filter(one -> files[one.index].verdict() != SnapshotsOutcome.Verdict.DAMAGED).toList();
            why = e;
        }
        if (!left.isEmpty() && arrived.size() > 1) {
            mergeOneByOne(left, arrived, files);
        } else if (why != null && !left.isEmpty()) {
            files[left.getFirst().index] = leftOut(left.getFirst(), why);
        }
        if (unreported == earlier) { // nothing could be merged: the vault alone
            remember(mergeTogether(List.of(), files));
        }
        SnapshotsOutcome outcome = unreported.with(files, isRemovedHere(identity.record().folder()));
        unreported = null;
        newIdUnreported = false;
        if (!unpublished && !outcome.news() && !outcome.newId()) {
            nothingNew = manifestRecord;
        }
        return outcome;
    }

    private void remember(SnapshotsOutcome next) {
        unreported = unreported == null ? next : unreported.and(next);
    }

    /** Gives a file the verdict of its header; true if it is to be merged. */
    private boolean toMerge(Arrived one, SnapshotsOutcome.File[] files) {
        SnapshotsOutcome.Verdict verdict = verdict(one.header());
        files[one.index] = new SnapshotsOutcome.File(one.pulled, verdict, null);
        return isMerged(verdict);
    }

    /**
     * The files that cannot be merged together, each alone. First those of devices that another file marks as removed,
     * since nothing of a removed device is taken; of one device the smaller number, of one number the smaller ident.
     */
    private void mergeOneByOne(List<Arrived> left, List<Arrived> all, SnapshotsOutcome.File[] files) {
        Map<String, String> merged = new HashMap<>(); // number → ident, also of numbers that are not recorded
        all.stream().filter(one -> !left.contains(one) && isMerged(files[one.index].verdict()))
                .forEach(one -> merged.put(one.number(), one.ident()));
        List<Arrived> order = new ArrayList<>(left);
        order.sort(java.util.Comparator.comparing((Arrived one) -> all.stream().noneMatch(other -> other.rows != null
                        && LocalMerge.isRemoved(other.rows.state().json(), one.header().devHex())))
                .thenComparing(one -> one.header().devHex())
                .thenComparingLong(one -> one.header().seq()).thenComparing(Arrived::ident));
        for (Arrived one : order) {
            if (!toMerge(one, files)) {
                continue; // its number was merged with another file by now
            }
            String ident = merged.get(one.number());
            if (ident != null) {
                files[one.index] = new SnapshotsOutcome.File(one.pulled, ident.equals(one.ident())
                        ? SnapshotsOutcome.Verdict.KNOWN : SnapshotsOutcome.Verdict.REUSED_NUMBER, null);
                continue;
            }
            try {
                remember(mergeTogether(List.of(one), files));
                if (isMerged(files[one.index].verdict())) {
                    merged.put(one.number(), one.ident());
                }
            } catch (RefusedException | HeapCheck.Refused e) {
                if (isLock(e)) {
                    throw e;
                }
                files[one.index] = leftOut(one, e);
            }
        }
    }

    /** {@link #giveWayToLock}: that says nothing about a file. */
    private static boolean isLock(RuntimeException refused) {
        return refused instanceof RefusedException e && e.code() == Code.VAULT_STATE;
    }

    static boolean isMerged(SnapshotsOutcome.Verdict verdict) {
        return verdict == SnapshotsOutcome.Verdict.MERGED || verdict == SnapshotsOutcome.Verdict.MERGED_IMPLAUSIBLE;
    }

    private static SnapshotsOutcome.File leftOut(Arrived one, RuntimeException refused) {
        if (refused instanceof RefusedException e && e.data().get("problem") instanceof String problem) {
            return new SnapshotsOutcome.File(one.pulled, problem.equals("damaged") || problem.equals("keyring-conflict")
                    ? SnapshotsOutcome.Verdict.CONTRADICTS : SnapshotsOutcome.Verdict.NO_ROOM, problem);
        }
        return new SnapshotsOutcome.File(one.pulled, SnapshotsOutcome.Verdict.NO_MEMORY, null);
    }

    /** One merge, one transaction. The verdicts are final only if it returns. */
    private SnapshotsOutcome mergeTogether(List<Arrived> opened, SnapshotsOutcome.File[] files) {
        List<Arrived> arrived = new ArrayList<>(opened);
        VaultRepository.Records own = repository.records();
        requireHeap(mergeRecordCost(own.count() + arrived.stream().mapToLong(one -> one.records.count()).sum(),
                own.bytes() + arrived.stream().mapToLong(one -> one.records.bytes()).sum()));
        each(arrived, files, this::verifySnapshot);
        requireHeap(MERGE_CHECK_COST * arrived.stream().mapToLong(one -> newAttachmentBytes(one.rows)).sum());
        Map<String, Arrived> chosen = new HashMap<>(); // docs/sync-1.md 11.1: one content per number, in whatever order
        each(arrived, files, one -> {
            try {
                requireNewAttachments(one.file, one.rows);
            } catch (AttachmentDamagedException e) {
                throw LeftOut.damaged("attachment", e);
            } catch (VaultStorageException e) {
                throw damagedUnlessStorage("attachment", e);
            }
            chosen.merge(one.number(), one, (a, b) -> b.ident().compareTo(a.ident()) < 0 ? b : a);
        });
        Map<Arrived, Arrived> passedOver = new HashMap<>();
        each(arrived, files, one -> {
            Arrived kept = chosen.get(one.number());
            if (kept != one) {
                passedOver.put(one, kept);
                throw new LeftOut(kept.ident().equals(one.ident()) ? SnapshotsOutcome.Verdict.KNOWN
                        : SnapshotsOutcome.Verdict.REUSED_NUMBER, null, null);
            }
        });
        if (arrived.stream().anyMatch(one -> identity.usedElsewhere(heldVersions(one.rows.entries().values(),
                one.rows.tombstones())))) {
            newIdUnreported = true;
            use(identity.renewed(heldVersions(entries.values(), tombstoneRecords), liveState(), random));
            requireSyncing(); // no id for this session only, as in the manual merge: the others would see its counters
        }
        SnapshotsOutcome outcome = merge(arrived, files);
        passedOver.forEach((one, kept) -> {
            SnapshotsOutcome.Verdict verdict = files[kept.index].verdict();
            if (verdict == SnapshotsOutcome.Verdict.CONTRADICTS || verdict == SnapshotsOutcome.Verdict.NO_ROOM) {
                files[one.index] = new SnapshotsOutcome.File(one.pulled, verdict, "the file chosen before it");
            }
        });
        return outcome.with(files, false); // whether it is removed is told at the end
    }

    /** {@link #verdict} for a file whose tag is right: one that is not to be merged need not cost a merge of the vault. */
    synchronized SnapshotsOutcome.Verdict headerVerdict(Envelope.Header header) {
        requireUnlocked();
        requireSyncing();
        return verdict(header);
    }

    /**
     * Whether a file names a key epoch that this vault never had, so that another computer may have re-keyed the vault
     * (concept 7.2). Also if it names a removed computer: the header proves nothing. Not if the user gave that epoch up here.
     */
    synchronized boolean isUnknownEpoch(Envelope.Header header) {
        requireUnlocked();
        return !liveState().chain().contains(header.epochHex()) && !requireSyncing().givenUp().contains(header.epochHex());
    }

    /** Whether a file names a key epoch that this vault had before: its computer seems not to have taken the re-key over yet. */
    synchronized boolean isFormerEpoch(Envelope.Header header) {
        requireUnlocked();
        LiveState live = liveState();
        return live.chain().contains(header.epochHex()) && !live.epoch().equals(header.epochHex());
    }

    /** The names of files under ids that this computer used before. Another one may use such an id: a copy of this computer. None after a leave. */
    synchronized Set<String> formerOwnFiles() {
        FolderSetup setup = identity == null ? null : identity.record().folder();
        return setup == null ? Set.of() : setup.retire().stream().map(app.hatchlock.sync.ExchangeFolder::nameOf)
                .collect(java.util.stream.Collectors.toSet());
    }

    /** SHA-256 of the files of an unknown epoch that the user ignores on this computer. */
    synchronized List<String> ignoredFiles() {
        return requireSyncing().ignored();
    }

    /** The files that pause the sync until the user decides. One whose epoch the vault has by now does not count. */
    synchronized List<app.hatchlock.sync.Stranger> strangers() {
        return strangers(requireSyncing(), liveState());
    }

    private static List<app.hatchlock.sync.Stranger> strangers(FolderSetup setup, LiveState live) {
        List<app.hatchlock.sync.Stranger> files = setup.strangers();
        if (files.isEmpty()) {
            return files;
        }
        List<String> chain = live.chain();
        return files.stream().filter(one -> !chain.contains(one.epoch()) && !setup.givenUp().contains(one.epoch())).toList();
    }

    /** @throws VaultStorageException if it cannot be recorded; then nothing has changed */
    synchronized void keepStranger(long token, app.hatchlock.sync.Stranger file, Set<String> computers) {
        requireSyncToken(token);
        requireSyncing();
        identity.keep(record -> record.pausedBy(file, computers, liveState().chain()));
    }

    /**
     * The sync goes on without this file.
     *
     * @param sha256 its content, which is ignored from now on; null if that is not known, so that it pauses again when it is found
     * @throws VaultStorageException if it cannot be recorded; then nothing has changed
     */
    synchronized void ignoreStranger(long token, app.hatchlock.sync.Stranger file, String sha256) {
        requireSyncToken(token);
        requireSyncing();
        identity.keep(record -> record.ignoring(file, sha256));
    }

    /** What the authenticated header alone says of a file (concept 3.7, 6.2); {@code MERGED}: it is to be merged. */
    private SnapshotsOutcome.Verdict verdict(Envelope.Header header) {
        LiveState live = liveState();
        String ident = java.util.HexFormat.of().formatHex(header.ident());
        if (!header.epochHex().equals(live.epoch())) {
            return SnapshotsOutcome.Verdict.OTHER_EPOCH;
        }
        if (header.devHex().equals(deviceId)) {
            return switch (identity.record().classifyOwn(live, header.seq(), ident)) {
                case OWN_COPY -> SnapshotsOutcome.Verdict.OWN;
                case ROLLBACK -> SnapshotsOutcome.Verdict.OWN_OLDER;
                case SPLIT -> SnapshotsOutcome.Verdict.OWN_SPLIT;
                case IMPLAUSIBLE -> SnapshotsOutcome.Verdict.OWN_IMPLAUSIBLE;
            };
        }
        if (LocalMerge.isRemoved(state.json(), header.devHex())) {
            return SnapshotsOutcome.Verdict.REMOVED_DEVICE;
        }
        return switch (LocalMerge.classifyPeer(state.json(), live.epoch(), header.devHex(), header.seq(), ident)) {
            case MERGE -> SnapshotsOutcome.Verdict.MERGED;
            case IMPLAUSIBLE -> SnapshotsOutcome.Verdict.MERGED_IMPLAUSIBLE;
            case OLDER -> SnapshotsOutcome.Verdict.OLDER;
            case REUSED -> SnapshotsOutcome.Verdict.REUSED_NUMBER;
            case KNOWN -> SnapshotsOutcome.Verdict.KNOWN;
        };
    }

    @FunctionalInterface
    private interface Step {
        void run(Arrived one) throws LeftOut;
    }

    /** Runs a step for every file; one that fails gets its verdict and goes no further. */
    private void each(List<Arrived> arrived, SnapshotsOutcome.File[] files, Step step) {
        arrived.removeIf(one -> {
            giveWayToLock();
            try {
                step.run(one);
                return false;
            } catch (LeftOut e) {
                files[one.index] = new SnapshotsOutcome.File(one.pulled, e.verdict, e.getMessage());
                return true;
            }
        });
    }

    /** The format from the file's first bytes, without SQLite; then the file and its schema (3.6 steps 5 and 6). */
    private static void openSnapshot(Arrived one) throws LeftOut {
        VaultRepository.Header start;
        try {
            start = VaultRepository.readHeader(one.pulled.payload()).orElseThrow(() -> LeftOut.damaged("database", null));
        } catch (java.io.IOException e) { // this computer's fault, not the file's
            throw new VaultStorageException("Cannot read " + one.pulled.payload() + ": " + e.getMessage(), e);
        }
        if (start.version() > VaultRepository.SCHEMA_VERSION) {
            throw new LeftOut(SnapshotsOutcome.Verdict.NEWER_FORMAT, null, null);
        }
        if (!VaultRepository.isVaultVersion(start.version()) || start.wal()) {
            throw LeftOut.damaged("database", null);
        }
        one.file = new VaultRepository(one.pulled.payload(), true);
        try {
            one.file.requireIntact();
            one.records = one.file.records();
        } catch (VaultStorageException e) { // VaultCorruptedException included
            throw damagedUnlessStorage("database", e);
        }
    }

    private static LeftOut damagedUnlessStorage(String reason, VaultStorageException e) {
        if (VaultRepository.isStorageFailure(e)) {
            throw e;
        }
        return LeftOut.damaged(reason, e);
    }

    /** The payload as an unlock verifies a vault, then against its header and this vault (3.6 step 6). */
    private void verifySnapshot(Arrived one) throws LeftOut {
        if (one.rows != null) {
            return; // in the merge with all files, which was refused
        }
        Metadata theirs = verifyRows(one, recordKey);
        if (!Arrays.equals(theirs.tokenSalt(), metadata.tokenSalt()) || !theirs.kdf().equals(metadata.kdf())) {
            throw LeftOut.damaged("unlock", null);
        }
        Envelope.Header header = one.header();
        LiveState live = liveState();
        String problem = LocalMerge.snapshotProblem(one.rows.state().json(), live.syncId(), live.epoch(),
                header.devHex(), header.seq());
        if (problem != null) {
            throw LeftOut.damaged(problem, null);
        }
    }

    /** The payload under its record key, and against its header but for the state record; fills {@code one.rows}. */
    private static Metadata verifyRows(Arrived one, Secret rk) throws LeftOut {
        Snapshot rows;
        try {
            rows = one.file.loadSnapshot7(record -> Manifest.counts7(openRecord(rk, Manifest.AAD, record,
                    "The manifest of a snapshot")));
            one.rows = verify7(rk, rows);
        } catch (VaultStorageException e) {
            throw damagedUnlessStorage("vault", e);
        }
        Envelope.Header header = one.header();
        KdfParameters kdfParameters = rows.metadata().kdf();
        if (!header.unlock().matches(rows.metadata().tokenSalt(), kdfParameters.memoryKiB(),
                        kdfParameters.iterations(), kdfParameters.parallelism(), rows.slots().stream()
                                .map(s -> new Envelope.UnlockSlot(s.id(), s.kind(), s.params(), s.wrapped())).toList())) {
            throw LeftOut.damaged("unlock", null);
        }
        if (!Arrays.equals(sha256(rows.manifest()), header.ident())) {
            throw LeftOut.damaged("ident", null);
        }
        return rows.metadata();
    }

    // ------------------------------------------------------------------ sync: this computer joins (concept folder-sync 8.2)

    /**
     * A snapshot of another computer that its master passphrase opened and that passed every check, for a computer that
     * has no vault yet. Whoever has it closes it, unless {@link #openJoined} took it.
     */
    static final class Verified implements SyncJoin.Keys {
        private final Envelope.Header header;
        private final String file;
        private final Path payload;
        private final Metadata metadata;
        private final Loaded rows;
        private Secret dataKey;
        private Secret key;
        private boolean fromRemoved;

        private Verified(Arrived one, Metadata metadata, Secret dataKey, Secret key) {
            this.header = one.header();
            this.file = one.pulled.name();
            this.payload = one.pulled.payload();
            this.metadata = metadata;
            this.rows = one.rows;
            this.dataKey = dataKey;
            this.key = key;
        }

        String file() {
            return file;
        }

        Path payload() {
            return payload;
        }

        String epoch() {
            return header.epochHex();
        }

        String device() {
            return header.devHex();
        }

        /** Another file of the epoch marks the computer that made it as removed. */
        void markRemoved() {
            fromRemoved = true;
        }

        boolean isFromRemoved() {
            return fromRemoved;
        }

        String syncId() {
            return LocalMerge.syncId(rows.state().json());
        }

        List<String> epochs() {
            return LocalMerge.epochs(rows.state().json());
        }

        /** The name of the computer that made it, as it says itself; null if it has none. */
        String label() {
            return LocalMerge.label(rows.state().json(), header.devHex());
        }

        /** When it was made, as it says itself. */
        String publishedAt() {
            return LocalMerge.publishedAt(rows.state().json());
        }

        List<SlotInfo> slots() {
            return listOf(rows.slots(), rows.metas());
        }

        Optional<RecoveryCodeInfo> recoveryCode() {
            return recoveryCodeOf(rows.slots(), rows.metas());
        }

        /**
         * Which snapshot this is, for a user who is asked about it.
         *
         * @param concurrent    whether it is a re-key beside one of this computer
         * @param givenUp       as in {@link CatchUpPreview#givenUp}
         * @param formerUnknown as in {@link CatchUpPreview#formerUnknown}
         */
        CatchUpPreview.Shown shown(boolean concurrent, boolean givenUp, boolean formerUnknown) {
            return new CatchUpPreview.Shown(file, epoch(), device(), header.seq(), java.util.HexFormat.of().formatHex(header.ident()),
                    fromRemoved, concurrent, givenUp, formerUnknown);
        }

        boolean needsKeyFile() {
            return masterParamsOf(rows.slots()).map(SlotParams.Master::hasKeyFile).orElse(false);
        }

        /** Wipes the keys. */
        @Override
        public void close() {
            closeAll(dataKey, key);
        }
    }

    /** The master slot of an envelope's unlock block; null if it has none or this version does not understand it. */
    static SlotParams.Master masterOf(Envelope.UnlockSlot slot) {
        try {
            return slot.kind() != SlotKind.MASTER.code() ? null
                    : SlotParams.decode(slot.kind(), slot.params()).map(SlotParams.Master.class::cast).orElse(null);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** The data key in a master slot of an envelope; null if this key does not open it. */
    static Secret dataKeyOf(Secret slotKey, Envelope.UnlockSlot slot) {
        try {
            return openDataKey(slotKey, Slot.aad(SlotKind.MASTER, slot.id(), slot.params()), slot.wrapped());
        } catch (WrongMasterException e) {
            return null;
        }
    }

    /** The key of the snapshots under this data key; the caller's to wipe. */
    static byte[] snapshotKeyOf(Secret dataKey) {
        try (Secret key = recordKeyOf(dataKey)) {
            return SyncHashes.snapshotKey(key.bytes());
        }
    }

    /**
     * The state record of a snapshot whose tag is right; nothing else of it was checked.
     *
     * @return null if the file cannot be read that far (damaged, or of a newer version)
     */
    static JsonValue.Obj stateOf(ExchangeFolder.Pulled pulled, Secret dataKey) {
        try (Secret key = recordKeyOf(dataKey)) {
            Arrived one = new Arrived(0, pulled);
            openSnapshot(one);
            return VaultState.parse(openRecord(key, VaultState.AAD, one.file.loadStateRecord(), "The state of a snapshot")).json();
        } catch (LeftOut | VaultCorruptedException | IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * The devices that another computer's snapshot marks as removed, by its state record. The mark that a device set on itself
     * when it left does not count: its last snapshot is good.
     */
    static Set<String> removedBy(ExchangeFolder.Pulled pulled, JsonValue.Obj state) {
        Set<String> removed = LocalMerge.removedDevices(state);
        removed.remove(pulled.header().devHex());
        return removed;
    }

    /**
     * Everything that {@link #mergeSnapshots} and an unlock check of a file whose tag is right (concept 3.6 steps 5 to
     * 7), for a computer that has no vault to compare it with.
     *
     * @param dataKey this method's; the result has it
     * @throws SyncSetupException   {@code DAMAGED_SNAPSHOT}
     * @throws VaultTooNewException if a newer version made it
     * @throws VaultReadOnlyException if it has a slot that only a newer version understands: it could not be written here
     * @throws HeapCheck.Refused    if the app has too little memory for the vault
     */
    static Verified verifyToJoin(ExchangeFolder.Pulled pulled, Secret dataKey) {
        Secret key = null;
        Verified verified = null;
        try {
            key = recordKeyOf(dataKey);
            Arrived one = new Arrived(0, pulled);
            openSnapshot(one);
            // read twice (as the snapshot and as the vault) and then merged at once: far less than a merge of two
            requireHeap(mergeRecordCost(one.records.count(), one.records.bytes()));
            Metadata metadata = verifyRows(one, key);
            Envelope.Header header = one.header();
            String problem = LocalMerge.snapshotProblem(one.rows.state().json(),
                    LocalMerge.syncId(one.rows.state().json()), header.epochHex(), header.devHex(), header.seq());
            if (problem != null) {
                throw LeftOut.damaged(problem, null);
            }
            if (!one.rows.slots().stream().allMatch(SqliteVault::understood)) {
                throw new VaultReadOnlyException(newerSlot());
            }
            requireHeap(MERGE_CHECK_COST * one.rows.attachmentHeaders().values().stream()
                    .mapToLong(AttachmentHeader::size).sum());
            try {
                requireAttachments(one.file, one.rows, Set.of(), key);
            } catch (AttachmentDamagedException e) {
                throw LeftOut.damaged("attachment", e);
            } catch (VaultStorageException e) {
                throw damagedUnlessStorage("attachment", e);
            }
            verified = new Verified(one, metadata, dataKey, key);
            return verified;
        } catch (LeftOut e) {
            if (e.verdict == SnapshotsOutcome.Verdict.NEWER_FORMAT) {
                throw new VaultTooNewException(VaultRepository.header(pulled.payload())
                        .map(VaultRepository.Header::version).orElse(VaultRepository.SCHEMA_VERSION + 1));
            }
            throw new SyncSetupException(SyncSetupException.Problem.DAMAGED_SNAPSHOT, "The snapshot " + pulled.name()
                    + " is damaged (" + e.getMessage() + ")", e);
        } finally {
            if (verified == null) {
                closeAll(dataKey, key);
            }
        }
    }

    /**
     * Opens the copy of a verified snapshot that was just put in this vault's place, and sets it up to sync through the
     * folder it came from, as a new device. The first cycle takes in what the other files hold.
     *
     * @param verified its keys are this vault's from now on
     * @throws SyncSetupException    as {@link #setUpSync}; the caller then removes the vault
     * @throws VaultStorageException if a file cannot be read or written, or the copy is not what was verified
     */
    synchronized void openJoined(Verified verified, Path syncFolder, String exchange, String label) {
        requireKnownFormat();
        if (metadata == null || dataKey != null || fileLock == null) {
            throw new IllegalStateException("not a vault that was just put in place");
        }
        Secret dk = verified.dataKey;
        Secret rk = verified.key;
        verified.dataKey = null;
        verified.key = null;
        metadata = verified.metadata;
        install(dk, rk, verified.rows);
        if (readOnly().isPresent()) {
            throw new VaultReadOnlyException(readOnly().get());
        }
        requireCopyOfThisVault(repository); // the rows in memory are those of the snapshot
        setUpSync(syncFolder, exchange, label);
    }

    /** Lets the cycles begin, for a vault that was opened before anyone listened. */
    synchronized void startSync() {
        tellUnlocked();
    }

    // ------------------------------------------------------------------ sync: another computer re-keyed the vault (concept folder-sync 7.2)

    /** One at a time: each uses the same folder on this computer. */
    private final java.util.concurrent.atomic.AtomicBoolean catchingUp = new java.util.concurrent.atomic.AtomicBoolean();

    /**
     * What has to be known of this vault to look for the snapshot of a later epoch, without its monitor.
     *
     * @param token      which unlock and set-up this is ({@link #requireSyncToken})
     * @param exchange   the exchange folder
     * @param temporary  an empty private folder on this computer
     * @param registered the ids in the registry
     * @param own        this vault's master slot
     * @param waiting    the master slots that other computers brought and that are not this vault's
     * @param known      whether the sync index, which holds those, is there
     * @param device     this computer's id
     * @param former     the master slots of former epochs, as far as they are known
     * @param givenUp    epochs that the user decided against on this computer
     * @param earlier    this id and those that the computer had before, each with the last of its snapshots that the vault holds
     */
    record CatchUpStart(long token, Path exchange, Path temporary, String syncId, List<String> chain, Set<String> registered,
                        Envelope.UnlockSlot own, List<Envelope.UnlockSlot> waiting, boolean known, KeyDerivationFunction kdf,
                        String device, List<FormerMasters.Former> former, List<String> givenUp, Map<String, Long> earlier) {

        /** Whether the user decided against this epoch here, or this computer was in it and left it for one beside it. */
        boolean hasGivenUp(String epoch) {
            return !chain.contains(epoch) && (givenUp.contains(epoch) || former.stream().anyMatch(one -> one.epoch().equals(epoch)));
        }
    }

    /**
     * Whoever gets one ends it with {@link #endCatchUp}.
     *
     * @throws SyncSetupException    {@code BUSY} while another one is looked for, {@code REMOVED} if this computer was removed
     * @throws IllegalStateException if the vault does not sync through a folder
     */
    synchronized CatchUpStart startCatchUp() {
        requireUnlocked();
        return startCatchUp(syncToken);
    }

    /**
     * @param token {@link #syncToken} when the user asked for it
     * @throws RefusedException {@link Code#VAULT_STATE} if the vault was locked or its sync set up anew since
     */
    synchronized CatchUpStart startCatchUp(long token) {
        requireSyncToken(token);
        requireWritable();
        FolderSetup setup = requireSyncing();
        requireNotRemoved(setup);
        LiveState live = liveState();
        if (!catchingUp.compareAndSet(false, true)) {
            throw new SyncSetupException(SyncSetupException.Problem.BUSY, "A file with another key is being looked at");
        }
        boolean done = false;
        try {
            CatchUpStart start = new CatchUpStart(syncToken, Path.of(setup.folder()).resolve(setup.exchange()),
                    emptyFolder(fileLock.syncConfig(), "catch-up-"), live.syncId(), live.chain(), live.devices(),
                    unlockSlotOf(masterSlotOf(slots)), waitingMasters(),
                    syncIndex().read(recordKey) != null, kdf, deviceId, formerMasters(live), setup.givenUp(), ownNumbers(setup, live));
            done = true;
            return start;
        } finally {
            if (!done) {
                catchingUp.set(false);
            }
        }
    }

    /** Those of former epochs, as far as this computer knows them. */
    private List<FormerMasters.Former> formerMasters(LiveState live) {
        return FormerMasters.openOne(identity.record().folder().former(), recordKey, live.syncId(), live.epoch());
    }

    /**
     * Before the vault's key changes: this computer remembers the master slots of the epoch that ends, sealed under the next key and
     * beside what it has, which still counts if the change does not happen. {@link #keepFormerMasters} ends that.
     *
     * @return what was sealed; null if the vault does not sync
     * @throws VaultStorageException if it cannot be written; then nothing has changed
     */
    private String rememberMasters(Secret nextKey, String nextEpoch) {
        LiveState live = liveState();
        if (identity == null || !identity.record().syncs(live)) {
            return null;
        }
        List<Envelope.UnlockSlot> waiting = List.of();
        boolean complete = false;
        try {
            waiting = waitingMasters();
            complete = syncIndex().read(recordKey) != null && waiting.size() <= SyncCatchUp.MAX_WAITING;
        } catch (VaultStorageException | HeapCheck.Refused e) {
            // not known, which the record says
        }
        List<FormerMasters.Former> former = formerMasters(live);
        String next = FormerMasters.seal(FormerMasters.and(former, live.epoch(), unlockSlotOf(masterSlotOf(slots)),
                waiting.subList(0, Math.min(SyncCatchUp.MAX_WAITING, waiting.size())), complete), nextKey, live.syncId(), nextEpoch, random);
        List<String> both = new ArrayList<>();
        if (!former.isEmpty()) {
            both.add(FormerMasters.seal(former, recordKey, live.syncId(), live.epoch(), random));
        }
        both.add(next);
        identity.keep(record -> record.remembering(both));
        return next;
    }

    /**
     * After the commit. If it cannot be written, or a crash comes first, both records stay, and a file of an epoch that was given up
     * pauses the sync until the user says so again.
     *
     * @param givenUp the epochs that this vault has left for one beside them
     */
    private void keepFormerMasters(String sealed, List<String> givenUp) {
        if (sealed == null || identity == null || !identity.record().syncs(liveState())) {
            return;
        }
        try {
            identity.keep(record -> record.remembering(List.of(sealed)).givingUp(givenUp));
        } catch (VaultStorageException e) {
            // see above
        }
    }

    private Map<String, Long> ownNumbers(FolderSetup setup, LiveState live) {
        Map<String, Long> seen = LocalMerge.seenIn(state.json(), live.epoch());
        Map<String, Long> earlier = new HashMap<>();
        setup.retire().forEach(id -> earlier.put(id, Math.max(seen.getOrDefault(id, 0L),
                id.equals(live.publisher()) ? live.sequence() : 0)));
        earlier.put(deviceId, setup.epoch().equals(live.epoch()) && !setup.publishes().isEmpty()
                ? setup.publishes().getLast().seq() : 0);
        return earlier;
    }

    /** All that are held, also one that somebody recorded as removed: whoever has the key could do that to hide it here. */
    private List<Envelope.UnlockSlot> waitingMasters() {
        List<Slot> waiting = new ArrayList<>();
        held().values().forEach(brought -> brought.added().stream().filter(slot -> slot.kind() == SlotKind.MASTER.code()
                && !slots.contains(slot) && waiting.stream().noneMatch(one -> isSameLock(one, slot))).forEach(waiting::add));
        return waiting.stream().map(SqliteVault::unlockSlotOf).toList();
    }

    private static boolean isSameLock(Slot a, Slot b) {
        return Arrays.equals(a.id(), b.id()) && Arrays.equals(a.params(), b.params()) && Arrays.equals(a.wrapped(), b.wrapped());
    }

    /**
     * Who takes another computer's re-key over gives the vault another key, as by a re-key, and who decides against it ends the
     * pause that it causes: both prove the same as for a re-key.
     *
     * @param token as for {@link #startCatchUp(long)}
     */
    synchronized void verifyForRekeyed(long token, ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        requireSyncToken(token);
        requireWritable();
        verifyReEntryOnly(reEntry);
    }

    /** Never waits for the vault, which may be locked by now. */
    void endCatchUp(CatchUpStart start) {
        try (java.util.stream.Stream<Path> files = Files.list(start.temporary())) {
            files.forEach(SqliteVault::deleteQuietly);
        } catch (java.io.IOException | java.io.UncheckedIOException | SecurityException e) {
            // copies of encrypted data: the next one or the next start empties it
        } finally {
            catchingUp.set(false);
        }
    }

    private static Envelope.UnlockSlot unlockSlotOf(Slot slot) {
        return new Envelope.UnlockSlot(slot.id(), slot.kind(), slot.params(), slot.wrapped());
    }

    /**
     * What taking over a later epoch would mean for this vault as it is now; nothing changes.
     *
     * @param found what {@link SyncCatchUp} found with this start
     * @throws RefusedException          {@link Code#VAULT_STATE} if the vault was locked or its sync set up anew meanwhile
     * @throws CatchUpRefusedException   if it does not follow this vault's epoch any more, or the master passphrase changed
     * @throws HeapCheck.Refused         if the app has too little memory
     */
    synchronized CatchUpPreview previewCatchUp(CatchUpStart start, SyncJoin.One found, SyncCatchUp.Hints hints) {
        Verified verified = found.verified();
        Epochs.Verdict verdict = requireFollows(start, verified);
        VaultRepository.Records here = repository.records();
        VaultRepository.Records there = new VaultRepository(verified.payload(), true).records();
        requireHeap(mergeRecordCost(here.count() + there.count(), here.bytes() + there.bytes()));
        JsonValue.Obj theirs = verified.rows.state().json();
        CatchUp.Outlook outlook = CatchUp.outlook(deviceId,
                outline(recordKey, deviceId, entries, tombstoneRecords, state.json(), metadata),
                outline(verified.key, verified.device(), verified.rows.entries(), verified.rows.tombstones(), theirs,
                        verified.metadata));
        return new CatchUpPreview(verified.epoch(), verified.file(), verified.device(), verified.header.seq(),
                java.util.HexFormat.of().formatHex(verified.header.ident()), verified.label(), verified.publishedAt(),
                LocalMerge.epochSince(theirs), verdict == Epochs.Verdict.CONCURRENT, start.hasGivenUp(verified.epoch()), verified.isFromRemoved(),
                LocalMerge.isRemoved(theirs, deviceId), verified.needsKeyFile(), verified.recoveryCode().orElse(null),
                verified.slots(), outlook.carried().size(), outlook.copied().size(), outlook.listedTombstones().size(),
                hints.formerUnknown(), found.others(), found.unread(), found.tooMany(), hints.earlier());
    }

    /** What the snapshot is for this vault as it is now: {@code CATCH_UP} or {@code CONCURRENT}, else it is refused. */
    private Epochs.Verdict requireFollows(CatchUpStart start, Verified verified) {
        requireSyncToken(start.token());
        requireWritable();
        requireNotRemoved(requireSyncing());
        LiveState live = liveState();
        Epochs.Verdict verdict = Epochs.classify(live.syncId(), live.chain(), verified.syncId(), verified.epochs(), false);
        if (!isSame(List.of(start.own()), List.of(unlockSlotOf(masterSlotOf(slots)))) || !isSame(start.waiting(), waitingMasters())
                || verdict != Epochs.Verdict.CATCH_UP && verdict != Epochs.Verdict.CONCURRENT) {
            throw new CatchUpRefusedException(CatchUpRefusedException.Reason.CHANGED_MEANWHILE, verified.file());
        }
        return verdict;
    }

    /** What {@link #takeOverEpoch} allocates besides attachments, for the records of the vault and of the snapshot. */
    static long takeOverCost(VaultRepository.Records here, VaultRepository.Records there) {
        // opened, compared and verified as by a merge; every entry here may become one more there
        return mergeRecordCost(here.count() + there.count(), here.bytes() + there.bytes())
                + mergeWriteCost(here.count(), here.bytes());
    }

    private java.util.function.IntConsumer rowTakenOver = n -> {
    };
    private java.util.function.Consumer<String> takeOverStep = step -> {
    };

    /**
     * Test hook for {@link #takeOverEpoch}.
     *
     * @param row  called after each row of the snapshot that was written, with their number so far
     * @param step called with {@code renewed} (a new id was written first), {@code verified} (right before the commit), {@code committed}
     *             and {@code done}
     */
    synchronized void takeOverHooksForTest(java.util.function.IntConsumer row, java.util.function.Consumer<String> step) {
        rowTakenOver = row;
        takeOverStep = step;
    }

    /**
     * This vault becomes the one of a later epoch (concept folder-sync 7.2, docs/sync-1.md 13.4): everything is the snapshot's,
     * and what only this computer has is added as entries of their own and copies. One transaction, verified before the commit as
     * an unlock verifies a vault; no backup is made under the former key. The vault stays open, under the new key.
     * After a refusal the vault is as it was; this computer may have a new id.
     *
     * @param found what {@link SyncCatchUp} found with this start; its keys are this vault's afterwards
     * @param shown what the user confirmed
     * @throws CatchUpRefusedException if it is not that one, or as for {@link #previewCatchUp}; nothing has changed
     * @throws RefusedException        {@link Code#MERGE_REFUSED} if the two do not fit together, {@link Code#VAULT_STATE} if the vault
     *                                 was or is about to be locked; nothing has changed
     * @throws HeapCheck.Refused       if the app has too little memory; nothing has changed
     * @throws VaultStorageException   if the vault cannot be written; or if it was, and this computer cannot go on with it: then it
     *                                 is locked and the message says so
     */
    synchronized CatchUpOutcome takeOverEpoch(CatchUpStart start, SyncJoin.One found, SyncCatchUp.Hints hints,
            CatchUpPreview.Shown shown) {
        Verified verified = found.verified();
        Epochs.Verdict verdict = requireFollows(start, verified);
        if (!verified.shown(verdict == Epochs.Verdict.CONCURRENT, start.hasGivenUp(verified.epoch()), hints.formerUnknown()).isCoveredBy(shown)) {
            throw new CatchUpRefusedException(CatchUpRefusedException.Reason.ANOTHER_SNAPSHOT, verified.file());
        }
        VaultRepository payload = new VaultRepository(verified.payload(), true);
        requireHeap(takeOverCost(repository.records(), payload.records()));
        String formerId = deviceId;
        boolean inUse = hints.idInUse() || deviceId.equals(verified.device())
                || LocalMerge.seenIn(verified.rows.state().json(), verified.epoch()).containsKey(deviceId);
        boolean unsure = !hints.earlier().isEmpty() || found.tooMany() || found.unread().contains(app.hatchlock.sync.ExchangeFolder.nameOf(deviceId));
        if (inUse) {
            // the id is in use in that epoch already: its numbers and counters would stand for two things
            use(identity.renewed(heldVersions(entries.values(), tombstoneRecords), liveState(), random));
            requireSyncing();
            takeOverStep.accept("renewed");
        }
        List<SlotInfo> formerSlots = slotList();
        List<String> own = Epochs.afterCommon(liveState().chain(), verified.epochs());
        String formerMasters = null;
        List<byte[]> plaintexts = new ArrayList<>();
        Loaded[] next = new Loaded[1];
        CatchUp.Result result = null;
        java.util.concurrent.atomic.AtomicBoolean written = new java.util.concurrent.atomic.AtomicBoolean();
        try {
            app.hatchlock.sync.SyncModel.Snapshot former = model(entries, secretRecords, tombstoneRecords, attachmentRecords, slots,
                    slotMetas, stateRecord, manifest.generation(), metadata, plaintexts);
            app.hatchlock.sync.SyncModel.Snapshot rows = model(verified.key, verified.rows.entries(), verified.rows.secrets(),
                    verified.rows.tombstones(), verified.rows.attachments(), verified.rows.slots(), verified.rows.metas(),
                    verified.rows.stateRecord(), 0, verified.metadata, plaintexts);
            giveWayToLock();
            byte[] kRekey = SyncHashes.rekeyCopyKey(verified.key.bytes());
            plaintexts.add(kRekey);
            result = CatchUp.catchUp(kRekey, deviceId, Instant.now().toString(), former,
                    vaultParams(), new app.hatchlock.sync.SyncModel.Snapshot(verified.device(), rows.epoch(), verified.header.seq(),
                            shown.ident(), 0, rows.entries(), rows.tombstones(), rows.secrets(), rows.attachments(), rows.slots(),
                            rows.keyring(), rows.state()));
            VaultRepository.Write write = takeOverWrite(result, former, verified, kRekey);
            identity.reserve(List.of()); // counts nothing, but refuses while the local files cannot be kept
            giveWayToLock();
            formerMasters = rememberMasters(verified.key, verified.epoch());
            repository.replaceBy(payload, verified.metadata, write, rowTakenOver, record -> Manifest.counts7(openRecord(verified.key,
                    Manifest.AAD, record, "The manifest")), read -> {
                        next[0] = verify7(verified.key, read);
                        takeOverStep.accept("verified");
                    }, written);
        } catch (VaultCorruptedException | IllegalArgumentException e) {
            throw mergeRefused("damaged", e);
        } catch (VaultStorageException e) {
            if (!written.get()) {
                throw e;
            }
            // committed, and only closing the connection failed: the memory follows the file
        } finally {
            plaintexts.forEach(SqliteVault::wipe);
        }
        takeOverStep.accept("committed");
        Secret dk = verified.dataKey;
        Secret rk = verified.key;
        verified.dataKey = null;
        verified.key = null;
        try {
            continueWith(dk, rk, verified.metadata, next[0]);
            keepFormerMasters(formerMasters, own);
        } catch (RuntimeException | Error e) {
            lockVault(); // never "nothing changed" here: the next unlock reads the file and the local files as they are
            throw new TakenOverException("The vault was taken over from the other computer, but Hatchlock could not continue with it ("
                    + e.getMessage() + "). Unlock it with the new master passphrase.", e);
        }
        takeOverStep.accept("done");
        List<String> dropped = result.discardedSlots();
        return new CatchUpOutcome(result.carried().stream().map(UUID::fromString).toList(),
                result.copies().stream().map(copy -> UUID.fromString(copy.id())).toList(),
                result.listedTombstones().stream().map(UUID::fromString).toList(),
                result.notAdded().stream().map(UUID::fromString).toList(),
                formerSlots.stream().filter(slot -> dropped.contains(slot.id())).toList(), state.rotation().isPresent(),
                hints.earlier(), inUse || unsure || formerId.equals(deviceId) ? null : formerId);
    }

    /**
     * The user keeps this computer's re-key and gives up the other's (concept folder-sync 7.3). Only this computer's record changes.
     *
     * @throws CatchUpRefusedException if it is not the epoch that the user was shown, or neither one beside this vault's nor one given up before
     * @throws VaultStorageException   if it cannot be recorded; then nothing has changed
     */
    synchronized void keepOwnEpoch(CatchUpStart start, SyncJoin.One found, SyncCatchUp.Hints hints, CatchUpPreview.Shown shown) {
        Verified verified = found.verified();
        boolean concurrent = requireFollows(start, verified) == Epochs.Verdict.CONCURRENT;
        boolean givenUp = start.hasGivenUp(verified.epoch());
        if (!concurrent && !givenUp || concurrent != shown.concurrent() || givenUp && !shown.givenUp()
                || hints.formerUnknown() && !shown.formerUnknown() || !verified.epoch().equals(shown.epoch())) {
            throw new CatchUpRefusedException(CatchUpRefusedException.Reason.ANOTHER_SNAPSHOT, verified.file());
        }
        // not those before it that it names: nothing but its own word says that they are re-keys of this vault
        LiveState live = liveState();
        List<FormerMasters.Former> former = FormerMasters.and(formerMasters(live), verified.epoch(),
                unlockSlotOf(masterSlotOf(verified.rows.slots())), List.of(), true);
        String sealed = FormerMasters.seal(former, recordKey, live.syncId(), live.epoch(), random);
        identity.keep(record -> record.remembering(List.of(sealed)).givingUp(List.of(verified.epoch())));
    }

    /** After the commit of {@link #takeOverEpoch}: the open vault and this computer's files follow the vault file. */
    private void continueWith(Secret dk, Secret rk, Metadata its, Loaded loaded) {
        boolean lockWaits = lockAnnounced;
        closeAll(dataKey, recordKey);
        clearLoaded();
        metadata = its;
        install(dk, rk, loaded); // a new unlock number: the browser bridge ends every session opened under the former key
        lockAnnounced = lockWaits;
        repromptOpened = null;
        discardPendingCode();
        masterAtUnlock = null;
        typedMaster = null;
        unreported = null; // of the former epoch
        // as an unlock: the id stays only if the vault holds exactly the counters that this computer gave out under it
        deviceResolved = false;
        deviceId = null;
        identity = null;
        device();
        rememberCommit();
        copyWaitingMaster(Map.of());
        SyncIndexFile index = syncIndex();
        if (index != null) {
            index.putBack(null); // sealed under the former key: it says nothing any more
        }
        tellSlotChanges();
        if (syncEvents != null) {
            syncEvents.merged();
        }
    }

    /**
     * The rows that a catch-up adds to those of the snapshot, sealed under its key, and the manifest over all. Secrets and
     * attachments are opened with this vault's key.
     */
    private VaultRepository.Write takeOverWrite(CatchUp.Result result, app.hatchlock.sync.SyncModel.Snapshot former, Verified verified,
            byte[] kRekey) {
        Secret rk = verified.key;
        VaultRepository.Write write = new VaultRepository.Write();
        Map<String, StoredEntry> added = new java.util.TreeMap<>();
        List<String> ids = new ArrayList<>(result.carried());
        result.copies().forEach(copy -> ids.add(copy.id()));
        for (String text : ids) {
            giveWayToLock();
            UUID id = UUID.fromString(text);
            byte[] json = result.entries().get(text).canonical();
            if (json.length > RecordCipher.MAX_PLAINTEXT_LENGTH) { // writers leave room for what is added here, others may not
                throw doesNotFit("too-large", ((JsonValue.Str) result.entries().get(text).get("title")).value());
            }
            StoredEntry entry = LoginView.view(id, EntryV2Codec.decode(id, json));
            added.put(text, entry);
            write.insertedEntries.put(text, RecordCipher.seal(rk, aad(id), json, random));
        }
        result.secrets().forEach((id, secret) -> {
            if (added.containsKey(secret.entry())) {
                write.insertedSecrets.put(id, RecordCipher.seal(rk, secretAad(UUID.fromString(secret.entry()), UUID.fromString(id)),
                        secret.value(), random));
            }
        });
        Manifest next = verified.rows.manifest().withRecords(write.insertedEntries, write.insertedSecrets);
        long there = verified.rows.attachmentHeaders().values().stream().mapToLong(AttachmentHeader::size).sum();
        Map<String, String> originals = new HashMap<>();
        for (app.hatchlock.sync.SyncModel.Copy copy : result.copies()) {
            for (UUID original : entries.get(UUID.fromString(copy.of())).v2().attachments()) {
                giveWayToLock();
                originals.put(LocalMerge.derivedId(kRekey, "copy-attachment", copy.id(), original.toString()), original.toString());
            }
        }
        Map<String, String> sources = new java.util.TreeMap<>();
        long taken = 0;
        for (Map.Entry<String, app.hatchlock.sync.SyncModel.AttachmentOut> a : result.attachments().entrySet()) {
            if (added.containsKey(a.getValue().entry())) {
                String source = originals.getOrDefault(a.getKey(), a.getKey());
                sources.put(a.getKey(), source);
                taken += attachmentHeaders.get(source).size();
            }
        }
        if (there + taken > AttachmentHeader.MAX_VAULT_SIZE) {
            throw mergeRefused("attachment-limit", null);
        }
        requireHeap(2 * there + MERGE_WRITE_COST * taken);
        for (Map.Entry<String, String> a : sources.entrySet()) {
            giveWayToLock();
            String id = a.getKey();
            AttachmentHeader header = attachmentHeaders.get(a.getValue());
            byte[] content = new byte[(int) header.size()];
            try {
                readAttachment(repository, recordKey, a.getValue(), header, content);
                List<String> chunkIds = new ArrayList<>(header.chunks());
                for (int n = 0; n < header.chunks(); n++) {
                    int from = n * AttachmentHeader.CHUNK_SIZE;
                    String chunk = AttachmentHeader.chunkId(id, n);
                    write.insertedChunks.put(chunk, RecordCipher.seal(rk, AttachmentHeader.chunkAad(id, n, header.chunks()), content,
                            from, Math.min(content.length - from, AttachmentHeader.CHUNK_SIZE), random));
                    chunkIds.add(chunk);
                }
                UUID entry = UUID.fromString(result.attachments().get(id).entry());
                byte[] record = RecordCipher.seal(rk, AttachmentHeader.aad(entry, id),
                        former.attachments().get(a.getValue()).canonical(), random);
                write.insertedAttachments.put(id, record);
                next = next.withChunks(chunkIds).withAttachment(id, record);
            } finally {
                wipe(content);
            }
        }
        write.keyring = takeOverKeyring(added.values(), verified);
        write.state = RecordCipher.seal(rk, VaultState.AAD, VaultState.parse(result.state().canonical()).encode(), random);
        // above both, so that this computer's record of how far the vault got is never ahead of it
        long generation = Math.max(manifest.generation(), verified.rows.manifest().generation()) + 1;
        write.manifest = sealManifest(rk, next.withKeyring(write.keyring).withState(write.state).withGeneration(generation));
        write.expectedManifest = manifestRecord;
        return write;
    }

    /**
     * The snapshot's keyring and what the tokens of the added entries need besides: keys of this vault's keyring, and its data key
     * only if one of them was made with it.
     */
    private byte[] takeOverKeyring(java.util.Collection<StoredEntry> added, Verified verified) {
        List<byte[]> plaintexts = new ArrayList<>();
        try {
            byte[] own = Keyring.open(recordKey, keyringRecord);
            plaintexts.add(own);
            byte[] keys = Keyring.open(verified.key, verified.rows.keyring());
            plaintexts.add(keys);
            KeyId ownId = KeyId.of(metadata.tokenSalt(), metadata.kdf());
            Set<KeyId> held = new HashSet<>(verified.rows.keyringIds());
            boolean changed = false;
            for (StoredEntry entry : added) {
                for (KeyId id : foreignKeys(entry, verified.metadata)) {
                    try (Secret key = id.equals(ownId) ? Secret.wrap(dataKey.bytes().clone()) : Keyring.key(own, id)) {
                        if (held.contains(id)) {
                            try (Secret theirs = Keyring.key(keys, id)) {
                                if (!MessageDigest.isEqual(theirs.bytes(), key.bytes())) {
                                    throw doesNotFit("keyring-conflict", entry.v2().title()); // it would show a wrong password
                                }
                            }
                            continue;
                        }
                        if (held.size() >= Keyring.MAX_KEYS) {
                            throw doesNotFit("keyring-full", entry.v2().title());
                        }
                        keys = Keyring.append(keys, id, key);
                        plaintexts.add(keys);
                        held.add(id);
                        changed = true;
                    }
                }
            }
            return changed ? Keyring.seal(verified.key, keys, random) : verified.rows.keyring();
        } finally {
            plaintexts.forEach(SqliteVault::wipe);
        }
    }

    /** An entry of this vault that cannot be added to the later epoch. Whoever had the former key could bring one, so it is named. */
    private static RefusedException doesNotFit(String problem, String title) {
        return new RefusedException(Code.MERGE_REFUSED, "The entry \"" + title + "\" cannot be added to the vault of the"
                + " other computer (" + problem + "). Nothing was changed. Delete it for good here, also from the trash; if you need it, export it first.",
                Map.of("problem", problem, "title", title));
    }

    /** Byte for byte, in this order. */
    private static boolean isSame(List<Envelope.UnlockSlot> a, List<Envelope.UnlockSlot> b) {
        return a.size() == b.size() && java.util.stream.IntStream.range(0, a.size()).allMatch(i ->
                Arrays.equals(a.get(i).id(), b.get(i).id()) && Arrays.equals(a.get(i).params(), b.get(i).params())
                        && Arrays.equals(a.get(i).wrapped(), b.get(i).wrapped()));
    }

    /** {@link #model} without secrets, attachments and slots. */
    private app.hatchlock.sync.SyncModel.Snapshot outline(Secret rk, String device, Map<UUID, StoredEntry> entryMap,
            Map<String, byte[]> tombstones, JsonValue.Obj state, Metadata meta) {
        java.util.TreeMap<String, JsonValue.Obj> entryJson = new java.util.TreeMap<>();
        entryMap.values().forEach(entry -> {
            giveWayToLock();
            entryJson.put(entry.id().toString(), entryJson(entry.v2()));
        });
        java.util.TreeMap<String, JsonValue.Obj> tombstoneJson = new java.util.TreeMap<>();
        tombstones.forEach((id, record) -> {
            giveWayToLock();
            tombstoneJson.put(id, JsonValue.parse(openRecord(rk, Tombstone.aad(id), record, "A tombstone"), MODEL_JSON_DEPTH));
        });
        return new app.hatchlock.sync.SyncModel.Snapshot(device, LocalMerge.epoch(meta.tokenSalt()), 0, null, 0, entryJson,
                tombstoneJson, java.util.Collections.emptySortedMap(), java.util.Collections.emptySortedMap(), List.of(),
                List.of(), state);
    }

    // ------------------------------------------------------------------ sync: the index (concept 5.5, 5.8 step 4)

    /** The sync index of this vault; null if it does not sync through a folder. */
    private SyncIndexFile syncIndex() {
        LiveState live = liveState();
        return identity == null || !identity.record().syncs(live) ? null : identity.index(live.syncId());
    }

    private byte[] vectorOf(StoredEntry entry) {
        return LocalMerge.effectiveVector(entry.v2().ext(), entry.v2().rev(), () -> entryJson(entry.v2()), deviceId);
    }

    /** The index as it was found; {@code readable} is false if an error kept it from being read. */
    private record FoundIndex(SyncIndexFile file, SyncIndexFile.Index index, boolean readable) {
    }

    /** The index for a manual merge or a publish, which go on without one; null if the vault does not sync. */
    private FoundIndex findIndex() {
        SyncIndexFile file = syncIndex();
        if (file == null) {
            return null;
        }
        try {
            return new FoundIndex(file, file.read(recordKey), true);
        } catch (VaultStorageException e) {
            return new FoundIndex(file, null, false);
        }
    }

    /**
     * A change that brings no unlock methods writes the index too, with those it held. One that could not be read stays,
     * since they would be lost; the new state record ends its vectors.
     */
    private void carryIndex(Change change, FoundIndex found) {
        if (found == null) {
            return;
        }
        if (found.readable()) {
            change.writeIndex(found.index(), found.index() == null ? java.util.Collections.emptySortedMap()
                    : found.index().held(), false);
        } else {
            change.sealState();
        }
    }

    /**
     * What the index knows of entries that a version without sync purged since it was written; null if nothing. Every
     * doubt ends there, in the fallback of docs/sync-1.md 7.3:
     * <ul>
     *   <li>only for a vault that comes from the commit that the index was written with, which its state record shows;</li>
     *   <li>not if this device has another id by now, since the counters of the old one may stand for two contents;</li>
     *   <li>not for an entry that this device edited after that. The purge may have been made on a file without the
     *       edit, and the next counter would claim it.</li>
     * </ul>
     */
    private app.hatchlock.sync.SyncModel.SyncIndex purgedVectors(SyncIndexFile.Index index,
                                                                 app.hatchlock.sync.SyncModel.Snapshot live) {
        if (index == null || !index.device().equals(deviceId) || !Arrays.equals(index.state(), sha256(stateRecord))) {
            return null;
        }
        Set<String> purged = new HashSet<>();
        live.tombstones().forEach((id, tombstone) -> {
            if (LocalMerge.lacksVector(tombstone)) {
                purged.add(id);
            }
        });
        if (purged.isEmpty()) {
            return null;
        }
        Map<String, SyncMeta> vectors = new HashMap<>();
        index.vectorsOf(purged).forEach((id, json) -> {
            SyncMeta vector = LocalMerge.vector(json);
            if (vector != null && identity.record().counters().given(id) <= vector.vv().getOrDefault(deviceId, 0L)) {
                vectors.put(id, vector);
            }
        });
        return LocalMerge.index(live.state(), live.generation(), vectors);
    }

    /**
     * The unlock methods held after a merge of these files. Of each device its latest snapshot counts, which holds all
     * that it has. What was brought stays, also once its device is removed from sync, until it is in this vault or
     * recorded as removed: a computer that came back under a new id marks its old one, which may have brought the only
     * copy.
     */
    private java.util.SortedMap<String, SyncIndexFile.Held> heldSlots(SyncIndexFile.Index index,
                                                                      java.util.Collection<Arrived> merged, JsonValue.Obj after) {
        java.util.TreeMap<String, SyncIndexFile.Held> held = new java.util.TreeMap<>();
        if (index != null) {
            held.putAll(index.held());
        }
        merged.stream().sorted(java.util.Comparator.comparingLong(one -> one.header().seq())).forEach(one -> {
            JsonValue.Obj theirs = one.rows.state().json();
            held.put(one.header().devHex(), new SyncIndexFile.Held(LocalMerge.publishedAt(theirs), one.rows.slots(),
                    LocalMerge.removedSlots(theirs).stream().sorted().toList()));
        });
        Set<String> live = new HashSet<>();
        slots.forEach(slot -> live.add(slot.idHex()));
        Set<String> removed = LocalMerge.removedSlots(after);
        held.replaceAll((device, brought) -> new SyncIndexFile.Held(brought.at(),
                brought.added().stream().filter(s -> !live.contains(s.idHex()) && !removed.contains(s.idHex())).toList(),
                brought.removed().stream().filter(live::contains).toList()));
        held.values().removeIf(SyncIndexFile.Held::isEmpty);
        return held;
    }

    private app.hatchlock.sync.SyncModel.SlotOutcome slotOutcome(java.util.SortedMap<String, SyncIndexFile.Held> held,
                                                                 JsonValue.Obj after) {
        Map<String, Integer> live = new HashMap<>();
        slots.forEach(slot -> live.put(slot.idHex(), slot.kind()));
        List<app.hatchlock.sync.SyncModel.PendingSlot> brought = new ArrayList<>();
        held.forEach((device, from) -> {
            from.added().forEach(slot -> brought.add(new app.hatchlock.sync.SyncModel.PendingSlot("add", slot.idHex(),
                    slot.kind(), List.of(device))));
            from.removed().forEach(id -> brought.add(new app.hatchlock.sync.SyncModel.PendingSlot("remove", id,
                    live.get(id), List.of(device))));
        });
        return LocalMerge.heldSlots(live, after, brought);
    }

    // ------------------------------------------------------------------ sync: unlock methods of the other devices (5.8)

    /** A held change with the row it is about. */
    private record HeldRow(HeldSlotChange change, Slot slot) {
    }

    /**
     * The unlock methods that other devices added or removed and that wait for the user, in the order of
     * {@link #slotList}. The removal of a master or recovery slot is not listed while one to take its place waits: it is
     * part of that change. Rows that differ under one id are different changes.
     * <p>
     * The first call after an unlock reads the whole sync index, whose memory is never freed; from then on it is known, and
     * {@link SyncEvents#slotChanges} says when to ask again. An index that is damaged or lost counts as none: what it held
     * comes back with the next snapshot of the device that brought it.
     *
     * @throws IllegalStateException if the vault does not sync through a folder
     * @throws VaultStorageException if the sync index cannot be read: then nobody can tell whether something waits
     */
    synchronized List<HeldSlotChange> heldSlotChanges() {
        requireUnlocked();
        requireSyncing();
        return heldRows().stream().map(HeldRow::change).toList();
    }

    /**
     * What the sync index holds. Nobody else writes that file while this instance has the vault's lock; what it says about
     * the slots and removals of the vault is judged anew by whoever asks.
     */
    private java.util.SortedMap<String, SyncIndexFile.Held> held() {
        if (heldKnown == null) {
            SyncIndexFile.Index index = syncIndex().read(recordKey);
            heldKnown = index == null ? java.util.Collections.emptySortedMap() : index.held();
        }
        return heldKnown;
    }

    /** What the index holds from now on. A master that waited since the unlock may not be among it any more. */
    private void know(java.util.SortedMap<String, SyncIndexFile.Held> held) {
        heldKnown = held;
        if (masterAtUnlock == MasterAtUnlock.WAITS && held.values().stream()
                .noneMatch(brought -> brought.added().stream().anyMatch(typedMaster::equals))) {
            masterAtUnlock = null;
        }
    }

    private void tellSlotChanges() {
        if (syncEvents != null) {
            syncEvents.slotChanges();
        }
    }

    private List<HeldRow> heldRows() {
        java.util.SortedMap<String, SyncIndexFile.Held> held = held();
        Set<String> live = new HashSet<>();
        slots.forEach(slot -> live.add(slot.idHex()));
        Set<String> removed = LocalMerge.removedSlots(state.json(), LocalMerge.epoch(metadata.tokenSalt()), live);
        Map<String, Slot> added = new java.util.TreeMap<>();
        Map<String, List<HeldSlotChange.Source>> from = new HashMap<>();
        held.forEach((device, brought) -> {
            HeldSlotChange.Source source = new HeldSlotChange.Source(device,
                    LocalMerge.labelOf(state.json(), List.of(device), null), brought.at());
            for (Slot slot : brought.added()) {
                if (!live.contains(slot.idHex()) && !removed.contains(slot.idHex())) {
                    String token = HeldSlotChange.token(true, slot, List.of()); // the same slot of several devices is one change
                    added.put(token, slot);
                    from.computeIfAbsent(token, t -> new ArrayList<>()).add(source);
                }
            }
            brought.removed().forEach(id -> from.computeIfAbsent(id, i -> new ArrayList<>()).add(source));
        });
        List<HeldRow> rows = new ArrayList<>();
        added.forEach((bytes, slot) -> rows.add(new HeldRow(addedElsewhere(slot, from.get(bytes), removed), slot)));
        for (Slot slot : slots) {
            if (removed.contains(slot.idHex())
                    && !(isOnlyOne(slot) && added.values().stream().anyMatch(other -> other.kind() == slot.kind()))) {
                rows.add(new HeldRow(new HeldSlotChange(HeldSlotChange.token(false, slot, List.of()),
                        SlotInfo.of(slot, slotMetas.get(slot.idHex())), false, from.getOrDefault(slot.idHex(), List.of()),
                        false, false, false, slot.kind() != SlotKind.MASTER.code() && isAllowed(slotsAfter(false, slot))),
                        slot));
            }
        }
        rows.sort(java.util.Comparator.comparing((HeldRow row) -> row.change().slot(), SLOT_ORDER)
                .thenComparing(row -> row.change().token()));
        return rows;
    }

    private HeldSlotChange addedElsewhere(Slot slot, List<HeldSlotChange.Source> from, Set<String> removed) {
        boolean understood = understood(slot);
        boolean keyFile = false;
        boolean drops = false;
        if (slot.kind() == SlotKind.MASTER.code() && understood) {
            keyFile = masterParams(slot).hasKeyFile();
            drops = !keyFile && masterParamsOf(slots).map(SlotParams.Master::hasKeyFile).orElse(false);
        }
        // what it would replace is part of the question: another own one meanwhile is another question
        List<Slot> replaced = isOnlyOne(slot) ? slots.stream().filter(own -> own.kind() == slot.kind()).toList() : List.of();
        return new HeldSlotChange(HeldSlotChange.token(true, slot, replaced), SlotInfo.of(slot, metaOf(slot)), true, from, keyFile, drops,
                isOnlyOne(slot) && slots.stream().anyMatch(own -> own.kind() == slot.kind() && !removed.contains(own.idHex())),
                understood && isAllowed(slotsAfter(true, slot)));
    }

    private static app.hatchlock.sync.SyncModel.Slot modelOf(Slot slot, SlotMeta meta) {
        return new app.hatchlock.sync.SyncModel.Slot(slot.idHex(), slot.kind(),
                java.util.HexFormat.of().formatHex(slot.params()),
                meta == null || meta.created() == null ? null : meta.created().toString());
    }

    /** As it is stored, its {@code created} included: a merge compares the slots of the vault with those of the others. */
    private SlotMeta metaOf(Slot slot) {
        return SlotMeta.parse(openRecord(recordKey, slot.metaAad(), slot.meta(), "The slot meta"));
    }

    /** Whether a vault has at most one slot of this kind, so that a new one takes the place of the old. */
    private static boolean isOnlyOne(Slot slot) {
        return slot.kind() == SlotKind.MASTER.code() || slot.kind() == SlotKind.RECOVERY.code();
    }

    private List<Slot> slotsAfter(boolean added, Slot slot) {
        List<Slot> next = new ArrayList<>(slots);
        next.removeIf(own -> added ? isOnlyOne(slot) && own.kind() == slot.kind() : own.idHex().equals(slot.idHex()));
        if (added) {
            next.add(slot);
        }
        return next;
    }

    private static boolean isAllowed(List<Slot> next) {
        try {
            SlotPolicy.check(next);
            return true;
        } catch (SlotPolicyException e) {
            return false;
        }
    }

    /**
     * Takes a master passphrase over that another device set. Until then this vault opens with the one it has.
     *
     * @param token     {@link HeldSlotChange#token}
     * @param newMaster the new one, which must open the slot to the key of this vault
     * @param keyFile   its key file, or null if it needs none
     * @throws SlotChangeException if that is not possible; as for every failure, nothing was taken over
     */
    synchronized void takeOverMaster(String token, Secret newMaster, KeyFile keyFile)
            throws WrongMasterException, WrongKeyFileException {
        Slot slot = heldForChange(token, false).slot();
        if (slot.kind() != SlotKind.MASTER.code()) {
            throw new app.hatchlock.message.InvalidInputException(Code.MALFORMED_REQUEST, "This change is no new master passphrase");
        }
        SlotParams.Master params = masterParams(slot);
        requireMatchingKeyFile(params, keyFile);
        try (Secret opened = openMasterSlot(newMaster, keyFile, slot, params)) {
            if (!MessageDigest.isEqual(opened.bytes(), dataKey.bytes())) {
                throw new WrongMasterException(); // taken over, it would lock the user out
            }
        }
        takeOver(token);
    }

    /**
     * Takes any other change over, after the user said that it was their own.
     *
     * @param reEntry the master passphrase of this vault, as for every change of the slots
     * @throws SlotChangeException if that is not possible; as for every failure, nothing was taken over
     */
    synchronized void confirmSlotChange(ReEntry reEntry, String token) throws WrongMasterException, WrongKeyFileException {
        HeldSlotChange change = heldForChange(token, false).change();
        if (change.added() && change.slot().kindCode() == SlotKind.MASTER.code()) {
            throw new app.hatchlock.message.InvalidInputException(Code.MALFORMED_REQUEST,
                    "A new master passphrase must be typed");
        }
        verifyReEntryOnly(reEntry);
        takeOver(token);
    }

    /**
     * Keeps this vault's own master passphrase or recovery code when two devices changed it apart: the other one is
     * recorded as removed, which its device then asks its user about.
     *
     * @throws SlotChangeException if it is no {@link HeldSlotChange#conflict}, or not any more
     */
    synchronized void keepOwnSlot(ReEntry reEntry, String token) throws WrongMasterException, WrongKeyFileException {
        heldForChange(token, true);
        verifyReEntryOnly(reEntry);
        bringUpToDate();
        Slot slot = heldForChange(token, true).slot();
        Change change = new Change();
        commitSlots(change, () -> LocalMerge.slotRejected(state.json(), slot.idHex()));
        tellSlotChanges(); // the slots of the vault and the index stay, so the commit did not
    }

    /** The change with this token, if it can be rejected ({@code conflict}) or taken over. */
    private HeldRow heldForChange(String token, boolean reject) {
        requireUnlocked();
        requireWritable();
        requireNotRemoved(requireSyncing());
        HeldRow row = heldRows().stream().filter(held -> held.change().token().equals(token)).findFirst()
                .orElseThrow(() -> new SlotChangeException(SlotChangeException.Problem.GONE,
                        "This change of an unlock method does not wait any more"));
        if (!(reject ? row.change().conflict() : row.change().possible())) {
            throw new SlotChangeException(SlotChangeException.Problem.NOT_POSSIBLE, reject
                    ? "This vault has no unlock method of its own to keep instead"
                    : "This change of an unlock method cannot be taken over here");
        }
        return row;
    }

    private void takeOver(String token) {
        bringUpToDate();
        HeldRow row = heldForChange(token, false);
        boolean added = row.change().added();
        Slot slot = row.slot();
        List<Slot> next = slotsAfter(added, slot);
        Change change = new Change();
        slots.stream().filter(own -> !next.contains(own)).forEach(change::removeSlot);
        if (added) {
            change.addSlot(slot, metaOf(slot));
        }
        commitSlots(change, () -> LocalMerge.slotConfirmed(state.json(), slots.stream()
                .map(own -> modelOf(own, slotMetas.get(own.idHex()))).toList(), added, modelOf(slot, metaOf(slot))));
        if (slot.kind() == SlotKind.RECOVERY.code()) {
            discardPendingCode(); // it was offered to replace the code before this one
        }
    }

    /**
     * Before a commit that ends the vectors of the sync index: they are used once more, for entries that a version without
     * sync purged; and slots that were removed without a record of it get one, which the new state record could not tell.
     */
    private void bringUpToDate() {
        try {
            remember(mergeTogether(List.of(), new SnapshotsOutcome.File[0])); // the next sync cycle reports it
        } catch (RefusedException e) {
            if (e.code() == Code.MERGE_REFUSED && List.of("removed-slots-full", "state-too-large").contains(
                    String.valueOf(e.data().get("problem")))) {
                throw removedFull(e);
            }
            throw e;
        }
    }

    private static SlotChangeException removedFull(Throwable cause) {
        return new SlotChangeException(SlotChangeException.Problem.REMOVED_FULL,
                "This vault has recorded too many removed unlock methods", cause);
    }

    /** The slots and their record in one transaction. What is held stays in the index, also if the app is killed now. */
    private void commitSlots(Change change, java.util.function.Supplier<JsonValue.Obj> next) {
        try {
            change.setState(VaultState.parse(next.get().canonical()));
        } catch (app.hatchlock.sync.SlotChanges.Refused e) {
            throw removedFull(e);
        }
        carryIndex(change, findIndex());
        change.commit();
    }

    private SnapshotsOutcome merge(List<Arrived> arrived, SnapshotsOutcome.File[] files) {
        SyncIndexFile index = syncIndex();
        SyncIndexFile.Index old = index.read(recordKey);
        List<byte[]> plaintexts = new ArrayList<>();
        try {
            app.hatchlock.sync.SyncModel.Snapshot live = model(entries, secretRecords, tombstoneRecords,
                    attachmentRecords, slots, slotMetas, stateRecord, manifest.generation(), metadata, plaintexts);
            Map<Arrived, Source> sources = new java.util.LinkedHashMap<>();
            for (Arrived one : arrived) {
                app.hatchlock.sync.SyncModel.Snapshot rows = model(one.rows.entries(), one.rows.secrets(),
                        one.rows.tombstones(), one.rows.attachments(), one.rows.slots(), one.rows.metas(),
                        one.rows.stateRecord(), 0, metadata, plaintexts);
                sources.put(one, new Source(one.file, one.rows, new app.hatchlock.sync.SyncModel.Snapshot(
                        one.header().devHex(), rows.epoch(), one.header().seq(), one.ident(), 0, rows.entries(),
                        rows.tombstones(), rows.secrets(), rows.attachments(), rows.slots(), rows.keyring(), rows.state())));
            }
            LocalMerge.SnapshotMerge merge;
            try {
                merge = LocalMerge.mergeSnapshots(live, sources.values().stream().map(Source::model).toList(),
                        vaultParams(), deviceId, Instant.now().toString(), purgedVectors(old, live));
            } catch (RuntimeException e) { // content that no rule foresees: it must not keep the other files out
                throw mergeRefused("damaged", e);
            }
            app.hatchlock.sync.SyncModel.MergeResult result = merge.result();
            if (result.refused() != null) {
                throw mergeRefused(result.refused(), null);
            }
            each(arrived, files, one -> {
                for (app.hatchlock.sync.SyncModel.Exclusion out : result.excluded()) {
                    if (out.device().equals(one.header().devHex()) && out.seq() == one.header().seq()) {
                        sources.remove(one);
                        throw new LeftOut(out.reason().equals("damaged")
                                ? SnapshotsOutcome.Verdict.CONTRADICTS : SnapshotsOutcome.Verdict.NO_ROOM, out.reason(), null);
                    }
                }
            });
            java.util.SortedMap<String, SyncIndexFile.Held> held = heldSlots(old, sources.keySet(), result.state());
            MergeOutcome done = applyMerge(result, live, List.copyOf(sources.values()), null,
                    change -> {
                        giveWayToLock();
                        change.writeIndex(old, held, true);
                    });
            if (done.isVisible() && syncEvents != null) {
                syncEvents.merged();
            }
            if (!done.changed()) {
                java.util.SortedMap<String, SyncIndexFile.Held> knownBefore = heldKnown;
                if (!held.equals(old == null ? Map.of() : old.held())) {
                    heldKnown = null; // read again if this fails halfway
                    index.write(old == null ? SyncIndexFile.Index.withoutVectors(deviceId, held) : old.with(held), recordKey,
                            random);
                }
                know(held);
                if (!held.equals(knownBefore)) {
                    tellSlotChanges();
                }
            }
            copyWaitingMaster(held);
            if (!sources.isEmpty()) {
                hear(sources.keySet(), files);
            }
            List<String> joined = result.notices().stream().filter(n -> n.startsWith("new-device "))
                    .map(n -> n.substring("new-device ".length())).toList();
            return new SnapshotsOutcome(List.of(files), done.changed(), merge.news(), done.added(), done.updated(),
                    done.removed(), done.copies(), done.settings(), slotOutcome(held, result.state()), joined,
                    sources.keySet().stream().map(one -> one.header().devHex()).distinct().sorted().toList(),
                    false, newIdUnreported);
        } finally {
            plaintexts.forEach(SqliteVault::wipe);
        }
    }

    /** After every commit: this computer remembers how far the vault got ({@link DeviceIdentity#committed}). */
    private void rememberCommit() {
        if (identity != null && identity.record().folder() != null) {
            identity.committed(liveState());
        }
        if (syncEvents != null && hasDevices()) {
            syncEvents.committed();
        }
    }

    private void use(DeviceIdentity found) {
        heldKnown = null; // perhaps of another set-up, with an index of its own
        identity = found;
        deviceId = found == null ? null : found.device();
        deviceResolved = true;
    }

    /** Every entry and tombstone of a vault with its {@code ext}, for the counters in them. */
    private List<DeviceCounters.Held> heldVersions(java.util.Collection<StoredEntry> stored,
                                                   Map<String, byte[]> tombstones) {
        List<DeviceCounters.Held> held = new ArrayList<>(stored.size() + tombstones.size());
        stored.forEach(entry -> held.add(held(entry)));
        tombstones.forEach((id, record) -> held.add(heldTombstone(id, record)));
        return held;
    }

    private static DeviceCounters.Held held(StoredEntry entry) {
        return new DeviceCounters.Held(entry.id().toString(), entry.v2().ext(), entry.v2().rev(), false);
    }

    private DeviceCounters.Held heldTombstone(String id, byte[] record) {
        Tombstone tombstone = Tombstone.parse(openRecord(recordKey, Tombstone.aad(id), record, "A tombstone"));
        return new DeviceCounters.Held(id, tombstone.ext(), tombstone.rev(), true);
    }

    /** The entry as the JSON value it is stored as (its canonical form, F7 §8.4). */
    static JsonValue.Obj entryJson(EntryV2 v2) {
        return JsonValue.parse(EntryV2Codec.encode(v2), 3 + EntryV2Codec.MAX_EXT_DEPTH);
    }

    private static final int MODEL_JSON_DEPTH = 64;

    /**
     * Merges a conflict copy of this vault into it (concept folder-sync 8.4, docs/sync-1.md section 5 with two
     * inputs): a copy that a sync service set aside when two computers changed the vault at the same time, or
     * any other copy of this vault made under its current key. The file is never changed: it is copied into a
     * private temporary file first ({@code VACUUM INTO} through a read-only connection) and verified there as an
     * unlock verifies the vault, with this vault's record key; then every attachment the vault does not hold is
     * checked against its digest. Every version of every entry is kept: where the vault and the copy changed one
     * entry differently, the later edit is the entry and the other becomes a conflict copy next to it. The
     * result is verified as a whole and written in one transaction; any refusal writes nothing. Unlock methods
     * are never taken from the copy. Merging the same copy again writes nothing.
     *
     * @throws RefusedException         {@link Code#MERGE_REFUSED} with a {@code reason}: {@code other-key} (made
     *                                  under another key: re-keyed since, or another vault), {@code damaged}, {@code unfinished}
     *                                  (a hot journal next to it, with the {@code file} name), or a
     *                                  limit of the merged vault (docs/sync-1.md 5.4) or of the file ({@code too-large}, above
     *                                  128 MiB); nothing was written
     * @throws HeapCheck.Refused        if the app has too little memory for the merge right now; nothing was written
     * @throws IllegalArgumentException if the file is no vault file this version reads, or the vault itself
     * @throws VaultTooNewException     if the file has a newer format
     */
    @Override
    public synchronized MergeOutcome mergeCopy(Path source) {
        requireUnlocked();
        requireWritable();
        Path from = source.toAbsolutePath().normalize();
        try {
            if (Files.exists(from) && Files.isSameFile(from, repository.file())) {
                throw new IllegalArgumentException("That is the vault itself: choose a copy of it.");
            }
        } catch (java.io.IOException e) {
            throw new VaultStorageException("Cannot read " + from + ": " + e.getMessage(), e);
        }
        VaultDirectory.requireReadableSource(from, "merge it", message -> new RefusedException(Code.MERGE_REFUSED, message,
                Map.of("problem", "unfinished", "file", from.getFileName().toString())));
        String sha256;
        try {
            if (Files.size(from) > MAX_MERGE_FILE) {
                throw mergeRefused("too-large", null);
            }
            sha256 = VaultDirectory.sha256(from); // before the copy: a file replaced from here on is another file
        } catch (java.io.IOException e) {
            throw new VaultStorageException("Cannot read " + from + ": " + e.getMessage(), e);
        }
        Path temporary = mergeTemporary();
        try {
            VaultRepository copy = new VaultRepository(temporary, true);
            try {
                new VaultRepository(from).backupTo(temporary);
                copy.requireIntact();
            } catch (VaultStorageException e) {
                if (VaultRepository.isStorageFailure(e)) {
                    throw e;
                }
                throw mergeRefused("damaged", e);
            }
            return mergeFrom(copy, sha256);
        } finally {
            deleteQuietly(temporary);
            deleteQuietly(temporary.resolveSibling(temporary.getFileName() + "-journal"));
        }
    }

    // ---- resolving a conflict (concept folder-sync 9.2)

    /** The conflict copy {@code id} and the entry it was split from; both writable. */
    private StoredEntry[] conflictPair(UUID id) {
        StoredEntry copy = trashable(id);
        LocalMerge.CopyMark mark = LocalMerge.copyMark(copy.v2().ext());
        if (mark == null) {
            throw new RefusedException(Code.NOT_A_CONFLICT_COPY, "The entry \"" + copy.entry().draft().site()
                    + "\" is not a conflict copy.", Map.of("title", copy.entry().draft().site()));
        }
        StoredEntry main = entries.get(UUID.fromString(mark.of()));
        if (main != null) {
            trashable(main.id());
        }
        return new StoredEntry[] {copy, main};
    }

    /**
     * <i>Keep this version</i> of a conflict copy (concept folder-sync 9.2): the entry it was split from becomes the
     * copy's content (an edit of the entry: {@code rev} + 1, one more count of this device; neither version comes back
     * from a merge, {@link LocalMerge#extAfterKeep}), with the copy's secrets sealed anew for it and the copy's attachments moved to it (the entry's own
     * attachments stay as well: nothing is lost); the re-prompt flag is set if either version has it, since taking it off
     * asks for the master passphrase; the copy is then purged. If the entry it was split from is gone
     * (deleted since), the copy simply stays as an ordinary entry: its mark is removed.
     *
     * @return the entry that holds the kept version
     */
    @Override
    public synchronized EntryDetails keepConflictVersion(UUID id) {
        requireUnlocked();
        requireWritable();
        StoredEntry[] pair = conflictPair(id);
        StoredEntry copy = pair[0];
        StoredEntry main = pair[1];
        JsonValue.Obj copyJson = entryJson(copy.v2());
        Change change = new Change();
        UUID target = main == null ? copy.id() : main.id();
        Map<String, String> renamed = new HashMap<>();
        List<byte[]> opened = new ArrayList<>();
        try {
            if (main != null) {
                for (UUID secret : copy.allSecrets()) {
                    byte[] plaintext = openRecord(recordKey, secretAad(copy.id(), secret), secretRecords.get(secret),
                            "A secret");
                    opened.add(plaintext);
                    renamed.put(secret.toString(), change.insertSecretBytes(target, plaintext).toString());
                }
                main.allSecrets().forEach(change::deleteSecret);
            }
            JsonValue.Obj kept = LocalMerge.withoutSync(LocalMerge.mapSecrets(copyJson,
                    secret -> renamed.getOrDefault(secret, secret)));
            EntryV2 v2 = EntryV2Codec.decode(target, kept.canonical());
            List<UUID> attachments = new ArrayList<>(v2.attachments());
            if (main != null) {
                for (UUID attachment : main.v2().attachments()) {
                    if (!attachments.contains(attachment)) {
                        attachments.add(attachment);
                    }
                }
                if (attachments.size() > EntryV2Codec.MAX_ATTACHMENTS) {
                    throw new InvalidInputException(Code.TOO_MANY_ATTACHMENTS, "Both versions hold "
                            + attachments.size() + " attachments together, more than an entry can hold ("
                            + EntryV2Codec.MAX_ATTACHMENTS + "). Delete attachments of one version first.",
                            Map.of("max", EntryV2Codec.MAX_ATTACHMENTS));
                }
                for (UUID attachment : v2.attachments()) { // the header is sealed for its entry: anew for the target
                    String key = attachment.toString();
                    byte[] json = openRecord(recordKey, AttachmentHeader.aad(copy.id(), key), attachmentRecords.get(key),
                            "An attachment header");
                    change.resealAttachmentHeader(target, key, json);
                }
            }
            long rev = (main == null ? copy.v2().rev() : main.v2().rev()) + 1;
            EntryV2 next = new EntryV2(v2.kind(), v2.title(), v2.username(), v2.urls(), v2.token(), v2.secret(),
                    v2.history(), v2.notes(), v2.fields(), attachments, v2.tags(), v2.favorite(), v2.expires(),
                    v2.reprompt() || main != null && main.v2().reprompt(), v2.trashed(), rev, main == null ? v2.created() : main.v2().created(), Instant.now(),
                    EntryV2Codec.withoutSync(v2.ext()), v2.crit());
            if (device() != null) {
                // without a main entry the mark goes: the copy is an entry of its own now
                next = next.withExt(main == null
                        ? LocalMerge.withoutCopyMark(LocalMerge.extAfterEdit(copyJson, entryJson(next), device()))
                        : LocalMerge.extAfterKeep(entryJson(main.v2()), copyJson, entryJson(next), device()));
            }
            byte[] json = EntryV2Codec.encode(next);
            change.putMergedEntry(target, json, true);
            if (main != null) {
                change.purgeKeepingAttachments(copy);
            }
        } finally {
            opened.forEach(SqliteVault::wipe);
        }
        change.commit();
        return EntryDetails.of(entries.get(target), entries::get);
    }

    /** <i>Delete this version</i> of a conflict copy (concept folder-sync 9.2): the copy is purged at once. */
    @Override
    public synchronized void deleteConflictVersion(UUID id) {
        requireUnlocked();
        requireWritable();
        StoredEntry copy = conflictPair(id)[0];
        Change change = new Change();
        change.deleteEntry(copy);
        change.commit();
    }

    /** A private temporary file for the copy: in the local {@code sync/tmp} folder, never in the vault folder. */
    private Path mergeTemporary() {
        if (fileLock == null) {
            return repository.file().resolveSibling(".merge-" + UUID.randomUUID() + ".tmp");
        }
        return temporary("merge");
    }

    /**
     * A name in the local {@code sync/tmp} folder for a temporary copy of this vault, after what a killed run left
     * there for the same purpose was removed.
     */
    private Path temporary(String purpose) {
        Path folder = temporaryFolder();
        String config = fileLock.syncConfig().getFileName().toString();
        String prefix = "." + purpose + "-" + config.substring(0, config.length() - ".json".length()) + "-";
        deleteLeftovers(folder, prefix);
        return folder.resolve(prefix + UUID.randomUUID() + ".tmp");
    }

    private Path temporaryFolder() {
        Path folder = fileLock.syncConfig().getParent().resolve("tmp");
        createPrivate(folder);
        return folder;
    }

    private static void createPrivate(Path folder) {
        try {
            if (!Files.isDirectory(folder)) {
                try {
                    Files.createDirectories(folder, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                            java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")));
                } catch (UnsupportedOperationException e) {
                    Files.createDirectories(folder);
                }
            }
        } catch (java.io.IOException e) {
            throw new VaultStorageException("Cannot create the folder " + folder + ": " + e.getMessage(), e);
        }
    }

    /**
     * Removes the temporary copies of <em>this</em> vault for one purpose that a killed run left. This instance holds the
     * lock of the vault and makes one at a time, so a file with the vault's prefix is in use by nobody; the files of other
     * vaults, whose merges may be running, have another prefix. Only regular files, never a link or what it points to.
     */
    static void deleteLeftovers(Path folder, String prefix) {
        java.util.regex.Pattern name = java.util.regex.Pattern.compile(java.util.regex.Pattern.quote(prefix)
                + "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(\\.tmp(-journal)?|\\.hlsync)");
        try (java.util.stream.Stream<Path> files = Files.list(folder)) {
            files.filter(file -> name.matcher(file.getFileName().toString()).matches()
                    && Files.isRegularFile(file, java.nio.file.LinkOption.NOFOLLOW_LINKS)).forEach(SqliteVault::deleteQuietly);
        } catch (java.io.IOException | java.io.UncheckedIOException | SecurityException ignored) {
            // the next merge tries again
        }
    }

    /**
     * When the app opens the vault: removes the temporary copies that a killed run left. Of this vault, whose lock this
     * instance holds, all; of others, whose merge may be running in another process, those older than a day. Nothing is
     * created, and an error leaves them for later.
     */
    void deleteTemporaryFiles() {
        if (fileLock == null) {
            return;
        }
        Path config = fileLock.syncConfig();
        String own = config.getFileName().toString().replaceFirst("\\.json$", "");
        Path folder = config.resolveSibling("tmp");
        if (!Files.isDirectory(folder, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        Instant old = Instant.now().minus(java.time.Duration.ofDays(1));
        try (java.util.stream.Stream<Path> files = Files.list(folder)) {
            files.forEach(file -> {
                java.util.regex.Matcher copy = TEMPORARY_COPY.matcher(file.getFileName().toString());
                java.util.regex.Matcher pull = PULL_FOLDER.matcher(file.getFileName().toString());
                if (copy.matches()) {
                    deleteTemporary(file, own.equals(copy.group(1)) ? null : old);
                } else if (pull.matches() && Files.isDirectory(file, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    try (java.util.stream.Stream<Path> pulled = Files.list(file)) {
                        pulled.forEach(one -> deleteTemporary(one, own.equals(pull.group(1)) ? null : old));
                    } catch (java.io.IOException e) {
                        // the next cycle of that vault empties it
                    }
                }
            });
        } catch (java.io.IOException | java.io.UncheckedIOException | SecurityException e) {
            // the next start tries again
        }
    }

    private static final java.util.regex.Pattern TEMPORARY_COPY = java.util.regex.Pattern.compile(
            "\\.(?:snapshot|merge)-([0-9a-f]{64})-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?:\\.tmp(?:-journal)?|\\.hlsync)");
    private static final java.util.regex.Pattern PULL_FOLDER = java.util.regex.Pattern.compile("(?:pull|catch-up)-([0-9a-f]{64})");

    /** @param old only if it was last changed before; null for whenever */
    private static void deleteTemporary(Path file, Instant old) {
        try {
            java.nio.file.attribute.BasicFileAttributes found = Files.readAttributes(file,
                    java.nio.file.attribute.BasicFileAttributes.class, java.nio.file.LinkOption.NOFOLLOW_LINKS);
            if (found.isRegularFile() && (old == null || found.lastModifiedTime().toInstant().isBefore(old))) {
                Files.deleteIfExists(file);
            }
        } catch (java.io.IOException | SecurityException e) {
            // a copy of encrypted data; the next start tries again
        }
    }

    /** A copy above the size of the largest snapshot (docs/sync-1.md 15) is not read. */
    static final long MAX_MERGE_FILE = 134_217_728;

    /**
     * What a merge that changes nothing allocates besides attachments, at most (Epsilon never frees it; measured by
     * MergeMemoryTest): the records of the vault and of the copy are read, opened, parsed and compared, and the result
     * verified; {@code bytes} is the length of the {@code records} of both.
     */
    static long mergeRecordCost(long records, long bytes) {
        return (4L << 20) + 36L * 1024 * records + 60 * bytes;
    }

    /** What writing the entries a merge changes or adds costs on top; {@code bytes} is the length of their JSON. */
    static long mergeWriteCost(long entries, long bytes) {
        return 58L * 1024 * entries + 12 * bytes;
    }

    /** Reading an attachment to check it: its records and its content. */
    static final int MERGE_CHECK_COST = 3;
    /** Taking an attachment over: its records, its content and its records sealed anew. */
    static final int MERGE_WRITE_COST = 4;

    /** Refuses the merge if it would allocate more than the heap has room for ({@link HeapCheck}). */
    private static void requireHeap(long allocation) {
        HeapCheck.require(allocation / HeapCheck.COST_FACTOR + 1);
    }

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (java.io.IOException | SecurityException ignored) {
            // a temporary copy of encrypted data; the next merge uses another name
        }
    }

    private static RefusedException mergeRefused(String reason, Throwable cause) {
        String message = switch (reason) {
            case "other-key" -> "The copy was made under another key (this vault was re-keyed since, or it is another"
                    + " vault): it cannot be merged. Nothing was changed.";
            case "damaged", "damaged-state" -> "The copy is damaged or does not belong to this vault. Nothing was changed.";
            case "attachment-limit" -> "Together, the vault and the copy hold more than 32 MiB of attachments. Delete"
                    + " attachments in the vault or in the copy first. Nothing was changed.";
            case "too-large" -> "The copy is larger than 128 MiB, more than Hatchlock merges. Nothing was changed.";
            case "keyring-full", "keyring-conflict" -> "The keys of the tokens imported into the vault and the copy do"
                    + " not fit together. Nothing was changed.";
            default -> "The merged vault would break a limit of the format (" + reason + "). Nothing was changed.";
        };
        return new RefusedException(Code.MERGE_REFUSED, message, Map.of("problem", reason), cause);
    }

    /** A verified file whose records take part in a merge: for its chunks, its keyring, and as the merge reads it. */
    private record Source(VaultRepository file, Loaded rows, app.hatchlock.sync.SyncModel.Snapshot model) {
    }

    private long newAttachmentBytes(Loaded rows) {
        return rows.attachmentHeaders().entrySet().stream()
                .filter(header -> !attachmentRecords.containsKey(header.getKey()))
                .mapToLong(header -> header.getValue().size()).sum();
    }

    /**
     * F7 §14.4 for every attachment that this vault does not hold (concept 3.6 step 7): the manifest covers chunks by id
     * only, so a changed chunk would pass it.
     */
    private void requireNewAttachments(VaultRepository file, Loaded rows) {
        requireAttachments(file, rows, attachmentRecords.keySet(), recordKey);
    }

    private static void requireAttachments(VaultRepository file, Loaded rows, Set<String> held, Secret rk) {
        for (Map.Entry<String, AttachmentHeader> header : rows.attachmentHeaders().entrySet()) {
            if (!held.contains(header.getKey())) {
                byte[] content = new byte[(int) header.getValue().size()];
                try {
                    readAttachment(file, rk, header.getKey(), header.getValue(), content);
                } finally {
                    wipe(content);
                }
            }
        }
    }

    private app.hatchlock.sync.SyncModel.VaultParams vaultParams() {
        KdfParameters kdfParameters = metadata.kdf();
        return new app.hatchlock.sync.SyncModel.VaultParams(java.util.HexFormat.of().formatHex(metadata.tokenSalt()),
                kdfParameters.memoryKiB(), kdfParameters.iterations(), kdfParameters.parallelism());
    }

    private MergeOutcome mergeFrom(VaultRepository copy, String sha256) {
        Metadata copyMeta;
        try {
            copyMeta = copy.loadMetadata().orElseThrow(() -> new IllegalArgumentException("The file is not a vault"));
        } catch (VaultStorageException e) { // VaultCorruptedException included
            throw mergeRefused("damaged", e);
        }
        if (!Arrays.equals(copyMeta.tokenSalt(), metadata.tokenSalt()) || !copyMeta.kdf().equals(metadata.kdf())) {
            throw mergeRefused("other-key", null);
        }
        VaultRepository.Records own = repository.records();
        VaultRepository.Records theirs = copy.records();
        requireHeap(mergeRecordCost(own.count() + theirs.count(), own.bytes() + theirs.bytes()));
        Loaded copied;
        try {
            Snapshot rows = copy.loadSnapshot7(record -> Manifest.counts7(openRecord(recordKey, Manifest.AAD, record,
                    "The manifest of the copy")));
            copied = verify7(recordKey, rows);
        } catch (VaultCorruptedException e) {
            throw mergeRefused("damaged", e);
        }
        requireHeap(MERGE_CHECK_COST * newAttachmentBytes(copied));
        try {
            requireNewAttachments(copy, copied);
        } catch (AttachmentDamagedException | VaultCorruptedException e) {
            throw mergeRefused("damaged", e);
        }
        if (device() == null) { // no local configuration: an id for this session, never used after it
            deviceId = LocalMerge.newDeviceId(random);
        } else if (identity != null && identity.usedElsewhere(heldVersions(copied.entries().values(),
                copied.tombstones()))) {
            // the copy has edits counted under this id that this computer did not make: it is not this computer's alone
            use(identity.renewed(heldVersions(entries.values(), tombstoneRecords), liveState(), random));
            if (deviceId == null) {
                deviceId = LocalMerge.newDeviceId(random);
            }
        }
        List<byte[]> plaintexts = new ArrayList<>();
        try {
            app.hatchlock.sync.SyncModel.Snapshot live = model(entries, secretRecords, tombstoneRecords,
                    attachmentRecords, slots, slotMetas, stateRecord, manifest.generation(), metadata, plaintexts);
            app.hatchlock.sync.SyncModel.Snapshot other = model(copied.entries(), copied.secrets(),
                    copied.tombstones(), copied.attachments(), copied.slots(), copied.metas(), copied.stateRecord(), 0,
                    copyMeta, plaintexts);
            String ident = java.util.HexFormat.of().formatHex(sha256(copied.manifestRecord()));
            FoundIndex found = findIndex();
            app.hatchlock.sync.SyncModel.MergeResult result = LocalMerge.mergeCopy(live, other, ident, vaultParams(),
                    device(), Instant.now().toString(), randomBytes(32), purgedVectors(found == null ? null : found.index(), live));
            if (result.refused() != null) {
                throw mergeRefused(result.refused(), null);
            }
            if (!result.excluded().isEmpty()) {
                String reason = result.excluded().getFirst().reason();
                throw mergeRefused(reason.equals("damaged-state") ? "damaged" : reason, null);
            }
            MergeOutcome done = applyMerge(result, live, List.of(new Source(copy, copied, other)), sha256,
                    change -> carryIndex(change, found));
            if (done.changed()) {
                tellSlotChanges(); // the copy may name removed unlock methods that this vault still has
            }
            return done;
        } finally {
            plaintexts.forEach(SqliteVault::wipe);
        }
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * A vault's records as the merge reads them (docs/sync-1.md, 4): entry, tombstone, header and state JSON,
     * secret plaintexts (added to {@code plaintexts}, which the caller wipes), slots; no keyring (a merge joins
     * keyrings here, {@link #mergeKeyrings}).
     */
    private app.hatchlock.sync.SyncModel.Snapshot model(Map<UUID, StoredEntry> entryMap, Map<UUID, byte[]> secrets,
            Map<String, byte[]> tombstones, Map<String, byte[]> attachments, List<Slot> slotList,
            Map<String, SlotMeta> metas, byte[] stateRec, long generation, Metadata meta, List<byte[]> plaintexts) {
        return model(recordKey, entryMap, secrets, tombstones, attachments, slotList, metas, stateRec, generation, meta, plaintexts);
    }

    private static app.hatchlock.sync.SyncModel.Snapshot model(Secret rk, Map<UUID, StoredEntry> entryMap,
            Map<UUID, byte[]> secrets, Map<String, byte[]> tombstones, Map<String, byte[]> attachments, List<Slot> slotList,
            Map<String, SlotMeta> metas, byte[] stateRec, long generation, Metadata meta, List<byte[]> plaintexts) {
        java.util.TreeMap<String, JsonValue.Obj> entryJson = new java.util.TreeMap<>();
        java.util.TreeMap<String, byte[]> secretPlain = new java.util.TreeMap<>();
        java.util.TreeMap<String, JsonValue.Obj> headers = new java.util.TreeMap<>();
        for (StoredEntry entry : entryMap.values()) {
            entryJson.put(entry.id().toString(), entryJson(entry.v2()));
            for (UUID secret : entry.allSecrets()) {
                byte[] plaintext = openRecord(rk, secretAad(entry.id(), secret), secrets.get(secret), "A secret");
                plaintexts.add(plaintext);
                secretPlain.put(secret.toString(), plaintext);
            }
            for (UUID attachment : entry.v2().attachments()) {
                String id = attachment.toString();
                byte[] json = openRecord(rk, AttachmentHeader.aad(entry.id(), id), attachments.get(id),
                        "An attachment header");
                headers.put(id, JsonValue.parse(json, MODEL_JSON_DEPTH));
            }
        }
        java.util.TreeMap<String, JsonValue.Obj> tombstoneJson = new java.util.TreeMap<>();
        tombstones.forEach((id, record) -> tombstoneJson.put(id,
                JsonValue.parse(openRecord(rk, Tombstone.aad(id), record, "A tombstone"), MODEL_JSON_DEPTH)));
        List<app.hatchlock.sync.SyncModel.Slot> slotModel = new ArrayList<>();
        for (Slot slot : slotList) {
            slotModel.add(modelOf(slot, metas.get(slot.idHex())));
        }
        JsonValue.Obj stateJson = JsonValue.parse(openRecord(rk, VaultState.AAD, stateRec, "The vault state"),
                MODEL_JSON_DEPTH);
        return new app.hatchlock.sync.SyncModel.Snapshot(null, LocalMerge.epoch(meta.tokenSalt()), 0, null, generation,
                entryJson, tombstoneJson, secretPlain, headers, slotModel, List.of(), stateJson);
    }

    /** Writes the result of a merge with these files: only what differs from the vault, verified before the commit. */
    private MergeOutcome applyMerge(app.hatchlock.sync.SyncModel.MergeResult result,
                                    app.hatchlock.sync.SyncModel.Snapshot live, List<Source> sources, String sha256,
                                    java.util.function.Consumer<Change> beforeCommit) {
        byte[] kSync = java.util.HexFormat.of().parseHex(LocalMerge.syncId(result.state()));
        Change change = new Change();
        change.verifyFirst = true;
        int added = 0;
        int updated = 0;
        int removed = 0;
        Set<String> copyIds = new HashSet<>();
        result.copies().forEach(c -> copyIds.add(c.id()));
        try {
            // entries (docs/sync-1.md 6, 7)
            for (String id : live.entries().keySet()) {
                if (!result.entries().containsKey(id)) {
                    change.removeEntryRow(UUID.fromString(id));
                    removed++;
                }
            }
            Map<String, byte[]> differing = new java.util.TreeMap<>();
            long differingBytes = 0;
            for (Map.Entry<String, JsonValue.Obj> e : result.entries().entrySet()) {
                JsonValue.Obj before = live.entries().get(e.getKey());
                byte[] json = e.getValue().canonical();
                if (before == null || !Arrays.equals(before.canonical(), json)) {
                    differing.put(e.getKey(), json);
                    differingBytes += json.length;
                }
            }
            requireHeap(mergeWriteCost(differing.size(), differingBytes));
            for (Map.Entry<String, byte[]> d : differing.entrySet()) {
                JsonValue.Obj before = live.entries().get(d.getKey());
                change.putMergedEntry(UUID.fromString(d.getKey()), d.getValue(), before != null);
                if (before == null) {
                    added += copyIds.contains(d.getKey()) ? 0 : 1;
                } else if (!LocalMerge.contentHash(before).equals(LocalMerge.contentHash(result.entries().get(d.getKey())))) {
                    updated++;
                }
            }
            for (Map.Entry<String, JsonValue.Obj> t : result.tombstones().entrySet()) {
                JsonValue.Obj before = live.tombstones().get(t.getKey());
                if (before == null || !Arrays.equals(before.canonical(), t.getValue().canonical())) {
                    change.putMergedTombstone(t.getKey(), t.getValue().canonical(), before != null);
                }
            }
            // secrets and attachments follow their entries (docs/sync-1.md 7.5)
            Map<String, String> secretOwners = new HashMap<>();
            Map<String, String> attachmentOwners = new HashMap<>();
            for (StoredEntry entry : entries.values()) {
                entry.allSecrets().forEach(s -> secretOwners.put(s.toString(), entry.id().toString()));
                entry.v2().attachments().forEach(a -> attachmentOwners.put(a.toString(), entry.id().toString()));
            }
            for (Map.Entry<String, app.hatchlock.sync.SyncModel.SecretOut> s : result.secrets().entrySet()) {
                String owner = secretOwners.get(s.getKey());
                if (owner == null) {
                    change.putMergedSecret(UUID.fromString(s.getValue().entry()), UUID.fromString(s.getKey()),
                            s.getValue().value());
                } else if (!owner.equals(s.getValue().entry())) { // moved to another entry: sealed anew for it (7.5)
                    change.deleteSecret(UUID.fromString(s.getKey()));
                    change.putMergedSecret(UUID.fromString(s.getValue().entry()), UUID.fromString(s.getKey()),
                            s.getValue().value());
                }
            }
            for (String id : secretOwners.keySet()) {
                if (!result.secrets().containsKey(id)) {
                    change.deleteSecret(UUID.fromString(id));
                }
            }
            Map<String, String> originals = originalAttachments(result.copies(), kSync, live, sources);
            long taken = 0;
            for (Map.Entry<String, app.hatchlock.sync.SyncModel.AttachmentOut> a : result.attachments().entrySet()) {
                taken += attachmentOwners.containsKey(a.getKey()) ? 0
                        : AttachmentHeader.parse(a.getValue().header().canonical()).size();
            }
            requireHeap(MERGE_WRITE_COST * taken);
            for (Map.Entry<String, app.hatchlock.sync.SyncModel.AttachmentOut> a : result.attachments().entrySet()) {
                String owner = attachmentOwners.get(a.getKey());
                if (owner != null) {
                    if (!owner.equals(a.getValue().entry())) {
                        // a second version kept on another computer took its attachments along: the header names its
                        // entry, so it is sealed anew (docs/sync-1.md 7.5); the chunks do not, so they stay
                        change.resealAttachmentHeader(UUID.fromString(a.getValue().entry()), a.getKey(),
                                a.getValue().header().canonical());
                    }
                    continue;
                }
                String source = a.getKey();
                if (fileWith(source, sources) == null) {
                    source = originals.get(a.getKey());
                    if (source == null) {
                        throw new VaultCorruptedException("Attachment " + a.getKey() + " of the merge has no source");
                    }
                }
                VaultRepository from = live.attachments().containsKey(source) ? repository : fileWith(source, sources);
                byte[] headerJson = a.getValue().header().canonical();
                AttachmentHeader header = AttachmentHeader.parse(headerJson);
                byte[] content = new byte[(int) header.size()];
                try {
                    readAttachment(from, recordKey, source, header, content);
                    change.putMergedAttachment(UUID.fromString(a.getValue().entry()), a.getKey(), headerJson, header,
                            content);
                } catch (AttachmentDamagedException e) {
                    throw mergeRefused("damaged", e);
                } finally {
                    wipe(content);
                }
            }
            for (String id : attachmentOwners.keySet()) {
                if (!result.attachments().containsKey(id)) {
                    change.removeAttachment(id);
                }
            }
            mergeKeyrings(change, sources);
            if (!Arrays.equals(live.state().canonical(), result.state().canonical())) {
                change.setState(VaultState.parse(result.state().canonical()));
            }
        } catch (VaultCorruptedException | IllegalArgumentException e) {
            throw mergeRefused("damaged", e);
        }
        List<UUID> copies = result.copies().stream().map(c -> UUID.fromString(c.id())).toList();
        int held = result.slots() == null ? 0 : result.slots().pending().size();
        List<String> settings = new ArrayList<>();
        for (String key : List.of("cardNumberHint", "browserAccess")) {
            if (!Objects.equals(live.state().get(key), result.state().get(key))) {
                settings.add(key);
            }
        }
        if (change.writesNothing()) {
            return new MergeOutcome(false, 0, 0, 0, List.of(), held, List.of(), sha256);
        }
        beforeCommit.accept(change);
        try {
            change.commit();
        } catch (VaultCorruptedException e) {
            throw mergeRefused("damaged", e);
        }
        return new MergeOutcome(true, added, updated, removed, copies, held, settings, sha256);
    }

    /** The first file that holds this attachment (all that do hold the same, docs/sync-1.md 5.2); null if none does. */
    private static VaultRepository fileWith(String attachment, List<Source> sources) {
        for (Source source : sources) {
            if (source.model().attachments().containsKey(attachment)) {
                return source.file();
            }
        }
        return null;
    }

    /**
     * The attachments that those of the conflict copies with their derived ids were copied from (concept 4.3): each copy is made
     * from a version of its entry, so only the attachments of those versions come into question.
     */
    private static Map<String, String> originalAttachments(List<app.hatchlock.sync.SyncModel.Copy> copies, byte[] kSync,
                                                           app.hatchlock.sync.SyncModel.Snapshot live, List<Source> sources) {
        Map<String, String> originals = new HashMap<>();
        for (app.hatchlock.sync.SyncModel.Copy copy : copies) {
            Set<String> known = new java.util.TreeSet<>(LocalMerge.attachments(live.entries().get(copy.of())));
            sources.forEach(source -> known.addAll(LocalMerge.attachments(source.model().entries().get(copy.of()))));
            for (String original : known) {
                originals.put(LocalMerge.derivedId(kSync, "copy-attachment", copy.id(), original), original);
            }
        }
        return originals;
    }

    /**
     * The keyring of a merge (F7 §15, docs/sync-1.md 9.6): the vault's keys and those of the files. One key id with two
     * keys is damage, whether an entry needs it or not; then only the keys that an entry of the result needs count.
     */
    private void mergeKeyrings(Change change, List<Source> sources) {
        List<byte[]> plaintexts = new ArrayList<>();
        Map<KeyId, byte[]> all = new java.util.LinkedHashMap<>();
        try {
            byte[] own = Keyring.open(recordKey, keyringRecord);
            plaintexts.add(own);
            collectKeys(own, all, plaintexts);
            for (Source source : sources) {
                byte[] theirs = Keyring.open(recordKey, source.rows().keyring());
                plaintexts.add(theirs);
                collectKeys(theirs, all, plaintexts);
            }
            Set<KeyId> needed = change.neededKeys();
            all.keySet().retainAll(needed);
            if (all.size() > Keyring.MAX_KEYS) {
                throw mergeRefused("keyring-full", null);
            }
            if (keyringIds.containsAll(all.keySet())) {
                return; // nothing new; the commit removes what no entry needs any more
            }
            byte[] keys = new byte[0];
            for (Map.Entry<KeyId, byte[]> entry : all.entrySet()) {
                try (Secret key = Secret.wrap(entry.getValue())) {
                    keys = Keyring.append(keys, entry.getKey(), key);
                    plaintexts.add(keys);
                }
            }
            change.setKeyring(Keyring.seal(recordKey, keys, random), new HashSet<>(all.keySet()));
        } finally {
            plaintexts.forEach(SqliteVault::wipe);
        }
    }

    /** Adds the keys of an opened keyring; {@code plaintexts} gets every copy made of one, for the caller to wipe. */
    private static void collectKeys(byte[] keyring, Map<KeyId, byte[]> all, List<byte[]> plaintexts) {
        for (int offset = 0; offset < keyring.length; offset += Keyring.ENTRY_LENGTH) {
            byte[] key = Arrays.copyOfRange(keyring, offset + Keyring.ENTRY_LENGTH - KeyDerivationFunction.KEY_LENGTH,
                    offset + Keyring.ENTRY_LENGTH);
            plaintexts.add(key);
            byte[] had = all.putIfAbsent(Keyring.idAt(keyring, offset), key);
            if (had != null && !MessageDigest.isEqual(had, key)) {
                throw mergeRefused("keyring-conflict", null);
            }
        }
    }

    /**
     * Before a merge commits: the vault as the write would leave it, read from the file and the write together,
     * verified exactly as an unlock verifies it (F7 §18.2, {@link #verify7}).
     *
     * @throws VaultCorruptedException if it does not verify; nothing is written
     */
    private void verifyWrite(VaultRepository.Write write) {
        Snapshot now = loadSnapshot7(recordKey);
        if (!Arrays.equals(now.manifest(), write.expectedManifest)) {
            throw new VaultStorageException("The vault was changed by another program since it was unlocked; nothing"
                    + " was written. Lock it and unlock it again.");
        }
        if (!write.insertedSlots.isEmpty() || !write.deletedSlots.isEmpty()) {
            throw new IllegalStateException("A verified write changes no slot");
        }
        Map<String, byte[]> entryRows = new HashMap<>(now.entries());
        write.deletedEntries.forEach(entryRows::remove);
        entryRows.putAll(write.insertedEntries);
        entryRows.putAll(write.updatedEntries);
        Map<String, byte[]> secretRows = new HashMap<>(now.secrets());
        write.deletedSecrets.forEach(secretRows::remove);
        secretRows.putAll(write.insertedSecrets);
        Map<String, byte[]> tombstoneRows = new HashMap<>(now.tombstones());
        tombstoneRows.putAll(write.insertedTombstones);
        tombstoneRows.putAll(write.updatedTombstones);
        Map<String, byte[]> attachmentRows = new HashMap<>(now.attachments());
        write.deletedAttachments.forEach(attachmentRows::remove);
        attachmentRows.putAll(write.insertedAttachments);
        List<String> chunkIds = new ArrayList<>(now.chunkIds());
        chunkIds.removeAll(write.deletedChunks);
        chunkIds.addAll(write.insertedChunks.keySet());
        Snapshot after = new Snapshot(write.manifest, write.keyring != null ? write.keyring : now.keyring(), entryRows,
                secretRows, write.state != null ? write.state : now.state(), now.slots(), now.metadata(), tombstoneRows,
                attachmentRows, chunkIds);
        verify7(recordKey, after);
    }

    private byte[] sealEntry(Secret key, StoredEntry entry) {
        byte[] json = EntryV2Codec.encode(entry.v2());
        try {
            if (json.length > RecordCipher.MAX_PLAINTEXT_LENGTH) {
                throw new InvalidInputException(Code.ENTRY_TOO_LARGE, "Entry is too large to be stored (" + json.length
                        + " bytes, at most " + RecordCipher.MAX_PLAINTEXT_LENGTH + "); shorten the notes",
                        Map.of("bytes", json.length, "max", RecordCipher.MAX_PLAINTEXT_LENGTH));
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

    /** Canonical UUIDs, lower-case hex only (section 1). */
    private static void requireUuidIds(Set<String> ids, String what) {
        for (String text : ids) {
            if (!Format7Json.canonicalId(text)) {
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
            throw new RefusedException(Code.VAULT_STATE, "The vault is " + current.name().toLowerCase(java.util.Locale.ROOT),
                    Map.of("state", current.name()));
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

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }
}
