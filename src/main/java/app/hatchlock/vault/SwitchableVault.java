package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.token.Token;

import java.nio.file.Files;
import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * The vault the app currently has open, out of all vaults in a {@link VaultDirectory}.
 * All {@link VaultService} calls go to the current vault; {@link #open} switches.
 * <p>
 * Switching first opens (and locks the file of) the new vault, and only then locks the
 * old one, wipes its keys and releases its file - if the new vault cannot be opened,
 * nothing changes. Only the current vault's file is locked, so the command line can use
 * the other vaults at the same time. All vaults share one key derivation function, so
 * Argon2id reuses its memory blocks across vaults (important under the Epsilon GC).
 */
public final class SwitchableVault implements VaultService, AutoCloseable {

    private final VaultDirectory directory;
    private final KeyDerivationFunction kdf;
    private final SecureRandom random;

    /** How long the user's own lock waits for the last edits to reach the sync folder. */
    static final java.time.Duration BEFORE_LOCK = java.time.Duration.ofSeconds(2);
    private static final java.time.Duration BEFORE_CLOSE = java.time.Duration.ofSeconds(1);
    private static final java.time.Duration BEFORE_RENAME = java.time.Duration.ofSeconds(5);

    /** This and the next are written under this object's monitor. */
    private volatile SqliteVault current;
    private volatile SyncSchedule schedule;
    private final java.util.function.Function<SqliteVault, SyncSchedule> schedules;
    /** Written under this object's monitor, read without it (see {@link #currentName()}). */
    private volatile String currentName;

    /**
     * @throws VaultInUseException if the initial vault is open in another instance
     */
    public SwitchableVault(VaultDirectory directory, String initialName, KeyDerivationFunction kdf, SecureRandom random) {
        this(directory, initialName, kdf, random, SyncSchedule::new);
    }

    /** For tests: with schedules of their own. */
    SwitchableVault(VaultDirectory directory, String initialName, KeyDerivationFunction kdf, SecureRandom random,
                    java.util.function.Function<SqliteVault, SyncSchedule> schedules) {
        this.schedules = schedules;
        this.directory = directory;
        this.kdf = kdf;
        this.random = random;
        use(SqliteVault.open(directory.fileOf(initialName), kdf, random));
        this.currentName = initialName;
    }

    /**
     * For a command that ends: no vault syncs by itself, so the caller syncs the current one with {@link #folderSync}.
     *
     * @throws VaultInUseException if the vault is open in another instance
     */
    public static SwitchableVault withoutBackgroundSync(VaultDirectory directory, String initialName, KeyDerivationFunction kdf,
                                                        SecureRandom random) {
        SwitchableVault vault = new SwitchableVault(directory, initialName, kdf, random, SyncSchedule::idle);
        vault.syncsItself = false;
        return vault;
    }

    private boolean syncsItself = true;

    /** The sync of the current vault, in the foreground. */
    public synchronized FolderSync folderSync() {
        if (syncsItself) {
            throw new IllegalStateException("This vault syncs in the background");
        }
        return new FolderSync(current);
    }

    /** Makes a vault the current one, which syncs by itself from its next unlock on. */
    private void use(SqliteVault vault) {
        SyncSchedule next = schedules.apply(vault);
        vault.syncEvents(next);
        vault.deleteTemporaryFiles();
        current = vault;
        schedule = next;
    }

    /** How far the folder sync is; never waits for a running operation. */
    SyncStatus syncStatus() {
        return schedule.status();
    }

    /** What the app shows of the folder sync, or null if this computer does not sync the vault; never waits either. */
    public SyncOverview syncOverview() {
        return schedule.overview();
    }

    /** Another number after every merge in the background that changed entries or settings, and for another vault. */
    public long syncMerges() {
        return schedule.merges();
    }

    /** Never waits for a running operation: the app names its vault to a second start during a long one too. */
    public String currentName() {
        return currentName;
    }

    public VaultDirectory directory() {
        return directory;
    }

    /** All existing vaults, plus the current one if it has not been created yet. */
    public synchronized List<String> names() {
        List<String> names = new ArrayList<>(directory.names());
        if (!names.contains(currentName)) {
            names.add(currentName);
            names.sort(null);
        }
        return List.copyOf(names);
    }

    /**
     * Switches to an existing vault.
     *
     * @throws VaultNotFoundException if there is no such vault
     * @throws VaultInUseException    if it is open in another instance
     */
    public synchronized void open(String name) {
        VaultDirectory.requireValidName(name);
        if (name.equals(currentName)) {
            return;
        }
        directory.requireExists(name);
        switchTo(name);
        visits.incrementAndGet();
    }

    /**
     * Switches to a new, not yet created vault. Nothing is written until {@link #create}.
     *
     * @throws VaultExistsException if a vault with this name exists already
     * @throws VaultInUseException  if another instance holds this name
     */
    public synchronized void openNew(String name) {
        VaultDirectory.requireNewName(name);
        if (directory.exists(name) || name.equals(currentName)) {
            throw new VaultExistsException(name);
        }
        switchTo(name);
        visits.incrementAndGet();
    }

    // ------------------------------------------------------------------ setting up the sync (concept folder-sync 8.1)

    static final java.time.Duration FOLDER_ANSWERS = java.time.Duration.ofSeconds(6); // less than the web server's 10 s for an answer
    /** Threads that wait for a folder: each may wait for ever. */
    static final int MAX_CHECKS = 3;
    final java.util.concurrent.Semaphore checks = new java.util.concurrent.Semaphore(MAX_CHECKS);

    /**
     * Syncs the open vault through a folder from now on ({@link SqliteVault#setUpSync}); the first cycle follows by itself.
     * The folder may hang, so nothing is held meanwhile: a lock gets through and ends the set-up. The caller must not hold
     * this object's monitor.
     *
     * @throws SyncSetupException    if the folder, the label or the vault does not allow it, or the folder does not answer
     * @throws RefusedException      {@link Code#VAULT_STATE} if the vault is locked, or was locked or switched meanwhile
     * @throws VaultStorageException if it cannot be saved
     */
    public void setUpSync(Path syncFolder, String exchange, String label) {
        setUpSync(syncFolder, exchange, label, SqliteVault.SetUp::checkFolder, FOLDER_ANSWERS);
    }

    /** Looks at the folder, and may take as long as it likes. */
    interface FolderLook {
        Path at(SqliteVault.SetUp setUp, Path syncFolder);
    }

    void setUpSync(Path syncFolder, String exchange, String label, FolderLook look, java.time.Duration longest) {
        SqliteVault vault;
        SqliteVault.SetUp setUp;
        synchronized (this) {
            vault = current;
            setUp = vault.beginSetUp(exchange, label);
        }
        Path folder;
        try {
            folder = answerOf(() -> look.at(setUp, syncFolder), syncFolder, longest);
        } catch (SyncSetupException e) {
            vault.requireSyncToken(setUp.token()); // locked or renamed meanwhile: that is the reason to tell
            throw e;
        }
        synchronized (this) {
            if (closed || current != vault) {
                throw new RefusedException(Code.VAULT_STATE, "Another vault was opened meanwhile",
                        java.util.Map.of("state", State.LOCKED.name()));
            }
            if (vault.syncsWellThrough(folder, exchange) && schedule.isSetUpWell()) {
                return; // sent twice: every set-up takes one of the 32 places in the registry for good
            }
            vault.setUpSync(setUp, folder);
            schedule.setUp(); // before a lock can come in between
        }
    }

    // ------------------------------------------------------------------ what the user sees and asks of the sync

    /** Short, since a request that waits takes one of the few places of the API; the leave goes on without it. */
    private static final java.time.Duration LEAVE_ANSWERS = java.time.Duration.ofSeconds(3);

    /**
     * How this computer syncs the open vault, or that it does not.
     *
     * @throws RefusedException      {@link Code#VAULT_STATE} if the vault is locked
     * @throws VaultStorageException if this computer's sync files cannot be read or written
     */
    public SyncDetails syncDetails() {
        SyncDetails details;
        Path file;
        synchronized (this) {
            details = schedule.describe(current.syncDetails());
            file = directory.fileOf(currentName);
        }
        return details.copiedBy(SyncFolderCheck.copiedBy(file)); // looks at every folder above it, so without the monitor
    }

    /**
     * Starts a sync cycle in the background, also if an earlier failure would make the next one wait.
     *
     * @throws RefusedException {@link Code#SYNC_OFF} if this computer does not sync the open vault, or that is locked
     */
    public void syncNow() {
        if (!schedule.syncNow()) {
            throw new RefusedException(Code.SYNC_OFF, "This computer does not sync the vault");
        }
    }

    /**
     * Ignores a file that pauses the sync ({@link SyncDetails#pausing}), as long as its content stays the same (concept 7.2). A
     * sync cycle in the background does it; if the file is another one by then, that one pauses the sync.
     *
     * The caller must not hold this object's monitor: this waits up to 3 s for it.
     *
     * @throws RefusedException {@link Code#SYNC_OFF} if this computer does not sync the open vault
     */
    public SyncIgnored ignoreSyncFile(String id) {
        SyncSchedule its;
        synchronized (this) {
            current.requireSynced();
            its = schedule;
        }
        return its.ignore(id, LEAVE_ANSWERS);
    }

    // ------------------------------------------------------------------ the re-key of another computer (concept folder-sync 7.2, 7.3)

    /** The vault that the user asked about, as it was then: a lock, another vault or another set-up since then ends what is done with it. */
    public static final class Rekeyed {
        private final SqliteVault vault;
        private final SyncSchedule schedule;
        private final long token;

        private Rekeyed(SqliteVault vault, SyncSchedule schedule) {
            this.vault = vault;
            this.schedule = schedule;
            this.token = vault.syncToken();
        }
    }

    /**
     * For {@link #previewRekey} and what follows it.
     *
     * @param asked {@link #moment} when the user asked for it
     * @throws RefusedException {@link Code#SYNC_OFF} if this computer does not sync the vault, {@link Code#VAULT_STATE} if the app was locked
     *                          since, or the user went to another vault
     */
    public synchronized Rekeyed rekeyed(Moment asked) {
        requireNoLockSince(asked.locks());
        if (visits.get() != asked.visits()) {
            throw new RefusedException(Code.VAULT_STATE, "Another vault was opened meanwhile", java.util.Map.of("state", State.LOCKED.name()));
        }
        current.requireSynced();
        return new Rekeyed(current, schedule);
    }

    /**
     * What another computer's re-key is, and what taking it over would do here; nothing changes. Slow, for the key derivation and since
     * the folder may hang: the caller must not hold this object's monitor, and a lock ends it.
     *
     * @param file          the name of the file to try, or null; needed for a re-key that the user decided against here
     * @param master        the master passphrase chosen at that re-key
     * @param keyFile       its key file, or null
     * @param formerKeyFile the key file of this vault's master passphrase, or null
     * @throws CatchUpRefusedException  if it is none of this vault, or somebody with former secrets may have made it
     * @throws WrongMasterException     if the passphrase opens none of the (at most three) unlock methods tried
     * @throws WrongKeyFileException    if they need another key file
     * @throws KeyFileRequiredException if they need one
     * @throws SyncSetupException       if there is nothing to open, for a reason that the user can act on
     * @throws RefusedException         {@link Code#VAULT_STATE} if the vault was locked meanwhile; or for want of memory
     */
    public CatchUpPreview previewRekey(Rekeyed rekeyed, String file, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        return SyncCatchUp.preview(rekeyed.vault, rekeyed.token, file, master, keyFile, formerKeyFile, name -> {
        });
    }

    /** Before {@link #takeOverRekey}, which gives the vault another key as a re-key does, and {@link #keepOwnRekey}: the same proof. */
    public void verifyForRekeyed(Rekeyed rekeyed, ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        rekeyed.vault.verifyForRekeyed(rekeyed.token, reEntry);
    }

    /**
     * This vault becomes that of the other computer's re-key, and what only this computer has is added for review. It stays open.
     *
     * @param shown {@link CatchUpPreview#shown} of the preview that the user said yes to
     * @throws CatchUpRefusedException as {@link #previewRekey}, or if it is not that one any more; nothing has changed
     * @throws RefusedException        as {@link #previewRekey}, or {@link Code#MERGE_REFUSED}; nothing has changed
     * @throws TakenOverException      if it was taken over, and this computer cannot go on with it: then it is locked
     * @throws VaultStorageException   if it cannot be written; nothing has changed
     */
    public CatchUpOutcome takeOverRekey(Rekeyed rekeyed, CatchUpPreview.Shown shown, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        CatchUpOutcome outcome = SyncCatchUp.take(rekeyed.vault, rekeyed.token, shown, master, keyFile, formerKeyFile, name -> {
        });
        rekeyed.schedule.syncNow(); // does nothing after a lock
        return outcome;
    }

    /**
     * Both computers re-keyed the vault, and the user keeps this one's: the other's files pause the sync no more.
     *
     * @throws CatchUpRefusedException as {@link #takeOverRekey}
     */
    public void keepOwnRekey(Rekeyed rekeyed, CatchUpPreview.Shown shown, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        SyncCatchUp.keepOwn(rekeyed.vault, rekeyed.token, shown, master, keyFile, formerKeyFile);
        rekeyed.schedule.syncNow();
    }

    /**
     * Stops the sync on this computer (concept folder-sync 8.3); the vault stays as it is. The caller must not hold this
     * object's monitor: a last cycle runs, for which this waits up to 3 s.
     *
     * @param tellOthers false to stop at once and publish nothing more, for a folder that is gone or hangs: the last edits
     *                   may then be missing on the others, and they keep this computer in their lists
     * @throws RefusedException      {@link Code#VAULT_STATE} if the vault is locked, or was locked meanwhile
     * @throws VaultStorageException if it cannot be recorded
     */
    public SyncLeft leaveSync(boolean tellOthers) {
        SyncSchedule its = schedule;
        if (!tellOthers) {
            SyncSchedule.Present present;
            synchronized (this) { // a set-up of another tab changes vault and schedule under it
                its = schedule;
                present = its.present();
            }
            its.leaveAnyway(present);
            return SyncLeft.LEFT;
        }
        return switch (its.leave(LEAVE_ANSWERS)) {
            case LEFT -> SyncLeft.LEFT;
            case FAILED -> SyncLeft.FAILED;
            case RUNNING -> SyncLeft.RUNNING;
            case LOCKED -> throw new RefusedException(Code.VAULT_STATE, "The vault was locked meanwhile",
                    java.util.Map.of("state", State.LOCKED.name()));
        };
    }

    // ------------------------------------------------------------------ unlock methods of the other computers (5.8)

    /** Another number whenever {@link #heldSlotChanges} or {@link #newDevices} may answer something else, and for another vault. */
    public long slotNews() {
        return schedule.slotNews();
    }

    /**
     * The unlock methods that other computers added or removed and that wait for the user.
     *
     * @throws RefusedException      {@link Code#SYNC_OFF} if this computer does not sync the vault
     * @throws VaultStorageException if this computer's sync files cannot be read
     */
    public synchronized List<HeldSlotChange> heldSlotChanges() {
        current.requireSynced();
        return current.heldSlotChanges();
    }

    /**
     * The other computers that sync the vault and that the user has not seen yet ({@link SqliteVault#newDevices}).
     *
     * @throws RefusedException      {@link Code#SYNC_OFF} if this computer does not sync the vault
     * @throws VaultStorageException if this computer's sync files cannot be read
     */
    public synchronized List<SyncDetails.NewDevice> newDevices() {
        current.requireSynced();
        return current.newDevices();
    }

    /**
     * The user has seen these computers ({@link SqliteVault#seenDevices}).
     *
     * @throws RefusedException      {@link Code#SYNC_OFF} if this computer does not sync the vault
     * @throws VaultStorageException if it cannot be recorded
     */
    public synchronized void seenDevices(java.util.Collection<String> ids) {
        current.requireSynced();
        current.seenDevices(ids);
    }

    /**
     * Removes another computer from the sync for good ({@link SqliteVault#removeDevice}); the next cycle tells the others.
     *
     * @param anyway also if changes of that computer may be missing here: else it is refused with {@code NOT_SYNCED}
     * @throws RefusedException {@link Code#SYNC_DEVICE_REFUSED} with a {@code problem}, {@link Code#SYNC_OFF}; nothing was changed
     */
    public synchronized void removeDevice(ReEntry reEntry, String id, boolean anyway)
            throws WrongMasterException, WrongKeyFileException {
        current.requireSynced();
        try {
            current.requireRemovable(id);
            if (!anyway && !schedule.hasTakenIn(id)) {
                throw deviceRefused("NOT_SYNCED", "Changes of this computer may not have been taken in yet", null);
            }
            current.removeDevice(reEntry, id);
        } catch (java.util.NoSuchElementException e) {
            throw deviceRefused("GONE", e.getMessage(), e);
        } catch (SlotChangeException e) { // no room to bring the vault up to date first
            throw deviceRefused(e.problem().name(), e.getMessage(), e);
        } catch (SyncSetupException e) {
            throw deviceRefused(e.problem().name(), e.getMessage(), e);
        }
    }

    private static RefusedException deviceRefused(String problem, String message, RuntimeException cause) {
        return new RefusedException(Code.SYNC_DEVICE_REFUSED, message, java.util.Map.of("problem", problem), cause);
    }

    /**
     * Takes a master passphrase over that another computer set ({@link SqliteVault#takeOverMaster}).
     *
     * @throws RefusedException {@link Code#SLOT_CHANGE_REFUSED}; as for every failure, nothing was taken over
     */
    public synchronized void takeOverMaster(String token, Secret newMaster, KeyFile keyFile)
            throws WrongMasterException, WrongKeyFileException {
        slotChange(() -> current.takeOverMaster(token, newMaster, keyFile));
    }

    /** Takes any other change over ({@link SqliteVault#confirmSlotChange}); refused as {@link #takeOverMaster}. */
    public synchronized void confirmSlotChange(ReEntry reEntry, String token) throws WrongMasterException, WrongKeyFileException {
        slotChange(() -> current.confirmSlotChange(reEntry, token));
    }

    /** Keeps the own one of a conflict ({@link SqliteVault#keepOwnSlot}); refused as {@link #takeOverMaster}. */
    public synchronized void keepOwnSlot(ReEntry reEntry, String token) throws WrongMasterException, WrongKeyFileException {
        slotChange(() -> current.keepOwnSlot(reEntry, token));
    }

    private interface SlotStep {
        void run() throws WrongMasterException, WrongKeyFileException;
    }

    private synchronized void slotChange(SlotStep step) throws WrongMasterException, WrongKeyFileException {
        current.requireSynced();
        try {
            step.run();
        } catch (SlotChangeException e) {
            throw slotChangeRefused(e.problem().name(), e);
        } catch (SyncSetupException e) { // this computer was removed from sync, or is about to leave it
            throw slotChangeRefused(e.problem().name(), e);
        }
    }

    private static RefusedException slotChangeRefused(String problem, RuntimeException cause) {
        return new RefusedException(Code.SLOT_CHANGE_REFUSED, cause.getMessage(), java.util.Map.of("problem", problem), cause);
    }

    /**
     * For the lock screen: whether a master passphrase that another computer set may open the locked vault too. Empty if
     * none waits, else whether it needs a key file. Only a hint, from a file that is not sealed.
     */
    public synchronized java.util.Optional<Boolean> waitingMasterNeedsKeyFile() {
        return switch (current.waitingMaster()) {
            case NONE -> java.util.Optional.empty();
            case WAITS -> java.util.Optional.of(false);
            case WAITS_WITH_KEY_FILE -> java.util.Optional.of(true);
        };
    }

    /**
     * After an unlock with a master passphrase of another computer: {@code TAKEN_OVER}, or {@code WAITS} while a re-entry
     * still asks for the one that the vault has; null otherwise.
     */
    public synchronized String masterAtUnlock() {
        SqliteVault.MasterAtUnlock found = current.masterAtUnlock();
        return found == null ? null : found.name();
    }

    /** Asks on a thread of its own, which nobody waits for longer than that. */
    private Path answerOf(java.util.concurrent.Callable<Path> question, Path syncFolder, java.time.Duration longest) {
        if (!checks.tryAcquire()) {
            throw new SyncSetupException(SyncSetupException.Problem.BUSY, "Several folders are still being looked at");
        }
        java.util.concurrent.FutureTask<Path> answer = new java.util.concurrent.FutureTask<>(() -> {
            try {
                return question.call();
            } finally {
                checks.release(); // before the caller hears of it, who may ask about the next folder at once
            }
        });
        boolean started = false;
        try {
            Thread.ofPlatform().daemon().name("hatchlock-sync-folder").start(answer);
            started = true;
        } finally {
            if (!started) {
                checks.release();
            }
        }
        try {
            return answer.get(longest.toMillis(), java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.ExecutionException e) {
            switch (e.getCause()) {
                case RuntimeException refused -> throw refused;
                case Error error -> throw error;
                default -> throw new IllegalStateException(e.getCause());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (java.util.concurrent.TimeoutException e) {
            // the thread stays until the folder answers, and nobody asks for what it finds
        }
        throw new SyncSetupException(SyncSetupException.Problem.NO_ANSWER, "The folder " + syncFolder + " does not answer");
    }

    // ------------------------------------------------------------------ joining a synced vault (concept folder-sync 8.2)

    /** The name that a join is about to give, or null; written under this object's monitor. */
    private String joining;
    /** What stands for the current vault, which is not created yet, while a join has its lock; else null. */
    private SqliteVault reserved;
    /** How often a lock was announced, also one that finds nothing to lock: a join that began before must not leave an open vault behind. */
    private final java.util.concurrent.atomic.AtomicLong locks = new java.util.concurrent.atomic.AtomicLong();
    /** How often the user went to a vault: opened, created, unlocked or began to recover one. */
    private final java.util.concurrent.atomic.AtomicLong visits = new java.util.concurrent.atomic.AtomicLong();
    private boolean closed;

    /** What the user has done up to a moment; a join switches to its vault only if nothing was added. */
    public record Moment(long locks, long visits) {
    }

    /** Never waits: a lock or an unlock that a running operation holds up must not count as earlier. */
    public Moment moment() {
        return new Moment(locks.get(), visits.get());
    }

    SqliteVault currentForTest() {
        return current;
    }

    /** How often a lock was announced; never waits. */
    public long lockCount() {
        return locks.get();
    }

    /**
     * @param device      the name of the computer whose snapshot the vault started from; null if it has none
     * @param publishedAt when that was made: what is newer comes with the other files of the folder, if they are there
     * @param removed     whether another file says that this computer was removed from sync ({@link JoinChoiceException.Choice#removed})
     */
    public record Joined(String device, String publishedAt, boolean removed) {
    }

    /**
     * Makes a new vault from the snapshots in an exchange folder, syncs it through that folder from now on, and switches to
     * it. The vault starts as a copy of one snapshot; the first cycle, which follows by itself, takes in the others.
     * <p>
     * Slow, for the key derivation and since the folder may hang: this object's monitor is held only at the end, so a lock
     * gets through and ends the join, whose keys are wiped as soon as the folder answers. The caller must not hold it. Whatever
     * fails, no vault stays, and the current one is as it was (but for a recovery code that was offered to create it).
     *
     * @param name     the name of the new vault, which may be that of the current one if it is not created yet
     * @param exchange the exchange folder itself, in which the snapshots lie
     * @param file     the file whose unlock method is tried, or null. Needed if a {@link SyncSetupException} says
     *                 {@code NAME_A_FILE} or {@code NOT_ALL_TRIED}, and with an epoch: {@link JoinChoiceException.Choice#file}
     * @param epoch    what the user chose after a {@link JoinChoiceException}, else null
     * @param label    the name of this computer
     * @throws JoinChoiceException      if the user has to choose; the call is then repeated with an epoch
     * @throws WrongMasterException     if the passphrase opens none of the (at most three) unlock methods tried
     * @throws WrongKeyFileException    if they need another key file
     * @throws KeyFileRequiredException if they need one
     * @throws SyncSetupException       if the folder, the label or the snapshots do not allow it
     * @throws VaultExistsException     if there is a vault with this name
     * @throws VaultInUseException      if another instance holds the name, or another join is running
     * @throws RefusedException         {@link Code#VAULT_STATE} if the app was locked meanwhile, or the user went to another vault
     */
    public Joined join(String name, Path exchange, String file, String epoch, String label, Secret master, KeyFile keyFile)
            throws WrongMasterException, WrongKeyFileException {
        return join(name, exchange, file, epoch, label, master, keyFile, moment());
    }

    /** @param asked {@link #moment} when the user asked for it */
    public Joined join(String name, Path exchange, String file, String epoch, String label, Secret master, KeyFile keyFile,
                       Moment asked) throws WrongMasterException, WrongKeyFileException {
        return join(name, exchange, file, epoch, label, master, keyFile, asked, new JoinSteps() {
        });
    }

    /** What a test does between the steps of {@link #join}. */
    interface JoinSteps {
        default void beforeRead(String file) {
        }

        default void placed(Path vault) throws IOException {
        }

        default void beforeSwitch() {
        }
    }

    Joined join(String name, Path exchange, String file, String epoch, String label, Secret master, KeyFile keyFile,
                JoinSteps steps) throws WrongMasterException, WrongKeyFileException {
        return join(name, exchange, file, epoch, label, master, keyFile, moment(), steps);
    }

    private Joined join(String name, Path exchange, String file, String epoch, String label, Secret master, KeyFile keyFile,
                        Moment asked, JoinSteps steps) throws WrongMasterException, WrongKeyFileException {
        VaultDirectory.requireNewName(name);
        LocalMerge.requireLabel(label);
        Path chosen = exchange.toAbsolutePath().normalize();
        if (chosen.getParent() == null) {
            throw new SyncSetupException(SyncSetupException.Problem.EXCHANGE, chosen + " cannot be an exchange folder");
        }
        String exchangeName = VaultDirectory.requireValidName(chosen.getFileName().toString());
        requireNoLockSince(asked.locks());
        VaultLock lock = reserve(name);
        Path config = lock.syncConfig();
        SqliteVault next = null;
        boolean placed = false;
        boolean[] switched = {false};
        try {
            directory.requireNoJournalLeft(name); // before anything slow
            Path temporary = SqliteVault.pullFolder(config); // also makes the local folder that is checked next
            Path syncFolder = SyncFolderCheck.requireSyncFolder(chosen.getParent(), directory.path(), config.getParent());
            try (SqliteVault.Verified verified = SyncJoin.find(syncFolder.resolve(exchangeName), file, epoch, master,
                    keyFile, kdf, temporary, SyncJoin.MAX_BYTES, steps::beforeRead)) {
                requireNoLockSince(asked.locks());
                directory.putInPlace(verified.payload(), name, () -> {
                });
                placed = true;
                empty(config); // before the first cycle uses it
                steps.placed(directory.fileOf(name));
                DeviceIdentity.forget(config); // what an earlier vault of this name left
                next = SqliteVault.adopt(directory.fileOf(name), kdf, random, lock, true); // closes the lock if that fails
                next.openJoined(verified, syncFolder, exchangeName, label);
                steps.beforeSwitch();
                switchToJoined(next, name, asked, switched);
                return new Joined(verified.label(), verified.publishedAt(), verified.isFromRemoved());
            }
        } catch (JoinChoiceException e) {
            requireNoLockSince(asked.locks()); // it names computers of the vault, which nobody is told after a lock
            throw e;
        } catch (IOException e) {
            throw new VaultStorageException("Cannot read the new vault: " + e.getMessage(), e);
        } finally {
            if (!switched[0]) {
                empty(config);
                takeBack(name, lock, next, placed, config);
            }
            synchronized (this) {
                joining = null;
                if (current != reserved) {
                    reserved = null;
                }
            }
        }
    }

    /** Whoever locked the app expects no open vault after it, so the join ends too. */
    private void requireNoLockSince(long before) {
        if (locks.get() != before) {
            throw new RefusedException(Code.VAULT_STATE, "The app was locked meanwhile",
                    java.util.Map.of("state", State.LOCKED.name()));
        }
    }

    /**
     * Takes the lock of the new vault's name. The current vault has it if it bears that name and is not created yet: then
     * an instance without a lock stands for it, which nobody can create or rename until the join has ended.
     */
    private synchronized VaultLock reserve(String name) {
        if (joining != null || closed) {
            throw new VaultInUseException();
        }
        VaultLock lock;
        if (name.equals(currentName)) {
            if (directory.exists(name)) {
                throw new VaultExistsException(name);
            }
            requireNotReserved();
            SyncSchedule its = schedule;
            lock = current.detachIfNotCreated(); // also discards the recovery code of a creation that was begun
            if (lock == null) {
                throw new VaultExistsException(name); // it was created, and its file is gone
            }
            reserved = new SqliteVault(directory.fileOf(name), kdf, random);
            use(reserved);
            endOf(its);
        } else {
            lock = directory.lockNewName(name);
        }
        joining = name;
        return lock;
    }

    private void requireNotReserved() {
        if (reserved != null && current == reserved) {
            throw new VaultInUseException();
        }
    }

    /** @param switched set once the new vault is the current one: from then on nothing takes it back, whatever fails */
    private synchronized void switchToJoined(SqliteVault next, String name, Moment asked, boolean[] switched) {
        if (closed) {
            throw new VaultInUseException(); // the app ends
        }
        if (visits.get() != asked.visits()) { // what is typed for that vault must not end up in this one
            throw new RefusedException(Code.VAULT_STATE, "Another vault was opened meanwhile",
                    java.util.Map.of("state", State.LOCKED.name()));
        }
        requireNoLockSince(asked.locks()); // one that is announced later waits for this monitor, and locks the new vault
        SqliteVault previous = current;
        SyncSchedule its = schedule;
        use(next);
        currentName = name;
        switched[0] = true;
        visits.incrementAndGet(); // for another join that was asked for meanwhile
        close(previous, its);
        next.startSync();
    }

    private static void empty(Path config) {
        try {
            SqliteVault.pullFolder(config);
        } catch (VaultStorageException e) {
            // copies of encrypted data: the first cycle or the next start empties it
        }
    }

    /** After a join that failed: removes the copy of the snapshot that it made, and gives the lock back. */
    private void takeBack(String name, VaultLock lock, SqliteVault next, boolean placed, Path config) {
        if (next != null) {
            next.lockVault();
        }
        if (lock.isClosed()) { // by an instance that could not be made: nothing is deleted without it
            try {
                lock = VaultLock.acquire(directory.fileOf(name));
            } catch (VaultStorageException | VaultInUseException e) {
                return;
            }
        }
        if (placed) {
            Path file = directory.fileOf(name);
            for (Path one : List.of(file.resolveSibling(file.getFileName() + "-journal"), file)) {
                try {
                    Files.deleteIfExists(one);
                } catch (IOException | SecurityException e) {
                    // then an ordinary vault stays, which opens with the passphrase that was typed
                }
            }
            try {
                DeviceIdentity.forget(config);
            } catch (VaultStorageException e) {
                // they agree with no vault
            }
        }
        if (next != null) {
            next.detachFileLock(); // the same lock
        }
        synchronized (this) {
            if (reserved == null || current != reserved || closed) {
                lock.close();
                return;
            }
            try {
                SqliteVault again = SqliteVault.adopt(directory.fileOf(name), kdf, random, lock, true);
                SyncSchedule its = schedule;
                use(again);
                endOf(its);
            } catch (VaultStorageException | VaultInUseException e) {
                // the name stays reserved: that vault can be created after a restart, never without a lock
            }
        }
    }

    /**
     * Renames a vault. If it is the current one, it stays the current vault under the new
     * name: everything that can fail (the new name exists or is in use) is checked first,
     * with the new name's lock taken; only then is the vault locked (its keys are wiped). Its
     * file lock is held throughout, so no other instance can open it in between. A sync cycle of
     * the current vault ends first; the vault counts as in use if that takes long.
     *
     * @throws VaultNotFoundException   if {@code from} does not exist (or is the current, not yet created vault)
     * @throws VaultExistsException     if {@code to} exists already or is the current vault
     * @throws VaultInUseException      if {@code from} or {@code to} is open in another instance
     * @throws IllegalArgumentException if a name is invalid or both are the same
     */
    public void rename(String from, String to) {
        VaultDirectory.requireValidName(from);
        VaultDirectory.requireNewName(to);
        if (from.equals(to)) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.SAME_NAME,
                    "The new name is the old name");
        }
        SyncSchedule paused = from.equals(currentName) ? schedule : null;
        // without the monitor: a lock must get through meanwhile
        if (paused != null && !paused.suspend(BEFORE_RENAME)) {
            throw new VaultInUseException();
        }
        try {
            renameNow(from, to, paused);
        } finally {
            if (paused != null) {
                paused.resume();
            }
        }
    }

    private synchronized void renameNow(String from, String to, SyncSchedule paused) {
        if (to.equals(currentName)) {
            throw new VaultExistsException(to);
        }
        if (!from.equals(currentName)) {
            directory.rename(from, to);
            return;
        }
        requireNotReserved();
        directory.requireExists(from);
        if (schedule != paused) { // it became the current vault just now
            throw new VaultInUseException();
        }
        VaultLock toLock = directory.lockNewName(to); // may fail: nothing has changed yet
        VaultLock fromLock = current.detachFileLock(); // locks the vault; the file stays locked
        try {
            directory.renameLocked(from, to, fromLock, toLock);
        } catch (RuntimeException | Error e) {
            toLock.close();
            use(SqliteVault.adopt(directory.fileOf(from), kdf, random, fromLock, true));
            endOf(paused);
            throw e;
        }
        use(SqliteVault.adopt(directory.fileOf(to), kdf, random, toLock, true)); // the vault owns the new lock
        endOf(paused);
        currentName = to;
        fromLock.close();
    }

    /** Of an instance without a file lock, whose cycle has ended. */
    private static void endOf(SyncSchedule schedule) {
        schedule.close(java.time.Duration.ZERO, () -> {
        });
    }

    /**
     * Moves a vault into {@code .trash/} (see {@link VaultDirectory#delete}).
     *
     * @return the file in the trash
     * @throws CurrentVaultException  for the current vault
     * @throws VaultNotFoundException if there is no such vault
     * @throws VaultInUseException    if it is open in another instance
     */
    public synchronized Path delete(String name) {
        VaultDirectory.requireValidName(name);
        if (name.equals(currentName)) {
            throw new CurrentVaultException(name);
        }
        return directory.delete(name);
    }

    /**
     * Moves a merged conflict copy into {@code .trash/} (see {@link VaultDirectory#trashConflictCopy}), never
     * the current vault's own file under another spelling of its name.
     *
     * @return the file in the trash
     * @throws IllegalArgumentException       if it is the current vault, or does not exist
     * @throws VaultInUseException            if an instance has it open
     * @throws CopyUnfinishedException        if there is a hot journal next to it
     * @throws UnfinishedTransactionException if there is one next to the vault it is under another name
     * @throws CopyChangedException           if it is not the file that was merged
     */
    public synchronized Path trashCopy(Path copy, String sha256) {
        Path open = directory.fileOf(currentName);
        try {
            if (Files.exists(copy) && Files.exists(open) && Files.isSameFile(copy, open)) {
                throw new IllegalArgumentException("That is the vault itself: choose a copy of it.");
            }
        } catch (IOException e) {
            throw new VaultStorageException("Cannot read " + copy + ": " + e.getMessage(), e);
        }
        return directory.trashConflictCopy(copy, sha256);
    }

    /**
     * Writes a consistent copy of a vault (also the current one, locked or unlocked) into
     * {@code targetDirectory} (see {@link VaultDirectory#backup}).
     *
     * @return the backup file
     */
    public synchronized Path backup(String name, Path targetDirectory) {
        return directory.backup(name, targetDirectory);
    }

    private void switchTo(String name) {
        SqliteVault next = SqliteVault.open(directory.fileOf(name), kdf, random); // may throw: nothing changed yet
        SqliteVault previous = current;
        SyncSchedule its = schedule;
        use(next);
        currentName = name;
        close(previous, its);
    }

    /** Wipes the keys at once; the file lock is released when no sync cycle runs any more, if need be later. */
    private static void close(SqliteVault vault, SyncSchedule schedule) {
        vault.lockVault();
        schedule.close(BEFORE_CLOSE, vault::close);
    }

    @Override
    public synchronized void close() {
        closed = true;
        close(current, schedule);
    }

    // ---- VaultService: delegates to the current vault ----

    @Override
    public synchronized State state() {
        return current.state();
    }

    @Override
    public synchronized int tooNewFormat() {
        return current.tooNewFormat();
    }

    @Override
    public synchronized KdfParameters kdfParameters() {
        return current.kdfParameters();
    }

    @Override
    public synchronized boolean requiresKeyFile() {
        return current.requiresKeyFile();
    }

    @Override
    public synchronized void create(Secret master, KeyFile keyFile, RecoveryConfirmation confirmation) {
        requireNotReserved();
        current.create(master, keyFile, confirmation);
        visits.incrementAndGet();
    }

    @Override
    public synchronized RecoveryCodeOffer offerRecoveryCode(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        requireNotReserved();
        return current.offerRecoveryCode(reEntry);
    }

    @Override
    public synchronized RecoveryCodeOffer offerRekey(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile,
                                                     boolean removeOtherSlots)
            throws WrongMasterException, WrongKeyFileException {
        return current.offerRekey(reEntry, newMaster, newKeyFile, removeOtherSlots);
    }

    @Override
    public synchronized RekeyOutcome rekey(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile,
                                           boolean removeOtherSlots, RecoveryConfirmation confirmation)
            throws WrongMasterException, WrongKeyFileException {
        RekeyOutcome outcome = current.rekey(reEntry, newMaster, newKeyFile, removeOtherSlots, confirmation);
        schedule.syncNow(); // until the folder has it, the other computers go on under the former key
        return outcome;
    }

    @Override
    public synchronized Optional<RotationList> rotation() {
        return current.rotation();
    }

    @Override
    public synchronized Optional<RotationList.Summary> rotationSummary() {
        return current.rotationSummary();
    }

    @Override
    public synchronized void rotationDone(UUID id) {
        current.rotationDone(id);
    }

    @Override
    public synchronized EntryDetails keepConflictVersion(UUID id) {
        return current.keepConflictVersion(id);
    }

    @Override
    public synchronized void deleteConflictVersion(UUID id) {
        current.deleteConflictVersion(id);
    }

    @Override
    public synchronized MergeOutcome mergeCopy(Path copy) {
        return current.mergeCopy(copy);
    }

    @Override
    public synchronized ForgetOutcome forgetBeforeRekey(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        return current.forgetBeforeRekey(reEntry);
    }

    @Override
    public synchronized void commitRecoveryCode(RecoveryConfirmation confirmation) {
        current.commitRecoveryCode(confirmation);
    }

    @Override
    public synchronized RecoveryCodeOffer startRecovery(char[] code) throws WrongRecoveryCodeException {
        RecoveryCodeOffer offer = current.startRecovery(code);
        visits.incrementAndGet();
        return offer;
    }

    @Override
    public synchronized void finishRecovery(Secret newMaster, KeyFile newKeyFile, RecoveryConfirmation confirmation) {
        current.finishRecovery(newMaster, newKeyFile, confirmation);
    }

    @Override
    public synchronized Optional<RecoveryCodeInfo> recoveryCode() {
        return current.recoveryCode();
    }

    @Override
    public synchronized void unlockVault(Secret master, KeyFile keyFile) throws WrongMasterException, WrongKeyFileException {
        current.unlockVault(master, keyFile);
        visits.incrementAndGet();
    }

    @Override
    public synchronized void setMaster(ReEntry reEntry, Secret newMaster, KeyFile newKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        current.setMaster(reEntry, newMaster, newKeyFile);
    }

    @Override
    public synchronized void verifyReEntry(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        current.verifyReEntry(reEntry);
    }

    @Override
    public synchronized Optional<java.time.Instant> repromptOpenUntil() {
        return current.repromptOpenUntil();
    }

    @Override
    public synchronized int format() {
        return current.format();
    }

    @Override
    public synchronized Optional<ReadOnly> readOnly() {
        return current.readOnly();
    }

    @Override
    public synchronized SlotSummary slots() {
        return current.slots();
    }

    @Override
    public synchronized List<SlotInfo> slotList() {
        return current.slotList();
    }

    @Override
    public synchronized SlotInfo removeDeviceSlot(ReEntry reEntry, String id) throws WrongMasterException, WrongKeyFileException {
        return current.removeDeviceSlot(reEntry, id);
    }

    @Override
    public void lockVault() {
        announceLock();
        lockNow();
    }

    private synchronized void lockNow() {
        current.lockVault();
    }

    @Override
    public void announceLock() {
        locks.incrementAndGet(); // here, since no lock follows if the current vault holds nothing to wipe
        current.announceLock();
    }

    @Override
    public void syncBeforeLock() {
        schedule.finish(BEFORE_LOCK);
    }

    @Override
    public synchronized List<Entry> entries() {
        return current.entries();
    }

    @Override
    public synchronized Entry add(EntryDraft draft, PasswordPolicy policy) {
        return current.add(draft, policy);
    }

    @Override
    public synchronized Entry addStored(EntryDraft draft, char[] password) {
        return current.addStored(draft, password);
    }

    @Override
    public synchronized List<Entry> duplicatesOf(String site, String username) {
        return current.duplicatesOf(site, username);
    }

    @Override
    public synchronized ImportOutcome importAll(List<ImportItem> items, DuplicateMode mode) {
        return current.importAll(items, mode);
    }

    @Override
    public synchronized Entry importToken(EntryDraft draft, Token token) {
        return current.importToken(draft, token);
    }

    @Override
    public synchronized Entry importToken(EntryDraft draft, Token token, ReEntry.Master master)
            throws WrongMasterException, WrongKeyFileException {
        return current.importToken(draft, token, master);
    }

    @Override
    public synchronized Entry update(UUID id, EntryDraft draft) {
        return current.update(id, draft);
    }

    @Override
    public synchronized Entry update(UUID id, EntryDraft draft, EntryDraft was) {
        return current.update(id, draft, was);
    }

    @Override
    public synchronized Entry rotate(UUID id, PasswordPolicy policy) {
        return current.rotate(id, policy);
    }

    @Override
    public synchronized Entry setStoredPassword(UUID id, char[] password) {
        return current.setStoredPassword(id, password);
    }

    @Override
    public synchronized void delete(UUID id) {
        current.delete(id);
    }

    @Override
    public synchronized EntryExport exportOf(UUID id) {
        return current.exportOf(id);
    }

    @Override
    public synchronized EntryDetails details(UUID id) {
        return current.details(id);
    }

    @Override
    public synchronized EntryDetails createEntry(EntryContent content, List<FieldDraft> fields) {
        return current.createEntry(content, fields);
    }

    @Override
    public synchronized Entry createLogin(EntryContent content, List<FieldDraft> fields, PasswordPolicy policy) {
        return current.createLogin(content, fields, policy);
    }

    @Override
    public synchronized Entry createStoredLogin(EntryContent content, List<FieldDraft> fields, char[] password) {
        return current.createStoredLogin(content, fields, password);
    }

    @Override
    public synchronized EntryDetails editEntry(UUID id, EntryContent content) {
        return current.editEntry(id, content);
    }

    @Override
    public synchronized EntryDetails editEntry(UUID id, EntryContent content,
                                               java.util.function.Predicate<EntryDetails> unchanged) {
        return current.editEntry(id, content, unchanged);
    }

    @Override
    public synchronized EntryDetails addField(UUID id, FieldDraft field) {
        return current.addField(id, field);
    }

    @Override
    public synchronized EntryDetails updateField(UUID id, UUID fieldId, FieldDraft field) {
        return current.updateField(id, fieldId, field);
    }

    @Override
    public synchronized EntryDetails updateField(UUID id, UUID fieldId, FieldDraft field,
                                                 java.util.function.Predicate<EntryField> unchanged) {
        return current.updateField(id, fieldId, field, unchanged);
    }

    @Override
    public synchronized EntryDetails removeField(UUID id, UUID fieldId) {
        return current.removeField(id, fieldId);
    }

    @Override
    public synchronized EntryDetails removeField(UUID id, UUID fieldId,
                                                 java.util.function.Predicate<EntryField> unchanged) {
        return current.removeField(id, fieldId, unchanged);
    }

    @Override
    public synchronized EntryDetails reorderFields(UUID id, List<UUID> order) {
        return current.reorderFields(id, order);
    }

    @Override
    public synchronized EntryDetails reorderFields(UUID id, List<UUID> order, List<UUID> was) {
        return current.reorderFields(id, order, was);
    }

    @Override
    public synchronized Password fieldValue(UUID id, UUID fieldId) {
        return current.fieldValue(id, fieldId);
    }

    @Override
    public synchronized app.hatchlock.otp.Totp.Code oneTimeCode(UUID id, UUID fieldId, java.time.Instant at) {
        return current.oneTimeCode(id, fieldId, at);
    }

    @Override
    public synchronized HostIndex hostIndex() {
        return current.hostIndex();
    }

    @Override
    public synchronized long unlockSerial() {
        return current.unlockSerial();
    }

    @Override
    public synchronized boolean browserAccess() {
        return current.browserAccess();
    }

    @Override
    public synchronized void setBrowserAccess(boolean enabled) {
        current.setBrowserAccess(enabled);
    }

    @Override
    public synchronized BridgeLogin bridgeLogin(UUID id) {
        return current.bridgeLogin(id);
    }

    @Override
    public synchronized List<BridgeItem> bridgeItems(String kind, int limit) {
        return current.bridgeItems(kind, limit);
    }

    @Override
    public synchronized BridgeItem bridgeItem(UUID id, String kind) {
        return current.bridgeItem(id, kind);
    }

    @Override
    public synchronized BridgeFields bridgeFields(UUID id, String kind, java.util.Set<String> roles, boolean granted) {
        return current.bridgeFields(id, kind, roles, granted);
    }

    @Override
    public synchronized boolean bridgeHistoryFull(UUID id) {
        return current.bridgeHistoryFull(id);
    }

    @Override
    public synchronized boolean bridgeGenerated(UUID id) {
        return current.bridgeGenerated(id);
    }

    @Override
    public synchronized Password bridgePassword(UUID id, boolean granted) {
        return current.bridgePassword(id, granted);
    }

    @Override
    public synchronized Password bridgeCode(UUID id, boolean granted, java.time.Instant at) {
        return current.bridgeCode(id, granted, at);
    }

    @Override
    public synchronized BridgeCode bridgeTotp(UUID id, boolean granted, java.time.Instant at) {
        return current.bridgeTotp(id, granted, at);
    }

    @Override
    public synchronized boolean cardNumberHint() {
        return current.cardNumberHint();
    }

    @Override
    public synchronized CardNumberHintChange setCardNumberHint(boolean enabled) {
        return current.setCardNumberHint(enabled);
    }

    @Override
    public synchronized PasswordHealth passwordHealth(app.hatchlock.health.BreachList breaches) {
        return current.passwordHealth(breaches);
    }

    @Override
    public synchronized int bridgeHealth(UUID id) {
        return current.bridgeHealth(id);
    }

    @Override
    public synchronized boolean bridgeHealthUnavailable() {
        return current.bridgeHealthUnavailable();
    }

    @Override
    public synchronized void markBridgeWritten(UUID id) {
        current.markBridgeWritten(id);
    }

    @Override
    public synchronized long healthPassCost() {
        return current.healthPassCost();
    }

    @Override
    public synchronized TagRename renameTag(String from, String to) {
        return current.renameTag(from, to);
    }

    @Override
    public synchronized List<AttachmentInfo> attachments(UUID id) {
        return current.attachments(id);
    }

    @Override
    public synchronized AttachmentInfo attach(UUID id, String name, byte[] content) {
        return current.attach(id, name, content);
    }

    @Override
    public synchronized byte[] attachment(UUID id, UUID attachmentId) {
        return current.attachment(id, attachmentId);
    }

    @Override
    public synchronized int attachmentInto(UUID id, UUID attachmentId, byte[] buffer) {
        return current.attachmentInto(id, attachmentId, buffer);
    }

    @Override
    public synchronized long attachmentRoom() {
        return current.attachmentRoom();
    }

    @Override
    public synchronized void checkAttach(UUID id, long minSize) {
        current.checkAttach(id, minSize);
    }

    @Override
    public synchronized void detach(UUID id, UUID attachmentId) {
        current.detach(id, attachmentId);
    }

    @Override
    public synchronized Entry moveToTrash(UUID id) {
        return current.moveToTrash(id);
    }

    @Override
    public synchronized Entry restore(UUID id) {
        return current.restore(id);
    }

    @Override
    public synchronized List<Entry> trash() {
        return current.trash();
    }

    @Override
    public synchronized Password password(UUID id) {
        return current.password(id);
    }

    @Override
    public synchronized Password previousPassword(UUID id, int index) {
        return current.previousPassword(id, index);
    }
}
