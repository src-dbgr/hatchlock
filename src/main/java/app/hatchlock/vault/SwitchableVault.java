package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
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
        current.create(master, keyFile, confirmation);
    }

    @Override
    public synchronized RecoveryCodeOffer offerRecoveryCode(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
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
        return current.rekey(reEntry, newMaster, newKeyFile, removeOtherSlots, confirmation);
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
        return current.startRecovery(code);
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
