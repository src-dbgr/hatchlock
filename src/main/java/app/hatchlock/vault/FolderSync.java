package app.hatchlock.vault;

import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.SyncSetupException;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The folder sync of one open vault for a command that ends (concept folder-sync 9.4): every call does its work before it
 * returns, on the caller's thread, while the app leaves it to {@link SyncSchedule}. A folder that hangs holds the caller.
 * <p>
 * Only for a vault whose cycles nobody else runs: one of {@link SqliteVault#open}, whose file lock keeps other processes
 * out, without {@link SqliteVault#syncEvents}. Used by one thread.
 */
public final class FolderSync {

    /** A cycle that could not take everything in is followed by another, but not for ever. */
    private static final int MAX_CYCLES = 16;

    /**
     * What a sync did.
     *
     * @param problem       the name of the reason why not everything is synced, as in {@link SyncOverview#problem}; null if all is
     * @param detail        more about it, for a person who looks for the cause; null without a problem
     * @param added         entries that other computers brought, conflict copies not counted
     * @param updated       entries whose content another computer's version replaced
     * @param removed       entries that another computer had deleted for good
     * @param copies        how many entries were changed on two computers, so that both versions are kept
     * @param settings      settings that another computer's value replaced ({@code cardNumberHint}, {@code browserAccess})
     * @param published     whether this computer's state was brought into the folder anew
     * @param more          whether files are left for a further sync
     * @param refused       files that were not taken in
     * @param notDownloaded files that the sync service shows but has not downloaded
     * @param unread        other computers' files that could not be read: still being written, or something else has their name
     */
    public record Outcome(String problem, String detail, int added, int updated, int removed, int copies,
                          List<String> settings, boolean published, boolean more, List<Refused> refused,
                          List<String> notDownloaded, List<String> unread) {

        /**
         * Whether everything the others put there is in the vault now. An older state that somebody put back holds nothing
         * new, and neither does a file that is none of this app, unless it has the name of a computer's.
         */
        public boolean isComplete() {
            return problem == null && !more && notDownloaded.isEmpty() && unread.isEmpty()
                    && refused.stream().allMatch(Refused::harmless);
        }
    }

    /**
     * @param file the name in the folder, which anyone who can write there chose
     * @param why      a name of {@code ExchangeFolder.Status} or {@code SnapshotsOutcome.Verdict}, {@code FORMER_KEY}, {@link #OWN_FORMER_KEY} or {@link #OWN_REPLACED}
     * @param harmless whether the vault misses nothing because of it
     */
    public record Refused(String file, String why, boolean harmless) {
    }

    /** A file with another key under an id that this computer used before. Not harmless: a copy of this computer may go on using that id. */
    public static final String OWN_FORMER_KEY = "OWN_FORMER_KEY";

    /** This computer's present file, with the key that the vault had before: the sync that finds it replaces it. */
    public static final String OWN_REPLACED = "OWN_REPLACED";

    /** Waits between two looks at the folder; tests move their clock instead. */
    interface Pause {
        void sleep(Duration time) throws InterruptedException;
    }

    /** Between two looks at this computer's own file while it cannot be read. */
    private static final Duration LOOK_AGAIN = Duration.ofSeconds(10);

    private final SqliteVault vault;
    private final SyncCycle cycle;
    private final InstantSource clock;
    private final Pause pause;
    /** This computer's files of the former key, once a take-over found that they hold nothing that the vault lacks: for this command only. */
    private Set<String> carriedOver = Set.of();
    /** When the running call stops waiting; null before it began to. */
    private Instant waitUntil;

    public FolderSync(SqliteVault vault) {
        this(vault, InstantSource.system(), Thread::sleep);
    }

    FolderSync(SqliteVault vault, InstantSource clock, Pause pause) {
        this(vault, new SyncCycle(vault, clock).forCommand(), clock, pause);
    }

    FolderSync(SqliteVault vault, SyncCycle cycle, InstantSource clock, Pause pause) {
        this.vault = vault;
        this.cycle = cycle;
        this.clock = clock;
        this.pause = pause;
    }

    /** As {@link SwitchableVault#syncDetails}. Does not look into the sync folder. */
    public SyncDetails details() {
        return vault.syncDetails().copiedBy(SyncFolderCheck.copiedBy(vault.file()));
    }

    /**
     * How far it is, without a look at the folder.
     *
     * @param problem     {@code REMOVED}, {@code LEAVING} or {@code READ_ONLY} if this computer cannot sync as it is; else null
     * @param unpublished whether the vault holds anything that is not in this computer's last snapshot. If not, that
     *                    snapshot may still not have reached the folder: only a look there tells
     */
    public record Standing(String problem, boolean unpublished) {
    }

    /** @throws RefusedException {@link Code#SYNC_OFF} if this computer does not sync the vault */
    public Standing standing() {
        vault.requireSynced();
        try {
            return new Standing(null, vault.syncView().unpublished());
        } catch (SyncSetupException e) {
            return new Standing(e.problem().name(), false);
        } catch (VaultReadOnlyException e) {
            return new Standing(SyncCycle.Problem.READ_ONLY.name(), false);
        }
    }

    /** Whether a sync found a file with an unknown key that the user has not decided about: another computer may have re-keyed the vault. */
    public boolean isPausedByAnotherKey() {
        return !pausing().isEmpty();
    }

    /** The files with an unknown key that pause the sync, as the last one found them. Does not look into the folder. */
    public List<SyncDetails.Pausing> pausing() {
        vault.requireSynced();
        List<String> computers = vault.syncDetails().devices().stream().map(SyncDetails.Device::id).toList();
        return vault.strangers().stream().map(one -> new SyncDetails.Pausing(one.id(), one.file(), computers.stream()
                .filter(id -> ExchangeFolder.nameOf(id).equals(one.file())).findFirst().orElse(null))).toList();
    }

    /** What became of the wish to ignore a file. */
    public enum Ignored {
        /** It is ignored as long as its content stays the same. */
        DONE,
        /** It could not be read, so it pauses nothing now, but does so again when it is found. */
        UNREADABLE,
        /** The file is another one by now, which pauses the sync. */
        ANOTHER,
        /** Nobody could look into the folder: the outcome says why. */
        NOT_LOOKED_AT,
        /** This computer learned that it was removed: nothing pauses it any more. */
        ENDED
    }

    /** @param outcome of the sync that did it */
    public record IgnoreOutcome(Ignored ignored, Outcome outcome) {
    }

    /**
     * Ignores a file that pauses the sync from now on, as long as its content stays the same (concept folder-sync 7.2), and syncs as
     * {@link #now}.
     *
     * @param file one of {@link #pausing}
     */
    public IgnoreOutcome ignore(SyncDetails.Pausing file, Runnable waits) {
        vault.requireSynced();
        List<String> before = vault.ignoredFiles();
        Outcome outcome = ignoreAndSync(file.id(), waits);
        if (standing().problem() != null) {
            return new IgnoreOutcome(Ignored.ENDED, outcome);
        }
        List<SyncDetails.Pausing> left = pausing();
        return new IgnoreOutcome(left.stream().anyMatch(one -> one.id().equals(file.id())) ? Ignored.NOT_LOOKED_AT
                : left.stream().anyMatch(one -> one.file().equals(file.file())) ? Ignored.ANOTHER
                : vault.ignoredFiles().equals(before) ? Ignored.UNREADABLE : Ignored.DONE, outcome);
    }

    private Outcome ignoreAndSync(String id, Runnable waits) {
        List<SyncCycle.Report> reports = new ArrayList<>(reports(waits)); // the first cycle of an unlock drops every wish from before it
        if (standing().problem() == null && pausing().stream().anyMatch(one -> one.id().equals(id))) {
            cycle.ignore(Set.of(id));
            reports.addAll(reports(waits));
        }
        return outcome(reports);
    }

    // ---- the re-key of another computer (concept folder-sync 7.2, 7.3); as in SwitchableVault, on the caller's thread

    /** As {@link SwitchableVault#verifyForRekeyed}: before {@link #takeOverRekey} and {@link #keepOwnRekey}. */
    public void verifyForRekeyed(ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        vault.requireSynced();
        vault.verifyForRekeyed(vault.syncToken(), reEntry);
    }

    /** As {@link SwitchableVault#previewRekey}. */
    public CatchUpPreview previewRekey(String file, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        vault.requireSynced();
        return SyncCatchUp.preview(vault, file, master, keyFile, formerKeyFile);
    }

    /** As {@link SwitchableVault#takeOverRekey}, but without a sync. */
    public CatchUpOutcome takeOverRekey(CatchUpPreview.Shown shown, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        vault.requireSynced();
        String own = vault.ownFile();
        CatchUpOutcome outcome = SyncCatchUp.take(vault, shown, master, keyFile, formerKeyFile);
        if (outcome.earlier().isEmpty() && (outcome.formerId() != null || own.equals(vault.ownFile()))) {
            carriedOver = Set.of(own);
        }
        return outcome;
    }

    /** As {@link SwitchableVault#keepOwnRekey}, but without a sync. */
    public void keepOwnRekey(CatchUpPreview.Shown shown, Secret master, KeyFile keyFile, KeyFile formerKeyFile)
            throws WrongMasterException, WrongKeyFileException {
        vault.requireSynced();
        SyncCatchUp.keepOwn(vault, shown, master, keyFile, formerKeyFile);
    }

    /** The unlock methods of other computers that wait for the user ({@link SqliteVault#heldSlotChanges}). */
    public List<HeldSlotChange> heldSlotChanges() {
        vault.requireSynced();
        return vault.heldSlotChanges();
    }

    /** The other computers that the user has not confirmed on this one ({@link SqliteVault#newDevices}). */
    public List<SyncDetails.NewDevice> newDevices() {
        vault.requireSynced();
        return vault.newDevices();
    }

    /** As {@link SwitchableVault#masterAtUnlock}. */
    public String masterAtUnlock() {
        SqliteVault.MasterAtUnlock found = vault.masterAtUnlock();
        return found == null ? null : found.name();
    }

    /**
     * Takes in what the other computers put into the folder, and brings this vault's changes there.
     *
     * @param waits told once if a file cannot be read yet, before {@link SyncCycle#OWN_UNREAD} is waited for
     * @throws RefusedException       {@link Code#SYNC_OFF} if this computer does not sync the vault
     * @throws VaultReadOnlyException if the vault may not be written
     * @throws VaultStorageException  if this computer's files cannot be read or written
     */
    public Outcome now(Runnable waits) {
        return outcome(reports(waits));
    }

    private List<SyncCycle.Report> reports(Runnable waits) {
        vault.requireSynced();
        vault.deleteTemporaryFiles(); // what a sync that was killed left
        List<SyncCycle.Report> reports = new ArrayList<>();
        int cycles = 0;
        waitUntil = null;
        do {
            reports.addAll(patiently(cycle::runAsked, true, waits));
        } while (reports.getLast().problem() == null && reports.getLast().more() && ++cycles < MAX_CYCLES);
        return reports;
    }

    /**
     * What a set-up through a folder should tell the user first. May take as long as the folder does; makes nothing.
     *
     * @param present    the vault's folder that it syncs through already; null if it does not sync
     * @param others     the names of other computers that sync the vault, as far as this vault knows; also if this one does not
     * @param isOwn      whether the chosen sync folder itself holds snapshots, so that it is a vault's own folder
     * @param hasFiles   whether the vault's folder in it holds any
     */
    public record Look(Path present, List<String> others, boolean isOwn, boolean hasFiles) {
    }

    public Look look(Path syncFolder, String exchange) {
        SyncDetails details = vault.syncDetails();
        return new Look(details.folder() == null ? null : Path.of(details.folder()).resolve(details.exchange()),
                vault.otherDevices(), holdsSnapshots(syncFolder), holdsSnapshots(syncFolder.resolve(exchange)));
    }

    private static boolean holdsSnapshots(Path folder) {
        try (Stream<Path> files = Files.list(folder)) {
            return files.limit(4096).anyMatch(file -> ExchangeFolder.isLikeSnapshot(file.getFileName().toString()));
        } catch (IOException | UncheckedIOException | SecurityException e) {
            return false; // the set-up says what is wrong with it
        }
    }

    /**
     * Syncs the vault through a folder from now on, as {@link SwitchableVault#setUpSync}; {@link #now} then does the first
     * sync.
     *
     * @return false if it does already, through this folder and under this name: then nothing was changed
     * @throws SyncSetupException    if the folder, the label or the vault does not allow it
     * @throws VaultStorageException if it cannot be saved
     */
    public boolean enable(Path syncFolder, String exchange, String label) {
        SqliteVault.SetUp setUp = vault.beginSetUp(exchange, label);
        Path folder = setUp.checkFolder(syncFolder);
        if (vault.syncsWellThrough(folder, exchange)) {
            return false; // every set-up takes one of the 32 places in the registry for good
        }
        vault.setUpSync(setUp, folder);
        return true;
    }

    /**
     * Stops the sync on this computer after a last one that tells the others (concept folder-sync 8.3). The vault stays.
     *
     * @param waits as in {@link #now}
     * @return with a problem if it did not get that far: this computer then still syncs
     * @throws RefusedException {@link Code#SYNC_OFF} if this computer does not sync the vault
     */
    public Outcome leave(Runnable waits) {
        vault.requireSynced();
        vault.deleteTemporaryFiles();
        long token = vault.syncToken();
        waitUntil = null;
        List<SyncCycle.Report> reports = patiently(() -> cycle.leave(token), false, waits);
        return outcome(reports);
    }

    /**
     * Repeats it while this computer's own file cannot be read: only after {@link SyncCycle#OWN_UNREAD} may a cycle publish
     * over it, and the next command would begin to count anew. And, unless it is a leave, while another one's file is being
     * written. All waiting of one call together ends after that time.
     */
    private List<SyncCycle.Report> patiently(Supplier<SyncCycle.Report> run, boolean forOthers, Runnable waits) {
        List<SyncCycle.Report> reports = new ArrayList<>(List.of(report(run)));
        while (reports.getLast().problem() == SyncCycle.Problem.OWN_FILE_UNREAD
                || forOthers && reports.getLast().problem() == null && cycle.isFileChanging()) {
            if (waitUntil == null) {
                waitUntil = clock.instant().plus(SyncCycle.OWN_UNREAD).plus(LOOK_AGAIN);
                waits.run();
            }
            if (!clock.instant().isBefore(waitUntil)) {
                break;
            }
            try {
                pause.sleep(LOOK_AGAIN);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            reports.add(report(run));
        }
        return reports;
    }

    /** Whether the last {@link #now} found this computer's file and the vault holds what is in it. */
    public boolean hasTakenIn(String id) {
        return cycle.takenIn().contains(id);
    }

    /**
     * Marks another computer as removed ({@link SqliteVault#removeDevice}); {@link #now} before it takes that computer's last
     * changes in, and after it tells the others.
     */
    public void removeDevice(ReEntry reEntry, String id) throws WrongMasterException, WrongKeyFileException {
        vault.requireSynced();
        try {
            vault.removeDevice(reEntry, id);
        } catch (SlotChangeException e) { // no room to bring the vault up to date first
            throw new IllegalStateException(e.getMessage() + ". Nothing was removed", e);
        }
    }

    /** An error that no rule foresees becomes a problem, as in {@link SyncSchedule}: what earlier cycles did is told all the same. */
    private static SyncCycle.Report report(Supplier<SyncCycle.Report> run) {
        try {
            return run.get();
        } catch (RefusedException | VaultReadOnlyException | VaultStorageException e) {
            throw e;
        } catch (RuntimeException e) {
            return new SyncCycle.Report(SyncCycle.Problem.UNEXPECTED, e.toString(), List.of(), null, false, false, List.of(), false);
        }
    }

    /**
     * Stops it without a look at the folder: the others may miss the last changes, and keep this computer in their lists.
     *
     * @throws RefusedException {@link Code#SYNC_OFF} if this computer does not sync the vault
     */
    public void leaveAtOnce() {
        vault.requireSynced();
        vault.forgetSync(vault.syncToken());
    }

    private Outcome outcome(List<SyncCycle.Report> reports) {
        SnapshotsOutcome merged = null;
        boolean published = false;
        List<Refused> refused = new ArrayList<>();
        Set<String> removed = filesOfRemoved();
        Set<String> former = vault.formerOwnFiles();
        String present = vault.ownFile();
        for (SyncCycle.Report report : reports) {
            if (report.merged() != null) {
                merged = merged == null ? report.merged() : merged.and(report.merged());
            }
            published |= report.published();
            report.refused().stream().filter(file -> !removed.contains(file.name())
                    && !(carriedOver.contains(file.name()) && isOfAnotherKey(file))).forEach(file -> refused.add(
                    isOfAnotherKey(file) && file.name().equals(present) ? new Refused(file.name(), OWN_REPLACED, false)
                            : former.contains(file.name()) && isOfAnotherKey(file) ? new Refused(file.name(), OWN_FORMER_KEY, false)
                            : new Refused(file.name(), file.why().name(), isHarmless(file))));
        }
        SyncCycle.Report last = reports.getLast();
        return new Outcome(last.problem() == null ? null : last.problem().name(), last.detail(),
                merged == null ? 0 : merged.added(), merged == null ? 0 : merged.updated(),
                merged == null ? 0 : merged.removed(), merged == null ? 0 : merged.copies().size(),
                merged == null ? List.of() : merged.settings(), published, last.more() || last.tooMany(),
                List.copyOf(refused), withoutOwn(ofActiveComputers(last.notDownloaded()), published), ofActiveComputers(cycle.unread()));
    }

    /** This computer's file may have been listed as not downloaded right before it was written anew. */
    private List<String> withoutOwn(List<String> files, boolean published) {
        String own = vault.ownFile();
        return published ? files.stream().filter(file -> !file.equals(own)).toList() : files;
    }

    /** Without those of computers that were removed, whose files nobody reads. */
    private List<String> ofActiveComputers(List<String> files) {
        if (files.isEmpty()) {
            return files;
        }
        Set<String> removed = filesOfRemoved();
        return files.stream().filter(file -> !removed.contains(file)).toList();
    }

    private Set<String> filesOfRemoved() {
        return vault.removedDevices().stream().map(ExchangeFolder::nameOf).collect(Collectors.toSet());
    }

    private static boolean isOfAnotherKey(SyncCycle.Refused file) {
        return file.why() == SyncDetails.DeviceFile.FORMER_KEY || file.why() == ExchangeFolder.Status.OTHER_EPOCH;
    }

    private static boolean isHarmless(SyncCycle.Refused file) {
        return switch ((Object) file.why()) {
            case SnapshotsOutcome.Verdict.OLDER, SnapshotsOutcome.Verdict.OWN_OLDER,
                 SnapshotsOutcome.Verdict.MERGED_IMPLAUSIBLE -> true;
            // one with another key that the user has not decided about is a problem of its own
            case ExchangeFolder.Status.NOT_A_SNAPSHOT, ExchangeFolder.Status.NOT_REGULAR, ExchangeFolder.Status.OTHER_EPOCH,
                 SyncDetails.DeviceFile.FORMER_KEY ->
                    !file.name().matches("[0-9a-f]{8}\\.hlsync");
            default -> false;
        };
    }
}
