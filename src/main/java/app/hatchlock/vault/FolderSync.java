package app.hatchlock.vault;

import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.SyncSetupException;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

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
     */
    public record Outcome(String problem, String detail, int added, int updated, int removed, int copies,
                          List<String> settings, boolean published, boolean more, List<Refused> refused,
                          List<String> notDownloaded) {
    }

    /**
     * @param file the name in the folder, which anyone who can write there chose
     * @param why  a name of {@code ExchangeFolder.Status} or {@code SnapshotsOutcome.Verdict}
     */
    public record Refused(String file, String why) {
    }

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

    public FolderSync(SqliteVault vault) {
        this(vault, InstantSource.system(), Thread::sleep);
    }

    FolderSync(SqliteVault vault, InstantSource clock, Pause pause) {
        this.vault = vault;
        this.cycle = new SyncCycle(vault, clock);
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
     * @param waits told once if this computer's own file cannot be read, before {@link SyncCycle#OWN_UNREAD} is waited for
     * @throws RefusedException       {@link Code#SYNC_OFF} if this computer does not sync the vault
     * @throws VaultReadOnlyException if the vault may not be written
     * @throws VaultStorageException  if this computer's files cannot be read or written
     */
    public Outcome now(Runnable waits) {
        vault.requireSynced();
        vault.deleteTemporaryFiles(); // what a sync that was killed left
        List<SyncCycle.Report> reports = new ArrayList<>();
        int cycles = 0;
        do {
            reports.addAll(patiently(cycle::runAsked, waits));
        } while (reports.getLast().problem() == null && reports.getLast().more() && ++cycles < MAX_CYCLES);
        return outcome(reports);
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
        return outcome(patiently(() -> cycle.leave(token), waits));
    }

    /**
     * Repeats it while this computer's own file cannot be read: only after {@link SyncCycle#OWN_UNREAD} may a cycle publish
     * over it, and the next command would begin to count anew.
     */
    private List<SyncCycle.Report> patiently(Supplier<SyncCycle.Report> run, Runnable waits) {
        List<SyncCycle.Report> reports = new ArrayList<>(List.of(report(run)));
        Instant end = clock.instant().plus(SyncCycle.OWN_UNREAD).plus(LOOK_AGAIN);
        while (reports.getLast().problem() == SyncCycle.Problem.OWN_FILE_UNREAD && clock.instant().isBefore(end)) {
            if (reports.size() == 1) {
                waits.run();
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

    /**
     * Marks another computer as removed ({@link SqliteVault#removeDevice}); {@link #now} before it takes that computer's last
     * changes in, and after it tells the others.
     */
    public void removeDevice(ReEntry reEntry, String id) throws WrongMasterException, WrongKeyFileException {
        vault.requireSynced();
        vault.removeDevice(reEntry, id);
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

    private static Outcome outcome(List<SyncCycle.Report> reports) {
        SnapshotsOutcome merged = null;
        boolean published = false;
        List<Refused> refused = new ArrayList<>();
        for (SyncCycle.Report report : reports) {
            if (report.merged() != null) {
                merged = merged == null ? report.merged() : merged.and(report.merged());
            }
            published |= report.published();
            report.refused().forEach(file -> refused.add(new Refused(file.name(), file.why().name())));
        }
        SyncCycle.Report last = reports.getLast();
        return new Outcome(last.problem() == null ? null : last.problem().name(), last.detail(),
                merged == null ? 0 : merged.added(), merged == null ? 0 : merged.updated(),
                merged == null ? 0 : merged.removed(), merged == null ? 0 : merged.copies().size(),
                merged == null ? List.of() : merged.settings(), published, last.more() || last.tooMany(),
                List.copyOf(refused), List.copyOf(last.notDownloaded()));
    }
}
