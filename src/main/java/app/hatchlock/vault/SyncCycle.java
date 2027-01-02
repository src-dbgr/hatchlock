package app.hatchlock.vault;

import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.ExchangeFolder.Pulled;
import app.hatchlock.sync.Sequences;
import app.hatchlock.sync.Sequences.Publish;
import app.hatchlock.sync.Stranger;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.vault.SnapshotsOutcome.Verdict;
import app.hatchlock.vault.SqliteVault.SyncView;
import app.hatchlock.vault.SyncDetails.DeviceFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Syncs one vault through its exchange folder, a cycle at a time (concept folder-sync 3.4): takes the new snapshots of
 * the other devices, merges them, then publishes this device's own if the others may lack anything. The order is a rule:
 * merge, bring the registry up to date, publish.
 * <p>
 * Between cycles it remembers, in memory only, what became of each file. The app's JVM never frees memory and anyone who
 * can write the folder can fill it, so a cycle that finds nothing new must cost next to nothing: a name whose size and
 * time stayed the same is not opened, whatever failed waits longer each time, and every table is bounded. A restart
 * forgets it all, which costs reading each file once more.
 * <p>
 * One per vault, used by one thread at a time. The folder may be slow: it is never used under the vault's monitor. The
 * caller lets the cycle end before it closes the vault, whose lock keeps another process from publishing meanwhile (if
 * it does not, nothing more is put into the folder once the vault is locked). A lock of the vault during a cycle ends it with the {@link RefusedException} of the vault's state, and nothing is lost.
 */
final class SyncCycle {

    /** Read from the folder in one cycle; the rest waits for the next. */
    static final long CYCLE_BYTES = 512L << 20;
    /** Read within an hour of files that turned out to have a wrong tag. */
    static final long WRONG_TAG_BYTES = 1L << 30;
    /** Files opened within an hour that are not under a registered device's name: even a header costs memory. */
    static final int OTHERS_OPENED = 256;
    /** How long this device's own file may stay unread before an edit is published all the same. */
    static final Duration OWN_UNREAD = Duration.ofMinutes(2);
    /** This device's own file is checked in full at most this often, since anyone can touch it. */
    static final Duration OWN_VERIFIED = Duration.ofMinutes(10);
    private static final long LARGEST_FILE = Envelope.MAX_PAYLOAD + Envelope.MAX_HEADER + Envelope.TAG;
    /** What a cycle that finds nothing new allocates at most, far from exactly. */
    private static final long IDLE_COST = 4L << 20;
    private static final Duration HOUR = Duration.ofHours(1);
    static final Duration HEARTBEAT = Duration.ofHours(24);
    /** Verdicts and reports kept; more only if a holder of the key makes ever new files. */
    private static final int REMEMBERED = 1024;

    /** Why a cycle did not do everything. */
    enum Problem {
        /** The exchange folder cannot be opened or listed. */
        NO_FOLDER,
        /** This computer was removed from sync on another device. */
        REMOVED,
        /** The user began to stop the sync on this computer, and that is not finished: to be repeated, or set up anew. */
        LEAVING,
        /** Another computer publishes under this one's id: nothing is published until the user decides (3.3). */
        SPLIT,
        /**
         * This device's own file in the folder could not be read yet, or seems to be another computer's under this id
         * while this computer cannot check it: nothing is published over it.
         */
        OWN_FILE_UNREAD,
        /** The app has too little free memory until it is started again. */
        NO_MEMORY,
        /** The vault itself, without any snapshot, breaks a limit or is damaged. */
        VAULT_REFUSED,
        /** The registry has no room for this computer, or the vault's sync state is damaged. */
        REGISTRY,
        /** This device's snapshot is larger than the others accept. */
        TOO_LARGE,
        /** This device's snapshot cannot be made or written into the folder. */
        CANNOT_PUBLISH,
        /** A file on this computer cannot be read or written. */
        LOCAL_FILES,
        /**
         * A file in the folder is, or was, made with a key that this vault never had: another computer may have re-keyed the
         * vault. The others' files are not merged until the user decides, since whoever has the former key could have made
         * them; this computer's edits still go out (concept 7.2).
         */
        OTHER_KEY,
        /** This version, or anyone on this computer, may not write the vault. */
        READ_ONLY,
        /** An error that no rule foresees. */
        UNEXPECTED
    }

    /**
     * A file that was not merged and that has not been reported before.
     *
     * @param device the publisher, null unless the file's tag was right: a name or a header can be forged
     * @param why    a {@link ExchangeFolder.Status} or a {@link Verdict}
     */
    record Refused(String name, String device, Enum<?> why, String reason) {
    }

    /**
     * @param problem       null if the cycle did everything
     * @param detail        for the log; null without a problem
     * @param refused       files that were not merged, each content once
     * @param merged        what the merge did; null if there was none
     * @param published     whether this device's snapshot is in the folder anew
     * @param more          whether a further cycle has work at once
     * @param notDownloaded names that the sync client shows but has not downloaded
     * @param tooMany       whether the folder holds more files than a cycle looks at
     */
    record Report(Problem problem, String detail, List<Refused> refused, SnapshotsOutcome merged, boolean published,
                  boolean more, List<String> notDownloaded, boolean tooMany) {
    }

    /** What only one snapshot has. Kept only of files whose tag was right. */
    private record Key(String device, String epoch, long sequence, String ident) {
        static Key of(Envelope.Header header) {
            return new Key(header.devHex(), header.epochHex(), header.seq(), HexFormat.of().formatHex(header.ident()));
        }
    }

    /** Something that failed is tried again after 1 minute, then twice as long each time, at most an hour. */
    private static final class Backoff {
        private static final Duration FIRST = Duration.ofMinutes(1);
        private Instant until;
        private Duration delay;

        /** A clock that was put back does not make it longer. */
        boolean waits(Instant now) {
            return until != null && now.isBefore(until) && !now.isBefore(until.minus(delay));
        }

        void failed(Instant now) {
            boolean anew = until == null || now.isAfter(until.plus(HEARTBEAT));
            delay = anew ? FIRST : delay.multipliedBy(2).compareTo(HOUR) < 0 ? delay.multipliedBy(2) : HOUR;
            until = now.plus(delay);
        }

        void reset() {
            until = null;
        }
    }

    /** What is known of a name in the folder. */
    private static final class Name {
        /** The file as it was listed when it was last read; its number and content may be another one's by now. */
        private ExchangeFolder.Entry file;
        /** The snapshot with a final verdict that has this name; null if the file failed or waits. */
        private Key settled;
        private Instant readAt;
        private ExchangeFolder.Status status;
        /** For {@code OTHER_EPOCH}: whether the header names a key that this vault had before. */
        private boolean former;
        /** What the header says, of this device's own file only and only while files cannot be read in; anyone may have written it. */
        private Key claimed;
        private final Backoff failures = new Backoff();
        /** Whether the vault could not take the snapshot in that has this name: it waits for another attempt. */
        private boolean refused;
        /** How often this computer could not take the file in. */
        private int localErrors;
        /** The file as it was listed when its header was last looked at for its epoch, and when that was. */
        private ExchangeFolder.Entry looked;
        private Instant lookedAt;
        /** Its header then, if it is a file that the user ignores. */
        private Key ignored;
        /** A file whose header could not be read, and since when that is counted: every run tries again, which costs little. */
        private ExchangeFolder.Entry unseen;
        private Instant unseenAt;

        boolean isCounted(ExchangeFolder.Entry now, Instant at) {
            return now.equals(unseen) && !at.isBefore(unseenAt) && at.isBefore(unseenAt.plus(HOUR));
        }

        boolean isLookedAt(ExchangeFolder.Entry now, Instant at) {
            return now.equals(looked) && !at.isBefore(lookedAt) && at.isBefore(lookedAt.plus(HOUR));
        }

        /**
         * One of a former key costs only a look at its header, and its computer may take the re-key over at any moment: if it changed, it is read at once.
         * The time of a file may come from another computer: after an hour the header is read again all the same.
         */
        boolean waits(ExchangeFolder.Entry now, Instant at) {
            return settled == null && !former ? failures.waits(at)
                    : now.equals(file) && !at.isBefore(readAt) && at.isBefore(readAt.plus(HOUR));
        }
    }

    private final SqliteVault vault;
    private final InstantSource clock;

    /** The unlock, device id and epoch that everything below is about. */
    private long unlocked;
    private String device;
    private String epoch;
    private final Map<String, Name> names = new HashMap<>();
    private final Map<Key, Verdict> verdicts = bounded();
    /** Snapshots with a right tag that could not be merged yet. */
    private final Map<Key, Backoff> waiting = bounded();
    private boolean split;
    /** Whether a snapshot was made that did not get into the folder. After a restart the folder itself tells. */
    private boolean unconfirmed;
    /** While the last cycle runs, the set-up that it ends ({@link SqliteVault#syncToken}). */
    private Long leaving;
    /** The set-up that the running cycle is about: one that hung must publish nothing for a later one. */
    private long token;

    private final Map<Object, Boolean> reported = bounded();
    private final Backoff cycles = new Backoff();
    private final Backoff pulling = new Backoff();
    private String pullDetail;
    private final Backoff publishing = new Backoff();
    /** Publishing again only because the own file is missing or was replaced, which someone may do for ever. */
    private final Backoff repairs = new Backoff();
    private Problem lastProblem;
    private String lastDetail;
    private Problem publishProblem;
    private String publishDetail;
    private Instant crowdedAt;
    private Instant hourSince;
    private long wrongTagBytes;
    private int othersOpened;
    private Instant ownUnreadSince;
    /** Whether the own file was written or changed since it was last read in full: its header may be right and the rest not. */
    private boolean ownUnverified;
    private Instant ownVerifiedAt;
    /** Since files could not be taken in: all of a cycle together may have been too much for the disk. */
    private boolean oneAtATime;
    /** The files that pause the sync, as they are on record; read anew by every run. */
    private List<Stranger> strangers = List.of();
    /** Files that the user wants to be ignored, by {@link Stranger#id}; kept until a cycle looks into the folder. */
    private final Set<String> wishes = new HashSet<>();
    private long cycleBytes = CYCLE_BYTES;
    private long maxWrongTagBytes = WRONG_TAG_BYTES;
    private java.util.function.Consumer<List<Pulled>> beforeMerge = files -> {
    };
    private ReadHook beforeRead = name -> {
    };
    private Runnable beforePublish = () -> {
    };
    private Runnable afterPublish = () -> {
    };

    SyncCycle(SqliteVault vault, InstantSource clock) {
        this.vault = vault;
        this.clock = clock;
    }

    /** Test hook: smaller budgets. */
    void budgetsForTest(long cycle, long wrongTags) {
        cycleBytes = cycle;
        maxWrongTagBytes = wrongTags;
    }

    /** Test hook: what can go wrong on this computer while a file is taken in. */
    @FunctionalInterface
    interface ReadHook {
        void accept(String name) throws IOException;
    }

    /** Test hook: runs before a file is read. */
    void beforeReadForTest(ReadHook hook) {
        beforeRead = hook;
    }

    /** Test hook: gets the files that are about to be merged. */
    void beforeMergeForTest(java.util.function.Consumer<List<Pulled>> hook) {
        beforeMerge = hook;
    }

    /** Test hook: runs between making the snapshot and putting it into the folder. */
    void beforePublishForTest(Runnable hook) {
        beforePublish = hook;
    }

    /** Test hook: runs right after the snapshot got into the folder. */
    void afterPublishForTest(Runnable hook) {
        afterPublish = hook;
    }

    private static <K, V> Map<K, V> bounded() {
        return new LinkedHashMap<>() {
            @java.io.Serial
            private static final long serialVersionUID = 1L;

            @Override
            protected boolean removeEldestEntry(Map.Entry<K, V> eldest) {
                return size() > REMEMBERED;
            }
        };
    }

    /** What the last run did not read of the other devices' files and did not report, since the next cycle will look again. */
    private List<String> unread = List.of();
    private Look look = Look.NOTHING;
    private boolean forCommand;
    private boolean wasPublished;
    private boolean fileChanging;

    /**
     * For a command that ends, which cannot leave anything to a later cycle: whether this computer's last snapshot reached the
     * folder is not taken for granted while its file there cannot be read, as it is by the app, which saw it go out.
     */
    SyncCycle forCommand() {
        forCommand = true;
        return this;
    }

    /**
     * Names in the folder that the last run could not read, without having reported them: files that are just being written,
     * and registered names with something else than a file.
     */
    synchronized List<String> unread() {
        return unread;
    }

    /** Whether one of them is a file that is being written, so that looking again soon helps. */
    synchronized boolean isFileChanging() {
        return fileChanging;
    }

    /**
     * The other devices whose file in the folder is the latest that the vault merged of them, as the last run found it; empty if
     * that did not get so far. A device whose file is absent, unread, refused or an older one is not among them: changes of it may be missing here.
     */
    synchronized Set<String> takenIn() {
        Set<String> found = new HashSet<>();
        look.files().forEach((id, file) -> {
            if (file == DeviceFile.TAKEN_IN) {
                found.add(id);
            }
        });
        return Set.copyOf(found);
    }

    /**
     * What a run found in the folder, for the user.
     *
     * @param files    by the id of every other device in the registry, also of removed ones and of ids that this
     *                 computer used before
     * @param otherKey whether a file under another name seems to be made with a key that this vault never had, or that the user gave
     *                 up, by its header, which anyone can write
     * @param pausing  the files that keep the others' from being merged ({@link Problem#OTHER_KEY})
     */
    record Look(Map<String, DeviceFile> files, boolean otherKey, List<SyncDetails.Pausing> pausing) {
        static final Look NOTHING = new Look(Map.of(), false, List.of());
    }

    /**
     * The user wants these files to be ignored ({@link SyncDetails.Pausing#id}): the next run that gets to look into the folder
     * does so with each that is still the one that was found.
     */
    synchronized void ignore(Set<String> files) {
        wishes.addAll(files);
    }

    /** What the last run found; nothing if it did not get so far. */
    synchronized Look found() {
        return look;
    }

    private void findFiles(SyncView view, ExchangeFolder.Scan scan) {
        Map<String, DeviceFile> files = new HashMap<>();
        Map<String, String> canonical = new HashMap<>();
        view.devices().forEach(id -> canonical.put(ExchangeFolder.nameOf(id), id));
        List<SyncDetails.Pausing> pausing = strangers.stream()
                .map(one -> new SyncDetails.Pausing(one.id(), one.file(), canonical.get(one.file()))).toList();
        canonical.forEach((file, id) -> {
            if (!id.equals(view.device())) {
                files.put(id, pausing.stream().anyMatch(one -> one.file().equals(file)) ? DeviceFile.OTHER_KEY
                        : fileOf(id, file, scan));
            }
        });
        boolean otherKey = pausing.stream().anyMatch(one -> one.device() == null);
        for (Map.Entry<String, Name> one : names.entrySet()) {
            otherKey |= one.getValue().settled == null && one.getValue().status == ExchangeFolder.Status.OTHER_EPOCH
                    && !one.getValue().former && !canonical.containsKey(one.getKey());
        }
        look = new Look(Map.copyOf(files), otherKey, pausing);
    }

    private DeviceFile fileOf(String id, String file, ExchangeFolder.Scan scan) {
        if (scan.files().stream().noneMatch(listed -> listed.name().equals(file))) { // a placeholder beside the file says nothing
            return scan.blocked().contains(file) ? DeviceFile.UNREADABLE
                    : scan.notDownloaded().contains(file) ? DeviceFile.WAITING : DeviceFile.MISSING;
        }
        Name name = names.get(file);
        if (name == null || name.file == null || !scan.files().contains(name.file)) {
            return DeviceFile.WAITING; // not judged as it is now
        }
        if (name.settled != null) {
            if (!name.settled.device().equals(id)) {
                return DeviceFile.NOT_ITS_OWN;
            }
            if (isBehind(name.settled)) {
                return DeviceFile.OLDER;
            }
            return switch (verdicts.get(name.settled)) {
                case MERGED, KNOWN -> DeviceFile.TAKEN_IN;
                case OLDER -> DeviceFile.OLDER;
                case MERGED_IMPLAUSIBLE -> DeviceFile.IMPLAUSIBLE;
                case NEWER_FORMAT -> DeviceFile.NEWER_VERSION;
                case DAMAGED -> DeviceFile.UNREADABLE;
                case null -> DeviceFile.WAITING; // forgotten: it is read again
                default -> DeviceFile.REFUSED;
            };
        }
        if (name.refused) {
            return DeviceFile.REFUSED;
        }
        return switch (name.status) {
            case OTHER_EPOCH -> name.former ? DeviceFile.FORMER_KEY : DeviceFile.OTHER_KEY;
            case DAMAGED, TOO_LARGE, NOT_A_SNAPSHOT, NOT_REGULAR, UNREADABLE -> DeviceFile.UNREADABLE;
            case VERIFIED, KNOWN, CHANGING, GONE, NOT_DOWNLOADED -> DeviceFile.WAITING;
            case null -> DeviceFile.WAITING;
        };
    }

    private void findUnread(ExchangeFolder.Scan scan) {
        List<String> found = new ArrayList<>(scan.blocked());
        scan.files().stream().map(ExchangeFolder.Entry::name).filter(file -> names.containsKey(file)
                && names.get(file).settled == null && names.get(file).status == ExchangeFolder.Status.CHANGING).forEach(found::add);
        fileChanging = found.size() > scan.blocked().size();
        unread = List.copyOf(found);
    }

    private java.util.function.Predicate<String> changing = name -> false;

    /** Test hook: files that count as being written while they are read. */
    void changingForTest(java.util.function.Predicate<String> names) {
        changing = names;
    }

    private java.util.function.Predicate<String> unreadable = name -> false;

    /** Test hook: files that cannot be opened when their header is looked at. */
    void unreadableForTest(java.util.function.Predicate<String> names) {
        unreadable = names;
    }

    /** What one run has done so far. */
    private static final class Progress {
        private final List<Refused> refused = new ArrayList<>();
        private SnapshotsOutcome merged;
        private boolean published;
        private boolean more;
        private long bytesRead;
        private ExchangeFolder.Scan scan;
        /** What kept the others' files out, but not this device's own from being published. */
        private Problem problem;
        private String detail;
        /** Whether a file of an unknown epoch keeps the others' files out. */
        private boolean paused;

        Report report(Problem problem, String detail) {
            return new Report(problem, detail, List.copyOf(refused), merged, published, more,
                    scan == null ? List.of() : scan.notDownloaded(), scan != null && (scan.more() || scan.excess() > 0));
        }
    }

    /** Ends the run with a problem. */
    private static final class Stop extends Exception {
        @java.io.Serial
        private static final long serialVersionUID = 1L;
        private final Problem problem;

        Stop(Problem problem, Exception cause) {
            super(cause.getMessage(), cause);
            this.problem = problem;
        }
    }

    /**
     * One cycle.
     *
     * @throws RefusedException       {@link Code#VAULT_STATE} if the vault is or gets locked; its files are cleaned up
     * @throws VaultReadOnlyException if this version may not write the vault
     * @throws IllegalStateException  if the vault does not sync through a folder
     */
    synchronized Report run() {
        Instant now = clock.instant();
        Progress progress = new Progress();
        look = Look.NOTHING;
        if (cycles.waits(now)) {
            return progress.report(lastProblem, lastDetail);
        }
        try {
            Report report = run(progress, now);
            cycles.reset();
            return report;
        } catch (Stop stop) {
            // a missing folder costs nothing, and a removal ends with a new set-up: both are looked at every time
            if (stop.problem != Problem.NO_FOLDER && stop.problem != Problem.REMOVED && stop.problem != Problem.LEAVING) {
                cycles.failed(now);
                lastProblem = stop.problem;
                lastDetail = stop.getMessage();
            }
            return progress.report(stop.problem, stop.getMessage());
        }
    }

    /**
     * {@link #run} for a user who asks for it, or for the first time after a set-up: the cycle and its snapshot do not wait
     * because an earlier one failed. The caller bounds how often. What bounds the memory that single files cost stays: their own
     * waiting times, the repairs of the own file, the budgets per hour, and the pause for want of memory.
     */
    synchronized Report runAsked() {
        if (lastProblem != Problem.NO_MEMORY) {
            cycles.reset();
        }
        pulling.reset();
        publishing.reset();
        return run();
    }

    /** An edit while the last snapshot is copied needs another one. */
    private static final int LEAVE_ROUNDS = 3;

    /**
     * Stops the sync on this computer (concept 8.3): a last cycle, in whose snapshot this device is marked as removed, then
     * the set-up is forgotten. The rules for publishing hold, but nothing waits for an earlier failure, since the user asks.
     *
     * @param token {@link SqliteVault#syncToken} when the user asked
     * @return without a problem if this computer has left and the folder holds all its edits. Else the set-up is still here
     * @throws RefusedException also if the set-up is another one by now
     */
    synchronized Report leave(long token) {
        leaving = token;
        try {
            for (int round = 1; ; round++) {
                cycles.reset();
                publishing.reset();
                Report report = run();
                if (report.published()) {
                    if (vault.finishLeaving(token)) { // trouble with the others' files stays without consequence
                        return new Report(null, null, report.refused(), report.merged(), true, false,
                                report.notDownloaded(), report.tooMany());
                    }
                } else if (report.problem() != null) {
                    return report;
                }
                if (round == LEAVE_ROUNDS) {
                    return new Report(Problem.LEAVING, "The vault changed again and again", report.refused(),
                            report.merged(), report.published(), false, report.notDownloaded(), report.tooMany());
                }
            }
        } catch (VaultStorageException e) {
            return new Report(Problem.LOCAL_FILES, e.getMessage(), List.of(), null, false, false, List.of(), false);
        } finally {
            leaving = null;
        }
    }

    private Report run(Progress progress, Instant now) throws Stop {
        try {
            HeapCheck.require(IDLE_COST / HeapCheck.COST_FACTOR);
        } catch (HeapCheck.Refused e) {
            throw new Stop(Problem.NO_MEMORY, e);
        }
        token = leaving != null ? leaving : vault.syncToken();
        SyncView view = view();
        ExchangeFolder folder;
        try {
            folder = ExchangeFolder.open(view.exchange());
        } catch (IOException e) {
            throw new Stop(Problem.NO_FOLDER, e);
        }
        try {
            return run(folder, view, progress, now);
        } catch (RefusedException | VaultReadOnlyException e) { // locked meanwhile
            throw e;
        } catch (RuntimeException | Error e) { // every attempt costs memory, also one that ran out of it
            if (e instanceof RuntimeException) {
                vault.requireSyncToken(token); // about a set-up that is gone: no reason for the next one to wait
            }
            cycles.failed(now);
            lastProblem = Problem.UNEXPECTED;
            lastDetail = e.toString();
            throw e;
        } finally {
            try {
                folder.close();
            } catch (IOException e) {
                // everything written through it was closed and checked on its own
            }
        }
    }

    private Report run(ExchangeFolder folder, SyncView before, Progress progress, Instant now) throws Stop {
        SyncView view = before;
        boolean mayPublish = !publishing.waits(now);
        for (int pass = 1; ; pass++) {
            about(view);
            List<Pulled> pulled = new ArrayList<>();
            try {
                try {
                    pull(folder, view, progress, pulled, now);
                } catch (IOException | VaultStorageException e) { // a full disk above all
                    leaveOthers(folder, view, progress, pulled, e, now);
                }
                vault.requireSyncToken(token); // the folder may have taken long: nothing is merged into a later unlock
                if (progress.paused) { // found only after some were read: they are read again once that is over
                    forget(pulled, own -> own.equals(ExchangeFolder.nameOf(device)));
                }
                settleByHeader(pulled, progress, now);
                if (progress.paused) { // another computer's under this one's name: not merged, but replaced
                    forget(pulled, name -> false);
                }
                Own own = own(view, progress.scan);
                boolean held = isHeld(own, now);
                // an unpublished vault is merged alone too: its own vectors, slots and settings must be up to date first
                if (!pulled.isEmpty() || view.unpublished() && mayPublish && !split && !held) {
                    SnapshotsOutcome outcome = pulled.isEmpty() ? mergeAlone() : mergeOthers(folder, view, progress, pulled, now);
                    progress.merged = progress.merged == null ? outcome : progress.merged.and(outcome);
                    if (outcome.removedHere() && (leaving == null || !vault.isLeaving())) {
                        return progress.report(Problem.REMOVED, "This computer was removed from sync");
                    }
                    view = view();
                    if (outcome.newId() || !view.device().equals(device)) {
                        // the verdicts were about the old id, whose files are another device's now
                        about(view);
                        progress.refused.removeIf(file -> file.why() instanceof Verdict why && why.name().startsWith("OWN"));
                        if (pass == 1) {
                            continue;
                        }
                        progress.more = true;
                        return progress.report(null, null);
                    }
                    for (int i = 0; i < pulled.size(); i++) {
                        settle(pulled.get(i), outcome.files().get(i).verdict(), outcome.files().get(i).reason(), progress, now);
                    }
                }
                if (progress.problem == null && progress.bytesRead > 0) {
                    pulling.reset();
                    oneAtATime &= progress.more;
                }
            } finally {
                pulled.forEach(file -> delete(file.payload()));
            }
            break;
        }
        if (progress.paused && progress.problem == null) {
            progress.problem = Problem.OTHER_KEY;
            progress.detail = "A file in the sync folder is made with a key that this vault never had";
        }
        return publish(folder, view, progress, mayPublish, now);
    }

    private void forget(List<Pulled> pulled, java.util.function.Predicate<String> but) {
        pulled.removeIf(file -> {
            if (but.test(file.name())) {
                return false;
            }
            delete(file.payload());
            Name name = names.get(file.name());
            if (file.name().equals(ExchangeFolder.nameOf(device))) {
                name.status = ExchangeFolder.Status.KNOWN;
                name.claimed = Key.of(file.header());
            } else {
                name.file = null;
                name.status = null;
            }
            return true;
        });
    }

    /** This computer cannot take the others' files in right now: its own edits must get out all the same. */
    private void leaveOthers(ExchangeFolder folder, SyncView view, Progress progress, List<Pulled> pulled,
                             Exception e, Instant now) {
        for (Pulled file : pulled) {
            delete(file.payload());
            Name name = names.get(file.name()); // not read, but known to have been too much here
            name.file = null;
            name.status = null;
            name.refused = false;
            name.localErrors++;
        }
        pulled.clear();
        pulling.failed(now);
        oneAtATime = true;
        pullDetail = e.getMessage();
        try {
            claimOwn(folder, view, progress.scan, now);
        } catch (IOException unread) {
            // it stays unread
        }
        progress.problem = Problem.LOCAL_FILES;
        progress.detail = pullDetail;
    }

    /** Verdicts count for one id of this device and one key epoch, and for a vault file that nobody can have replaced. */
    private void about(SyncView view) {
        if (view.unlocked() != unlocked || !view.device().equals(device) || !view.epoch().equals(epoch)) {
            if (!view.device().equals(device)) { // maybe through another folder
                pulling.reset();
                ownUnreadSince = null;
            }
            unlocked = view.unlocked();
            device = view.device();
            epoch = view.epoch();
            names.clear();
            verdicts.clear();
            waiting.clear();
            wishes.clear();
            split = false;
        }
    }

    private SyncView view() throws Stop {
        try {
            return look();
        } catch (SyncSetupException e) {
            throw new Stop(problemOf(e), e);
        } catch (VaultStorageException e) {
            throw new Stop(Problem.LOCAL_FILES, e);
        }
    }

    private SyncView look() {
        return leaving == null ? vault.syncView() : vault.syncViewToLeave(leaving);
    }

    private static Problem problemOf(SyncSetupException e) {
        return switch (e.problem()) {
            case REMOVED -> Problem.REMOVED;
            case LEAVING -> Problem.LEAVING;
            default -> Problem.REGISTRY;
        };
    }

    // ------------------------------------------------------------------ pull

    private void pull(ExchangeFolder folder, SyncView view, Progress progress, List<Pulled> pulled, Instant now)
            throws Stop, IOException {
        boolean listed = crowdedAt == null || now.isBefore(crowdedAt) || !now.isBefore(crowdedAt.plus(HOUR));
        ExchangeFolder.Scan scan;
        try {
            scan = folder.scan(view.device(), view.devices(), listed);
        } catch (IOException e) {
            throw new Stop(Problem.NO_FOLDER, e);
        }
        progress.scan = scan;
        String own = ExchangeFolder.nameOf(view.device());
        Set<String> canonical = new HashSet<>(Set.of(own));
        view.devices().forEach(id -> canonical.add(ExchangeFolder.nameOf(id)));
        if (listed) {
            Set<String> present = new HashSet<>();
            present.addAll(canonical); // a file that fails must not start anew by going away for a moment
            scan.files().forEach(file -> present.add(file.name()));
            names.keySet().retainAll(present);
            crowdedAt = scan.more() || scan.excess() > 0 || scan.unusable() > ExchangeFolder.MAX_FILES ? now : null;
        }
        if (hourSince == null || now.isBefore(hourSince) || !now.isBefore(hourSince.plus(HOUR))) {
            hourSince = now;
            wrongTagBytes = 0;
            othersOpened = 0;
        }
        strangers = view.strangers(); // asking the vault again would cost every idle run
        progress.paused = !strangers.isEmpty();
        if (pulling.waits(now)) {
            progress.problem = Problem.LOCAL_FILES;
            progress.detail = pullDetail;
            claimOwn(folder, view, scan, now);
            return;
        }
        Set<String> opened = findStrangers(folder, view, canonical, scan, now);
        boolean paused = !strangers.isEmpty();
        Path local = null;
        Set<Key> taken = new HashSet<>();
        for (ExchangeFolder.Entry file : byLocalErrors(scan.files())) {
            Name name = names.computeIfAbsent(file.name(), n -> new Name());
            boolean isOwn = file.name().equals(own);
            if (paused && (!isOwn || file.equals(name.file) && name.claimed != null && name.status == ExchangeFolder.Status.KNOWN)) {
                continue; // or another computer's under this one's name, which waits to be replaced
            }
            boolean mayVerify = ownVerifiedAt == null || now.isBefore(ownVerifiedAt)
                    || !now.isBefore(ownVerifiedAt.plus(OWN_VERIFIED));
            boolean replaced = isOwn && (!file.equals(name.file) || ownUnverified && mayVerify && name.settled != null); // judged as it is now, or nothing is published
            if (name.waits(file, now) && !replaced) {
                continue;
            }
            ownUnverified |= isOwn && !file.equals(name.file);
            if (isOwn && !mayVerify && name.status == ExchangeFolder.Status.DAMAGED && file.equals(name.file)) {
                continue; // its header would not tell
            }
            if (!canonical.contains(file.name()) && othersOpened >= OTHERS_OPENED && !opened.contains(file.name())) {
                continue; // until the hour is over
            }
            if (wrongTagBytes >= maxWrongTagBytes && name.settled == null
                    && (name.status != null || !canonical.contains(file.name()))) {
                continue; // until the hour is over; a registered device's file is read once all the same
            }
            if (progress.bytesRead > 0 && progress.bytesRead + Math.min(file.size(), LARGEST_FILE) > cycleBytes) {
                progress.more = true;
                continue;
            }
            if (oneAtATime && !pulled.isEmpty()) {
                progress.more = true;
                continue;
            }
            boolean inFull = isOwn && ownUnverified && mayVerify;
            if (local == null) {
                local = vault.pullFolder();
            }
            Key[] header = {null};
            Pulled one;
            try {
                beforeRead.accept(file.name());
                one = folder.read(file.name(), view.epoch(), () -> vault.snapshotKey(token, view.epoch()), local, h -> {
                    header[0] = Key.of(h);
                    Backoff retry = waiting.get(header[0]);
                    return verdicts.containsKey(header[0]) && !inFull || taken.contains(header[0])
                            || retry != null && retry.waits(now);
                });
            } catch (IOException e) { // too large for the disk, maybe: from now on the others come first
                name.localErrors++;
                throw e;
            }
            if (changing.test(file.name())) {
                if (one.payload() != null) {
                    delete(one.payload());
                }
                one = new Pulled(one.name(), ExchangeFolder.Status.CHANGING, null, null, one.size(), one.bytesRead(), null, null, null);
            }
            progress.bytesRead += one.bytesRead();
            othersOpened += canonical.contains(file.name()) || opened.contains(file.name()) ? 0 : 1;
            if (one.status() == ExchangeFolder.Status.OTHER_EPOCH && vault.isUnknownEpoch(one.header())
                    && !Key.of(one.header()).equals(name.ignored)) {
                lookAt(folder, view, canonical, file.name(), null); // replaced since, or it could not be read
                paused = !strangers.isEmpty();
            }
            name.file = file;
            name.readAt = now;
            name.status = one.status();
            name.former = one.status() == ExchangeFolder.Status.OTHER_EPOCH && vault.isFormerEpoch(one.header());
            name.settled = null;
            name.refused = one.status() == ExchangeFolder.Status.KNOWN && waiting.containsKey(header[0]);
            name.claimed = null;
            if (isOwn && (one.status() == ExchangeFolder.Status.VERIFIED || one.status() == ExchangeFolder.Status.DAMAGED)) {
                ownUnverified = one.status() != ExchangeFolder.Status.VERIFIED;
                ownVerifiedAt = now;
            }
            switch (one.status()) {
                case VERIFIED -> {
                    pulled.add(one);
                    taken.add(header[0]);
                }
                case KNOWN -> {
                    if (verdicts.containsKey(header[0])) {
                        name.settled = header[0];
                        name.failures.reset();
                        if (canonical.contains(file.name()) && isBehind(header[0])) { // put back by someone
                            report(progress, one, header[0], header[0].device().equals(device)
                                    ? Verdict.OWN_OLDER : Verdict.OLDER, null);
                        }
                    } // else the same snapshot under another name, or one that waits: looked at again next time
                }
                case GONE -> {
                }
                default -> {
                    if (!name.former) { // a former one resets nothing either: it could be put between files that cost more
                        name.failures.failed(now);
                    }
                    wrongTagBytes += one.bytesRead(); // whatever was wrong: it was read for nothing
                    report(progress, one, null, name.former ? DeviceFile.FORMER_KEY : one.status(), one.reason());
                }
            }
        }
        progress.paused = !strangers.isEmpty();
        if (oneAtATime && scan.first() == ExchangeFolder.Presence.FILE && !scan.files().getFirst().equals(names.get(own).file)) {
            claimOwn(folder, view, scan, now); // passed over since an error here; for a budget, the 2 minutes of an unread file count
        }
    }

    /**
     * Looks at the header of every file that changed, before any is taken in: one of an epoch that the vault never had is put on
     * record, unless the user ignores exactly its content. From then on the others' files are not merged until the user
     * decides, whatever becomes of that file: whoever has the former key could take it away or replace it (concept 7.2).
     * What is out of reach here (beyond {@link ExchangeFolder#MAX_FILES} or {@link #OTHERS_OPENED}) is not looked at.
     *
     * @return the names that were opened
     */
    private Set<String> findStrangers(ExchangeFolder folder, SyncView view, Set<String> canonical, ExchangeFolder.Scan scan,
                                      Instant now) throws IOException {
        Set<String> opened = new HashSet<>();
        boolean all = !wishes.isEmpty(); // not every file found room on the record
        if (all) {
            for (Stranger one : strangers) {
                if (wishes.contains(one.id())) {
                    lookAt(folder, view, canonical, one.file(), one);
                    opened.add(one.file());
                }
            }
            wishes.clear();
            names.values().stream().filter(name -> name.ignored == null).forEach(name -> name.looked = null);
        }
        for (ExchangeFolder.Entry file : scan.files()) {
            Name name = names.computeIfAbsent(file.name(), n -> new Name());
            boolean other = !canonical.contains(file.name()) && !name.isCounted(file, now);
            if (name.isLookedAt(file, now) || opened.contains(file.name()) || other && !all && othersOpened >= OTHERS_OPENED
                    || file.equals(name.looked) && wrongTagBytes >= maxWrongTagBytes) { // an ignored one would not be recognised
                continue;
            }
            othersOpened += other ? 1 : 0;
            opened.add(file.name());
            if (lookAt(folder, view, canonical, file.name(), null)) {
                name.looked = file;
                name.lookedAt = now;
                name.unseen = null;
            } else if (!name.isCounted(file, now)) {
                name.unseen = file;
                name.unseenAt = now;
            }
        }
        return opened;
    }

    /**
     * @param ignore the file that the user wants to be ignored: if it is still that one, by its content, else its record goes
     * @return whether it could be read
     */
    private boolean lookAt(ExchangeFolder folder, SyncView view, Set<String> canonical, String file, Stranger ignore)
            throws IOException {
        List<String> ignored = vault.ignoredFiles();
        boolean none = ignored.isEmpty();
        boolean[] hashed = {false};
        Stranger[] seen = {null}; // what its header said counts, also if the rest of it cannot be read
        Pulled one = unreadable.test(file) ? new Pulled(file, ExchangeFolder.Status.UNREADABLE, null, null, 0, 0, null, null, null)
                : folder.read(file, view.epoch(), null, null, header -> true, header -> {
            seen[0] = vault.isUnknownEpoch(header) ? strangerOf(file, header) : null;
            hashed[0] = seen[0] != null && (seen[0].equals(ignore) || !none && wrongTagBytes < maxWrongTagBytes);
            return hashed[0];
        });
        if (changing.test(file)) {
            one = new Pulled(file, ExchangeFolder.Status.CHANGING, null, null, one.size(), one.bytesRead(), null, null, null);
        }
        wrongTagBytes += hashed[0] ? one.bytesRead() : 0;
        Stranger found = seen[0];
        if (ignore != null && (found == null || found.equals(ignore))) {
            vault.ignoreStranger(token, ignore, found == null ? null : one.sha256()); // one that cannot be read may be found again
            ignored = vault.ignoredFiles();
            strangers = vault.strangers();
        } else if (found != null && (one.sha256() == null || !ignored.contains(one.sha256()))) {
            vault.keepStranger(token, found, canonical);
            strangers = vault.strangers();
        }
        names.computeIfAbsent(file, n -> new Name()).ignored =
                found != null && one.sha256() != null && ignored.contains(one.sha256()) ? Key.of(one.header()) : null;
        return switch (one.status()) {
            case CHANGING, UNREADABLE, GONE, NOT_DOWNLOADED, NOT_REGULAR -> false;
            default -> true;
        };
    }

    private static Stranger strangerOf(String file, Envelope.Header header) {
        return new Stranger(file, header.epochHex(), header.devHex(), header.seq(), HexFormat.of().formatHex(header.ident()));
    }

    /** The files in their order, but last those that this computer could not take in: they must not keep the others out. */
    private List<ExchangeFolder.Entry> byLocalErrors(List<ExchangeFolder.Entry> files) {
        return files.stream().sorted(java.util.Comparator.comparingInt(file -> {
            Name name = names.get(file.name());
            return name == null ? 0 : name.localErrors;
        })).toList();
    }

    private boolean isBehind(Key known) {
        return verdicts.entrySet().stream().anyMatch(one -> one.getKey().device().equals(known.device())
                && one.getKey().sequence() > known.sequence()
                && one.getValue() != Verdict.MERGED_IMPLAUSIBLE && one.getValue() != Verdict.OWN_IMPLAUSIBLE);
    }

    /** Looks at the header of this device's own file, which needs no room on this computer. */
    private void claimOwn(ExchangeFolder folder, SyncView view, ExchangeFolder.Scan scan, Instant now) throws IOException {
        Name name = names.get(ExchangeFolder.nameOf(view.device()));
        ExchangeFolder.Entry file = scan.first() == ExchangeFolder.Presence.FILE ? scan.files().getFirst() : null;
        if (file == null || name != null && name.settled != null && name.waits(file, now)) {
            return;
        }
        Key[] header = {null};
        Pulled one = folder.read(ExchangeFolder.nameOf(view.device()), view.epoch(), null, null, h -> {
            header[0] = Key.of(h);
            return true;
        });
        Name own = names.computeIfAbsent(one.name(), n -> new Name());
        ownUnverified |= !file.equals(own.file);
        own.file = file;
        own.settled = null;
        own.status = one.status();
        own.claimed = header[0];
    }

    /** Each content once: by its hash if the file was read to its end, else by what is wrong under which name. */
    private void report(Progress progress, Pulled file, Key key, Enum<?> why, String reason) {
        if (why == ExchangeFolder.Status.CHANGING) {
            return; // it is on its way
        }
        Object content = key != null ? List.of(key, why) : file.sha256() != null ? file.sha256() : List.of(file.name(), why);
        if (reported.putIfAbsent(content, true) == null) {
            progress.refused.add(new Refused(file.name(), key == null ? null : key.device(), why, reason));
        }
    }

    private static void delete(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            // the next cycle empties the folder
        }
    }

    // ------------------------------------------------------------------ merge

    private SnapshotsOutcome mergeOthers(ExchangeFolder folder, SyncView view, Progress progress, List<Pulled> pulled,
                                         Instant now) throws Stop {
        try {
            beforeMerge.accept(pulled);
            return merge(pulled);
        } catch (VaultStorageException e) { // some of them may be merged by now: the next cycle finds out
            leaveOthers(folder, view, progress, pulled, e, now);
            return mergeAlone();
        }
    }

    /** Brings the vault's own vectors, slots and settings up to date. */
    private SnapshotsOutcome mergeAlone() throws Stop {
        try {
            return merge(List.of());
        } catch (VaultStorageException e) {
            throw new Stop(Problem.LOCAL_FILES, e);
        }
    }

    private SnapshotsOutcome merge(List<Pulled> pulled) throws Stop {
        try {
            return leaving == null ? vault.mergeSnapshots(token, pulled) : vault.mergeToLeave(leaving, pulled);
        } catch (SyncSetupException e) {
            throw new Stop(problemOf(e), e);
        } catch (HeapCheck.Refused e) {
            throw new Stop(Problem.NO_MEMORY, e);
        } catch (RefusedException e) {
            if (e.code() != Code.MERGE_REFUSED) {
                throw e;
            }
            throw new Stop(Problem.VAULT_REFUSED, e);
        }
    }

    /**
     * Files that are not to be merged by their header, whose tag is right, go no further: old snapshots are many and
     * easily put back, and even a merge without a file goes through the whole vault.
     */
    private void settleByHeader(List<Pulled> pulled, Progress progress, Instant now) {
        pulled.removeIf(file -> {
            Verdict verdict = vault.headerVerdict(file.header());
            if (SqliteVault.isMerged(verdict)) {
                return false;
            }
            settle(file, verdict, null, progress, now);
            delete(file.payload());
            return true;
        });
    }

    private void settle(Pulled file, Verdict verdict, String reason, Progress progress, Instant now) {
        Key key = Key.of(file.header());
        Name name = names.get(file.name());
        switch (verdict) {
            case CONTRADICTS, NO_ROOM, NO_MEMORY -> {
                // it depends on the vault and on the other files; every attempt costs memory that is not freed
                waiting.computeIfAbsent(key, k -> new Backoff()).failed(now);
                name.refused = true;
                name.failures.failed(now);
            }
            case OTHER_EPOCH -> name.failures.failed(now);
            default -> {
                waiting.remove(key);
                verdicts.put(key, verdict);
                name.settled = key;
                name.refused = false;
                name.failures.reset();
                name.localErrors = 0;
            }
        }
        split |= verdict == Verdict.OWN_SPLIT;
        switch (verdict) {
            case MERGED, KNOWN, OWN, OTHER_EPOCH, REMOVED_DEVICE -> {
            }
            default -> report(progress, file, key, verdict, reason);
        }
    }

    // ------------------------------------------------------------------ publish

    private Report publish(ExchangeFolder folder, SyncView view, Progress progress, boolean mayPublish, Instant now)
            throws Stop {
        findFiles(view, progress.scan);
        if (forCommand) {
            findUnread(progress.scan);
        }
        Own own = own(view, progress.scan);
        boolean held = isHeld(own, now);
        boolean repair = own == Own.NOT_LAST && !repairs.waits(now);
        boolean needed = leaving != null || view.unpublished() || unconfirmed || isHeartbeatDue(view.publishedAt(), now)
                || forCommand && !progress.published && !wasPublished && own == Own.UNREAD;
        if (split) {
            return progress.report(Problem.SPLIT, "Another computer publishes under this one's id");
        }
        if (!needed && !repair) {
            return progress.report(progress.problem, progress.detail);
        }
        if (held) {
            return progress.report(progress.problem == null || progress.problem == Problem.OTHER_KEY // that one lets edits out
                            ? Problem.OWN_FILE_UNREAD : progress.problem,
                    "This device's file in the sync folder has not been read yet");
        }
        if (!mayPublish) {
            return progress.report(publishProblem, publishDetail);
        }
        if (repair && !needed) {
            repairs.failed(now); // before the attempt: one that fails is made up for as an unconfirmed one
        }
        try {
            // An earlier id of this computer is not marked as removed here, though its file may be merged: the others
            // would ignore a later file of it that has not arrived yet, for ever. An id too many in the list costs nothing.
            if (leaving == null) {
                vault.registerDevice(Set.of());
            }
            unconfirmed = true; // on record as this device's last from here on, whether it gets into the folder or not
            SqliteVault.SnapshotFile snapshot = leaving == null ? vault.makeSnapshot() : vault.makeLastSnapshot(leaving);
            try {
                beforePublish.run();
                if (!folder.publish(snapshot.device(), snapshot.file(), () -> vault.isCurrent(snapshot)
                        && vault.isSyncToken(token))) {
                    vault.requireSyncToken(token); // locked, or set up anew: says so
                    look();
                    progress.more = true;
                    return progress.report(null, null);
                }
            } finally {
                delete(snapshot.file());
            }
        } catch (SyncSetupException e) {
            return failed(progress, problemOf(e), e, now);
        } catch (HeapCheck.Refused e) {
            return failed(progress, Problem.NO_MEMORY, e, now);
        } catch (ExchangeFolder.TooLargeException e) {
            return failed(progress, Problem.TOO_LARGE, e, now);
        } catch (RefusedException | VaultReadOnlyException e) { // locked meanwhile
            throw e;
        } catch (IOException | IllegalStateException | VaultStorageException e) {
            vault.requireSyncToken(token);
            return failed(progress, Problem.CANNOT_PUBLISH, e, now);
        }
        afterPublish.run();
        progress.published = true;
        wasPublished = true;
        unconfirmed = false;
        publishing.reset();
        ownUnverified = true;
        if (leaving != null) {
            return progress.report(progress.problem, progress.detail);
        }
        SyncView after = view();
        Publish last = after.last();
        if (last == null || !after.epoch().equals(epoch) || !after.device().equals(device)) {
            progress.more = true; // re-keyed since: what went out is of the former epoch
            return progress.report(progress.problem, progress.detail);
        }
        verdicts.put(new Key(device, epoch, last.seq(), last.ident()), Verdict.OWN);
        return progress.report(progress.problem, progress.detail);
    }

    private Report failed(Progress progress, Problem problem, Exception e, Instant now) {
        publishing.failed(now);
        publishProblem = problem;
        publishDetail = e.getMessage();
        return progress.report(problem, publishDetail);
    }

    /** What the folder holds under this device's own name. */
    private enum Own {
        /** The last snapshot that was made. */
        LAST,
        /** Certainly not that: nothing, an older one (it was put back, or the app ended before it published), or junk. */
        NOT_LAST,
        /** It cannot be read right now. */
        UNREAD,
        /** While this computer cannot read files in: by its header a snapshot that this device did not make. */
        SOMEONES
    }

    private Own own(SyncView view, ExchangeFolder.Scan scan) {
        switch (scan.first()) {
            case ABSENT, SOMETHING_ELSE -> {
                return Own.NOT_LAST;
            }
            case NOT_DOWNLOADED, UNKNOWN -> {
                return Own.UNREAD;
            }
            case FILE -> {
            }
        }
        Name name = names.get(ExchangeFolder.nameOf(view.device()));
        Key last = view.last() == null ? null
                : new Key(view.device(), view.epoch(), view.last().seq(), view.last().ident());
        String listed = ExchangeFolder.nameOf(view.device());
        if (name == null || name.status == null
                || scan.files().stream().noneMatch(file -> file.name().equals(listed) && file.equals(name.file))) {
            return Own.UNREAD; // or it changed since it was judged
        }
        if (name.settled != null) {
            return name.settled.equals(last) ? Own.LAST : Own.NOT_LAST;
        }
        if (name.claimed != null && name.status == ExchangeFolder.Status.KNOWN) {
            if (!name.claimed.device().equals(view.device())) {
                return Own.NOT_LAST;
            }
            return switch (Sequences.classifyOwn(last == null ? 0 : last.sequence(), view.publishes(),
                    name.claimed.sequence(), name.claimed.ident())) {
                case OWN_COPY -> Own.LAST;
                case ROLLBACK -> Own.NOT_LAST;
                case SPLIT, IMPLAUSIBLE -> Own.SOMEONES;
            };
        }
        return switch (name.status) {
            case VERIFIED, KNOWN, CHANGING, UNREADABLE, NOT_DOWNLOADED, GONE -> Own.UNREAD;
            case OTHER_EPOCH, DAMAGED, TOO_LARGE, NOT_A_SNAPSHOT, NOT_REGULAR -> Own.NOT_LAST;
        };
    }

    /**
     * Whether to wait with publishing for what is under this device's name: a snapshot of a cloned computer under this id
     * must be seen before it is replaced (3.3). A file that stays unread does not keep the edits here for long, though:
     * a sync client may have evicted it.
     */
    private boolean isHeld(Own own, Instant now) {
        if (own != Own.UNREAD) {
            ownUnreadSince = null;
            return own == Own.SOMEONES;
        }
        if (ownUnreadSince == null || now.isBefore(ownUnreadSince)) {
            ownUnreadSince = now;
        }
        return now.isBefore(ownUnreadSince.plus(OWN_UNREAD));
    }

    /** Whether the last snapshot was made a day ago, or at a time that is not known or has not come yet. */
    private static boolean isHeartbeatDue(String publishedAt, Instant now) {
        try {
            return publishedAt == null || Instant.parse(publishedAt).isAfter(now)
                    || !now.isBefore(Instant.parse(publishedAt).plus(HEARTBEAT));
        } catch (DateTimeException | ArithmeticException e) {
            return true;
        }
    }
}
