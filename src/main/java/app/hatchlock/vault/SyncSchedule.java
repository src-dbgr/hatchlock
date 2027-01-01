package app.hatchlock.vault;

import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.vault.SyncCycle.Problem;
import app.hatchlock.vault.SyncCycle.Refused;
import app.hatchlock.vault.SyncCycle.Report;

import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.IntSupplier;

/**
 * Runs the sync cycles of one open vault by themselves (concept folder-sync 3.4, "When"), on a thread of its own that
 * starts only when an unlocked vault names devices.
 * <p>
 * The vault tells it, under the vault's monitor, what happened ({@link SqliteVault.SyncEvents}): that only sets fields.
 * This object's lock is taken after the vault's and never held while the vault is called. The thread is never
 * interrupted, which would close the files it works with.
 */
final class SyncSchedule implements SqliteVault.SyncEvents {

    /** What the schedule runs; tests replace it. */
    interface Work {
        SqliteVault.SyncMode mode();

        /** @param asked whether the user asks for it: {@link SyncCycle#runAsked} */
        Report cycle(boolean asked);

        /** Whether the vault holds anything that is not in the last snapshot. */
        boolean unpublished();

        /** {@link SqliteVault#syncToken}; refused if the vault is locked. */
        long token();

        /** {@link SyncCycle#takenIn}. */
        default Set<String> takenIn() {
            return Set.of();
        }

        /** {@link SyncCycle#found}. */
        default SyncCycle.Look look() {
            return SyncCycle.Look.NOTHING;
        }

        /** {@link SyncCycle#ignore}. */
        default void ignore(Set<String> files) {
        }

        /** {@link SyncCycle#leave}. */
        Report leave(long token);

        /** {@link SqliteVault#forgetSync}. */
        void forget(long token);
    }

    /** What became of a wish to stop the sync on this computer. */
    enum Leave {
        /** This computer does not sync the vault any more. */
        LEFT,
        /** The set-up is still here; {@link #status} says why. */
        FAILED,
        /** It goes on: the folder is slow, or hangs. */
        RUNNING,
        /** The vault was locked meanwhile. Whether the others know is open; it can be repeated after the unlock. */
        LOCKED
    }

    /**
     * @param quiet      an edit waits this long for the next one
     * @param longest    but no edit waits longer for that
     * @param every      between two cycles without a reason
     * @param soon       after a cycle that could not take everything in
     * @param retry      after a cycle that an announced lock ended, if no lock followed
     * @param afterLittle between a published snapshot and the next cycle, while less than a quarter of the heap is used
     * @param afterMuch  the same from a quarter on
     * @param afterMost  the same from half on
     */
    record Times(Duration quiet, Duration longest, Duration every, Duration soon, Duration retry,
                 Duration afterLittle, Duration afterMuch, Duration afterMost) {
        static final Times NORMAL = new Times(Duration.ofSeconds(5), Duration.ofSeconds(30), Duration.ofSeconds(30),
                Duration.ofSeconds(1), Duration.ofSeconds(5), Duration.ofSeconds(30), Duration.ofMinutes(2),
                Duration.ofMinutes(4)); // below the idle lock, which waits for no edit
    }

    /** Cycles within an hour that follow another one early. */
    static final int EARLY_PER_HOUR = 20;
    /** Cycles within an hour that the user can ask for; as many leaves can fail, each of which may cost a snapshot too. */
    static final int ASKED_PER_HOUR = 6;
    private static final long HOUR = TimeUnit.HOURS.toNanos(1);
    private static final long NEVER = Long.MAX_VALUE;
    private static final int REFUSED_KEPT = 32;
    private static final int LEAVE_ATTEMPTS = 3;
    static final int BROUGHT_KEPT = 20;

    private static final AtomicLong MERGES = new AtomicLong();

    private final Work work;
    private final Times times;
    /** How much of the heap is used, in percent. */
    private final IntSupplier heapUsed;
    private final InstantSource clock;
    private final long origin = System.nanoTime();

    private Thread thread;
    private boolean unlocked;
    /** Counts the locks and unlocks: a cycle that began before says nothing about the vault as it is now. */
    private long session;
    private SqliteVault.SyncMode mode = SqliteVault.SyncMode.OFF;
    private boolean askMode;
    /** Since the unlock nobody found out yet whether this computer syncs the vault. */
    private boolean undecided;
    private boolean running;
    private int suspended;
    private boolean closing;
    private boolean ended;
    private Runnable afterEnd;

    private boolean atOnce;
    /** What the user asked for in the last hour, and the leaves that failed since a cycle last went well. Both outlive a lock. */
    private final Deque<Long> askedAt = new ArrayDeque<>();
    private final Deque<Long> failedLeaves = new ArrayDeque<>();
    /** The next cycle is one that the user asked for, or the first of a set-up. Outlives a lock. */
    private boolean asked;
    /** A cycle that follows early, or {@link #NEVER}. */
    private long earlyAt = NEVER;
    private final Deque<Long> early = new ArrayDeque<>();
    private long endedAt;
    /** Null until a cycle published in this process: the memory it took is not freed by a lock. */
    private Long publishedAt;

    /** Edits so far; those that a cycle began after; those that are certainly out. */
    private long edits;
    private long takenUp;
    private long out;
    /** Since the unlock no cycle found out yet whether the vault holds edits of an earlier session that are not out. */
    private boolean unsure;
    private long firstEditAt;
    private long lastEditAt;

    /** The user wants to leave; all who ask meanwhile get the same answer. */
    private static final class Wish {
        private final long token;
        private long at;
        private int attempts;
        private Leave answer;

        Wish(long token, long at) {
            this.token = token;
            this.at = at;
        }
    }

    /** Null when there is none, or it was answered. */
    private Wish wish;

    private Problem problem;
    private String detail;
    private Instant complete;
    /** Another number after every merge that the user can see, never one that another vault of this process had. */
    private volatile long merges = MERGES.incrementAndGet();
    /** The same for the unlock methods of other devices that wait for the user. */
    private volatile long slotNews = MERGES.incrementAndGet();
    private Report last;
    private Set<String> takenIn = Set.of();
    /** What the last cycle that ended found. For the user only: {@link #takenIn} is stricter. */
    private SyncCycle.Look look = SyncCycle.Look.NOTHING;
    /** Files that the user wants to be ignored, for the next cycle. */
    private final Set<String> ignoring = new java.util.HashSet<>();
    private final Deque<Refused> refused = new ArrayDeque<>();
    /** The latest first. */
    private final Deque<SyncDetails.Brought> brought = new ArrayDeque<>();

    SyncSchedule(SqliteVault vault) {
        this(work(vault, new SyncCycle(vault, InstantSource.system())), Times.NORMAL, HeapCheck::usedPercent, InstantSource.system());
    }

    SyncSchedule(Work work, Times times, IntSupplier heapUsed, InstantSource clock) {
        this.work = work;
        this.times = times;
        this.heapUsed = heapUsed;
        this.clock = clock;
    }

    /** One that never runs a cycle, for an instance that syncs in the foreground ({@link FolderSync}). */
    static SyncSchedule idle(SqliteVault vault) {
        Work work = work(vault, new SyncCycle(vault, InstantSource.system()));
        return new SyncSchedule(new Work() {
            @Override
            public SqliteVault.SyncMode mode() {
                return SqliteVault.SyncMode.OFF;
            }

            @Override
            public Report cycle(boolean asked) {
                throw new IllegalStateException("no cycle in the background");
            }

            @Override
            public boolean unpublished() {
                return false;
            }

            @Override
            public long token() {
                return work.token();
            }

            @Override
            public Report leave(long token) {
                throw new IllegalStateException("no cycle in the background");
            }

            @Override
            public void forget(long token) {
                work.forget(token);
            }
        }, Times.NORMAL, HeapCheck::usedPercent, InstantSource.system());
    }

    static Work work(SqliteVault vault, SyncCycle cycle) {
        return new Work() {
            @Override
            public SqliteVault.SyncMode mode() {
                return vault.syncMode();
            }

            @Override
            public Report cycle(boolean asked) {
                return asked ? cycle.runAsked() : cycle.run();
            }

            @Override
            public boolean unpublished() {
                return vault.syncView().unpublished();
            }

            @Override
            public Set<String> takenIn() {
                return cycle.takenIn();
            }

            @Override
            public SyncCycle.Look look() {
                return cycle.found();
            }

            @Override
            public void ignore(Set<String> files) {
                cycle.ignore(files);
            }

            @Override
            public long token() {
                if (vault.state() != VaultService.State.UNLOCKED) {
                    throw new RefusedException(Code.VAULT_STATE, "The vault is locked", Map.of("state", vault.state().name()));
                }
                return vault.syncToken();
            }

            @Override
            public Report leave(long token) {
                return cycle.leave(token);
            }

            @Override
            public void forget(long token) {
                vault.forgetSync(token);
            }
        };
    }

    // ------------------------------------------------------------------ what the vault tells

    @Override
    public synchronized void unlocked() {
        reset();
        unlocked = true;
        unsure = true;
        askMode = true;
        undecided = true;
        wake();
    }

    @Override
    public synchronized void committed() {
        if (Thread.currentThread() == thread) {
            return; // what a cycle writes is no edit
        }
        unlocked = true; // a new vault is open without an unlock
        askMode |= mode != SqliteVault.SyncMode.ON;
        lastEditAt = now();
        if (edits == takenUp) {
            firstEditAt = lastEditAt;
        }
        edits++;
        wake();
    }

    @Override
    public void merged() {
        merges = MERGES.incrementAndGet();
    }

    @Override
    public void slotChanges() {
        slotNews = MERGES.incrementAndGet();
    }

    @Override
    public synchronized void locked() {
        if (unlocked) {
            reset();
            notifyAll();
        }
    }

    /**
     * The open vault was just set up to sync, or to sync through another folder; called under the monitor that a lock needs
     * as well. It begins anew: what a cycle or a leave of the former set-up still reports is not about this one.
     */
    synchronized void setUp() {
        answer(Leave.FAILED); // whoever waits for a leave: this computer syncs
        reset();
        failedLeaves.clear(); // they were about another folder
        unlocked = true;
        mode = SqliteVault.SyncMode.ON;
        unsure = true;
        askMode = true; // a leave may have forgotten it already
        atOnce = true;
        asked = true; // a failure in the former folder must not hold the first cycle in this one
        wake();
    }

    private void reset() {
        session++;
        slotNews = MERGES.incrementAndGet();
        unlocked = false;
        mode = SqliteVault.SyncMode.OFF;
        askMode = false;
        undecided = false;
        wish = null;
        atOnce = false;
        earlyAt = NEVER;
        takenUp = edits;
        out = edits;
        problem = null;
        detail = null;
        complete = null;
        last = null;
        takenIn = Set.of();
        refused.clear();
        look = SyncCycle.Look.NOTHING;
        brought.clear();
        ignoring.clear();
    }

    private void wake() {
        if (thread == null && !closing) {
            thread = Thread.ofPlatform().daemon().name("hatchlock-sync").start(this::run);
        }
        notifyAll();
    }

    // ------------------------------------------------------------------ what the app asks

    /** Never waits for the vault or for a cycle. */
    synchronized SyncStatus status() {
        SyncStatus.State state = mode == SqliteVault.SyncMode.OFF ? SyncStatus.State.OFF
                : (running || atOnce) && mode == SqliteVault.SyncMode.ON ? SyncStatus.State.SYNCING
                : problem != null ? SyncStatus.State.PAUSED
                : complete == null ? SyncStatus.State.SYNCING : SyncStatus.State.SYNCED;
        return new SyncStatus(state, problem, detail, complete, mode == SqliteVault.SyncMode.ON && (unsure || out < edits),
                List.copyOf(refused), last);
    }

    /** What the syncs of this unlock found and brought, added to what the vault says. Never waits either. */
    synchronized SyncDetails describe(SyncDetails vault) {
        return vault.folder() == null ? vault : vault.with(look, List.copyOf(brought));
    }

    /** For the user; null if this computer does not sync the vault. Never waits either. */
    synchronized SyncOverview overview() {
        SyncStatus status = status();
        if (status.problem() != null) { // also while a cycle tries again: whether it helps is not known yet
            return overview(SyncOverview.State.PAUSED, status);
        }
        return switch (status.state()) {
            case OFF -> undecided ? new SyncOverview(SyncOverview.State.SYNCING, null, null, true) : null;
            case SYNCING -> overview(SyncOverview.State.SYNCING, status);
            case SYNCED -> overview(SyncOverview.State.SYNCED, status);
            case PAUSED -> overview(SyncOverview.State.PAUSED, status);
        };
    }

    private static SyncOverview overview(SyncOverview.State state, SyncStatus status) {
        return new SyncOverview(state, state == SyncOverview.State.PAUSED ? status.problem().name() : null,
                status.complete(), status.waiting());
    }

    /** Stays the same until a cycle merged something that the user can see: then lists are to be loaded anew. */
    long merges() {
        return merges;
    }

    /**
     * The user wants a cycle now, also if an earlier failure or the distance after a snapshot would make the next one wait.
     * One that already runs is followed by another, since it may have looked at the folder before. Only
     * {@link #ASKED_PER_HOUR} within an hour: each may cost a snapshot, whose memory is not freed. Further ones change nothing.
     *
     * @return false if this computer does not sync the vault
     */
    synchronized boolean syncNow() {
        if (undecided) {
            return true; // the first cycle follows by itself
        }
        if (mode == SqliteVault.SyncMode.ON) {
            if (!asked && withinHour(askedAt) < ASKED_PER_HOUR) {
                askedAt.addLast(now());
                atOnce = true;
                asked = true;
                notifyAll();
            }
        }
        return mode != SqliteVault.SyncMode.OFF;
    }

    /**
     * The user wants a file that pauses the sync to be ignored; the next cycle, which follows at once, does so if it is still
     * the same one. Waits for that, but the folder may hang. Must not be called under the vault's monitor.
     */
    synchronized SyncIgnored ignore(String file, Duration longest) {
        if (mode != SqliteVault.SyncMode.ON || look != SyncCycle.Look.NOTHING && !isPausedBy(file)
                || ignoring.size() >= SyncCycle.OTHERS_OPENED) {
            return SyncIgnored.GONE;
        }
        long mine = session;
        ignoring.add(file);
        atOnce = true;
        notifyAll();
        await(longest, () -> session != mine || !isPausedBy(file));
        return session == mine && isPausedBy(file) ? SyncIgnored.RUNNING : SyncIgnored.DONE;
    }

    private boolean isPausedBy(String file) {
        return look == SyncCycle.Look.NOTHING // nobody could look into the folder
                || look.pausing().stream().anyMatch(one -> one.id().equals(file));
    }

    /**
     * Whether the last cycle of this unlock found this device's file and the vault holds what is in it
     * ({@link SyncCycle#takenIn}). Open, so false, from {@link #syncNow} until the cycle that the user asked for has ended.
     */
    synchronized boolean hasTakenIn(String device) {
        return mode == SqliteVault.SyncMode.ON && !atOnce && takenIn.contains(device);
    }

    /** Stays the same while {@link SqliteVault#heldSlotChanges} answers the same. */
    long slotNews() {
        return slotNews;
    }

    /** A file with an unknown key keeps only the others' changes from coming in. */
    private static boolean letsEditsOut(Problem problem) {
        return problem == null || problem == Problem.OTHER_KEY;
    }

    private int withinHour(Deque<Long> times) {
        while (!times.isEmpty() && times.getFirst() < now() - HOUR) {
            times.removeFirst();
        }
        return times.size();
    }

    /** Whether nothing speaks for setting the vault up again through the same folder: no leave, begun or failed, and no clone. */
    synchronized boolean isSetUpWell() {
        return wish == null && problem != Problem.LEAVING && problem != Problem.SPLIT;
    }

    /**
     * Before the user locks: waits until the edits made so far are in the folder, unless there are none, a cycle has a
     * problem, or it takes too long. What does not get out goes out after the next unlock. Must not be called under the
     * vault's monitor.
     */
    synchronized void finish(Duration longest) {
        long wanted = edits;
        if (mode != SqliteVault.SyncMode.ON || out >= wanted || !letsEditsOut(problem) || suspended > 0 || closing) {
            return;
        }
        long mine = session;
        if (takenUp < wanted) {
            atOnce = true;
            notifyAll();
        }
        await(longest, () -> session != mine || out >= wanted || !running && takenUp >= wanted);
    }

    /**
     * Stops the sync on this computer after a last cycle that brings the others its edits (concept 8.3). The folder may
     * hang, so the caller waits only for a while; the wish stands until it is fulfilled, fails, or the vault is locked. Must not
     * be called under the vault's monitor.
     *
     * @throws RefusedException if the vault is locked
     */
    Leave leave(Duration longest) {
        long before;
        synchronized (this) {
            before = session;
        }
        long token = work.token();
        synchronized (this) {
            if (session != before) {
                return Leave.LOCKED;
            }
            if (!unlocked) {
                return Leave.LEFT; // it never told anything: it names no devices
            }
            long mine = session;
            if (wish != null && wish.token != token) {
                answer(Leave.FAILED); // its set-up is gone
            }
            if (wish == null && mode == SqliteVault.SyncMode.ON && withinHour(failedLeaves) >= ASKED_PER_HOUR) {
                return Leave.FAILED; // the last one left its reason; leaveAnyway stays possible
            }
            Wish asked = wish == null ? new Wish(token, now()) : wish;
            wish = asked;
            wake();
            await(longest, () -> asked.answer != null || session != mine || closing);
            return asked.answer != null ? asked.answer : session != mine || closing ? Leave.LOCKED : Leave.RUNNING;
        }
    }

    /**
     * Stops the sync on this computer at once and tells nobody: for a folder that is gone or hangs. A cycle that still runs
     * puts nothing more into it. Must not be called under the vault's monitor.
     *
     * @param present the set-up that the user sees; any other one stays
     * @throws RefusedException      if the vault is locked, or was locked or set up anew meanwhile; nothing has changed
     * @throws VaultStorageException if it cannot be recorded; nothing has changed
     */
    void leaveAnyway(Present present) {
        work.forget(present.token);
        synchronized (this) {
            if (session == present.session) { // else it was locked or set up anew since
                hasLeft();
            }
        }
    }

    /** The present set-up, for the schedule and for the vault. */
    record Present(long session, long token) {
    }

    /**
     * To be called under the monitor under which the vault is set up and locked: only then both say the same.
     *
     * @throws RefusedException if the vault is locked
     */
    Present present() {
        long token = work.token(); // not under this object's lock
        synchronized (this) {
            return new Present(session, token);
        }
    }

    /** What a cycle still reports is about a set-up that is gone. */
    private void hasLeft() {
        answer(Leave.LEFT);
        failedLeaves.clear();
        if (unlocked) {
            reset();
            unlocked = true;
            unsure = false;
            askMode = true; // it may be set up anew by now
        }
        notifyAll();
    }

    private void answer(Leave answer) {
        if (wish != null) {
            wish.answer = answer;
            wish = null;
        }
        notifyAll();
    }

    /**
     * Lets a running cycle end and starts none until {@link #resume}.
     *
     * @return false if the cycle did not end in time: then nothing is suspended
     */
    synchronized boolean suspend(Duration longest) {
        suspended++;
        if (await(longest, () -> !running)) {
            return true;
        }
        resume();
        return false;
    }

    synchronized void resume() {
        suspended--;
        notifyAll();
    }

    /**
     * Ends the schedule for good; the vault is locked already, so a running cycle ends as soon as its folder answers.
     *
     * @param release runs once, after the cycle ended: here, or on the schedule's thread if that takes longer
     */
    void close(Duration longest, Runnable release) {
        synchronized (this) {
            closing = true;
            notifyAll();
            if (!await(longest, () -> thread == null || ended)) {
                afterEnd = release;
                return;
            }
        }
        release.run();
    }

    private boolean await(Duration longest, java.util.function.BooleanSupplier condition) {
        long until = now() + longest.toNanos();
        boolean interrupted = false;
        try {
            while (!condition.getAsBoolean()) {
                long left = until - now();
                if (left <= 0 || interrupted) {
                    return false;
                }
                try {
                    TimeUnit.NANOSECONDS.timedWait(this, Math.max(left, 1_000_000));
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
            return true;
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    // ------------------------------------------------------------------ the thread

    private long now() {
        return System.nanoTime() - origin;
    }

    private void run() {
        try {
            while (step()) {
                // until the vault is closed
            }
        } finally {
            Runnable release;
            synchronized (this) {
                running = false;
                ended = true;
                release = afterEnd;
                notifyAll();
            }
            if (release != null) {
                release.run();
            }
        }
    }

    /** Waits for the next thing to do and does it; false at the end. */
    private boolean step() {
        boolean ask;
        Wish leave = null;
        long mine;
        long taken;
        boolean byUser;
        Set<String> ignore = Set.of();
        synchronized (this) {
            while (!closing && !isDue()) {
                try {
                    long at = unlocked && suspended == 0 && mode == SqliteVault.SyncMode.ON ? next() : NEVER;
                    if (wish != null && unlocked && suspended == 0) {
                        at = Math.min(at, wish.at);
                    }
                    if (at == NEVER) {
                        wait();
                    } else {
                        TimeUnit.NANOSECONDS.timedWait(this, Math.max(at - now(), 1_000_000));
                    }
                } catch (InterruptedException e) {
                    // nobody interrupts it; if so, there is nothing to end
                }
            }
            if (closing) {
                return false;
            }
            ask = askMode;
            if (!ask && wish != null && wish.at <= now()) {
                if (mode != SqliteVault.SyncMode.ON) {
                    answer(mode == SqliteVault.SyncMode.OFF ? Leave.LEFT : Leave.FAILED);
                    return true;
                }
                leave = wish;
            }
            running = true;
            mine = session;
            askMode = false;
            taken = edits;
            byUser = asked;
            if (!ask) {
                if (atOnce || byUser) {
                    takenIn = Set.of(); // the one before this may have ended after the user asked
                }
                atOnce = false;
                asked = false;
                earlyAt = NEVER;
                takenUp = taken;
                ignore = Set.copyOf(ignoring);
                ignoring.clear();
            }
        }
        if (ask) {
            SqliteVault.SyncMode answer = ask();
            synchronized (this) {
                running = false;
                if (mine == session) {
                    mode = answer;
                    undecided = false;
                    atOnce = answer == SqliteVault.SyncMode.ON; // the first cycle follows an unlock or a set-up at once
                    problem = answer == SqliteVault.SyncMode.READ_ONLY ? Problem.READ_ONLY : null;
                }
                notifyAll();
            }
        } else {
            cycle(mine, taken, leave, byUser, ignore);
        }
        return true;
    }

    private boolean isDue() {
        return unlocked && suspended == 0
                && (askMode || wish != null && wish.at <= now() || mode == SqliteVault.SyncMode.ON && next() <= now());
    }

    /** When the next cycle is due. */
    private long next() {
        if (atOnce) {
            return 0;
        }
        long at = endedAt + times.every.toNanos();
        if (edits > takenUp) {
            at = Math.min(at, Math.min(lastEditAt + times.quiet.toNanos(), firstEditAt + times.longest.toNanos()));
        }
        if (publishedAt != null) { // a snapshot costs memory that is not freed, whoever's edit it was
            at = Math.max(at, publishedAt + distance().toNanos());
        }
        return Math.min(at, earlyAt);
    }

    private Duration distance() {
        int used = heapUsed.getAsInt();
        return used < 25 ? times.afterLittle : used < 50 ? times.afterMuch : times.afterMost;
    }

    private SqliteVault.SyncMode ask() {
        try {
            return work.mode();
        } catch (RuntimeException | Error e) { // the cycle finds the same and says so
            return SqliteVault.SyncMode.ON;
        }
    }

    /** @param leave the wish that this cycle is to fulfil; null for an ordinary cycle */
    private void cycle(long mine, long taken, Wish leave, boolean byUser, Set<String> ignore) {
        Report report = null;
        Problem failed = null;
        String why = null;
        boolean stopped = false;
        boolean allOut = false;
        try {
            work.ignore(ignore);
            report = leave == null ? work.cycle(byUser) : work.leave(leave.token);
            failed = report.problem();
            why = report.detail();
            allOut = leave == null && (report.published() || letsEditsOut(failed) && !report.more() && !work.unpublished());
        } catch (RefusedException e) {
            stopped = true; // the vault is locked, or is about to be
        } catch (VaultReadOnlyException e) {
            failed = Problem.READ_ONLY;
            why = e.getMessage();
        } catch (RuntimeException | Error e) { // without this thread nothing would sync, and nobody would be told
            failed = Problem.UNEXPECTED;
            why = e.toString();
        }
        synchronized (this) {
            running = false;
            endedAt = now();
            if (report != null && report.published()) {
                publishedAt = endedAt;
            }
            if (mine == session && leave != null && leave != wish) {
                askMode = true; // about a set-up that is gone
            } else if (mine == session && leave != null && !stopped && failed == null) {
                hasLeft();
            } else if (mine == session) {
                record(report, failed, why, stopped);
                if (leave != null) {
                    leaveEnded(stopped);
                }
                if (allOut) {
                    out = Math.max(out, taken);
                    unsure = false;
                }
            }
            notifyAll();
        }
    }

    /** An announced lock ended it, and maybe no lock follows; any other failure is the user's to look at. */
    private void leaveEnded(boolean stopped) {
        if (stopped && ++wish.attempts < LEAVE_ATTEMPTS) {
            wish.at = endedAt + times.retry.toNanos();
            return;
        }
        failedLeaves.addLast(now());
        if (stopped) {
            problem = Problem.LEAVING;
            detail = "The vault was about to be locked each time";
        }
        answer(Leave.FAILED);
    }

    private void record(Report report, Problem failed, String why, boolean stopped) {
        takenIn = Set.of();
        if (stopped) {
            followEarly(times.retry);
            return;
        }
        last = report;
        takenIn = report == null ? Set.of() : work.takenIn();
        look = report == null ? SyncCycle.Look.NOTHING : work.look();
        problem = failed;
        detail = failed == null ? null : why;
        if (failed == Problem.READ_ONLY) {
            mode = SqliteVault.SyncMode.READ_ONLY;
        }
        if (report == null) {
            return;
        }
        remember(report.merged());
        report.refused().forEach(file -> {
            if (refused.size() == REFUSED_KEPT) {
                refused.removeFirst();
            }
            refused.addLast(file);
        });
        if (report.more()) {
            followEarly(times.soon);
        } else if (failed == null) {
            failedLeaves.clear();
            complete = clock.instant();
        }
    }

    private void remember(SnapshotsOutcome merged) {
        if (merged == null || merged.added() + merged.updated() + merged.removed() + merged.copies().size() == 0
                && merged.settings().isEmpty()) {
            return;
        }
        if (brought.size() == BROUGHT_KEPT) {
            brought.removeLast();
        }
        brought.addFirst(new SyncDetails.Brought(clock.instant(), merged.from().stream()
                .map(id -> new SyncDetails.Source(id, null)).toList(), merged.added(), merged.updated(), merged.removed(),
                merged.copies().size(), merged.settings()));
    }

    /** The next cycle comes early, unless many did within the hour. */
    private void followEarly(Duration delay) {
        while (!early.isEmpty() && early.getFirst() < endedAt - HOUR) {
            early.removeFirst();
        }
        if (early.size() < EARLY_PER_HOUR) {
            early.addLast(endedAt);
            earlyAt = endedAt + delay.toNanos();
        }
    }
}
