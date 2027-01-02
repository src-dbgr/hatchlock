package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.vault.SqliteVault.SyncMode;
import app.hatchlock.vault.SyncCycle.Problem;
import app.hatchlock.vault.SyncCycle.Report;
import app.hatchlock.vault.SyncSchedule.Times;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.master;
import static app.hatchlock.vault.SyncedDevices.notes;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** When sync cycles run (concept folder-sync 3.4), and that a lock, a switch and a rename get along with them. */
@Timeout(60)
class SyncScheduleTest {

    private static final Duration LONG = Duration.ofMinutes(10);

    private static void until(String what, BooleanSupplier condition) throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < end, "still waiting: " + what);
            Thread.sleep(2);
        }
    }

    private static long millis(ThrowingRunnable action) throws Exception {
        long start = System.nanoTime();
        action.run();
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
    }

    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static Report report(Problem problem, boolean published, boolean more) {
        return new Report(problem, problem == null ? null : "why", List.of(), null, published, more, List.of(), false);
    }

    @Nested
    class When {

        private final List<Long> cycles = new ArrayList<>();
        private volatile SyncMode mode = SyncMode.ON;
        private volatile Supplier<Report> cycle = () -> report(null, false, false);
        private volatile boolean unpublished;
        private volatile Supplier<Report> leave = () -> report(null, true, false);
        private volatile int leaves;
        private volatile Set<String> takenIn = Set.of();
        private volatile SyncCycle.Look found = SyncCycle.Look.NOTHING;
        private volatile long token = 1;
        private volatile long leftToken;
        private volatile long forgotten;
        private volatile Runnable onToken = () -> {
        };
        private volatile Runnable onForget = () -> {
        };
        private volatile int heap;
        private volatile int asked;
        private volatile boolean lastByUser;
        private volatile Set<String> ignored = Set.of();
        private SyncSchedule schedule;

        private void start(Times times) {
            schedule = new SyncSchedule(new SyncSchedule.Work() {
                @Override
                public SyncMode mode() {
                    asked++;
                    return mode;
                }

                @Override
                public Report cycle(boolean byUser) {
                    lastByUser = byUser;
                    synchronized (cycles) {
                        cycles.add(System.nanoTime());
                    }
                    return cycle.get();
                }

                @Override
                public boolean unpublished() {
                    return unpublished;
                }

                @Override
                public Set<String> takenIn() {
                    return takenIn;
                }

                @Override
                public SyncCycle.Look look() {
                    return found;
                }

                @Override
                public void ignore(Set<String> files) {
                    ignored = files;
                }

                @Override
                public long token() {
                    onToken.run();
                    return token;
                }

                @Override
                public Report leave(long of) {
                    leaves++;
                    leftToken = of;
                    return leave.get();
                }

                @Override
                public void forget(long of) {
                    forgotten = of;
                    onForget.run();
                }
            }, times, () -> heap, InstantSource.system());
        }

        /** Nothing but the reason under test makes a cycle. */
        private static Times only(Duration quiet, Duration longest, Duration every, Duration distance) {
            return new Times(quiet, longest, every, LONG, LONG, distance, distance, distance);
        }

        private int count() {
            synchronized (cycles) {
                return cycles.size();
            }
        }

        private long gap(int from) {
            synchronized (cycles) {
                return TimeUnit.NANOSECONDS.toMillis(cycles.get(from + 1) - cycles.get(from));
            }
        }

        private void quiet(int expected) throws Exception {
            Thread.sleep(150);
            assertEquals(expected, count());
        }

        @AfterEach
        void end() {
            if (schedule != null) {
                schedule.close(Duration.ofSeconds(5), () -> {
                });
            }
        }

        private void started() throws Exception {
            start(only(LONG, LONG, LONG, Duration.ZERO));
            schedule.unlocked();
            until("the first cycle", () -> schedule.status().complete() != null);
        }

        @Test
        void aLockJustBeforeALeaveIsNoLeave() throws Exception {
            started();
            onToken = () -> schedule.locked();
            assertEquals(SyncSchedule.Leave.LOCKED, schedule.leave(Duration.ofSeconds(5)));
            assertEquals(0, leaves);
        }

        /** Its commit comes from the user's thread, before the schedule heard that the set-up before is gone. */
        private void setUpAnew() {
            mode = SyncMode.ON;
            Thread user = Thread.ofPlatform().start(() -> schedule.committed());
            try {
                user.join();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }

        @Test
        void aProblemStaysWhileTheNextCycleTries() throws Exception {
            cycle = () -> report(Problem.NO_FOLDER, false, false);
            start(only(Duration.ofMillis(1), LONG, LONG, Duration.ZERO));
            schedule.unlocked();
            until("the problem", () -> schedule.overview().state() == SyncOverview.State.PAUSED);
            CountDownLatch slow = new CountDownLatch(1);
            cycle = () -> {
                hold(slow);
                return report(null, false, false);
            };
            schedule.committed();
            until("the next cycle", () -> count() == 2);
            assertEquals("NO_FOLDER", schedule.overview().problem());
            slow.countDown();
            until("synced", () -> schedule.overview().state() == SyncOverview.State.SYNCED);
        }

        @Test
        void afterAnUnlockItCountsAsSyncingUntilItIsKnown() throws Exception {
            mode = SyncMode.OFF;
            start(new Times(LONG, LONG, LONG, LONG, LONG, Duration.ZERO, Duration.ZERO, Duration.ZERO));
            assertEquals(null, schedule.overview());
            synchronized (schedule) { // the answer waits
                schedule.unlocked();
                assertEquals(SyncOverview.State.SYNCING, schedule.overview().state());
            }
            until("the answer", () -> schedule.overview() == null);
            schedule.locked();
            assertEquals(null, schedule.overview());
        }

        @Test
        void theUserGetsACycleAtOnce() throws Exception {
            assertEquals(null, started2(SyncMode.OFF));
            assertFalse(schedule.syncNow(), "nothing to sync");
            mode = SyncMode.ON;
            schedule.unlocked();
            until("the first cycle", () -> schedule.status().complete() != null);
            assertFalse(lastByUser);
            synchronized (schedule) { // its thread waits
                assertTrue(schedule.syncNow());
                assertEquals(SyncOverview.State.SYNCING, schedule.overview().state(), "the page sees it at once");
            }
            until("the cycle", () -> count() == 2 && schedule.overview().state() == SyncOverview.State.SYNCED);
            assertTrue(lastByUser);
            quiet(2);
        }

        /** The schedule of a vault that names devices, once it knows how this computer syncs it. */
        private SyncOverview started2(SyncMode first) throws Exception {
            mode = first;
            start(only(LONG, LONG, LONG, LONG));
            schedule.unlocked();
            until("the answer", () -> asked == 1 && schedule.overview() == null);
            return schedule.overview();
        }

        /** Only the others' changes stay out: an edit gets into the folder, and the user's lock waits for it. */
        @Test
        void aFileWithAnUnknownKeyHoldsNoEditBack() throws Exception {
            cycle = () -> report(Problem.OTHER_KEY, false, false);
            start(only(LONG, LONG, LONG, Duration.ZERO));
            schedule.unlocked();
            until("the pause", () -> "OTHER_KEY".equals(schedule.overview().problem()));
            assertFalse(schedule.overview().waiting(), "nothing was left from before");
            cycle = () -> report(Problem.OTHER_KEY, true, false);
            schedule.committed();
            assertTrue(schedule.overview().waiting());
            schedule.finish(Duration.ofSeconds(10));
            assertFalse(schedule.overview().waiting());
            assertEquals(2, count());
        }

        @Test
        void aFileIsIgnoredByTheNextCycle() throws Exception {
            found = new SyncCycle.Look(java.util.Map.of(), true, List.of(new SyncDetails.Pausing("a", "x.hlsync", null)));
            cycle = () -> report(Problem.OTHER_KEY, false, false);
            start(only(LONG, LONG, LONG, LONG));
            schedule.unlocked();
            until("the pause", () -> schedule.describe(VAULT).pausing().size() == 1);
            assertEquals(SyncIgnored.GONE, schedule.ignore("b", Duration.ofSeconds(10)));
            quiet(1);
            assertEquals(SyncIgnored.RUNNING, schedule.ignore("a", Duration.ofMillis(50)));
            until("a cycle with the wish", () -> count() == 2 && ignored.equals(Set.of("a")));
            SyncCycle.Look before = found;
            cycle = () -> {
                found = SyncCycle.Look.NOTHING;
                return report(Problem.NO_FOLDER, false, false);
            };
            assertEquals(SyncIgnored.RUNNING, schedule.ignore("a", Duration.ofMillis(300)), "nobody looked");
            until("the cycle", () -> count() == 3 && "NO_FOLDER".equals(schedule.overview().problem()));
            assertEquals(SyncIgnored.RUNNING, schedule.ignore("a", Duration.ofMillis(300)), "nor now");
            until("the next", () -> count() == 4);
            cycle = () -> {
                found = new SyncCycle.Look(java.util.Map.of(), false, before.pausing().subList(0, 0));
                return report(null, false, false);
            };
            assertEquals(SyncIgnored.DONE, schedule.ignore("a", Duration.ofSeconds(10)));
            schedule.syncNow();
            until("one without", () -> count() == 6 && ignored.isEmpty());
        }

        /** What an earlier cycle found must not decide while the one that the user asked for looks. */
        @Test
        void whatWasTakenInIsOpenUntilTheCycleTheUserAskedForHasEnded() throws Exception {
            takenIn = Set.of("aaaaaaaa");
            started();
            assertTrue(schedule.hasTakenIn("aaaaaaaa"));
            assertFalse(schedule.hasTakenIn("bbbbbbbb"));
            CountDownLatch slow = new CountDownLatch(1);
            cycle = () -> {
                hold(slow);
                return report(null, false, false);
            };
            synchronized (schedule) { // its thread waits
                assertTrue(schedule.syncNow());
                assertFalse(schedule.hasTakenIn("aaaaaaaa"), "queued");
            }
            until("it runs", () -> count() == 2);
            assertFalse(schedule.hasTakenIn("aaaaaaaa"), "running");
            takenIn = Set.of("bbbbbbbb");
            slow.countDown();
            until("its answer", () -> schedule.hasTakenIn("bbbbbbbb"));
            assertFalse(schedule.hasTakenIn("aaaaaaaa"));
            schedule.locked();
            assertFalse(schedule.hasTakenIn("bbbbbbbb"));
        }

        private static final SyncDetails VAULT = new SyncDetails("/cloud", "family", "mac", List.of(
                new SyncDetails.Device("cccccccc", "mac", java.time.Instant.EPOCH, true, null, null),
                new SyncDetails.Device("aaaaaaaa", "pc", java.time.Instant.EPOCH, false, null, null)), null, false, List.of(), List.of());

        private static Report brought(int updated, List<String> from, List<String> settings) {
            return new Report(null, null, List.of(), new SnapshotsOutcome(List.of(), true, false, 0, updated, 0, List.of(), settings,
                    null, List.of(), from, false, false), false, false, List.of(), false);
        }

        /** What the user sees stays while the next cycle looks; what removing a computer relies on does not. */
        @Test
        void whatWasFoundIsShownUntilTheNextCycleHasEndedOrTheVaultIsLocked() throws Exception {
            takenIn = Set.of("aaaaaaaa");
            found = new SyncCycle.Look(java.util.Map.of("aaaaaaaa", SyncDetails.DeviceFile.TAKEN_IN), true, List.of());
            started();
            CountDownLatch slow = new CountDownLatch(1);
            cycle = () -> {
                hold(slow);
                return report(null, false, false);
            };
            schedule.syncNow();
            until("it runs", () -> count() == 2);
            SyncDetails shown = schedule.describe(VAULT);
            assertEquals(SyncDetails.DeviceFile.TAKEN_IN, shown.devices().getLast().file());
            org.junit.jupiter.api.Assertions.assertNull(shown.devices().getFirst().file(), "this computer");
            assertTrue(shown.otherKey());
            assertFalse(schedule.hasTakenIn("aaaaaaaa"));
            found = SyncCycle.Look.NOTHING;
            slow.countDown();
            until("its answer", () -> !schedule.describe(VAULT).otherKey());
            org.junit.jupiter.api.Assertions.assertNull(schedule.describe(VAULT).devices().getLast().file());
            assertEquals(SyncDetails.OFF, schedule.describe(SyncDetails.OFF));
        }

        @Test
        void whatMergesBroughtIsKeptUntilTheLock() throws Exception {
            cycle = () -> brought(0, List.of("aaaaaaaa"), List.of());
            started();
            assertEquals(List.of(), schedule.describe(VAULT).brought(), "a sign of life brings nothing");
            cycle = () -> brought(2, List.of("aaaaaaaa", "dddddddd"), List.of("browserAccess"));
            schedule.syncNow();
            until("the merge", () -> schedule.describe(VAULT).brought().size() == 1);
            SyncDetails.Brought one = schedule.describe(VAULT).brought().getFirst();
            assertEquals(List.of(new SyncDetails.Source("aaaaaaaa", "pc"), new SyncDetails.Source("dddddddd", null)), one.from());
            assertEquals(2, one.updated());
            assertEquals(List.of("browserAccess"), one.settings());
            schedule.locked();
            assertEquals(List.of(), schedule.describe(VAULT).brought());
        }

        /** It may have looked at the folder before the user's change arrived there. */
        @Test
        void aRunningCycleIsFollowedByTheOneTheUserAskedFor() throws Exception {
            CountDownLatch slow = new CountDownLatch(1);
            cycle = () -> {
                hold(slow);
                return report(null, true, false);
            };
            start(only(LONG, LONG, LONG, LONG));
            schedule.unlocked();
            until("the first cycle", () -> count() == 1);
            assertTrue(schedule.syncNow());
            assertTrue(schedule.syncNow());
            slow.countDown();
            until("one more, whatever the distance", () -> count() == 2);
            assertTrue(lastByUser);
            quiet(2);
        }

        @Test
        void theUserCannotUseUpTheMemory() throws Exception {
            cycle = () -> report(null, true, false);
            start(only(LONG, LONG, LONG, LONG));
            schedule.unlocked();
            until("the first cycle", () -> schedule.status().complete() != null);
            for (int i = 1; i <= SyncSchedule.ASKED_PER_HOUR; i++) {
                int wanted = i + 1;
                assertTrue(schedule.syncNow());
                until("cycle " + wanted, () -> count() == wanted && schedule.overview().state() == SyncOverview.State.SYNCED);
            }
            assertTrue(schedule.syncNow());
            quiet(SyncSchedule.ASKED_PER_HOUR + 1);
        }

        /** Another tab sets the vault up right before: only what the user saw may be forgotten. */
        @Test
        void leavingAnywayNeverForgetsALaterSetUp() throws Exception {
            started();
            SyncSchedule.Present before = schedule.present();
            token = 2;
            schedule.setUp();
            onForget = () -> {
                throw new RefusedException(Code.VAULT_STATE, "set up anew", Map.of()); // as the vault does for a former token
            };
            assertThrows(RefusedException.class, () -> schedule.leaveAnyway(before));
            assertEquals(1, forgotten);
            until("it syncs", () -> count() == 2 && schedule.overview().state() == SyncOverview.State.SYNCED);
            onForget = () -> {
            };
            schedule.leaveAnyway(schedule.present());
            assertEquals(2, forgotten);
        }

        @Test
        void leavesThatFailCannotUseUpTheMemoryEither() throws Exception {
            started();
            leave = () -> report(Problem.CANNOT_PUBLISH, false, false);
            for (int i = 0; i < SyncSchedule.ASKED_PER_HOUR + 3; i++) {
                assertEquals(SyncSchedule.Leave.FAILED, schedule.leave(Duration.ofSeconds(20)));
            }
            assertEquals(SyncSchedule.ASKED_PER_HOUR, leaves);
            assertEquals(Problem.CANNOT_PUBLISH, schedule.status().problem());
            assertTrue(schedule.syncNow());
            until("a cycle that goes well", () -> schedule.overview().state() == SyncOverview.State.SYNCED);
            leave = () -> report(null, true, false);
            assertEquals(SyncSchedule.Leave.LEFT, schedule.leave(Duration.ofSeconds(20)));
        }

        @Test
        void failedLeavesDoNotCountOnceTheSyncIsGoneOrSetUpAnew() throws Exception {
            for (boolean anew : new boolean[] {false, true}) {
                started();
                leave = () -> report(Problem.NO_FOLDER, false, false);
                for (int i = 0; i < SyncSchedule.ASKED_PER_HOUR; i++) {
                    assertEquals(SyncSchedule.Leave.FAILED, schedule.leave(Duration.ofSeconds(20)));
                }
                if (anew) {
                    schedule.setUp();
                } else {
                    mode = SyncMode.OFF;
                    schedule.leaveAnyway(schedule.present());
                }
                leave = () -> report(null, true, false);
                assertEquals(SyncSchedule.Leave.LEFT, schedule.leave(Duration.ofSeconds(20)));
                mode = SyncMode.ON;
                schedule.locked();
                schedule.close(Duration.ofSeconds(10), () -> { });
            }
        }

        @Test
        void aLeaveOrACloneIsAReasonToSetUpAgain() throws Exception {
            started();
            assertTrue(schedule.isSetUpWell());
            for (Problem problem : List.of(Problem.SPLIT, Problem.LEAVING)) {
                cycle = () -> report(problem, false, false);
                schedule.syncNow();
                until(problem.name(), () -> schedule.status().problem() == problem);
                assertFalse(schedule.isSetUpWell());
            }
            CountDownLatch slow = new CountDownLatch(1);
            schedule.setUp();
            cycle = () -> report(null, true, false);
            leave = () -> {
                hold(slow);
                return report(null, true, false);
            };
            assertEquals(SyncSchedule.Leave.RUNNING, schedule.leave(Duration.ofMillis(50)));
            assertFalse(schedule.isSetUpWell());
            slow.countDown();
        }

        /** The user moves to another folder while the last cycle, or a leave, still hangs in the former one. */
        @Test
        void whatTheFormerSetUpReportsIsNotAboutTheNewOne() throws Exception {
            for (Problem late : new Problem[] {Problem.NO_FOLDER, null}) {
                CountDownLatch slow = new CountDownLatch(1);
                cycle = () -> {
                    hold(slow);
                    return report(late, false, false);
                };
                int before = count();
                start(only(LONG, LONG, LONG, LONG));
                schedule.unlocked();
                until("the old cycle", () -> count() == before + 1);
                schedule.setUp();
                CountDownLatch second = new CountDownLatch(1);
                cycle = () -> {
                    hold(second);
                    return report(null, true, false);
                };
                slow.countDown();
                until("the new cycle", () -> count() == before + 2);
                assertEquals(SyncOverview.State.SYNCING, schedule.overview().state());
                assertEquals(null, schedule.overview().complete());
                second.countDown();
                until("synced", () -> schedule.overview().state() == SyncOverview.State.SYNCED);
                schedule.locked();
                schedule.close(Duration.ofSeconds(10), () -> { });
            }
        }

        @Test
        void aLeaveOfTheFormerSetUpEndsNothing() throws Exception {
            started();
            CountDownLatch slow = new CountDownLatch(1);
            leave = () -> {
                hold(slow);
                throw new RefusedException(Code.VAULT_STATE, "set up anew", Map.of());
            };
            assertEquals(SyncSchedule.Leave.RUNNING, schedule.leave(Duration.ofMillis(50)));
            schedule.setUp();
            slow.countDown();
            until("synced", () -> count() == 2 && schedule.overview().state() == SyncOverview.State.SYNCED);
            onForget = () -> schedule.setUp();
            schedule.leaveAnyway(schedule.present());
            until("still", () -> count() == 3 && schedule.overview().state() == SyncOverview.State.SYNCED);
            assertEquals(1, leaves);
        }

        @Test
        void aFirstSetUpCountsAsSyncingFromTheStart() throws Exception {
            start(only(LONG, LONG, LONG, LONG));
            synchronized (schedule) {
                schedule.setUp();
                assertEquals(SyncOverview.State.SYNCING, schedule.overview().state());
                assertTrue(schedule.syncNow());
            }
            until("synced", () -> schedule.overview().state() == SyncOverview.State.SYNCED);
        }

        @Test
        void aMoveToAnotherFolderForgetsTheProblemAndSyncsAtOnce() throws Exception {
            cycle = () -> report(Problem.NO_FOLDER, false, false);
            start(only(LONG, LONG, LONG, LONG));
            schedule.unlocked();
            until("the problem", () -> schedule.overview().state() == SyncOverview.State.PAUSED);
            cycle = () -> report(null, true, false);
            synchronized (schedule) {
                schedule.setUp();
                assertEquals(SyncOverview.State.SYNCING, schedule.overview().state());
            }
            until("synced", () -> schedule.overview().state() == SyncOverview.State.SYNCED);
            assertEquals(2, count());
            assertTrue(lastByUser);
        }

        @Test
        void aSetUpRightAfterALeaveSyncs() throws Exception {
            started();
            leave = () -> {
                setUpAnew();
                return report(null, true, false);
            };
            assertEquals(SyncSchedule.Leave.LEFT, schedule.leave(Duration.ofSeconds(20)));
            until("a cycle of the new set-up", () -> count() == 2);
            onForget = this::setUpAnew;
            schedule.leaveAnyway(schedule.present());
            until("and of the next", () -> count() == 3);
        }

        @Test
        void allWhoAskGetTheSameAnswer() throws Exception {
            started();
            CountDownLatch slow = new CountDownLatch(1);
            leave = () -> {
                hold(slow);
                mode = SyncMode.OFF;
                return report(null, true, false);
            };
            assertEquals(SyncSchedule.Leave.RUNNING, schedule.leave(Duration.ofMillis(50)));
            AtomicReference<SyncSchedule.Leave> answer = new AtomicReference<>();
            Thread user = Thread.ofPlatform().start(() -> answer.set(schedule.leave(Duration.ofSeconds(20))));
            until("asked again", () -> user.getState() == Thread.State.TIMED_WAITING);
            slow.countDown();
            user.join(20_000);
            assertEquals(SyncSchedule.Leave.LEFT, answer.get());
            assertEquals(1, leaves);
        }

        /** A leave hangs, the vault is set up through another folder, and the user asks again. */
        @Test
        void theAnswerForAnEarlierSetUpIsNotTakenForALaterOne() throws Exception {
            started();
            CountDownLatch slow = new CountDownLatch(1);
            leave = () -> {
                hold(slow);
                return report(null, true, false);
            };
            assertEquals(SyncSchedule.Leave.RUNNING, schedule.leave(Duration.ofMillis(50)));
            token = 2;
            AtomicReference<SyncSchedule.Leave> answer = new AtomicReference<>();
            Thread user = Thread.ofPlatform().start(() -> answer.set(schedule.leave(Duration.ofSeconds(20))));
            until("asked again", () -> user.getState() == Thread.State.TIMED_WAITING);
            slow.countDown();
            user.join(20_000);
            assertEquals(SyncSchedule.Leave.LEFT, answer.get());
            assertEquals(2, leaves);
            assertEquals(2, leftToken);
        }

        @Test
        void aLeaveThatIsRefusedEachTimeFailsWithAReason() throws Exception {
            start(new Times(LONG, LONG, LONG, LONG, Duration.ofMillis(20), Duration.ZERO, Duration.ZERO, Duration.ZERO));
            schedule.unlocked();
            until("the first cycle", () -> schedule.status().complete() != null);
            leave = () -> {
                throw new RefusedException(Code.VAULT_STATE, "about to be locked", Map.of());
            };
            assertEquals(SyncSchedule.Leave.FAILED, schedule.leave(Duration.ofSeconds(20)));
            assertEquals(3, leaves);
            assertEquals(Problem.LEAVING, schedule.status().problem());
        }

        @Test
        void atOnceAfterAnUnlockThenAtItsDistance() throws Exception {
            start(only(LONG, LONG, Duration.ofMillis(100), Duration.ZERO));
            schedule.unlocked();
            until("three cycles", () -> count() >= 3);
            assertTrue(gap(0) >= 95 && gap(1) >= 95, gap(0) + ", " + gap(1));
            schedule.locked();
            Thread.sleep(20);
            quiet(count());
            assertEquals(SyncStatus.State.OFF, schedule.status().state());
        }

        @Test
        void editsAreTakenTogetherButNoneWaitsForEver() throws Exception {
            start(only(Duration.ofMillis(200), Duration.ofMillis(600), LONG, Duration.ZERO));
            schedule.unlocked();
            until("the first cycle", () -> schedule.status().complete() != null);
            long start = System.nanoTime();
            while (count() < 2) {
                schedule.committed();
                Thread.sleep(10);
                assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(15), "held back by further edits");
            }
            assertTrue(System.nanoTime() - start >= TimeUnit.MILLISECONDS.toNanos(590));
        }

        @Test
        void anEditThatCannotGoOutWaitsWithoutCyclesInARow() throws Exception {
            start(only(Duration.ofMillis(10), Duration.ofMillis(10), LONG, Duration.ZERO));
            schedule.unlocked();
            until("the first cycle", () -> schedule.status().complete() != null);
            cycle = () -> report(Problem.NO_FOLDER, false, false);
            schedule.committed();
            until("the second", () -> schedule.status().problem() == Problem.NO_FOLDER);
            quiet(2);
            assertTrue(schedule.status().waiting());
            assertEquals(SyncStatus.State.PAUSED, schedule.status().state());
            assertEquals("why", schedule.status().detail());
        }

        @Test
        void aPublishedSnapshotKeepsItsDistanceWhichGrowsWithTheHeap() throws Exception {
            start(new Times(Duration.ZERO, Duration.ZERO, Duration.ZERO, LONG, LONG, Duration.ofMillis(100),
                    Duration.ofMillis(300), LONG));
            cycle = () -> report(null, true, false);
            schedule.unlocked();
            until("two cycles", () -> count() == 2);
            assertTrue(gap(0) >= 95, gap(0) + " ms");
            heap = 25;
            until("a third", () -> count() >= 3);
            int seen = count();
            until("one more", () -> count() > seen);
            assertTrue(gap(seen - 1) >= 295, gap(seen - 1) + " ms");
            heap = 50;
            Thread.sleep(350); // one may have been due already
            schedule.committed();
            quiet(count());
            schedule.finish(Duration.ofSeconds(10)); // the user's lock does not wait for the distance
            assertFalse(schedule.status().waiting());
        }

        @Test
        void theDistancesStayBelowTheIdleLockAndNothingIsMoreFrequentThanPromised() {
            Times times = Times.NORMAL;
            assertEquals(Duration.ofSeconds(5), times.quiet());
            assertEquals(Duration.ofSeconds(30), times.every());
            for (Duration one : List.of(times.afterLittle(), times.afterMuch(), times.afterMost())) {
                assertTrue(one.compareTo(times.every()) >= 0 && one.compareTo(Duration.ofMinutes(5)) < 0);
            }
        }

        @Test
        void cyclesWithMoreToDoFollowSoonButNotForEver() throws Exception {
            start(new Times(LONG, LONG, LONG, Duration.ofMillis(1), LONG, LONG, LONG, LONG));
            cycle = () -> report(null, false, true);
            schedule.unlocked();
            until("all early ones", () -> count() == 1 + SyncSchedule.EARLY_PER_HOUR);
            quiet(1 + SyncSchedule.EARLY_PER_HOUR);
        }

        @Test
        void anAnnouncedLockThatDidNotFollowIsMadeUpFor() throws Exception {
            start(new Times(LONG, LONG, LONG, LONG, Duration.ofMillis(50), LONG, LONG, LONG));
            cycle = () -> {
                cycle = () -> report(null, false, false);
                throw new RefusedException(Code.VAULT_STATE, "about to be locked", Map.of());
            };
            schedule.unlocked();
            until("the next one", () -> schedule.status().state() == SyncStatus.State.SYNCED);
            assertEquals(2, count());
        }

        @Test
        void aVaultThatDoesNotSyncHereIsAskedOnceAndOnceMoreAfterAWrite() throws Exception {
            mode = SyncMode.OFF;
            start(only(Duration.ZERO, Duration.ZERO, Duration.ZERO, Duration.ZERO));
            schedule.unlocked();
            until("the question", () -> asked == 1);
            quiet(0);
            assertEquals(1, asked);
            assertEquals(SyncStatus.State.OFF, schedule.status().state());
            mode = SyncMode.ON; // set up now
            schedule.committed();
            until("the first cycle", () -> count() > 0);
        }

        @Test
        void aVaultThatCannotBeWrittenIsPaused() throws Exception {
            mode = SyncMode.READ_ONLY;
            start(only(Duration.ZERO, Duration.ZERO, Duration.ZERO, Duration.ZERO));
            schedule.unlocked();
            until("the answer", () -> schedule.status().problem() == Problem.READ_ONLY);
            quiet(0);
            assertEquals(SyncStatus.State.PAUSED, schedule.status().state());
        }

        @Test
        void anUnforeseenErrorIsAStatusAndNotTheEnd() throws Exception {
            start(only(LONG, LONG, Duration.ofMillis(50), Duration.ZERO));
            cycle = () -> {
                throw new IllegalStateException("no rule for this");
            };
            schedule.unlocked();
            until("the status", () -> schedule.status().problem() == Problem.UNEXPECTED);
            cycle = () -> {
                throw new StackOverflowError("an error, not an exception");
            };
            until("the error", () -> schedule.status().detail() != null
                    && schedule.status().detail().contains("an error, not an exception"));
            cycle = () -> report(null, false, false);
            until("the next cycle", () -> schedule.status().state() == SyncStatus.State.SYNCED);
        }

        @Test
        void anEditIsOutOnlyOnceACycleThatBeganAfterItPublished() throws Exception {
            CountDownLatch inCycle = new CountDownLatch(1);
            CountDownLatch goOn = new CountDownLatch(1);
            start(only(LONG, LONG, LONG, Duration.ZERO));
            cycle = () -> {
                inCycle.countDown();
                hold(goOn);
                return report(null, true, false);
            };
            schedule.unlocked();
            assertTrue(inCycle.await(10, TimeUnit.SECONDS));
            schedule.committed(); // too late for this cycle
            unpublished = true;
            goOn.countDown();
            until("the first cycle", () -> schedule.status().complete() != null);
            assertTrue(schedule.status().waiting());
            schedule.finish(Duration.ofSeconds(10));
            assertFalse(schedule.status().waiting());
            assertEquals(2, count());
        }
    }

    private static void hold(CountDownLatch latch) {
        boolean interrupted = false;
        while (true) {
            try {
                latch.await();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    // ------------------------------------------------------------------ with real vaults

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private SqliteVault pc;
    private SwitchableVault app;
    /** While set, a cycle hangs before it puts its snapshot into the folder. */
    private volatile CountDownLatch hang;
    private volatile CountDownLatch hanging = new CountDownLatch(1);
    private volatile Runnable beforeMerge = () -> {
    };
    private volatile Runnable beforePublish = () -> {
    };
    private SnapshotsOutcome merged;

    /** Two computers; the app has the first one's vault, whose first cycle is done. */
    private void twoComputers(Times times) throws Exception {
        devices = new SyncedDevices(dir);
        try (SqliteVault mac = devices.first("mac", "a.example", "b.example")) {
            devices.publish(mac);
            pc = devices.join("pc", "mac");
            devices.cycle(pc);
        }
        app = new SwitchableVault(new VaultDirectory(devices.file("mac").getParent()), "vault", new FastTestKdf(),
                SyncedDevices.RANDOM, vault -> {
                    SyncCycle cycle = new SyncCycle(vault, InstantSource.system());
                    cycle.beforeMergeForTest(files -> beforeMerge.run());
                    cycle.beforePublishForTest(() -> {
                        beforePublish.run();
                        CountDownLatch latch = hang;
                        if (latch != null) {
                            hanging.countDown();
                            hold(latch);
                        }
                    });
                    return new SyncSchedule(SyncSchedule.work(vault, cycle), times, () -> 0, InstantSource.system());
                });
        app.unlockVault(master());
        until("the first cycle", () -> app.syncStatus().state() == SyncStatus.State.SYNCED);
    }

    private void edited(String notes) {
        UUID id = app.entries().stream().filter(e -> e.draft().site().equals("a.example")).findFirst().orElseThrow().id();
        app.update(id, SyncedDevices.draft("a.example", notes));
    }

    /** Whatever becomes of the rest of the cycle: the merge will not be reported again. */
    @Test
    void everyMergeThatTheUserCanSeeGivesAnotherNumber() throws Exception {
        twoComputers(new Times(Duration.ofMillis(20), LONG, Duration.ofMillis(100), LONG, LONG, Duration.ZERO, Duration.ZERO,
                Duration.ZERO));
        long before = app.syncMerges();
        SnapshotsOutcome earlier = app.syncStatus().last().merged(); // of the first cycle
        devices.publish(pc); // the same content under another number
        until("it was merged", () -> {
            SyncCycle.Report last = app.syncStatus().last();
            merged = last != null && last.merged() != null && last.merged() != earlier && !last.merged().files().isEmpty() ? last.merged() : merged;
            return merged != null;
        });
        assertTrue(merged.changed(), "the vault remembers the number");
        assertEquals(before, app.syncMerges(), "nothing to see");

        beforeMerge = () -> {
            beforeMerge = () -> {
            };
            edited("here"); // so the same cycle publishes
        };
        beforePublish = () -> {
            throw new UnsupportedOperationException("no rule for this");
        };
        edit(pc, "b.example", "by pc");
        devices.publish(pc);
        until("the failure", () -> app.syncStatus().problem() == Problem.UNEXPECTED);
        assertTrue(app.syncMerges() > before);
        assertEquals("[by pc]", app.entries().stream().filter(e -> e.draft().site().equals("b.example"))
                .map(e -> e.draft().notes()).toList().toString());
    }

    private void hangs() {
        hanging = new CountDownLatch(1);
        hang = new CountDownLatch(1);
    }

    private void goOn() {
        CountDownLatch latch = hang;
        hang = null;
        latch.countDown();
    }

    @AfterEach
    void close() {
        if (hang != null) {
            goOn();
        }
        if (app != null) {
            app.close();
        }
        if (pc != null) {
            pc.close();
        }
    }

    private static final Times EDITS_AT_ONCE = new Times(Duration.ofMillis(20), Duration.ofMillis(100), LONG, LONG, LONG,
            Duration.ZERO, Duration.ZERO, Duration.ZERO);
    private static final Times ONLY_ASKED = new Times(LONG, LONG, LONG, LONG, LONG, LONG, LONG, LONG);

    @Nested
    class Locking {

        @Test
        void editsTravelWithoutAnyoneAskingAndThenItIsQuiet() throws Exception {
            twoComputers(new Times(Duration.ofMillis(20), Duration.ofMillis(100), Duration.ofMillis(50), LONG, LONG,
                    Duration.ZERO, Duration.ZERO, Duration.ZERO));
            edited("by mac");
            until("the edit is out", () -> !app.syncStatus().waiting());
            devices.cycle(pc);
            assertEquals("[by mac]", notes(pc, "a.example"));
            edit(pc, "b.example", "by pc");
            devices.cycle(pc);
            until("the edit is here", () -> app.entries().stream().anyMatch(e -> e.draft().notes().equals("by pc")));
            SyncCycle.Report earlier = app.syncStatus().last(); // the cycle that brought the edit may still be running
            until("no news", () -> {
                SyncCycle.Report last = app.syncStatus().last();
                return last != earlier && last.merged() == null && !last.published();
            });
            Path own = own();
            FileTime written = Files.getLastModifiedTime(own);
            Thread.sleep(400);
            assertEquals(written, Files.getLastModifiedTime(own), "cycles answered their own writes");
        }

        @Test
        void theUsersLockLetsTheLastEditOut() throws Exception {
            twoComputers(ONLY_ASKED);
            edited("just before the lock");
            app.syncBeforeLock();
            app.lockVault();
            devices.cycle(pc);
            assertEquals("[just before the lock]", notes(pc, "a.example"));
        }

        @Test
        void theUsersLockWaitsForTheCycleThatHasTheEdit() throws Exception {
            twoComputers(EDITS_AT_ONCE);
            hangs();
            edited("on its way");
            assertTrue(hanging.await(20, TimeUnit.SECONDS));
            Thread later = Thread.ofPlatform().start(() -> {
                try {
                    Thread.sleep(200);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                goOn();
            });
            app.syncBeforeLock();
            app.lockVault();
            later.join();
            devices.cycle(pc);
            assertEquals("[on its way]", notes(pc, "a.example"));
        }

        @Test
        void aFolderThatHangsHoldsTheUsersLockForAMomentAndNoOtherLockAtAll() throws Exception {
            twoComputers(EDITS_AT_ONCE);
            hangs();
            edited("stays here");
            assertTrue(hanging.await(20, TimeUnit.SECONDS));
            long waited = millis(() -> app.syncBeforeLock());
            assertTrue(waited >= 1900 && waited < 10_000, waited + " ms");
            Thread waiting = Thread.ofPlatform().start(() -> app.syncBeforeLock());
            assertTrue(millis(() -> app.lockVault()) < 1500);
            assertEquals(VaultService.State.LOCKED, app.state());
            waiting.join(1500);
            assertFalse(waiting.isAlive(), "nothing to wait for in a locked vault");

            FileTime before = Files.getLastModifiedTime(own());
            goOn();
            Thread.sleep(200);
            assertEquals(before, Files.getLastModifiedTime(own()), "published by a locked vault");
            app.unlockVault(master());
            until("out after the next unlock", () -> app.syncStatus().state() == SyncStatus.State.SYNCED);
            devices.cycle(pc);
            assertEquals("[stays here]", notes(pc, "a.example"));
        }

        @Test
        void aProblemIsNoReasonToWait() throws Exception {
            twoComputers(EDITS_AT_ONCE);
            Path away = dir.resolve("away");
            Files.move(devices.exchange(), away);
            edited("nowhere to go");
            until("the problem", () -> app.syncStatus().problem() == Problem.NO_FOLDER);
            assertTrue(millis(() -> app.syncBeforeLock()) < 1000);
            app.lockVault();
            app.unlockVault(master());
            until("the same problem", () -> app.syncStatus().problem() == Problem.NO_FOLDER);
            assertTrue(app.syncStatus().waiting(), "the edit is still not out");
            Files.move(away, devices.exchange());
        }

        @Test
        void anAnnouncedLockEndsAMergeOfSeveralFilesAndNoneGetsAVerdict() throws Exception {
            devices = new SyncedDevices(dir);
            try (SqliteVault mac = devices.first("mac", "a.example", "b.example")) {
                pc = devices.join("pc", "mac");
                try (SqliteVault third = devices.join("third", "mac")) {
                    edit(pc, "a.example", "by pc");
                    edit(third, "b.example", "by third");
                    devices.publish(pc);
                    devices.publish(third);
                }
                List<ExchangeFolder.Pulled> pulled = devices.pullAll(mac);
                assertEquals(2, pulled.size());
                long generation = mac.generationForTest();
                mac.announceLock();
                RefusedException ended = assertThrows(RefusedException.class, () -> mac.mergeSnapshots(pulled));
                assertEquals(Code.VAULT_STATE, ended.code());
                assertEquals(generation, mac.generationForTest(), "nothing was written");
                // no lock followed: the next one merges both
                assertEquals(List.of(SnapshotsOutcome.Verdict.MERGED, SnapshotsOutcome.Verdict.MERGED),
                        SyncedDevices.verdicts(mac.mergeSnapshots(pulled)));
                mac.announceLock();
                assertThrows(RefusedException.class, mac::makeSnapshot);
                Files.delete(mac.makeSnapshot().file());
                mac.lockVault();
                mac.announceLock(); // of a locked vault: says nothing about the next unlock
                mac.unlockVault(master());
                Files.delete(mac.makeSnapshot().file());
            }
        }
    }

    private Path own() throws Exception {
        try (var files = Files.list(devices.exchange())) {
            return files.filter(f -> !f.getFileName().toString().equals(SyncedDevices.device(pc) + ".hlsync")).findFirst()
                    .orElseThrow();
        }
    }

    @Nested
    class Switching {

        @Test
        void aSwitchReleasesTheVaultAtOnceIfNoCycleRuns() throws Exception {
            twoComputers(ONLY_ASKED);
            assertTrue(millis(() -> app.openNew("other")) < 900);
            SyncedDevices.open(devices.file("mac")).close();
            assertEquals(SyncStatus.State.OFF, app.syncStatus().state());
        }

        @Test
        void aVaultStaysInUseUntilItsCycleEnds() throws Exception {
            twoComputers(EDITS_AT_ONCE);
            hangs();
            edited("left behind");
            assertTrue(hanging.await(20, TimeUnit.SECONDS));
            FileTime before = Files.getLastModifiedTime(own());
            assertTrue(millis(() -> app.openNew("other")) < 5000);
            assertEquals("other", app.currentName());
            assertThrows(VaultInUseException.class, () -> SqliteVault.open(devices.file("mac")));
            goOn();
            AtomicReference<SqliteVault> again = new AtomicReference<>();
            until("the file is free", () -> {
                try {
                    again.set(SqliteVault.open(devices.file("mac"), new FastTestKdf(), SyncedDevices.RANDOM));
                    return true;
                } catch (VaultInUseException e) {
                    return false;
                }
            });
            assertEquals(before, Files.getLastModifiedTime(own()), "published after the switch");
            again.get().unlockVault(master());
            assertEquals("[left behind]", notes(again.get(), "a.example"));
            again.get().close();
        }

        @Test
        void aRenamedVaultGoesOnSyncing() throws Exception {
            twoComputers(EDITS_AT_ONCE);
            app.rename("vault", "renamed");
            app.unlockVault(master());
            until("the first cycle", () -> app.syncStatus().state() == SyncStatus.State.SYNCED);
            edited("under the new name");
            until("the edit is out", () -> !app.syncStatus().waiting());
            devices.cycle(pc);
            assertEquals("[under the new name]", notes(pc, "a.example"));
        }

        @Test
        void aRenameDuringAHangingCycleIsRefusedAndALockGetsThrough() throws Exception {
            twoComputers(EDITS_AT_ONCE);
            hangs();
            edited("still here");
            assertTrue(hanging.await(20, TimeUnit.SECONDS));
            AtomicReference<Throwable> refused = new AtomicReference<>();
            Thread rename = Thread.ofPlatform().start(() -> {
                try {
                    app.rename("vault", "renamed");
                } catch (RuntimeException e) {
                    refused.set(e);
                }
            });
            assertThrows(IllegalArgumentException.class, () -> app.rename("vault", "Not a name"), "said at once");
            Thread.sleep(300);
            assertTrue(rename.isAlive());
            assertTrue(millis(() -> app.lockVault()) < 1500, "the lock on wake waited for the rename");
            rename.join();
            assertEquals(VaultInUseException.class, refused.get().getClass());
            assertEquals("vault", app.currentName());
            goOn();
            app.unlockVault(master());
            until("cycles go on", () -> app.syncStatus().state() == SyncStatus.State.SYNCED);
            app.rename("vault", "renamed");
            assertEquals("renamed", app.currentName());
        }

        @Test
        void aRenameThatFailsLeavesAVaultThatSyncs() throws Exception {
            twoComputers(EDITS_AT_ONCE);
            Files.createFile(devices.file("mac").resolveSibling("taken.db"));
            assertThrows(VaultExistsException.class, () -> app.rename("vault", "taken"));
            edited("after the failure");
            until("the edit is out", () -> !app.syncStatus().waiting());
        }
    }

    @Nested
    class Leftovers {

        @Test
        void theAppRemovesWhatAKilledRunLeftOfThisVaultAndOldFilesOfOthers() throws Exception {
            twoComputers(ONLY_ASKED);
            Path pull;
            app.close();
            try (SqliteVault vault = SyncedDevices.open(devices.file("mac"))) {
                pull = vault.pullFolder();
            }
            Path tmp = pull.getParent();
            String own = pull.getFileName().toString().substring("pull-".length());
            String other = "0".repeat(64);
            String id = "-01234567-89ab-cdef-0123-456789abcdef";
            Path pullOther = Files.createDirectories(tmp.resolve("pull-" + other));
            List<Path> gone = List.of(tmp.resolve(".snapshot-" + own + id + ".tmp"),
                    tmp.resolve(".snapshot-" + own + id + ".hlsync"), tmp.resolve(".merge-" + own + id + ".tmp-journal"),
                    pull.resolve("pull-1.db"), tmp.resolve(".merge-" + other + id + ".tmp"), pullOther.resolve("old.db"));
            List<Path> kept = List.of(tmp.resolve(".snapshot-" + other + id + ".tmp"), pullOther.resolve("new.db"),
                    tmp.resolve("notes.txt"));
            for (Path file : gone) {
                Files.writeString(file, "x");
            }
            for (Path file : kept) {
                Files.writeString(file, "x");
            }
            FileTime old = FileTime.from(Instant.now().minus(Duration.ofHours(25)));
            for (Path file : List.of(gone.get(4), gone.get(5), kept.get(2))) {
                Files.setLastModifiedTime(file, old);
            }
            try {
                app = new SwitchableVault(new VaultDirectory(devices.file("mac").getParent()), "vault", new FastTestKdf(),
                        SyncedDevices.RANDOM);
                gone.forEach(file -> assertFalse(Files.exists(file), file.toString()));
                kept.forEach(file -> assertTrue(Files.exists(file), file.toString()));
            } finally {
                for (Path file : kept) {
                    Files.deleteIfExists(file);
                }
                Files.deleteIfExists(pullOther);
            }
        }
    }

    /** The user stops the sync on this computer (concept folder-sync 8.3). */
    @Nested
    class Leaving {

        private SqliteVault mac;
        private SyncSchedule schedule;

        private void start(Times times) throws Exception {
            devices = new SyncedDevices(dir);
            mac = devices.first("mac", "a.example", "b.example");
            devices.publish(mac);
            pc = devices.join("pc", "mac");
            devices.cycle(pc);
            SyncCycle cycle = new SyncCycle(mac, InstantSource.system());
            cycle.beforePublishForTest(() -> {
                CountDownLatch latch = hang;
                if (latch != null) {
                    hanging.countDown();
                    hold(latch);
                }
            });
            schedule = new SyncSchedule(SyncSchedule.work(mac, cycle), times, () -> 0, InstantSource.system());
            mac.syncEvents(schedule);
            mac.lockVault();
            mac.unlockVault(master());
            until("the first cycle", () -> schedule.status().state() == SyncStatus.State.SYNCED);
        }

        @AfterEach
        void end() {
            if (hang != null) {
                goOn();
            }
            if (mac != null) {
                mac.lockVault();
                schedule.close(Duration.ofSeconds(10), mac::close);
            }
        }

        @Test
        void theLastEditGoesOutAndNothingRunsAfterwards() throws Exception {
            start(ONLY_ASKED);
            edit(mac, "a.example", "the last one");
            assertEquals(SyncSchedule.Leave.LEFT, schedule.leave(Duration.ofSeconds(20)));
            assertEquals(SyncStatus.State.OFF, schedule.status().state());
            assertFalse(schedule.status().waiting());
            devices.cycle(pc);
            assertEquals("[the last one]", notes(pc, "a.example"));
            edit(mac, "a.example", "alone");
            Thread.sleep(100);
            assertEquals(SyncStatus.State.OFF, schedule.status().state());
            assertEquals(SyncSchedule.Leave.LEFT, schedule.leave(Duration.ofSeconds(20)), "nothing left to do");
        }

        @Test
        void aFailureIsToldAndTheSyncStays() throws Exception {
            start(ONLY_ASKED);
            Path away = dir.resolve("away");
            Files.move(devices.exchange(), away);
            assertEquals(SyncSchedule.Leave.FAILED, schedule.leave(Duration.ofSeconds(20)));
            assertEquals(Problem.NO_FOLDER, schedule.status().problem());
            Files.move(away, devices.exchange());
            assertEquals(SyncSchedule.Leave.LEFT, schedule.leave(Duration.ofSeconds(20)));
        }

        /** Until the folder has the new key, the app says that something waits: "synced" of before would hide that nobody knows of it. */
        @Test
        void aReKeyWaitsUntilTheFolderHasIt() throws Exception {
            start(ONLY_ASKED);
            schedule.syncNow();
            until("synced", () -> schedule.overview().state() == SyncOverview.State.SYNCED && !schedule.overview().waiting());
            Path away = dir.resolve("away");
            Files.move(devices.exchange(), away);
            RekeyTest.rekey(mac, "a long master passphrase", RekeyTest.NEW, null, null, false);
            assertTrue(schedule.overview().waiting(), "at once");
            schedule.syncNow();
            until("the problem", () -> "NO_FOLDER".equals(schedule.overview().problem()));
            assertTrue(schedule.overview().waiting());
            Files.move(away, devices.exchange());
            schedule.syncNow();
            until("synced again", () -> schedule.overview().state() == SyncOverview.State.SYNCED && !schedule.overview().waiting());
            assertEquals(mac.liveStateForTest().epoch(), devices.pull(mac, ExchangeFolder.nameOf(SyncedDevices.device(mac))).header().epochHex());
        }

        /** The folder hangs, the user leaves all the same and sets the vault up elsewhere: the late cycle spoils nothing. */
        @Test
        void aLeaveThatHungTouchesNoLaterSetUp() throws Exception {
            start(ONLY_ASKED);
            Path file = devices.exchange().resolve(ExchangeFolder.nameOf(SyncedDevices.device(mac)));
            byte[] before = Files.readAllBytes(file);
            hangs();
            assertEquals(SyncSchedule.Leave.RUNNING, schedule.leave(Duration.ofMillis(300)));
            assertTrue(hanging.await(20, TimeUnit.SECONDS));
            schedule.leaveAnyway(schedule.present());
            assertEquals(SyncStatus.State.OFF, schedule.status().state());
            mac.setUpSync(Files.createDirectory(dir.resolve("other cloud")), "family", "mac");
            String id = SyncedDevices.device(mac);
            goOn();
            until("the new set-up syncs", () -> schedule.status().state() == SyncStatus.State.SYNCED);
            assertEquals(id, SyncedDevices.device(mac));
            assertFalse(mac.isLeaving());
            org.junit.jupiter.api.Assertions.assertArrayEquals(before, Files.readAllBytes(file));
            assertTrue(Files.exists(dir.resolve("other cloud/family").resolve(ExchangeFolder.nameOf(id))));
        }

        @Test
        void aLockEndsTheWaitingAndItCanBeRepeated() throws Exception {
            start(ONLY_ASKED);
            hangs();
            AtomicReference<SyncSchedule.Leave> answer = new AtomicReference<>();
            Thread user = Thread.ofPlatform().start(() -> answer.set(schedule.leave(Duration.ofSeconds(20))));
            assertTrue(hanging.await(20, TimeUnit.SECONDS));
            mac.lockVault();
            user.join(5000);
            assertEquals(SyncSchedule.Leave.LOCKED, answer.get());
            assertThrows(RefusedException.class, () -> schedule.leave(Duration.ofSeconds(1)));
            goOn();
            mac.unlockVault(master());
            until("unfinished", () -> schedule.status().problem() == Problem.LEAVING);
            assertEquals(SyncSchedule.Leave.LEFT, schedule.leave(Duration.ofSeconds(20)));
        }
    }
}
