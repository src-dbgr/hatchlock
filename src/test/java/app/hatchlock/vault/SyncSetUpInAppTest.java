package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.sync.SyncSetupException.Problem;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static app.hatchlock.vault.SyncedDevices.master;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Setting up the sync in the app while the folder may hang (concept folder-sync 8.1): nothing else waits for it. */
@Timeout(60)
class SyncSetUpInAppTest {

    private static final Duration LONG = Duration.ofSeconds(50);
    private static final Duration SHORT = Duration.ofMillis(50);

    @TempDir
    Path dir;
    private Path cloud;
    private SwitchableVault app;
    /** Ends the wait of every folder that hangs. */
    private final CountDownLatch answers = new CountDownLatch(1);
    private final CountDownLatch asked = new CountDownLatch(1);
    private final CountDownLatch looked = new CountDownLatch(1);

    @BeforeEach
    void open() throws Exception {
        cloud = Files.createDirectory(dir.resolve("cloud"));
        app = new SwitchableVault(new VaultDirectory(Files.createDirectory(dir.resolve("vaults"))), "vault",
                new FastTestKdf(), SyncedDevices.RANDOM);
        TestVaults.create(app, master());
    }

    @AfterEach
    void close() throws Exception {
        answers.countDown();
        assertTrue(app.checks.tryAcquire(SwitchableVault.MAX_CHECKS, 20, TimeUnit.SECONDS), "a look still runs");
        app.close();
    }

    private Path hanging(SqliteVault.SetUp setUp, Path folder) {
        asked.countDown();
        try {
            assertTrue(answers.await(50, TimeUnit.SECONDS));
            return setUp.checkFolder(folder);
        } catch (InterruptedException e) {
            throw new AssertionError(e);
        } finally {
            looked.countDown();
        }
    }

    private Problem refused(SwitchableVault.FolderLook look, Duration longest) {
        return assertThrows(SyncSetupException.class, () -> app.setUpSync(cloud, "family", "Mac", look, longest)).problem();
    }

    /** Sets up through a folder that hangs, does something meanwhile, and gives what came of the set-up. */
    private Throwable meanwhile(Action action) throws Exception {
        AtomicReference<Throwable> outcome = new AtomicReference<>();
        Thread user = Thread.ofPlatform().start(() -> {
            try {
                app.setUpSync(cloud, "family", "Mac", this::hanging, LONG);
            } catch (Throwable e) {
                outcome.set(e);
            }
        });
        assertTrue(asked.await(20, TimeUnit.SECONDS));
        Thread other = Thread.ofPlatform().start(() -> {
            try {
                action.run();
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
        other.join(20_000);
        assertFalse(other.isAlive(), "it waits for the folder");
        answers.countDown();
        user.join(20_000);
        assertFalse(user.isAlive());
        return outcome.get();
    }

    private interface Action {
        void run() throws Exception;
    }

    private static void assertEnded(Throwable outcome) {
        assertEquals(Code.VAULT_STATE, assertInstanceOf(RefusedException.class, outcome).code());
    }

    @Test
    void theFirstCycleFollows() throws Exception {
        app.add(SyncedDevices.draft("a.example", "one"), PasswordPolicy.DEFAULT);
        app.setUpSync(cloud, "family", "Mac");
        untilSynced();
        try (Stream<Path> files = Files.list(cloud.resolve("family"))) {
            assertEquals(1, files.filter(file -> file.toString().endsWith(".hlsync")).count());
        }
    }

    private void untilSynced() throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (app.syncStatus().state() != SyncStatus.State.SYNCED) {
            assertTrue(System.nanoTime() < end, () -> app.syncStatus().toString());
            Thread.sleep(10);
        }
    }

    @Test
    void theDetailsSayHowItSyncs() throws Exception {
        assertEquals(SyncDetails.OFF, app.syncDetails());
        app.setUpSync(cloud, "family", "Mac");
        SyncDetails details = app.syncDetails();
        assertEquals(List.of(cloud.toRealPath().toString(), "family", "Mac"),
                List.of(details.folder(), details.exchange(), details.label()));
        assertEquals(List.of("Mac"), details.devices().stream().map(SyncDetails.Device::label).toList());
        assertTrue(details.devices().getFirst().self());
        untilSynced();
        String id = details.devices().getFirst().id();
        app.setUpSync(cloud, "family", "Mac");
        assertEquals(id, app.syncDetails().devices().getFirst().id(), "sent twice, set up once");

        // another folder, under a new id: one line for this computer all the same
        app.setUpSync(Files.createDirectory(dir.resolve("other")), "family", "Mac mini");
        assertEquals(1, app.syncDetails().devices().stream().filter(SyncDetails.Device::self).count());
        assertEquals(1, app.syncDetails().devices().size());
        assertEquals("Mac mini", app.syncDetails().label());
        untilSynced();
        assertTrue(Files.exists(dir.resolve("other/family")));

        Files.createDirectory(dir.resolve("vaults/.stfolder"));
        assertEquals("SYNCTHING", app.syncDetails().vaultCopiedBy());
        assertEquals(SyncLeft.LEFT, app.leaveSync(true));
        assertNull(app.syncDetails().folder());
        assertEquals(List.of(), app.syncDetails().devices());
        assertEquals("SYNCTHING", app.syncDetails().vaultCopiedBy(), "a reason to warn without sync as well");
        app.lockVault();
        assertThrows(IllegalStateException.class, app::syncDetails);
    }

    /** The last place of the registry is this computer's: a second click is no failure. */
    @Test
    void theSameFolderAgainNeedsNoRoomInTheRegistry() throws Exception {
        List<Path> folders = List.of(cloud, Files.createDirectory(dir.resolve("other")));
        int done = 0;
        SyncSetupException full = null;
        while (full == null) {
            assertTrue(done <= 32);
            try {
                app.setUpSync(folders.get(done % 2), "family", "Mac");
                done++;
            } catch (SyncSetupException e) {
                full = e;
            }
        }
        assertEquals(Problem.REGISTRY_FULL, full.problem());
        app.setUpSync(folders.get((done - 1) % 2), "family", "Mac");
        untilSynced();
    }

    @Test
    void aFolderThatIsGoneIsLeftAsOftenAsTheUserLikes() throws Exception {
        app.setUpSync(cloud, "family", "Mac");
        untilSynced();
        Files.move(cloud, dir.resolve("gone"));
        for (int i = 0; i < SyncSchedule.ASKED_PER_HOUR; i++) {
            assertEquals(SyncLeft.FAILED, app.leaveSync(true));
        }
        assertEquals(SyncLeft.LEFT, app.leaveSync(false));
        assertEquals(SyncLeft.LEFT, app.leaveSync(true), "it does not sync any more");
    }

    @Test
    void aLockDoesNotWaitAndEndsTheSetUp() throws Exception {
        assertEnded(meanwhile(app::lockVault));
        app.unlockVault(master());
        assertNull(app.syncOverview());
    }

    @Test
    void norDoesItComeBackAfterAnotherUnlock() throws Exception {
        assertEnded(meanwhile(() -> {
            app.lockVault();
            app.unlockVault(master());
        }));
        assertNull(app.syncOverview());
    }

    @Test
    void anotherVaultIsNotSetUpInstead() throws Exception {
        assertEnded(meanwhile(() -> {
            app.openNew("other");
            TestVaults.create(app, master());
        }));
        assertNull(app.syncOverview());
    }

    @Test
    void aRenameEndsIt() throws Exception {
        assertEnded(meanwhile(() -> app.rename("vault", "home")));
    }

    @Test
    void soDoesTheEndOfTheApp() throws Exception {
        assertEnded(meanwhile(app::close));
    }

    @Test
    void anEditMeanwhileIsKept() throws Exception {
        assertNull(meanwhile(() -> app.add(SyncedDevices.draft("new.example", "one"), PasswordPolicy.DEFAULT)));
        assertEquals("new.example", app.entries().getFirst().draft().site());
        untilSynced();
    }

    @Test
    void aFolderThatDoesNotAnswerIsGivenUpForGood() throws Exception {
        assertEquals(Problem.NO_ANSWER, refused(this::hanging, SHORT));
        answers.countDown();
        assertTrue(looked.await(20, TimeUnit.SECONDS));
        Thread.sleep(100);
        assertNull(app.syncOverview(), "what it finds later has no effect");
        app.setUpSync(cloud, "family", "Mac");
        untilSynced();
    }

    @Test
    void anotherFolderWorksWhileOneHangsButNotWithoutEnd() {
        List<Problem> problems = new ArrayList<>();
        for (int i = 0; i < SwitchableVault.MAX_CHECKS - 1; i++) {
            problems.add(refused(this::hanging, SHORT));
        }
        assertEquals(List.of(Problem.NO_ANSWER, Problem.NO_ANSWER), problems);
        assertEquals(Problem.FOLDER, assertThrows(SyncSetupException.class,
                () -> app.setUpSync(dir.resolve("none"), "family", "Mac")).problem(), "looked at");
        assertEquals(Problem.NO_ANSWER, refused(this::hanging, SHORT));
        assertEquals(Problem.BUSY, refused(this::hanging, SHORT));
    }

    @Test
    void whatNeedsNoFolderIsRefusedBeforeItIsLookedAt() {
        SwitchableVault.FolderLook never = (setUp, folder) -> {
            throw new AssertionError("looked at");
        };
        assertEquals(Problem.LABEL, assertThrows(SyncSetupException.class,
                () -> app.setUpSync(cloud, "family", " ", never, LONG)).problem());
        app.lockVault();
        assertThrows(IllegalStateException.class, () -> app.setUpSync(cloud, "family", "Mac", never, LONG));
    }

    @Test
    void anInterruptedCallerIsNotKept() {
        Thread.currentThread().interrupt();
        assertEquals(Problem.NO_ANSWER, refused(this::hanging, LONG));
        assertTrue(Thread.interrupted());
    }
}
