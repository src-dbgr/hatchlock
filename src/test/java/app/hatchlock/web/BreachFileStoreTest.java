package app.hatchlock.web;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;

import static app.hatchlock.web.BreachFileStore.Remembered.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The remembered path of the Pwned Passwords file: kept across starts, and never a reason for a failure. */
class BreachFileStoreTest {

    @TempDir
    Path home;
    private Path file;

    @BeforeEach
    void where() {
        file = home.resolve("state").resolve("settings").resolve("breach-file");
    }

    /** What the next start of the app has. */
    private BreachFileStore store() {
        return new BreachFileStore(() -> new InstanceDirectory(home, List.of("state", "settings"),
                PrivateFiles.forCurrentUser()));
    }

    private static boolean posix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    @Test
    void thePathIsKnownAtTheNextStartAndForgottenForGood() throws Exception {
        assertNull(store().path());
        store().forget(); // nothing there: fine
        Path used = home.resolve("Zürich downloads").resolve("pwnedpasswords.txt");
        BreachFileStore store = store();
        assertEquals(SAVED, store.remember(used));
        assertEquals(used.toString(), store.path());
        assertEquals(used.toString(), store().path());
        if (posix()) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.getParent())));
        }
        try (var files = Files.list(file.getParent())) {
            assertEquals(List.of(file), files.toList(), "no temporary left");
        }
        store.forget();
        assertNull(store.path());
        assertNull(store().path());
    }

    @Test
    void aRelativePathIsKeptAsAnAbsoluteOne() {
        assertEquals(SAVED, store().remember(Path.of("pwned.txt")));
        assertEquals(Path.of("pwned.txt").toAbsolutePath().toString(), store().path());
    }

    @Test
    void aPathThroughALinkStillNamesTheFileThatWasChecked() throws Exception {
        assumeTrue(posix());
        Path lists = Files.createDirectories(home.resolve("data").resolve("sub")).getParent();
        Files.writeString(lists.resolve("pwned.txt"), "x");
        Path link = Files.createSymbolicLink(home.resolve("link"), lists.resolve("sub"));
        Path used = link.resolve("..").resolve("pwned.txt");
        assertTrue(Files.isRegularFile(used));
        assertEquals(SAVED, store().remember(used));
        assertTrue(Files.isRegularFile(Path.of(store().path())));
    }

    @Test
    void theSameFileAgainIsNotWrittenAgain() throws Exception {
        Path used = home.resolve("a.txt");
        assertEquals(SAVED, store().remember(used));
        Object before = Files.getLastModifiedTime(file);
        Object key = Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes.class).fileKey();
        assertEquals(SAVED, store().remember(used));
        assertEquals(before, Files.getLastModifiedTime(file));
        assertEquals(key, Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes.class).fileKey());
    }

    @Test
    void theSameFileIsWrittenAgainIfAnotherInstanceForgotIt() throws Exception {
        Path used = home.resolve("a.txt");
        assertEquals(SAVED, store().remember(used));
        BreachFileStore first = store();
        BreachFileStore second = store();
        assertEquals(first.path(), second.path());
        second.forget();
        assertEquals(SAVED, first.remember(used));
        assertEquals(used.toString(), store().path());
    }

    @Test
    void forgettingRemovesWhatACrashLeftToo() throws Exception {
        assertEquals(SAVED, store().remember(home.resolve("a.txt")));
        Files.writeString(file.resolveSibling("breach-file-1.tmp"), "/data/a.txt");
        store().forget();
        try (var files = Files.list(file.getParent())) {
            assertEquals(List.of(), files.toList());
        }
    }

    @Test
    void whateverIsWrongWithTheFileCountsAsNoFile() throws Exception {
        assertEquals(SAVED, store().remember(home.resolve("a.txt")));
        for (byte[] content : new byte[][]{{}, "relative.txt".getBytes(), "//host/share/x.txt".getBytes(),
                "\\\\host\\share\\x.txt".getBytes(), {'/', (byte) 0xFF}, {'/', 0}, new byte[PrivateFiles.MAX_SIZE + 1]}) {
            Files.write(file, content);
            assertNull(store().path(), new String(content));
        }
    }

    @Test
    void aFileOthersMayWriteOrALinkIsNotRead() throws Exception {
        assumeTrue(posix());
        assertEquals(SAVED, store().remember(home.resolve("a.txt")));
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-rw-rw-"));
        assertNull(store().path());
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        assertNotNull(store().path());
        Path elsewhere = Files.move(file, home.resolve("elsewhere"));
        Files.createSymbolicLink(file, elsewhere);
        assertNull(store().path());
    }

    @Test
    void aPathThatCannotBeWrittenIsKnownUntilTheAppStopsAndTheOlderOneIsGone() {
        assertEquals(SAVED, store().remember(home.resolve("old.txt")));
        BreachFileStore store = store();
        Path tooLong = home;
        for (int i = 0; i < 30; i++) {
            tooLong = tooLong.resolve("x".repeat(200));
        }
        assertEquals(UNTIL_STOP, store.remember(tooLong));
        assertEquals(tooLong.toString(), store.path());
        assertNull(store().path());
    }

    @Test
    void aFolderThatCannotBeUsedNeverFailsACheckButForgettingSaysSo() throws Exception {
        assumeTrue(posix());
        BreachFileStore store = store();
        assertEquals(SAVED, store.remember(home.resolve("a.txt")));
        Files.setPosixFilePermissions(file.getParent().getParent(), PosixFilePermissions.fromString("rwxrwxrwx"));
        assertThrows(IOException.class, store::forget);
        assertEquals(home.resolve("a.txt").toString(), store.path(), "still remembered");
        assertTrue(Files.exists(file));
        assertNull(store().path());
        assertEquals(UNTIL_STOP, store.remember(home.resolve("b.txt")));
        BreachFileStore nowhere = new BreachFileStore(() -> {
            throw new IOException("no such user");
        });
        assertNull(nowhere.path());
        assertEquals(UNTIL_STOP, nowhere.remember(home.resolve("b.txt")));
    }

    @Test
    void halfASurrogatePairIsRefusedNotAltered() {
        assertThrows(CharacterCodingException.class, () -> BreachFileStore.encode("/data/\ud800.txt"));
    }
}
