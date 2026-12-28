package app.hatchlock.health;

import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.*;

/** {@link PassphraseLeaks}: a hit is refused, a file that cannot be used is skipped with its problem. */
class PassphraseLeaksTest {

    private static final String LEAKED = "correct horse battery staple";

    @TempDir
    Path dir;

    private Path file() throws Exception {
        TreeMap<String, Long> known = new TreeMap<>();
        known.put(BreachListTest.sha1(LEAKED), 42L);
        return BreachListTest.breachFile(dir, 500, "\n", known);
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void aLeakedPassphraseIsRefusedWithItsCount() throws Exception {
        InvalidInputException e = assertThrows(InvalidInputException.class,
                () -> PassphraseLeaks.check(file().toString(), utf8(LEAKED)));
        assertEquals(Code.PASSPHRASE_BREACHED, e.code());
        assertEquals(42L, e.data().get("count"));
        assertTrue(e.getMessage().contains("found 42 times"), e.getMessage());
    }

    @Test
    void anotherPassphraseIsChecked() throws Exception {
        assertEquals(new PassphraseLeaks.Outcome(true, null), PassphraseLeaks.check(" " + file() + " ", utf8("not in the list at all")));
    }

    @Test
    void aFileThatCannotBeUsedIsSkippedWithItsProblem() throws Exception {
        byte[] leaked = utf8(LEAKED);
        assertEquals("notAFile", PassphraseLeaks.check(dir.resolve("gone.txt").toString(), leaked).problem());
        assertEquals("notAFile", PassphraseLeaks.check(dir.toString(), leaked).problem());
        Path ntlm = Files.writeString(dir.resolve("ntlm.txt"), "0".repeat(32) + ":1\n");
        assertEquals("ntlm", PassphraseLeaks.check(ntlm.toString(), leaked).problem());
        Path notes = Files.writeString(dir.resolve("notes.txt"), "hello\n");
        assertEquals("format", PassphraseLeaks.check(notes.toString(), leaked).problem());
        assertEquals("path", PassphraseLeaks.check("bad\u0000path", leaked).problem());
        assertFalse(PassphraseLeaks.check(notes.toString(), leaked).checked());
    }

    @Test
    void networkPathsAreNeverOpened() {
        for (String path : new String[] {"\\\\fileserver\\share\\pwned.txt", "//fileserver/share/pwned.txt", " \\\\?\\UNC\\host\\x"}) {
            assertEquals(new PassphraseLeaks.Outcome(false, "path"), PassphraseLeaks.check(path, utf8(LEAKED)), path);
            InvalidInputException e = assertThrows(InvalidInputException.class, () -> BreachList.localPath(path));
            assertEquals(Code.BREACH_FILE_INVALID, e.code());
            assertEquals("path", e.data().get("problem"));
        }
    }
}
