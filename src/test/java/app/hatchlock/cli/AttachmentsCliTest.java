package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.SqliteVault;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.*;

/** {@code hatch attach}, {@code hatch attachments}, {@code hatch save} and {@code hatch detach}. */
class AttachmentsCliTest {

    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private SqliteVault vault;

    @BeforeEach
    void open() {
        vault = SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        hatch("init", MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
        hatch("add github --yes", MASTER);
    }

    @AfterEach
    void close() {
        HeapCheck.resetForTest();
        if (vault != null) {
            vault.close();
        }
    }

    private ScriptedTerminal hatch(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        int exit = new VaultCli(terminal, vault, new SecureRandom()).run(Arguments.parse(commandLine.split(" ")));
        assertEquals(terminal.errors.isEmpty() ? VaultCli.OK : VaultCli.FAILED, exit, terminal.errors.toString());
        return terminal;
    }

    private Path file(String name, byte[] content) throws Exception {
        Path file = dir.resolve(name);
        Files.write(file, content);
        return file;
    }

    private static byte[] content(int size) {
        byte[] bytes = new byte[size];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    @Test
    void attachListSaveAndDetach() throws Exception {
        byte[] scan = content(40_000);
        Path source = file("scan.pdf", scan);
        ScriptedTerminal attached = hatch("attach github " + source, MASTER);
        assertEquals("Attached scan.pdf (39.1 KiB) to github.", attached.output.getLast());
        hatch("attach github " + file("empty.txt", new byte[0]), MASTER);

        ScriptedTerminal listed = hatch("attachments github", MASTER);
        assertTrue(listed.output.get(1).startsWith(" 1  scan.pdf   39.1 KiB, added "), listed.output.toString());
        assertTrue(listed.output.get(2).startsWith(" 2  empty.txt   0 bytes, added "), listed.output.toString());

        Path target = dir.resolve("out").resolve("copy.pdf");
        Files.createDirectories(target.getParent());
        ScriptedTerminal saved = hatch("save github scan.pdf " + target, MASTER);
        assertTrue(saved.output.getLast().contains("readable only by you"), saved.output.toString());
        assertArrayEquals(scan, Files.readAllBytes(target));
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(target)));
        }
        Path second = dir.resolve("out").resolve("by-number.txt");
        hatch("save github 2 " + second, MASTER);
        assertEquals(0, Files.size(second));

        ScriptedTerminal declined = hatch("detach github scan.pdf", MASTER, "n");
        assertEquals("Nothing changed.", declined.output.getLast());
        ScriptedTerminal detached = hatch("detach github scan.pdf --yes", MASTER);
        assertEquals("Removed the attachment scan.pdf.", detached.output.getLast());
        ScriptedTerminal left = hatch("attachments github", MASTER);
        assertEquals(2, left.output.size(), left.output.toString()); // the entry and one attachment
        assertTrue(left.output.get(1).startsWith(" 1  empty.txt"), left.output.toString());
        assertEquals(1, count("attachments"));
        assertEquals(0, count("chunks"));
    }

    @Test
    void aFileOfMoreThanOneMebibyteIsRefusedBeforeTheMasterIsAskedFor() throws Exception {
        Path big = file("big.bin", new byte[1_048_577]);
        ScriptedTerminal refused = hatch("attach github " + big); // no input: no prompt may come
        assertTrue(refused.errors.getFirst().contains("at most 1 MiB"), refused.errors.toString());
        assertTrue(refused.prompts.isEmpty(), refused.prompts.toString());
        hatch("attach github " + file("exact.bin", new byte[1_048_576]), MASTER);
        assertEquals(66, count("chunks"));
    }

    @Test
    void saveAsksForTheMasterOnceMoreForAnEntryWithRePrompt() throws Exception {
        hatch("attach github " + file("codes.txt", "recovery codes".getBytes()), MASTER);
        hatch("reprompt github on", MASTER);
        Path target = dir.resolve("codes-copy.txt");
        ScriptedTerminal saved = hatch("save github codes.txt " + target, MASTER, MASTER);
        assertTrue(saved.output.stream().anyMatch(line -> line.contains("asks for the master passphrase")), saved.output.toString());
        assertEquals(2, saved.prompts.size(), saved.prompts.toString()); // the unlock and the re-entry
        assertArrayEquals("recovery codes".getBytes(), Files.readAllBytes(target));
    }

    @Test
    void saveNeverOverwritesAFile() throws Exception {
        hatch("attach github " + file("a.txt", "secret".getBytes()), MASTER);
        Path existing = file("existing.txt", "mine".getBytes());
        ScriptedTerminal refused = hatch("save github a.txt " + existing);
        assertTrue(refused.errors.getFirst().contains("never overwrites"), refused.errors.toString());
        assertArrayEquals("mine".getBytes(), Files.readAllBytes(existing));
        ScriptedTerminal unknown = hatch("save github b.txt " + dir.resolve("b.txt"), MASTER);
        assertTrue(unknown.errors.getFirst().contains("no attachment"), unknown.errors.toString());
        assertFalse(Files.exists(dir.resolve("b.txt")));
    }

    @Test
    void saveNeverWritesThroughASymbolicLink() throws Exception {
        hatch("attach github " + file("a.txt", "secret".getBytes()), MASTER);
        Path existing = file("existing.txt", "mine".getBytes());
        Path link = dir.resolve("link.txt");
        Path dangling = dir.resolve("dangling.txt");
        Path nowhere = dir.resolve("nowhere.txt");
        try {
            Files.createSymbolicLink(link, existing);
            Files.createSymbolicLink(dangling, nowhere);
        } catch (UnsupportedOperationException | java.io.IOException e) {
            org.junit.jupiter.api.Assumptions.abort("no symbolic links here: " + e);
        }
        ScriptedTerminal onLink = hatch("save github a.txt " + link); // refused before the master is asked for
        assertTrue(onLink.errors.getFirst().contains("never overwrites"), onLink.errors.toString());
        assertTrue(onLink.prompts.isEmpty(), onLink.prompts.toString());
        assertArrayEquals("mine".getBytes(), Files.readAllBytes(existing), "the file behind the link is untouched");
        assertTrue(Files.isSymbolicLink(link));

        ScriptedTerminal onDangling = hatch("save github a.txt " + dangling);
        assertTrue(onDangling.errors.getFirst().contains("never overwrites"), onDangling.errors.toString());
        assertFalse(Files.exists(nowhere, java.nio.file.LinkOption.NOFOLLOW_LINKS), "nothing written where it points");
        assertTrue(Files.isSymbolicLink(dangling));
    }

    @Test
    void aDamagedAttachmentIsNotSaved() throws Exception {
        hatch("attach github " + file("a.bin", content(20_000)), MASTER);
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + dir.resolve("vault.db"));
             Statement select = connection.createStatement();
             ResultSet row = select.executeQuery("SELECT id, record FROM chunks WHERE id LIKE '%:0001'");
             PreparedStatement update = connection.prepareStatement("UPDATE chunks SET record = ? WHERE id = ?")) {
            assertTrue(row.next());
            byte[] record = row.getBytes(2);
            record[60] ^= 1; // a changed chunk: found on download, not on unlock
            update.setBytes(1, record);
            update.setString(2, row.getString(1));
            assertEquals(1, update.executeUpdate());
        }
        Path target = dir.resolve("a-copy.bin");
        ScriptedTerminal refused = hatch("save github a.bin " + target, MASTER);
        assertTrue(refused.errors.getFirst().contains("damaged"), refused.errors.toString());
        assertFalse(Files.exists(target), "nothing written");
        hatch("attachments github", MASTER); // the vault still opens
    }

    @Test
    void theHeapCheckRefusesWithAClearMessage() throws Exception {
        Path source = file("a.bin", content(1000));
        HeapCheck.setForTest(() -> 100, () -> 100);
        ScriptedTerminal refused = hatch("attach github " + source, MASTER);
        assertTrue(refused.errors.getFirst().contains("too little free memory"), refused.errors.toString());
        HeapCheck.resetForTest();
        assertEquals(0, count("attachments"));
    }

    @Test
    void aSearchOfSeveralWordsAndUsage() throws Exception {
        hatch("add git lab --yes", MASTER);
        hatch("attach git lab " + file("x.txt", new byte[] {1}), MASTER);
        assertTrue(hatch("attachments git lab", MASTER).output.get(1).startsWith(" 1  x.txt"));
        ScriptedTerminal usage = new ScriptedTerminal();
        assertEquals(VaultCli.USAGE, new VaultCli(usage, vault, new SecureRandom()).run(Arguments.parse(new String[]{"save", "github", "x"})));
    }

    private long count(String table) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + dir.resolve("vault.db"));
             Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery("SELECT COUNT(*) FROM " + table)) {
            result.next();
            return result.getLong(1);
        }
    }
}
