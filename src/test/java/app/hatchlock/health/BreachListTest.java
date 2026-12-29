package app.hatchlock.health;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.*;

public class BreachListTest {

    @TempDir
    Path dir;

    public static String sha1(String password) throws Exception {
        return HexFormat.of().withUpperCase().formatHex(
                MessageDigest.getInstance("SHA-1").digest(password.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * A file in the format of the download: random hashes plus the given ones, ordered by hash, with counts.
     */
    public static Path breachFile(Path dir, int randomLines, String newline, TreeMap<String, Long> known) throws Exception {
        TreeMap<String, Long> lines = new TreeMap<>(known);
        Random random = new Random(7);
        byte[] hash = new byte[20];
        for (int i = 0; i < randomLines; i++) {
            random.nextBytes(hash);
            lines.put(HexFormat.of().withUpperCase().formatHex(hash), 1L + random.nextInt(5000));
        }
        Path file = dir.resolve("pwnedpasswords.txt");
        try (BufferedWriter out = Files.newBufferedWriter(file, StandardCharsets.US_ASCII)) {
            for (var line : lines.entrySet()) {
                out.write(line.getKey() + ":" + line.getValue() + newline);
            }
        }
        return file;
    }

    private static long count(BreachList list, String password) {
        return list.count(password.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void knownPasswordsAreFoundWithTheirCountAndOthersAreNot() throws Exception {
        TreeMap<String, Long> known = new TreeMap<>();
        known.put(sha1("password"), 9_659_365L);
        known.put(sha1("Summer2024!"), 1234L);
        known.put(sha1("grüezi"), 3L);
        for (String newline : List.of("\r\n", "\n")) {
            Path file = breachFile(dir, 200_000, newline, known);
            try (BreachList list = BreachList.open(file)) {
                assertEquals(9_659_365L, count(list, "password"), newline);
                assertEquals(1234L, count(list, "Summer2024!"));
                assertEquals(3L, count(list, "grüezi"), "UTF-8, as the list is made");
                assertEquals(0L, count(list, "t7#Kq9!zR2@mW4$xLp"));
                assertEquals(0L, count(list, "Password"));
            }
        }
    }

    @Test
    void theFirstAndLastLinesAndEveryOtherAreFound() throws Exception {
        List<String> passwords = new ArrayList<>();
        TreeMap<String, Long> known = new TreeMap<>();
        for (int i = 0; i < 300; i++) {
            passwords.add("pw" + i);
            known.put(sha1("pw" + i), (long) i + 1);
        }
        Path file = breachFile(dir, 0, "\r\n", known);
        try (BreachList list = BreachList.open(file)) {
            for (int i = 0; i < passwords.size(); i++) {
                assertEquals(i + 1, count(list, passwords.get(i)), passwords.get(i));
            }
            assertEquals(0, count(list, "pw300"));
        }
    }

    @Test
    void aFileOfOneLineWithoutCountOrNewlineWorks() throws Exception {
        Path file = dir.resolve("one.txt");
        Files.writeString(file, sha1("hunter2").toLowerCase());
        try (BreachList list = BreachList.open(file)) {
            assertEquals(1, count(list, "hunter2"));
            assertEquals(0, count(list, "hunter3"));
        }
    }

    private static String problem(Path file) {
        var e = assertThrows(app.hatchlock.message.InvalidInputException.class, () -> BreachList.open(file));
        return String.valueOf(e.data().get("problem"));
    }

    @Test
    void anIncompleteFileIsRefused() throws Exception {
        for (String newline : List.of("\r\n", "\n")) {
            Path file = breachFile(dir, 20_000, newline, new TreeMap<>());
            byte[] whole = Files.readAllBytes(file);
            BreachList.open(file).close();
            for (double part : new double[] {0.1, 0.5, 0.9, 0.99}) { // an interrupted download
                Files.write(file, Arrays.copyOf(whole, (int) (whole.length * part)));
                assertEquals("incomplete", problem(file), "the first " + part);
            }
            Files.write(file, Arrays.copyOf(Arrays.copyOf(whole, whole.length / 2), whole.length)); // room reserved, not filled
            assertEquals("incomplete", problem(file));
            String text = new String(whole, StandardCharsets.US_ASCII);
            Files.writeString(file, text.substring(text.indexOf("\n1") + 1));
            assertEquals("incomplete", problem(file), "the beginning is missing");
            Files.writeString(file, text + newline); // an empty line at the end is no gap
            BreachList.open(file).close();
        }
    }

    @Test
    void theVersionOrderedByCountIsRefused() throws Exception {
        for (int lines : new int[] {200, 20_000}) {
            Path file = breachFile(dir, lines, "\r\n", new TreeMap<>());
            List<String> shuffled = new ArrayList<>(Files.readAllLines(file));
            Collections.shuffle(shuffled, new Random(3));
            Files.write(file, shuffled);
            assertEquals("format", problem(file));
        }
    }

    @Test
    void otherFilesAreRefusedWithAReason() throws Exception {
        Path ntlm = dir.resolve("ntlm.txt");
        Files.writeString(ntlm, "8846F7EAEE8FB117AD06BDD830B7586C:2\r\n");
        assertTrue(assertThrows(IllegalArgumentException.class, () -> BreachList.open(ntlm)).getMessage()
                .contains("NTLM"));
        Path text = dir.resolve("notes.txt");
        Files.writeString(text, "hello world\n");
        assertTrue(assertThrows(IllegalArgumentException.class, () -> BreachList.open(text)).getMessage()
                .contains("not a Pwned Passwords file"));
        assertThrows(IllegalArgumentException.class, () -> BreachList.open(dir));
        assertThrows(IllegalArgumentException.class, () -> BreachList.open(dir.resolve("missing.txt")));
    }
}
