package app.hatchlock.importer;

import app.hatchlock.vault.ImportItem;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Random;

import static app.hatchlock.importer.KdbxFixtures.entry;
import static app.hatchlock.importer.KdbxFixtures.group;
import static app.hatchlock.importer.KdbxFixtures.xml;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Random mutations of a valid KeePass database must either read or fail with {@link IllegalArgumentException}: no
 * other exception, no hang. Mutated before the MAC (the file as it is), and after it: the plaintext changed and then
 * encrypted and MAC'd again with the known key, the attacker who knows the key. Seeded, so a failure is reproducible.
 */
class KdbxFuzzTest {

    private static final String XML = xml("<RecycleBinUUID>" + KdbxFixtures.uuid(7) + "</RecycleBinUUID>",
            entry("<Binary><Key>a.txt</Key><Value Ref=\"0\"/></Binary><History>"
                            + entry("", "*Password", "old") + "</History>",
                    "Title", "Site", "UserName", "u", "*Password", "p", "URL", "https://example.com",
                    "otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", "*Field", "v")
                    + group(7, "Bin", entry("", "Title", "Gone", "*Password", "x"))
                    + group(8, "Work", entry("", "Title", "W", "Notes", "{REF:T@I:00}")));

    private static KdbxFixtures.Builder builder() {
        // AES-KDF with one round: the fuzzing is about the reader, not the KDF
        KdbxFixtures.Builder builder = KdbxFixtures.builder().kdf(KdbxFixtures.AES_KDF).xml(XML)
                .binary("attachment".getBytes(UTF_8)).blockSize(KdbxFile.MIN_BLOCK_BYTES);
        builder.rounds = 1;
        return builder;
    }

    /** Whether the file was read (true) or refused (false). */
    private static boolean readOrReject(byte[] file) {
        try (EntryImportResult ignored = KdbxImport.parse(file, KdbxImportTest.PASSWORD.getBytes(UTF_8), null,
                ImportItem.MAX_VAULT_ATTACHMENT_BYTES, null, ImportProgress.none())) {
            return true;
        } catch (IllegalArgumentException expected) {
            return false;
        }
    }

    private static byte[] mutate(byte[] input, Random random) {
        byte[] out = input.clone();
        switch (random.nextInt(4)) {
            case 0 -> { // flip bytes
                for (int i = 1 + random.nextInt(4); i > 0; i--) {
                    out[random.nextInt(out.length)] ^= (byte) (1 + random.nextInt(255));
                }
            }
            case 1 -> out = java.util.Arrays.copyOf(out, random.nextInt(out.length)); // cut
            case 2 -> { // a run of one value (lengths of 0, 0xff…)
                int at = random.nextInt(out.length);
                byte value = random.nextBoolean() ? (byte) 0xff : 0;
                for (int i = at; i < Math.min(out.length, at + 1 + random.nextInt(8)); i++) {
                    out[i] = value;
                }
            }
            default -> { // a duplicated slice
                int from = random.nextInt(out.length);
                int length = Math.min(out.length - from, 1 + random.nextInt(64));
                byte[] longer = new byte[out.length + length];
                System.arraycopy(out, 0, longer, 0, from + length);
                System.arraycopy(out, from, longer, from + length, out.length - from);
                out = longer;
            }
        }
        return out;
    }

    @Test
    void mutatedFiles() {
        byte[] valid = builder().build();
        Random random = new Random(4404);
        assertTimeoutPreemptively(Duration.ofSeconds(60), () -> {
            for (int i = 0; i < 2000; i++) {
                readOrReject(mutate(valid, random));
            }
        });
    }

    @Test
    void mutatedPlaintextBehindValidMacs() {
        Random random = new Random(9147);
        assertTimeoutPreemptively(Duration.ofSeconds(120), () -> {
            int read = 0;
            for (int i = 0; i < 400; i++) {
                KdbxFixtures.Builder builder = builder();
                builder.gzip = random.nextBoolean();
                builder.payloadHook = plain -> mutate(plain, random);
                read += readOrReject(builder.build()) ? 1 : 0;
            }
            assertTrue(read > 5 && read < 395, "both outcomes: " + read + " of 400 read");
        });
    }

    @Test
    void mutatedXmlBehindValidMacs() {
        Random random = new Random(2718);
        String[] pieces = {"<", ">", "/", "<Entry>", "</Entry>", "<Group>", "</Group>", "<String>", "<Value Protected=\"True\">",
                "</Value>", "&amp;", "&x;", "<!DOCTYPE a>", "<![CDATA[x]]>", "<History>", "</History>", "=", "\"", "AAAA"};
        int[] read = {0};
        assertTimeoutPreemptively(Duration.ofSeconds(120), () -> {
            for (int i = 0; i < 400; i++) {
                StringBuilder xml = new StringBuilder(XML);
                for (int j = 1 + random.nextInt(3); j > 0; j--) {
                    int at = random.nextInt(xml.length());
                    if (random.nextBoolean()) {
                        xml.insert(at, pieces[random.nextInt(pieces.length)]);
                    } else {
                        xml.delete(at, Math.min(xml.length(), at + 1 + random.nextInt(10)));
                    }
                }
                KdbxFixtures.Builder builder = builder();
                builder.xml = xml.toString();
                try {
                    read[0] += readOrReject(builder.build()) ? 1 : 0;
                } catch (IllegalStateException writer) {
                    // the writer itself could not handle the mutation (e.g. a protected value it cannot encode)
                }
            }
        });
        assertTrue(read[0] > 5 && read[0] < 395, "both outcomes: " + read[0] + " of 400 read");
    }
}
