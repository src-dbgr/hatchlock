package app.hatchlock.importer;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Random;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/**
 * Random input must either parse or fail with {@link IllegalArgumentException}: no other
 * exception, no hang. Seeded, so a failure is reproducible.
 */
class CsvFuzzTest {

    private static final String HEADER = "name,url,username,password,note\n";
    private static final String[] ALPHABET = {"\"", "\"", "\"", ",", ",", "\n", "\r", "a", "b", " ", "ä", "😀"};

    private static void parseOrReject(byte[] input) {
        try (ImportResult ignored = CsvImport.parse(input)) {
            // parsed fine
        } catch (IllegalArgumentException expected) {
            // rejected fine
        }
    }

    @Test
    void randomBytes() {
        Random random = new Random(4180);
        assertTimeoutPreemptively(Duration.ofSeconds(30), () -> {
            for (int i = 0; i < 3000; i++) {
                byte[] input = new byte[random.nextInt(300)];
                random.nextBytes(input);
                parseOrReject(input);
            }
        });
    }

    @Test
    void randomQuotesCommasAndLineBreaks() {
        Random random = new Random(1234);
        assertTimeoutPreemptively(Duration.ofSeconds(30), () -> {
            for (int i = 0; i < 5000; i++) {
                StringBuilder body = new StringBuilder();
                int length = random.nextInt(200);
                for (int j = 0; j < length; j++) {
                    body.append(ALPHABET[random.nextInt(ALPHABET.length)]);
                }
                String prefix = random.nextBoolean() ? HEADER : "";
                parseOrReject((prefix + body).getBytes(UTF_8));
            }
        });
    }

    @Test
    void largeInputIsLinear() {
        // ~5 MiB of quoted fields with doubled quotes and embedded line breaks
        String row = "\"a\"\"b\",\"x\ny\",u,\"p,w\",\n";
        String csv = HEADER + row.repeat(Math.min(CsvReader.MAX_ROWS - 1, (CsvReader.MAX_INPUT_BYTES - 64) / row.length()));
        assertTimeoutPreemptively(Duration.ofSeconds(10), () -> parseOrReject(csv.getBytes(UTF_8)));
    }
}
