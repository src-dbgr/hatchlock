package app.hatchlock.vault;

import com.fasterxml.jackson.databind.ObjectMapper;
import app.hatchlock.token.Token;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** The byte budget of the four fields matches what the vault really stores. */
class EntryDraftTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    void encodedLengthIsExactlyWhatJacksonWrites() throws Exception {
        String[] pools = {"abc XYZ 019", "\"\\/", "\u0000\u0001\u001f\b\f\n\r\t\u007f", "äöü߀ࠀ�",
                "😀👍", "  <>&'"};
        Random random = new Random(42);
        for (int round = 0; round < 2000; round++) {
            StringBuilder text = new StringBuilder();
            int length = random.nextInt(40);
            while (text.length() < length) {
                String pool = pools[random.nextInt(pools.length)];
                int at = random.nextInt(pool.length());
                if (Character.isHighSurrogate(pool.charAt(at))) {
                    text.append(pool, at, at + 2);
                } else if (!Character.isLowSurrogate(pool.charAt(at))) {
                    text.append(pool.charAt(at));
                }
            }
            String value = text.toString();
            assertEquals(JSON.writeValueAsBytes(value).length - 2, EntryDraft.encodedLength(value), value);
        }
    }

    @Test
    void aDraftAboveTheBudgetIsNotRefusedForItsSize() {
        String cjk = "漢";
        EntryDraft old = EntryDraft.stored("ab", cjk.repeat(EntryDraft.MAX_URL_LENGTH), "", cjk.repeat(EntryDraft.MAX_NOTES_LENGTH));
        assertTrue(EntryDraft.encodedLength(old.site(), old.url(), old.username(), old.notes()) > EntryDraft.MAX_ENCODED_LENGTH);
        // a draft is not refused for its size: the vault decides with the byte limit of format 7 (9.9)
        assertEquals(old, new EntryDraft(old.site(), old.url(), old.username(), old.notes()));
        assertThrows(IllegalArgumentException.class, () -> new EntryDraft("ab", "", "", "lone \uD800 surrogate"));
    }
}
