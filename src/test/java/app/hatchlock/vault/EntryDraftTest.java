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
    void theBudgetLeavesRoomForTheLargestRestOfARecord() {
        byte[] salt = new byte[Token.SALT_LENGTH];
        Token token = new Token(KdfParameters.DEFAULT, salt, new byte[Token.SEED_LENGTH], PasswordPolicy.DEFAULT);
        List<Entry.Previous> history = java.util.Collections.nCopies(Entry.MAX_HISTORY, Entry.Previous.of(token));
        Entry empty = new Entry(UUID.randomUUID(), new EntryDraft("x", "", "", ""), token, history,
                Instant.parse("+99999-12-31T23:59:59.999999999Z"), Instant.parse("+99999-12-31T23:59:59.999999999Z"));
        int rest = EntryCodec.encode(StoredEntry.generated(empty)).length - 1;
        assertTrue(EntryDraft.MAX_ENCODED_LENGTH + rest <= RecordCipher.MAX_PLAINTEXT_LENGTH,
                "budget " + EntryDraft.MAX_ENCODED_LENGTH + " + rest " + rest);
    }

    @Test
    void anEntryOfAnEarlierVersionAboveTheBudgetCanStillBeRead() {
        String cjk = "漢";
        EntryDraft old = EntryDraft.stored("ab", cjk.repeat(EntryDraft.MAX_URL_LENGTH), "", cjk.repeat(EntryDraft.MAX_NOTES_LENGTH));
        assertTrue(EntryDraft.encodedLength(old.site(), old.url(), old.username(), old.notes()) > EntryDraft.MAX_ENCODED_LENGTH);
        Instant now = Instant.now();
        UUID id = UUID.randomUUID();
        StoredEntry stored = new StoredEntry(new Entry(id, old, null, List.of(), now, now), UUID.randomUUID(), List.of());
        byte[] json = EntryCodec.encode(stored);
        assertEquals(old, EntryCodec.decode(id, json).entry().draft());
        // a draft is not refused for its size: the vault decides with the byte limit of format 7 (9.9)
        assertEquals(old, new EntryDraft(old.site(), old.url(), old.username(), old.notes()));
        assertThrows(IllegalArgumentException.class, () -> new EntryDraft("ab", "", "", "lone \uD800 surrogate"));
    }
}
