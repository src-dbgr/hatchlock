package app.hatchlock.token;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;

import static org.junit.jupiter.api.Assertions.*;

class TokenCodecTest {

    private static final Token TOKEN = new Token(KdfParameters.DEFAULT, filled(32, 0x11), filled(32, 0x22),
            new PasswordPolicy(24, EnumSet.of(CharacterClass.LOWERCASE, CharacterClass.DIGITS)));

    @Test
    void roundTrip() throws InvalidTokenException {
        String text = TokenCodec.encode(TOKEN);
        assertTrue(text.startsWith(TokenCodec.PREFIX));
        assertEquals(108, text.length());
        assertEquals(TOKEN, TokenCodec.decode(text));
    }

    @Test
    void whitespaceAndLineBreaksAreIgnored() throws InvalidTokenException {
        String text = TokenCodec.encode(TOKEN);
        String wrapped = "  " + text.substring(0, 40) + "\n" + text.substring(40, 80) + "\r\n " + text.substring(80) + "\t";
        assertEquals(TOKEN, TokenCodec.decode(wrapped));
    }

    @Test
    void everySingleCharacterTypoIsDetectedOrHarmless() {
        String text = TokenCodec.encode(TOKEN);
        String base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for (int i = TokenCodec.PREFIX.length(); i < text.length(); i++) {
            for (char replacement : base64Alphabet.toCharArray()) {
                if (replacement == text.charAt(i)) {
                    continue;
                }
                String typo = text.substring(0, i) + replacement + text.substring(i + 1);
                try {
                    // only possible in the last character, whose two lowest bits are unused padding
                    assertEquals(TOKEN, TokenCodec.decode(typo), "typo accepted at position " + i);
                } catch (InvalidTokenException expected) {
                    // detected
                }
            }
        }
    }

    @Test
    void malformedInputIsRejected() {
        String text = TokenCodec.encode(TOKEN);
        assertThrows(InvalidTokenException.class, () -> TokenCodec.decode(null));
        assertThrows(InvalidTokenException.class, () -> TokenCodec.decode(""));
        assertThrows(InvalidTokenException.class, () -> TokenCodec.decode(text.substring(TokenCodec.PREFIX.length())));
        assertThrows(InvalidTokenException.class, () -> TokenCodec.decode(text.substring(0, text.length() - 3)));
        assertThrows(InvalidTokenException.class, () -> TokenCodec.decode(text + "AAAA"));
        assertThrows(InvalidTokenException.class, () -> TokenCodec.decode(TokenCodec.PREFIX + "!!!"));
    }

    @Test
    void unknownVersionIsRejected() {
        byte[] body = TokenCodec.body(TOKEN);
        body[0] = 2;
        assertThrows(InvalidTokenException.class, () -> TokenCodec.decode(withValidChecksum(body)));
    }

    @Test
    void weakenedKdfParametersAreRejectedEvenWithValidChecksum() {
        byte[] body = TokenCodec.body(TOKEN);
        ByteBuffer.wrap(body).putInt(1, 8 * 1024); // 8 MiB
        InvalidTokenException e = assertThrows(InvalidTokenException.class, () -> TokenCodec.decode(withValidChecksum(body)));
        assertTrue(e.getMessage().contains("unsupported parameters"));
    }

    @Test
    void unknownCharacterClassBitsAreRejected() {
        byte[] body = TokenCodec.body(TOKEN);
        body[TokenCodec.BODY_LENGTH - 1] = (byte) 0b1_0001;
        assertThrows(InvalidTokenException.class, () -> TokenCodec.decode(withValidChecksum(body)));
    }

    @Test
    void classBitsRoundTrip() {
        for (int bits = 1; bits < 16; bits++) {
            assertEquals(bits, TokenCodec.classesToBits(TokenCodec.bitsToClasses(bits)));
        }
    }

    private static String withValidChecksum(byte[] body) throws Exception {
        byte[] checksum = Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(body), TokenCodec.CHECKSUM_LENGTH);
        byte[] all = ByteBuffer.allocate(body.length + checksum.length).put(body).put(checksum).array();
        return TokenCodec.PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(all);
    }

    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
