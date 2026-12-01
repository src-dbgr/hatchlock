package app.hatchlock.crypto;

import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class HmacTest {

    private static final HexFormat HEX = HexFormat.of();

    /** RFC 4231, test case 1. */
    @Test
    void rfc4231TestCase1() {
        byte[] key = new byte[20];
        Arrays.fill(key, (byte) 0x0b);
        assertEquals("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                        + "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
                HEX.formatHex(mac(key, "Hi There".getBytes(US_ASCII))));
    }

    /** RFC 4231, test case 6: key longer than one block is hashed first. */
    @Test
    void rfc4231TestCase6() {
        byte[] key = new byte[131];
        Arrays.fill(key, (byte) 0xaa);
        assertEquals("80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
                        + "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
                HEX.formatHex(mac(key, "Test Using Larger Than Block-Size Key - Hash Key First".getBytes(US_ASCII))));
    }

    @Test
    void matchesBouncyCastleForRandomKeysAndRepeatedUse() {
        SecureRandom random = new SecureRandom();
        for (int i = 0; i < 200; i++) {
            byte[] key = new byte[random.nextInt(300)];
            random.nextBytes(key);
            HMac reference = new HMac(new SHA512Digest());
            reference.init(new KeyParameter(key));
            try (Hmac hmac = new Hmac(new SHA512Digest(), key)) {
                for (int round = 0; round < 3; round++) { // the instance is reusable after doFinal
                    byte[] data = new byte[random.nextInt(500)];
                    random.nextBytes(data);
                    reference.update(data, 0, data.length);
                    byte[] expected = new byte[64];
                    reference.doFinal(expected, 0);
                    hmac.update(data);
                    assertArrayEquals(expected, hmac.doFinal());
                }
            }
        }
    }

    @Test
    void closeWipesAllKeyMaterial() throws Exception {
        byte[] key = new byte[64];
        Arrays.fill(key, (byte) 0x42);
        Hmac hmac = new Hmac(new SHA512Digest(), key);
        hmac.update(new byte[]{1, 2, 3});
        hmac.close();
        for (String name : new String[]{"innerKeyBlock", "outerKeyBlock", "innerHash"}) {
            Field field = Hmac.class.getDeclaredField(name);
            field.setAccessible(true);
            byte[] value = (byte[]) field.get(hmac);
            assertArrayEquals(new byte[value.length], value, name);
        }
    }

    private static byte[] mac(byte[] key, byte[] data) {
        try (Hmac hmac = new Hmac(new SHA512Digest(), key)) {
            hmac.update(data);
            return hmac.doFinal();
        }
    }
}
