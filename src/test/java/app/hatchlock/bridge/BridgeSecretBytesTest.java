package app.hatchlock.bridge;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Secrets on the bridge, byte by byte (docs/concepts/browser-extension.md 4.3, R8): a password or code leaves the
 * app only sealed, in a secret frame (never a JSON string), and {@code K_p} only once, in the {@code paired}
 * answer. The code path itself builds these in owned arrays ({@link BridgeService#secretFrame}, the paired
 * answer, {@code PairingStore}); this test checks what crosses the socket.
 */
class BridgeSecretBytesTest {

    @TempDir
    Path dir;

    private BridgeFixture fixture;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    @Test
    void aPasswordCrossesTheSocketOnlySealed() {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("github.com");
        byte[] raw = extension.raw(extension.next("{\"type\":\"secret\",\"ref\":\"" + ref + "\",\"scheme\":\"https\","
                + "\"host\":\"github.com\",\"port\":443,\"what\":\"password\"}"));
        byte[] password = "github-password".getBytes(StandardCharsets.UTF_8);
        assertFalse(BridgeFixture.contains(raw, password), "not in clear");
        assertFalse(BridgeFixture.contains(raw, Base64.getEncoder().encode(password)), "not merely encoded");
        TestExtension.Answer answer = extension.read(raw);
        assertNull(answer.json(), "a secret frame, not JSON");
        assertArrayEquals(password, answer.secret());
    }

    @Test
    void theSecretFrameIsLengthPrefixedBytes() {
        byte[] frame = BridgeService.secretFrame("password", "pässwörd".toCharArray());
        byte[] value = "pässwörd".getBytes(StandardCharsets.UTF_8);
        assertEquals(0, frame[0]);
        assertArrayEquals(new byte[]{0, 0, 0, 8}, java.util.Arrays.copyOfRange(frame, 1, 5));
        assertEquals("password", new String(frame, 5, 8, StandardCharsets.US_ASCII));
        assertArrayEquals(new byte[]{0, 0, 0, (byte) value.length}, java.util.Arrays.copyOfRange(frame, 13, 17));
        assertArrayEquals(value, java.util.Arrays.copyOfRange(frame, 17, frame.length));
    }

    @Test
    void theCandidatesNeverHoldASecretOrAWebsite() {
        TestExtension extension = fixture.paired(CHROME);
        TestExtension.Answer answer = extension.candidates("https", "shop.example", 443);
        String json = answer.json().toString();
        assertFalse(json.contains("shop-password"));
        assertFalse(json.contains("https://"), "matchedHost only");
        assertFalse(json.contains(fixture.shop.toString()), "a ref, not the entry's id");
    }

    @Test
    void theCodeLeavesAsDigitsInAFrame() {
        TestExtension extension = fixture.paired(CHROME);
        String ref = extension.firstRef("shop.example");
        TestExtension.Answer answer = extension.secret(ref, "shop.example", "totp");
        assertEquals("totp", answer.what());
        assertTrue(new String(answer.secret(), StandardCharsets.US_ASCII).matches("\\d{6}"));
    }
}
