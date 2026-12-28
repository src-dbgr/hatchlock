package app.hatchlock.bridge;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static app.hatchlock.bridge.BridgeFixture.CHROME;
import static app.hatchlock.bridge.BridgeFixture.INSTANCE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * What one bridge request allocates (docs/concepts/browser-extension.md 6.1, 8; R8). Under the Epsilon GC of the
 * app nothing is freed, so the per-unlock limits bound the bridge's memory only if every request has a fixed,
 * small cost: measured with the thread's allocated bytes (HotSpot's per-thread counter) around
 * {@link BridgeService#handle}, after a warm-up, against {@link BridgeService#REQUEST_ALLOCATION_BUDGET}.
 */
class BridgeAllocationTest {

    /** A secret answers one value: far below the budget of a lookup with 50 candidates. */
    static final long SECRET_BUDGET = 32 * 1024;

    @TempDir
    Path dir;

    private BridgeFixture fixture;
    private TestExtension extension;

    @BeforeEach
    void setUp() {
        fixture = new BridgeFixture(dir);
        for (int i = 0; i < 2000; i++) { // a vault of some size: the cost must not grow with it
            fixture.login("Site " + i, "user" + i, "password-" + i, false, List.of("https://login.site-" + i + ".test"),
                    List.of());
        }
        for (int i = 0; i < 60; i++) { // a large bucket: more candidates than one answer holds
            fixture.login("Example " + i, "user" + i, "password-" + i, false,
                    List.of("https://host-" + i + ".example.com"), List.of());
        }
        fixture.healthReady();
        extension = fixture.paired(CHROME);
    }

    @AfterEach
    void tearDown() throws Exception {
        fixture.close();
    }

    static long allocated() {
        return ((com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean()).getCurrentThreadAllocatedBytes();
    }

    private long measure(byte[] message) {
        long before = allocated();
        byte[] answer = fixture.service.handle(extension.connection, message);
        long cost = allocated() - before;
        assertFalse(new String(answer, java.nio.charset.StandardCharsets.US_ASCII).contains("\"error\""));
        extension.read(answer);
        return cost;
    }

    private void freshSession() {
        fixture.advance(Duration.ofDays(1)); // past the daily cap of the pairing
        fixture.relock();
        fixture.healthReady();
        extension.hello(INSTANCE);
    }

    /** The largest cost of the last {@code measured} of {@code rounds} lookups for {@code host}. */
    private long lookups(String host, int rounds, int measured) {
        List<Long> costs = new ArrayList<>();
        for (int i = 0; i < rounds; i++) {
            if (i > 0 && i % 150 == 0) {
                freshSession();
            }
            fixture.advance(Duration.ofSeconds(7)); // below 10 a minute
            byte[] message = extension.next("{\"type\":\"candidates\",\"scheme\":\"https\",\"host\":\"" + host
                    + "\",\"port\":443}");
            long cost = measure(message);
            if (i >= rounds - measured) {
                costs.add(cost);
            }
        }
        return Collections.max(costs);
    }

    @Test
    void aLookupStaysWithinTheBudget() {
        long one = lookups("github.com", 400, 50);
        freshSession();
        long fifty = lookups("example.com", 400, 50);
        System.out.println("bridge allocation: lookup with 1 candidate " + one + " bytes, with 50 candidates " + fifty
                + " bytes");
        assertTrue(one < BridgeService.REQUEST_ALLOCATION_BUDGET, one + " bytes");
        assertTrue(fifty < BridgeService.REQUEST_ALLOCATION_BUDGET, fifty + " bytes");
        fixture.advance(Duration.ofSeconds(7));
        assertTrue(extension.candidates("https", "example.com", 443).json().path("candidates").get(0).has("health"),
                "the measured lookups list the password check's flags (weak passwords)");
    }

    /** The longest host the URL Standard allows in a page (253 characters, labels of at most 63). */
    static final String LONGEST_HOST = "a".repeat(63) + "." + "b".repeat(63) + "." + "c".repeat(63) + "."
            + "d".repeat(56) + ".test";

    @Test
    void theLargestLookupStaysWithinTheBudget() {
        // the worst case: titles and usernames of the longest length in 3-byte UTF-8, the longest host, all
        // with every flag the bridge may list at once from a pass (weak, reused): the answer is cut at one frame
        for (int i = 0; i < 60; i++) {
            String tail = String.format("%03d", i);
            fixture.login("€".repeat(197) + tail, "€".repeat(197) + tail, "password", false,
                    List.of("https://" + LONGEST_HOST), List.of());
        }
        fixture.healthReady();
        freshSession();
        long cost = lookups(LONGEST_HOST, 400, 50);
        fixture.advance(Duration.ofSeconds(7));
        TestExtension.Answer answer = extension.candidates("https", LONGEST_HOST, 443);
        System.out.println("bridge allocation: the largest lookup (" + answer.json().path("candidates").size()
                + " candidates, truncated " + answer.json().path("truncated").asBoolean() + ") " + cost + " bytes");
        assertTrue(answer.json().path("candidates").get(0).has("health"));
        assertTrue(cost < BridgeService.REQUEST_ALLOCATION_BUDGET * 9 / 10, cost + " bytes: a margin of 10 %");
    }

    @Test
    void theEnvelopeWritesStandardBase64WithoutACopy() {
        java.util.Random random = new java.util.Random(5);
        for (int length = 0; length < 70; length++) {
            byte[] data = new byte[length];
            random.nextBytes(data);
            String expected = "{\"s\":7,\"c\":\"" + java.util.Base64.getEncoder().encodeToString(data) + "\"}";
            assertEquals(expected, new String(BridgeService.envelope(7, data), java.nio.charset.StandardCharsets.US_ASCII));
        }
    }

    @Test
    void aLookupWithALookalikeStaysWithinTheBudget() {
        long cost = lookups("g1thub.com", 400, 50);
        System.out.println("bridge allocation: lookup with a lookalike " + cost + " bytes");
        assertTrue(cost < BridgeService.REQUEST_ALLOCATION_BUDGET, cost + " bytes");
    }

    @Test
    void aSecretStaysWithinTheBudget() {
        List<Long> costs = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            if (i % 15 == 0) {
                freshSession();
            }
            String ref = extension.firstRef("github.com");
            fixture.advance(Duration.ofSeconds(7));
            byte[] message = extension.next("{\"type\":\"secret\",\"ref\":\"" + ref + "\",\"scheme\":\"https\","
                    + "\"host\":\"github.com\",\"port\":443,\"what\":\"password\"}");
            long cost = measure(message);
            if (i >= 250) {
                costs.add(cost);
            }
        }
        long max = Collections.max(costs);
        System.out.println("bridge allocation: secret " + max + " bytes");
        assertTrue(max < SECRET_BUDGET, max + " bytes");
    }

    @Test
    void theLargestItemsLookupStaysWithinTheBudget() {
        // more cards and identities than one answer lists, with the longest titles in 3-byte UTF-8 and a brand
        for (int i = 0; i < 40; i++) {
            String tail = String.format("%03d", i);
            fixture.card("€".repeat(197) + tail, null, "4111 1111 1111 " + (1000 + i), null, null, null,
                    "€".repeat(40), false);
            fixture.identity("€".repeat(197) + tail, false, "id.email", "e" + i + "@example.org");
        }
        freshSession();
        List<Long> costs = new ArrayList<>();
        for (int i = 0; i < 400; i++) {
            if (i > 0 && i % 150 == 0) {
                freshSession();
            }
            fixture.advance(Duration.ofSeconds(7));
            long cost = measure(extension.next("{\"type\":\"items\",\"scheme\":\"https\",\"host\":\""
                    + LONGEST_HOST + "\",\"port\":443,\"kinds\":[\"card\",\"identity\"]}"));
            if (i >= 350) {
                costs.add(cost);
            }
        }
        long max = Collections.max(costs);
        System.out.println("bridge allocation: the largest items lookup " + max + " bytes");
        assertTrue(max < BridgeService.REQUEST_ALLOCATION_BUDGET * 9 / 10, max + " bytes: a margin of 10 %");
    }

    @Test
    void theLargestValuesFillStaysWithinTheBudget() throws Exception {
        // every part an identity may give, each as long as allowed (500 characters, 3-byte UTF-8), the address at the
        // format's 1 000 characters of a text field
        String half = "€".repeat(249);
        fixture.identity("Largest", false, "id.name", half + " " + half, "id.email", "€".repeat(500),
                "id.phone", "€".repeat(500), "id.company", "€".repeat(500), "id.birthdate", "1990-07-04",
                "id.address", "€".repeat(300) + "\n" + "€".repeat(300) + "\n" + "€".repeat(200) + "\n8001 "
                        + "€".repeat(100) + "\n" + "€".repeat(60) + "\n" + "€".repeat(30));
        for (BridgeService.PairingView pairing : fixture.service.pairings()) {
            fixture.service.setIdentityScope(pairing.id(), true);
        }
        String parts = String.join(",", FormParts.IDENTITY_PARTS.keySet().stream().map(p -> "\"" + p + "\"").toList());
        List<Long> costs = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            if (i % 15 == 0) {
                freshSession();
            }
            fixture.advance(Duration.ofSeconds(7));
            String ref = extension.items("https", "shop.example", 443, "\"identity\"").json().get("identities")
                    .get(0).get("ref").asText();
            fixture.advance(Duration.ofSeconds(7));
            long cost = measure(extension.next("{\"type\":\"values\",\"ref\":\"" + ref + "\",\"scheme\":\"https\","
                    + "\"host\":\"shop.example\",\"port\":443,\"parts\":[" + parts + "]}"));
            if (i >= 250) {
                costs.add(cost);
            }
        }
        long max = Collections.max(costs);
        System.out.println("bridge allocation: the largest values fill " + max + " bytes");
        assertTrue(max < BridgeService.REQUEST_ALLOCATION_BUDGET, max + " bytes");
    }

    @Test
    void theHeapCheckRefusesARequestWithoutRoomForIt() {
        app.hatchlock.vault.HeapCheck.setForTest(() -> 80L * 1024 * 1024 - 100 * 1024, () -> 100L * 1024 * 1024);
        try {
            assertEquals("MEMORY_LOW", extension.candidates("https", "github.com", 443).error());
        } finally {
            app.hatchlock.vault.HeapCheck.resetForTest();
        }
    }

    @Test
    void aWriteStaysWithinItsBudget() throws Exception {
        assertTrue(fixture.service.setWriteScope(extension.pairingId, true));
        List<Long> proposals = new ArrayList<>();
        List<Long> writes = new ArrayList<>();
        for (int i = 0; i < 9; i++) {
            fixture.advance(Duration.ofSeconds(7));
            byte[] plaintext = TestExtension.requestFrame("{\"type\":\"save\",\"scheme\":\"https\",\"host\":\"w" + i
                    + ".example\",\"port\":443,\"username\":\"ann\"}", "password".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] sealed = TestExtension.gcm(javax.crypto.Cipher.ENCRYPT_MODE, extension.sessionKey,
                    TestExtension.nonce(1, ++extension.sent), plaintext);
            long before = allocated();
            byte[] answer = fixture.service.handle(extension.connection, ("{\"s\":" + extension.sent + ",\"c\":\""
                    + java.util.Base64.getEncoder().encodeToString(sealed) + "\"}").getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            proposals.add(allocated() - before);
            String token = extension.read(answer).json().path("token").asText();
            byte[] confirm = extension.next("{\"type\":\"write.confirm\",\"token\":\"" + token
                    + "\",\"scheme\":\"https\",\"host\":\"w" + i + ".example\",\"port\":443}");
            before = allocated();
            answer = fixture.service.handle(extension.connection, confirm);
            writes.add(allocated() - before);
            assertNull(extension.read(answer).error());
        }
        long proposal = Collections.max(proposals.subList(4, 9));
        long write = Collections.max(writes.subList(4, 9));
        System.out.println("bridge allocation: save proposal " + proposal + " bytes, write " + write + " bytes");
        assertTrue(proposal < BridgeService.REQUEST_ALLOCATION_BUDGET, proposal + " bytes");
        long budget = fixture.service.writeBudget();
        System.out.println("bridge allocation: write budget in this vault " + budget + " bytes");
        assertTrue(write < budget, write + " bytes");
    }
}
