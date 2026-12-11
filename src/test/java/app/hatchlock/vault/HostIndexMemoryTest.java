package app.hatchlock.vault;

import org.junit.jupiter.api.Test;

import java.lang.management.ManagementFactory;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * What a lookup of the browser bridge allocates (docs/concepts/browser-extension.md 6.1). Under the Epsilon GC
 * of the app nothing is freed, so the lookups of an unlock add up on the heap: a lookup must cost a small,
 * fixed amount, whatever the size of the vault or of the bucket the page's site falls into. Measured with the
 * thread's allocated bytes (HotSpot's per-thread counter, the same under every collector), as
 * {@code ImportMemoryTest} does.
 */
class HostIndexMemoryTest {

    /** The most one lookup (the origin from the browser's scheme, host and port, then the match) may allocate. */
    static final long LOOKUP_BUDGET = 4 * 1024;
    /** A lookup that converts a Unicode or {@code xn--} host with ICU (UTS 46) may allocate this much. */
    static final long IDNA_LOOKUP_BUDGET = 8 * 1024;

    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");
    private static final int ROUNDS = 2000;

    /**
     * {@code count} logins on hosts of their own, and {@code sameSite} logins on hosts of
     * {@code example.com} (one bucket).
     */
    static HostIndex index(int count, int sameSite) {
        List<StoredEntry> entries = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            entries.add(login("Site " + i, "https://login.site-" + i + ".test/", "site-" + i + ".example"));
        }
        for (int i = 0; i < sameSite; i++) {
            entries.add(login("Example " + i, "https://host-" + i + ".example.com/"));
        }
        entries.add(login("Example", "https://example.com/login"));
        entries.add(login("Umlaut", "https://faß.de/"));
        return HostIndex.of(entries);
    }

    private static StoredEntry login(String title, String... urls) {
        List<EntryV2.Url> websites = new ArrayList<>();
        for (String url : urls) {
            websites.add(new EntryV2.Url(url));
        }
        EntryV2 v2 = new EntryV2(EntryV2.LOGIN, title, "user", websites, null, null, List.of(), "", List.of(), List.of(),
                List.of(), false, null, false, null, 1, NOW, NOW, JsonValue.Obj.EMPTY, List.of());
        return LoginView.view(UUID.randomUUID(), v2);
    }

    static long allocated() {
        return ((com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean()).getCurrentThreadAllocatedBytes();
    }

    /** The bytes one lookup allocates, averaged over {@link #ROUNDS} after a warm-up; asserts the result size. */
    private static long perLookup(HostIndex index, String scheme, String host, int expected) {
        for (int i = 0; i < ROUNDS; i++) { // warm-up: classes, the JIT, the Public Suffix List
            assertEquals(expected, index.match(Origin.of(scheme, host, -1).orElseThrow()).size());
        }
        long start = allocated();
        int found = 0;
        for (int i = 0; i < ROUNDS; i++) {
            found += index.match(Origin.of(scheme, host, -1).orElseThrow()).size();
        }
        long bytes = (allocated() - start) / ROUNDS;
        assertEquals((long) expected * ROUNDS, found);
        return bytes;
    }

    @Test
    void aLookupCostsTheSameInASmallAndALargeVault() {
        HostIndex small = index(10, 0);
        HostIndex large = index(20_000, 0);
        assertEquals(10 * 2 + 2, small.websites());
        assertEquals(20_000 * 2 + 2, large.websites());
        String[][] pages = {
                {"https", "www.example.com", "1"},           // a site match
                {"https", "example.com", "1"},               // an exact match
                {"https", "login.site-7.test", "1"},         // exact, in a vault of many sites
                {"https", "nothing.example.org", "0"},       // no bucket at all
                {"http", "example.com", "0"},                // http page, https website
                {"https", "192.168.1.1", "0"},
        };
        for (String[] page : pages) {
            long smallBytes = perLookup(small, page[0], page[1], Integer.parseInt(page[2]));
            long largeBytes = perLookup(large, page[0], page[1], Integer.parseInt(page[2]));
            System.out.printf(Locale.ROOT, "%s://%s: %d bytes per lookup with 22 websites, %d with 40002%n", page[0],
                    page[1], smallBytes, largeBytes);
            assertTrue(smallBytes <= LOOKUP_BUDGET, page[1] + ": " + smallBytes);
            assertTrue(largeBytes <= LOOKUP_BUDGET, page[1] + ": " + largeBytes);
            assertTrue(Math.abs(largeBytes - smallBytes) <= 64, page[1] + ": " + smallBytes + " / " + largeBytes);
        }
    }

    @Test
    void aLargeBucketCostsAtMostTheCandidatesItReturns() {
        HostIndex index = index(0, 5_000);
        long bytes = perLookup(index, "https", "www.example.com", HostIndex.MAX_CANDIDATES);
        System.out.printf(Locale.ROOT, "a bucket of 5001 websites: %d bytes per lookup (%d candidates)%n", bytes,
                HostIndex.MAX_CANDIDATES);
        assertTrue(bytes <= LOOKUP_BUDGET, bytes + " bytes");
    }

    @Test
    void aLookupOfAnInternationalHost() {
        HostIndex index = index(1_000, 0);
        long ace = perLookup(index, "https", "xn--fa-hia.de", 1);
        long unicode = perLookup(index, "https", "www.faß.de", 1);
        System.out.printf(Locale.ROOT, "xn--fa-hia.de: %d bytes per lookup, www.faß.de: %d%n", ace, unicode);
        assertTrue(ace <= IDNA_LOOKUP_BUDGET, ace + " bytes");
        assertTrue(unicode <= IDNA_LOOKUP_BUDGET, unicode + " bytes");
    }

    /** The bytes one lookalike check (origin, then the check) allocates, averaged like {@link #perLookup}. */
    private static long perLookalike(HostIndex index, String host, String expected) {
        Origin origin = Origin.of("https", host, -1).orElseThrow();
        for (int i = 0; i < ROUNDS; i++) {
            assertEquals(java.util.Optional.ofNullable(expected), index.lookalike(Origin.of("https", host, -1)
                    .orElseThrow()).map(HostIndex.Lookalike::site), host);
        }
        long start = allocated();
        int found = 0;
        for (int i = 0; i < ROUNDS; i++) {
            found += index.lookalike(Origin.of("https", host, -1).orElseThrow()).isPresent() ? 1 : 0;
        }
        long bytes = (allocated() - start) / ROUNDS;
        assertEquals(expected == null ? 0 : ROUNDS, found, origin.host());
        return bytes;
    }

    /**
     * The lookalike check runs only when a page gets no candidate, beside the lookup: a bounded amount of work on the
     * page's host (one skeleton, a fixed number of table lookups), the same in a small and a large vault.
     */
    @Test
    void aLookalikeCheckCostsTheSameInASmallAndALargeVault() {
        HostIndex small = index(10, 0);
        HostIndex large = index(20_000, 0);
        String[][] pages = {
                {"examp1e.com", "example.com"},                // homograph
                {"example.co.uk", "example.com"},              // another suffix
                {"example.com.login.evil.test", "example.com"}, // embedded domain
                {"secure-example.test", "example.com"},        // hyphen part
                {"example.secure-login.test", "example.com"},  // brand label
                {"exmaple.com", "example.com"},                // one transposition
                {"nothing-alike.org", null},
                {"site-7.test", null},
                {"\u0435xample.com", "example.com"},          // Cyrillic e: ICU converts the host both ways
        };
        for (String[] page : pages) {
            long smallBytes = perLookalike(small, page[0], page[1]);
            long largeBytes = perLookalike(large, page[0], page[1]);
            System.out.printf(Locale.ROOT, "lookalike %s: %d bytes with 22 websites, %d with 40002%n", page[0],
                    smallBytes, largeBytes);
            long budget = page[0].startsWith("\u0435") ? IDNA_LOOKUP_BUDGET : LOOKUP_BUDGET;
            assertTrue(smallBytes <= budget, page[0] + ": " + smallBytes);
            assertTrue(largeBytes <= budget, page[0] + ": " + largeBytes);
            assertTrue(Math.abs(largeBytes - smallBytes) <= 64, page[0] + ": " + smallBytes + " / " + largeBytes);
        }
    }

    /** What building the index costs, printed for DESIGN.md; it happens once per unlock and change, not per lookup. */
    @Test
    void buildingTheIndex() {
        index(100, 0); // classes and the Public Suffix List
        long start = allocated();
        HostIndex index = index(1_000, 0);
        long bytes = allocated() - start;
        System.out.printf(Locale.ROOT, "index of %d websites: %d KiB (%d bytes per website, entries included)%n",
                index.websites(), bytes >> 10, bytes / index.websites());
        assertTrue(bytes / index.websites() < 4096, bytes / index.websites() + " bytes per website");
    }
}
