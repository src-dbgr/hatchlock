package app.hatchlock.vault;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The lookalike warning of docs/concepts/browser-extension.md 6.4: which saved registrable domain a page that gets
 * no candidate imitates, by which rule, and which pages never get one.
 */
class LookalikesTest {

    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");

    private final List<StoredEntry> entries = new ArrayList<>();

    private void login(String... urls) {
        List<EntryV2.Url> websites = new ArrayList<>();
        for (String url : urls) {
            websites.add(new EntryV2.Url(url));
        }
        add(websites, null);
    }

    private void add(List<EntryV2.Url> urls, Instant trashed) {
        EntryV2 v2 = new EntryV2(EntryV2.LOGIN, "Title", "user", urls, null, null, List.of(), "", List.of(), List.of(),
                List.of(), false, null, false, trashed, 1, NOW, NOW, JsonValue.Obj.EMPTY, List.of());
        entries.add(LoginView.view(UUID.randomUUID(), v2));
    }

    private static EntryV2.Url withMatch(String url, String rule) {
        return new EntryV2.Url(url, new JsonValue.Obj(List.of(new JsonValue.Member(HostIndex.MATCH,
                new JsonValue.Str(rule)))), List.of());
    }

    /** The lookalike of a page given as scheme and host (Unicode allowed, as a browser may pass it). */
    private Optional<String> lookalike(String scheme, String host) {
        return HostIndex.of(entries).lookalike(Origin.of(scheme, host, -1).orElseThrow());
    }

    private Optional<String> lookalike(String host) {
        return lookalike("https", host);
    }

    private void assertLookalike(String expected, String... pages) {
        for (String page : pages) {
            assertEquals(Optional.of(expected), lookalike(page), page);
        }
    }

    private void assertNone(String... pages) {
        for (String page : pages) {
            assertEquals(Optional.empty(), lookalike(page), page);
        }
    }

    @Test
    void homographsHaveTheSkeletonOfASavedSite() {
        login("https://github.com/login");
        login("https://paypal.com");
        login("https://microsoft.com");
        // Cyrillic i (U+0456) and o (U+043E), Greek o (U+03BF): the browser sends their A-labels
        assertLookalike("github.com", "g\u0456thub.com", "github.c\u043em");
        assertLookalike("paypal.com", "paypa1.com", "p\u0430ypal.com", "payp\u03bfl.com");
        assertLookalike("microsoft.com", "rnicrosoft.com");
        String ace = Origin.of("https", "g\u0456thub.com", -1).orElseThrow().host();
        assertTrue(ace.startsWith("xn--"), ace);
        assertLookalike("github.com", ace);
    }

    @Test
    void theSameLabelUnderAnotherPublicSuffix() {
        login("https://github.com");
        login("https://ebay.com");
        assertLookalike("github.com", "github.co", "github.de", "www.github.co.uk", "login.github.net",
                "g\u0456thub.co");
        assertLookalike("ebay.com", "ebay.de", "signin.ebay.co.uk");
    }

    @Test
    void aSavedDomainOrLabelEmbeddedInTheHost() {
        login("https://github.com");
        login("https://ebay.com");
        assertLookalike("github.com", "github.com.evil.example", "login.github.com.evil.example",
                "github.com-login.example", "www.github.com.example.co.uk", "github-login.example",
                "login-github.example", "my-github-account.example", "secure.github-verify.example");
        assertLookalike("ebay.com", "ebay-login.example", "ebay.com.signin.example");
    }

    @Test
    void oneEditOnTheRegistrableLabel() {
        login("https://github.com");
        assertLookalike("github.com",
                "githuc.com",   // substitution
                "g1thub.com",   // substitution (the skeleton of 1 is l)
                "githb.com",    // deletion
                "githubb.com",  // insertion
                "gihtub.com",   // transposition
                "githb.net",    // and another suffix
                "www.gthub.com");
        assertNone("gitlab.com", "githubbb.com", "gthb.com", "hgitub.com", "githubstatus.com");
    }

    @Test
    void anEditNextToAnMIsOneEditThoughTheSkeletonOfMIsRn() {
        login("https://example.com");
        login("https://amazon.com");
        assertLookalike("example.com", "exmaple.com", "exarnple.com", "exampel.com");
        assertLookalike("amazon.com", "arnazon.com", "amazom.com", "amzaon.com");
    }

    @Test
    void shortLabelsAreSparedTheFuzzierRules() {
        login("https://ebay.com"); // 4 characters: other suffixes and embedding, but no edits
        login("https://abc.com");  // 3 characters: homographs only
        assertNone("ebey.com", "eba.com", "abc.de", "abc-login.example", "abd.com");
        assertLookalike("ebay.com", "ebay.de");
        assertLookalike("abc.com", "\u0430bc.com", "abc.com.evil.example"); // Cyrillic a (U+0430); the whole domain embedded
    }

    @Test
    void theOwnSiteAndItsSubdomainsAreNoLookalikes() {
        login("https://github.com");
        login("https://accounts.example.co.uk");
        assertNone("github.com", "www.github.com", "gist.github.com", "github.com.", "example.co.uk",
                "shop.example.co.uk");
        assertEquals(Optional.empty(), lookalike("http", "github.com"), "an http page of the same host");
        assertEquals(Optional.empty(), HostIndex.of(entries).lookalike(Origin.of("https", "github.com", 8443)
                .orElseThrow()), "another port of the same host");
    }

    @Test
    void unrelatedHostsIpAddressesAndLocalhostGetNone() {
        login("https://github.com");
        login("https://localhost:3000");
        login("https://192.168.1.1/");
        login("https://alice.github.io");
        assertNone("example.org", "bob.github.io", "localhost", "app.localhost", "127.0.0.1", "192.168.1.2",
                "[::1]", "github.io", "co.uk", "news.ycombinator.com");
    }

    @Test
    void neverWebsitesAndTrashedLoginsCountNotHostOnlyWebsitesDo() {
        add(List.of(withMatch("https://github.com", HostIndex.MATCH_NEVER)), null);
        add(List.of(new EntryV2.Url("https://paypal.com")), NOW);
        add(List.of(withMatch("https://gitlab.com", "something new")), null);
        assertNone("g1thub.com", "paypa1.com", "gitlab.co");
        add(List.of(withMatch("https://accounts.bank-example.com", HostIndex.MATCH_HOST)), null);
        assertLookalike("bank-example.com", "bank-examp1e.com", "bank-example.de");
    }

    @Test
    void theBestRuleThenTheLongestMatchThenTheShortestAndFirstDomainWins() {
        login("https://github.com");
        login("https://githuc.com");
        login("https://github.de");
        login("https://login.gov");
        // rule 2 (githuc's label) before rule 5 (one edit from github)
        assertLookalike("githuc.com", "githuc.co");
        // several domains with the label: the shortest, then the first in ASCII order
        assertLookalike("github.de", "github.co", "github.net");
        // embedded: the longest part wins over a shorter one
        assertLookalike("github.de", "github-login.example");
        // a whole embedded domain beats an embedded label
        assertLookalike("login.gov", "login.gov.github-x.com");
        assertLookalike("github.com", "github.com.login-x.example");
    }

    @Test
    void aCharacterWhoseSkeletonIsADotKeepsTheLabels() {
        login("https://github.com");
        // U+0660 ARABIC-INDIC DIGIT ZERO has the skeleton "."
        String skeleton = Lookalikes.skeleton("ab.cd", 5);
        assertEquals("ab.cd", skeleton);
        String arabic = Origin.of("https", "\u0628\u0660.example", -1).orElseThrow().host();
        String s = Lookalikes.skeleton(arabic, arabic.length());
        assertEquals(1, s.chars().filter(c -> c == '.').count(), s);
        assertNone(arabic);
    }

    @Test
    void oneEditApartIsTheOptimalStringAlignmentDistanceOne() {
        assertTrue(Lookalikes.oneEditApart("xgithubx", 1, 7, "githuc"));
        assertTrue(Lookalikes.oneEditApart("githb", 0, 5, "github"));
        assertTrue(Lookalikes.oneEditApart("githubb", 0, 7, "github"));
        assertTrue(Lookalikes.oneEditApart("gihtub", 0, 6, "github"));
        assertTrue(Lookalikes.oneEditApart("githbu", 0, 6, "github"));
        assertFalse(Lookalikes.oneEditApart("github", 0, 6, "github"));
        assertFalse(Lookalikes.oneEditApart("gitlab", 0, 6, "github"));
        assertFalse(Lookalikes.oneEditApart("githubbb", 0, 8, "github"));
        assertFalse(Lookalikes.oneEditApart("hgitub", 0, 6, "github"));
        assertFalse(Lookalikes.oneEditApart("ihtgub", 0, 6, "github"));
    }

    @Test
    void manyDomainsWithTheSameDeletionsStayCorrect() {
        for (int i = 0; i < 500; i++) {
            login("https://brand" + i + "x.example");
        }
        login("https://github.com");
        assertLookalike("github.com", "githb.com");
        assertLookalike("brand42x.example", "brand42y.example");
        assertNone("brandnew.example", "unrelated.example");
    }
}
