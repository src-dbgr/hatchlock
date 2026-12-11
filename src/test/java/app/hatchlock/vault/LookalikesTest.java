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
    private Optional<HostIndex.Lookalike> lookalike(String scheme, String host) {
        return HostIndex.of(entries).lookalike(Origin.of(scheme, host, -1).orElseThrow());
    }

    private Optional<HostIndex.Lookalike> lookalike(String host) {
        return lookalike("https", host);
    }

    private void assertStrong(String expected, String... pages) {
        for (String page : pages) {
            assertEquals(Optional.of(new HostIndex.Lookalike(expected, true)), lookalike(page), page);
        }
    }

    private void assertWeak(String expected, String... pages) {
        for (String page : pages) {
            assertEquals(Optional.of(new HostIndex.Lookalike(expected, false)), lookalike(page), page);
        }
    }

    private void assertNone(String... pages) {
        for (String page : pages) {
            assertEquals(Optional.empty(), lookalike(page), page);
        }
    }

    @Test
    void homographsHaveTheSkeletonOfASavedSiteAndAreStrong() {
        login("https://github.com/login");
        login("https://paypal.com");
        login("https://microsoft.com");
        // Cyrillic i (U+0456), o (U+043E) and a (U+0430), dotless i (U+0131): the browser sends A-labels
        assertStrong("github.com", "g\u0456thub.com", "github.c\u043em", "g\u0131thub.com", "xn--gthub-n2e.com",
                "xn--gthub-n4a.com");
        assertStrong("paypal.com", "paypa1.com", "p\u0430ypal.com", "payp\u0430l.com");
        assertStrong("microsoft.com", "rnicrosoft.com");
    }

    @Test
    void anALabelIsConvertedEvenWhenAnotherLabelHasAnErrorThatTheUrlStandardIgnores() {
        login("https://github.com");
        // a leading or trailing hyphen, hyphens in positions 3 and 4: ICU reports them, the URL Standard does not
        assertStrong("github.com", "a-.xn--gthub-n2e.com", "-a.xn--gthub-n2e.com", "ab--cd.xn--gthub-n2e.com",
                "a-.xn--gthub-n4a.com", "-a.xn--gthub-n4a.com", "ab--cd.xn--gthub-n4a.com");
        assertEquals(Lookalikes.skeleton("a-.github.com", 13), Lookalikes.skeleton("a-.xn--gthub-n2e.com", 20));
    }

    @Test
    void theSameLabelUnderAnotherPublicSuffixIsWeak() {
        login("https://github.com");
        login("https://ebay.com");
        login("https://amazon.de");
        assertWeak("github.com", "github.co", "github.de", "www.github.co.uk", "login.github.net", "x-.github.co");
        assertStrong("github.com", "g\u0456thub.co"); // the label only through a confusable
        assertWeak("ebay.com", "ebay.de", "signin.ebay.co.uk");
        assertWeak("amazon.de", "amazon.com");
    }

    @Test
    void aSavedDomainAtTheStartOfTheHostIsStrong() {
        login("https://github.com");
        login("https://ebay.com");
        assertStrong("github.com", "github.com.evil.example", "github.com-login.example", "github.com.evil.co.uk");
        assertStrong("ebay.com", "ebay.com.signin.example");
    }

    @Test
    void aSavedBrandAsTheFirstOrSecondLabelIsStrong() {
        login("https://paypal.com");
        login("https://github.com");
        assertStrong("paypal.com", "paypal.secure-login.com");
        assertStrong("github.com", "login.github.evil.com", "login.github.com.evil.example",
                "www.github.com.example.co.uk");
        assertNone("a.b.github.evil.com"); // the third label is not looked at
    }

    @Test
    void hyphenPartsAtEitherEndOfALabelAreWeak() {
        login("https://github.com");
        login("https://ebay.com");
        login("https://bank-example.com");
        assertWeak("github.com", "github-login.example", "login-github.example", "secure.github-verify.example",
                "secure-github.evil.example");
        assertWeak("ebay.com", "ebay-login.example");
        assertWeak("bank-example.com", "bank-example-login.test");
        assertNone("my-github-account.example"); // a part in the middle is not looked at
    }

    @Test
    void oneEditOnTheRegistrableLabelIsWeak() {
        login("https://github.com");
        assertWeak("github.com",
                "githuc.com",   // substitution
                "githb.com",    // deletion
                "githubb.com",  // insertion
                "gihtub.com",   // transposition
                "githb.net",    // and another suffix
                "www.gthub.com");
        assertNone("gitlab.com", "githubbb.com", "gthb.com", "hgitub.com", "githubstatus.com");
        // a digit for the letter it looks like is strong
        assertStrong("github.com", "g1thub.com");
        login("https://dropbox.com");
        login("https://website.com");
        assertStrong("dropbox.com", "dr0pbox.com");
        assertStrong("website.com", "w3bsite.com", "web5ite.com");
        assertWeak("dropbox.com", "dr9pbox.com", "drpbox.com");
        assertTrue(Lookalikes.digitForLetter("g1thub.com", 0, "github"));
        assertFalse(Lookalikes.digitForLetter("g1thuc.com", 0, "github"));
        assertFalse(Lookalikes.digitForLetter("gxthub.com", 0, "github"));
    }

    @Test
    void anEditNextToAnMIsOneEditThoughTheSkeletonOfMIsRn() {
        login("https://example.com");
        login("https://amazon.com");
        assertWeak("example.com", "exmaple.com", "exampel.com");
        assertWeak("amazon.com", "amazom.com", "amzaon.com");
        assertStrong("example.com", "exarnple.com");
        assertStrong("amazon.com", "arnazon.com");
    }

    @Test
    void shortLabelsAreSparedTheFuzzierRules() {
        login("https://skype.com"); // 5 characters: no edits
        login("https://ebay.com");  // 4 characters: other suffixes and hyphen parts, no brand label, no edits
        login("https://abc.com");   // 3 characters: homographs and the embedded domain only
        assertNone("skipe.com", "ebey.com", "eba.com", "abc.de", "abc-login.example", "abd.com", "ebay.evil.com");
        assertWeak("ebay.com", "ebay.de");
        assertStrong("skype.com", "skype.evil.com");
        assertStrong("abc.com", "\u0430bc.com", "abc.com.evil.example"); // Cyrillic a (U+0430)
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
        assertStrong("bank-example.com", "bank-examp1e.com");
        assertWeak("bank-example.com", "bank-example.de");
    }

    @Test
    void theBestFindWinsStrongBeforeWeakThenTheRuleThenTheShortestAndFirstDomain() {
        login("https://github.com");
        login("https://githuc.com");
        login("https://github.de");
        login("https://paypal.com");
        assertWeak("github.de", "github.co");             // two domains with the label: the shorter
        assertWeak("githuc.com", "githuc.co");            // the other suffix before one edit
        assertStrong("github.de", "paypal.github.evil.com"); // two brands: the shorter domain
        assertWeak("github.de", "paypal-github.example"); // two hyphen parts: the shorter domain
    }

    @Test
    void aCommonBrandAddedToTheHostCannotHideTheWarning() {
        for (String site : List.of("google.com", "gmail.com", "paypal.com", "github.com", "apple.com")) {
            login("https://" + site);
        }
        String pypal = Origin.of("https", "p\u0430ypal.com", -1).orElseThrow().host(); // Cyrillic a
        assertStrong("paypal.com", "google.paypa1.com", "google." + pypal, "google.xn--pypal-4ve.com",
                "gmail-paypa1.com");
        assertStrong("github.com", "google-login.xn--gthub-n4a.com", "apple.github.com.evil.example");
        assertWeak("google.com", "paypal-google.example"); // two plain hyphen parts: the first in ASCII order
    }

    @Test
    void aLongProbeTestsOnlyTheFixedPlaces() {
        for (String site : List.of("paypal.com", "chase.com", "apple.com", "amazon.com", "bankofamerica.com")) {
            login("https://" + site);
        }
        // none of the saved sites stands where the rules look
        assertNone("github.com.paypal.com.chase.com.apple.com.evil.example",
                "x-paypal-chase-apple-amazon-figma.example", "a.b.paypal.chase.apple.evil.example",
                "x.y.paypal.com.chase.com.evil.example");
        login("https://github.com");
        login("https://figma.com");
        // the site at the start, which a direct lookup of github.com would reveal as well; the rest is not looked at
        assertStrong("github.com", "github.com.paypal.com.chase.com.apple.com.evil.example");
        assertWeak("figma.com", "x-paypal-chase-apple-amazon-figma.example");
    }

    @Test
    void aCrowdedEditNeighbourhoodIsWalkedOnlyInPart() {
        for (char c = 'a'; c <= 'z'; c++) {
            if (c != 'q') {
                login("https://brand" + c + ".example");
            }
        }
        for (char c = '0'; c <= '9'; c++) {
            login("https://brand" + c + ".example");
        }
        // 35 saved labels one edit away: only the first MAX_EDIT_CHECKS entries of the index are checked
        assertWeak("brand0.example", "brandq.example");
    }

    @Test
    void aCharacterWhoseSkeletonIsADotKeepsTheLabels() {
        login("https://github.com");
        // U+0660 ARABIC-INDIC DIGIT ZERO has the skeleton "."
        assertEquals("ab.cd", Lookalikes.skeleton("ab.cd", 5));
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
        assertWeak("github.com", "githb.com");
        assertWeak("brand42x.example", "brand42y.example");
        assertNone("brandnew.example", "unrelated.example");
    }
}
