package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static app.hatchlock.vault.HostIndex.Kind.EXACT;
import static app.hatchlock.vault.HostIndex.Kind.SITE;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The matching rules of docs/concepts/browser-extension.md 6.3 and 6.5: which logins a page's origin gets,
 * exact or site, in which order.
 */
class HostIndexTest {

    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");

    private final List<StoredEntry> entries = new ArrayList<>();

    /** A login with these websites (the first is the main website). */
    private UUID login(String title, String... urls) {
        return add(EntryV2.LOGIN, title, false, null, websites(urls));
    }

    private UUID add(String kind, String title, boolean favorite, Instant trashed, List<EntryV2.Url> urls) {
        UUID id = UUID.randomUUID();
        EntryV2 v2 = new EntryV2(kind, title, "user", urls, null, null, List.of(), "", List.of(), List.of(), List.of(),
                favorite, null, false, trashed, 1, NOW, NOW, JsonValue.Obj.EMPTY, List.of());
        entries.add(LoginView.view(id, v2));
        return id;
    }

    private static List<EntryV2.Url> websites(String... urls) {
        List<EntryV2.Url> list = new ArrayList<>();
        for (String url : urls) {
            list.add(new EntryV2.Url(url));
        }
        return list;
    }

    private static EntryV2.Url withMatch(String url, JsonValue rule) {
        return new EntryV2.Url(url, new JsonValue.Obj(List.of(new JsonValue.Member(HostIndex.MATCH, rule))), List.of());
    }

    private List<HostIndex.Candidate> match(String pageUrl) {
        return HostIndex.of(entries).match(Origin.parse(pageUrl).orElseThrow());
    }

    private static HostIndex.Candidate candidate(UUID entry, String host, HostIndex.Kind kind) {
        return new HostIndex.Candidate(entry, host, kind);
    }

    @Test
    void anEqualHostIsExactAnotherHostOfTheSiteIsSite() {
        UUID main = login("Example", "https://example.com/login");
        UUID accounts = login("Accounts", "https://accounts.example.com");
        login("Other", "https://example.org");
        assertEquals(List.of(candidate(main, "example.com", EXACT), candidate(accounts, "accounts.example.com", SITE)),
                match("https://example.com/some/page?x=1"));
        assertEquals(List.of(candidate(accounts, "accounts.example.com", SITE), candidate(main, "example.com", SITE)),
                match("https://www.example.com/"));
        assertEquals(List.of(), match("https://example.net/"));
    }

    @Test
    void schemes_anHttpsPageTakesHttpWebsitesButAnHttpPageNeverTakesHttps() {
        UUID secure = login("Secure", "https://example.com");
        UUID plain = login("Plain", "http://example.com");
        UUID bare = login("Bare", "example.com");
        UUID plainSub = login("Plain sub", "http://sub.example.com");
        assertEquals(List.of(candidate(bare, "example.com", EXACT), candidate(plain, "example.com", EXACT),
                        candidate(secure, "example.com", EXACT), candidate(plainSub, "sub.example.com", SITE)),
                match("https://example.com/"));
        // the http page: only http websites, and only the exact host
        assertEquals(List.of(candidate(plain, "example.com", EXACT)), match("http://example.com/"));
        assertEquals(List.of(candidate(plainSub, "sub.example.com", EXACT)), match("http://sub.example.com/"));
        assertEquals(List.of(), match("http://www.example.com/"));
    }

    @Test
    void ports_explicitPortsMustBeEqualWithoutOneThePageMustBeOnItsDefault() {
        UUID tls8443 = login("8443", "https://example.com:8443/");
        UUID bare8443 = login("bare 8443", "example.com:8443");
        UUID plain = login("plain", "http://example.com");
        UUID plain8080 = login("plain 8080", "http://example.com:8080");
        UUID none = login("none", "https://example.com");
        assertEquals(List.of(candidate(none, "example.com", EXACT), candidate(plain, "example.com", EXACT)),
                match("https://example.com/"));
        assertEquals(List.of(candidate(tls8443, "example.com", EXACT), candidate(bare8443, "example.com", EXACT)),
                match("https://example.com:8443/"));
        assertEquals(List.of(candidate(plain8080, "example.com", EXACT)), match("https://example.com:8080/"));
        assertEquals(List.of(candidate(plain8080, "example.com", EXACT)), match("http://example.com:8080/"));
        assertEquals(List.of(candidate(plain, "example.com", EXACT)), match("http://example.com/"));
        assertEquals(List.of(candidate(tls8443, "example.com", SITE), candidate(bare8443, "example.com", SITE)),
                match("https://www.example.com:8443/"));
        assertEquals(List.of(), match("https://example.com:9000/"));
    }

    @Test
    void ipAddressesAndLocalhostMatchOnlyExactHostAndPort() {
        UUID router = login("Router", "https://192.168.1.10/");
        UUID hexRouter = login("Router hex", "http://0xc0.0xa8.1.10:8080/");
        UUID v6 = login("v6", "https://[0:0:0:0:0:0:0:1]:8443");
        UUID dev = login("Dev", "http://localhost:3000");
        UUID devSub = login("Dev app", "https://app.localhost");
        assertEquals(List.of(candidate(router, "192.168.1.10", EXACT)), match("https://192.168.1.10/"));
        assertEquals(List.of(), match("https://192.168.1.11/"));
        assertEquals(List.of(candidate(hexRouter, "192.168.1.10", EXACT)), match("http://192.168.1.10:8080/"));
        assertEquals(List.of(), match("http://192.168.1.10:8081/"));
        assertEquals(List.of(candidate(v6, "[::1]", EXACT)), match("https://[::1]:8443/"));
        assertEquals(List.of(), match("https://[::1]/"));
        assertEquals(List.of(candidate(dev, "localhost", EXACT)), match("http://localhost:3000/"));
        assertEquals(List.of(candidate(dev, "localhost", EXACT)), match("https://localhost:3000/"));
        assertEquals(List.of(), match("http://localhost:3001/"));
        assertEquals(List.of(candidate(devSub, "app.localhost", EXACT)), match("https://app.localhost/"));
        assertEquals(List.of(), match("https://api.localhost/"));
        assertEquals(List.of(), match("https://localhost/"));
    }

    @Test
    void publicSuffixesNeverMatchOtherHosts() {
        UUID ghPages = login("GitHub Pages", "https://github.io");
        UUID alice = login("Alice", "https://alice.github.io");
        UUID blog = login("Blog", "https://foo.blogspot.com");
        UUID coUk = login("co.uk", "https://co.uk");
        UUID shop = login("Shop", "https://shop.example.co.uk");
        assertEquals(List.of(candidate(alice, "alice.github.io", EXACT)), match("https://alice.github.io/"));
        assertEquals(List.of(), match("https://bob.github.io/"));
        assertEquals(List.of(candidate(alice, "alice.github.io", SITE)), match("https://www.alice.github.io/"));
        assertEquals(List.of(), match("https://bar.blogspot.com/"));
        assertEquals(List.of(candidate(blog, "foo.blogspot.com", SITE)), match("https://www.foo.blogspot.com/"));
        assertEquals(List.of(), match("https://other.co.uk/"));
        assertEquals(List.of(candidate(shop, "shop.example.co.uk", SITE)), match("https://example.co.uk/"));
        // rule 1 comes first: a website on a public suffix still matches its own host
        assertEquals(List.of(candidate(ghPages, "github.io", EXACT)), match("https://github.io/"));
        assertEquals(List.of(candidate(coUk, "co.uk", EXACT)), match("https://co.uk/"));
    }

    @Test
    void unicodeAndPunycodeAreTheSameHost() {
        UUID unicode = login("Unicode", "https://faß.de/login");
        UUID ace = login("ACE", "https://www.xn--fa-hia.de");
        UUID paypal = login("PayPal", "https://paypal.com");
        assertEquals(List.of(candidate(unicode, "xn--fa-hia.de", EXACT), candidate(ace, "www.xn--fa-hia.de", SITE)),
                match("https://xn--fa-hia.de/"));
        assertEquals(List.of(candidate(ace, "www.xn--fa-hia.de", EXACT), candidate(unicode, "xn--fa-hia.de", SITE)),
                match("https://www.faß.de/"));
        assertEquals(List.of(), match("https://fass.de/"));
        assertEquals(List.of(), match("https://xn--pypal-4ve.com/")); // pаypal with a Cyrillic а
        assertEquals(List.of(candidate(paypal, "paypal.com", EXACT)), match("https://PAYPAL.com/"));
    }

    @Test
    void aTrailingDotIsAnotherHostAndAnotherSite() {
        UUID dotted = login("Dotted", "https://example.com./");
        UUID plain = login("Plain", "https://example.com/");
        assertEquals(List.of(candidate(dotted, "example.com.", EXACT)), match("https://example.com./"));
        assertEquals(List.of(candidate(dotted, "example.com.", SITE)), match("https://www.example.com./"));
        assertEquals(List.of(candidate(plain, "example.com", EXACT)), match("https://example.com/"));
    }

    @Test
    void hostsOnlyTheMaskedChecksWouldRefuseMatch() {
        UUID video = login("Video", "https://r3---sn-abc.googlevideo.com/");
        UUID lead = login("Leading", "https://-leading.example.com/");
        assertEquals(List.of(candidate(video, "r3---sn-abc.googlevideo.com", EXACT)),
                match("https://r3---sn-abc.googlevideo.com/videoplayback"));
        assertEquals(List.of(candidate(lead, "-leading.example.com", EXACT)), match("https://-leading.example.com/"));
    }

    @Test
    void perUrlRules() {
        UUID hostOnly = add(EntryV2.LOGIN, "Host only", false, null,
                List.of(withMatch("https://accounts.example.com", new JsonValue.Str(HostIndex.MATCH_HOST))));
        add(EntryV2.LOGIN, "Never", false, null,
                List.of(withMatch("https://example.com", new JsonValue.Str(HostIndex.MATCH_NEVER))));
        add(EntryV2.LOGIN, "Unknown rule", false, null,
                List.of(withMatch("https://example.com", new JsonValue.Str("domain"))));
        add(EntryV2.LOGIN, "Not a string", false, null, List.of(withMatch("https://example.com", JsonValue.Bool.TRUE)));
        UUID second = add(EntryV2.LOGIN, "Second website", false, null,
                List.of(withMatch("https://example.com", new JsonValue.Str(HostIndex.MATCH_NEVER)),
                        new EntryV2.Url("https://login.example.com")));
        assertEquals(List.of(candidate(hostOnly, "accounts.example.com", EXACT),
                candidate(second, "login.example.com", SITE)), match("https://accounts.example.com/"));
        assertEquals(List.of(candidate(second, "login.example.com", SITE)), match("https://example.com/"));
        assertEquals(List.of(candidate(second, "login.example.com", SITE)), match("https://www.example.com/"));
    }

    @Test
    void onlyLoginsOutsideTheTrash() {
        add(EntryV2.LOGIN, "Trashed", false, NOW, websites("https://example.com"));
        add(EntryV2.NOTE, "A note", false, null, websites("https://example.com"));
        add(EntryV2.CARD, "A card", false, null, websites("https://example.com"));
        add("later-kind", "A later kind", false, null, websites("https://example.com"));
        assertEquals(List.of(), match("https://example.com/"));
        assertSame(HostIndex.empty(), HostIndex.of(entries));
    }

    @Test
    void websitesThatDoNotParseOrHaveAnotherSchemeMatchNothing() {
        login("Broken", "https://", "not a url", "android://hash@com.example/", "ftp://example.com", "1.2.3.4.5",
                "example.com:99999", "https://exa mple.com");
        assertEquals(0, HostIndex.of(entries).websites());
        assertEquals(List.of(), match("https://example.com/"));
    }

    @Test
    void anEntryAppearsOnceWithItsBestMatch() {
        UUID both = login("Both", "https://www.example.com", "https://example.com", "https://login.example.com");
        UUID other = login("Other", "https://example.com");
        // exact through the second website beats site through the main one; the entry is listed once
        assertEquals(List.of(candidate(other, "example.com", EXACT), candidate(both, "example.com", EXACT)),
                match("https://example.com/"));
        assertEquals(List.of(candidate(both, "www.example.com", SITE), candidate(other, "example.com", SITE)),
                match("https://shop.example.com/"));
    }

    @Test
    void orderIsExactThenSiteMainWebsiteFirstThenFavouritesThenTitle() {
        UUID zebra = login("zebra", "https://example.com");
        UUID apple = login("Apple", "https://example.com");
        UUID favourite = add(EntryV2.LOGIN, "Mango", true, null, websites("https://example.com"));
        UUID secondary = add(EntryV2.LOGIN, "Aardvark", true, null, websites("https://other.test", "https://example.com"));
        UUID siteFav = add(EntryV2.LOGIN, "Site favourite", true, null, websites("https://a.example.com"));
        UUID siteSecondary = add(EntryV2.LOGIN, "AAA", true, null, websites("https://x.test", "https://b.example.com"));
        UUID site = login("Site", "https://c.example.com");
        assertEquals(List.of(candidate(favourite, "example.com", EXACT), candidate(apple, "example.com", EXACT),
                candidate(zebra, "example.com", EXACT), candidate(secondary, "example.com", EXACT),
                candidate(siteFav, "a.example.com", SITE), candidate(site, "c.example.com", SITE),
                candidate(siteSecondary, "b.example.com", SITE)), match("https://example.com/"));
    }

    @Test
    void atMostFiftyCandidates() {
        for (int i = 0; i < 70; i++) {
            login(String.format("Login %03d", i), "https://example.com");
        }
        List<HostIndex.Candidate> found = match("https://example.com/");
        assertEquals(HostIndex.MAX_CANDIDATES, found.size());
        assertThrows(UnsupportedOperationException.class, () -> found.add(found.getFirst()));
    }

    // ------------------------------------------------------------------ in the vault

    @TempDir
    Path dir;

    @Test
    void theVaultsIndexFollowsItsEntries() {
        SqliteVault vault = new SqliteVault(dir.resolve("v.db"), new FastTestKdf(), new SecureRandom());
        try (Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
        Origin page = Origin.parse("https://www.example.com/").orElseThrow();
        assertEquals(List.of(), vault.hostIndex().match(page));
        Entry created = vault.createLogin(new EntryContent(EntryContent.LOGIN, "Example", "me",
                List.of("example.com/login", "https://www.example.com"), "", List.of(), false, null), List.of(),
                PasswordPolicy.DEFAULT);
        HostIndex index = vault.hostIndex();
        assertSame(index, vault.hostIndex(), "reused while nothing changes");
        assertEquals(List.of(candidate(created.id(), "www.example.com", EXACT)), index.match(page));
        vault.moveToTrash(created.id());
        assertEquals(List.of(), vault.hostIndex().match(page));
        vault.restore(created.id());
        assertEquals(1, vault.hostIndex().match(page).size());
        vault.lockVault();
        assertThrows(IllegalStateException.class, vault::hostIndex);
        vault.close();
    }
}
