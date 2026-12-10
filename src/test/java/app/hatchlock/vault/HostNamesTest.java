package app.hatchlock.vault;

import com.ibm.icu.text.IDNA;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Hosts and origins as the WHATWG URL Standard parses them (docs/concepts/browser-extension.md 6.2):
 * UTS 46 non-transitional with CheckBidi and CheckJoiners, without CheckHyphens, UseSTD3ASCIIRules and
 * VerifyDnsLength; IPv4 and IPv6 as the standard serialises them. Expected values follow the
 * web-platform-tests ToASCII cases and the URL Standard.
 */
class HostNamesTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            // deviation characters: non-transitional keeps ß and final sigma (IDNA2003 would map ß to ss)
            "faß.de                        | xn--fa-hia.de",
            "FAß.DE                        | xn--fa-hia.de",
            "βόλος.com                     | xn--nxasmm1c.com",
            // ZWNJ in an allowed context (Persian) stays and changes the A-label
            "نامه\u200Cای.com              | xn--mgba3gch31f060k.com",
            "نامهای.com                    | xn--mgba3gch31f.com",
            // full-width and ideographic dots are label separators
            "example\uFF0Ecom               | example.com",
            "example\u3002com               | example.com",
            "example\uFF61com               | example.com",
            "EXAMPLE.Com                   | example.com",
            "XN--FA-HIA.DE                 | xn--fa-hia.de",
            // mixed scripts are not refused by UTS 46; they never equal the Latin name
            "раypal.com                    | xn--ypal-43d9g.com",
            "公司.cn                        | xn--55qx5d.cn",
            "אב.example                    | xn--4dbc.example",
            // only the masked checks (hyphens, lengths) would refuse these
            "r3---sn-abc.googlevideo.com   | r3---sn-abc.googlevideo.com",
            "-leading.example              | -leading.example",
            "trailing-.example             | trailing-.example",
            "ü-.example                    | xn----dha.example",
            "-ü.example                    | xn----eha.example",
            "example.com.                  | example.com.",
            "a..b                          | a..b",
            "%41.com                       | a.com",
            // IPv4 in every form the standard accepts, serialised dotted
            "127.0.0.1                     | 127.0.0.1",
            "0x7f.1                        | 127.0.0.1",
            "2130706433                    | 127.0.0.1",
            "0177.0.0.1                    | 127.0.0.1",
            "1.2.3.4.                      | 1.2.3.4",
            // IPv6, compressed and lower case
            "[::1]                         | [::1]",
            "[0:0:0:0:0:0:0:1]             | [::1]",
            "[2001:DB8::1]                 | [2001:db8::1]",
            "[::ffff:1.2.3.4]              | [::ffff:102:304]",
            "[1:0:0:2:0:0:0:3]             | [1:0:0:2::3]",
    })
    void validHosts(String input, String expected) {
        assertEquals(expected, HostNames.canonical(input));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "a\u200Db.example", // ZWJ outside a virama context: CheckJoiners
            "a\u200Cb.example", // ZWNJ outside its contexts
            "\u200D.example",
            "aא.example",      // a Hebrew letter in a left-to-right label: CheckBidi
            "xn--",            // empty punycode
            "xn--a.com",       // invalid punycode
            "xn--ls8h.\uD83D", // a lone surrogate
            "ex ample.com", "exa<mple.com", "a%zz.com", "a%2fb.com", "a\u0000b.com",
            "256.0.0.1", "1.2.3.4.5", "foo.1", "0x100000000",
            "[::1", "[1::2::3]", "[::1]x", "[12345::]", "[::1.2.3]", "[1:2:3:4:5:6:7:8:9]",
            "\uFFFD.com",
    })
    void invalidHosts(String input) {
        assertNull(HostNames.canonical(input), input);
    }

    @Test
    void longLabelsAndNamesAreValidAsInBrowsers() {
        String label64 = "a".repeat(64);
        assertEquals(label64 + ".example", HostNames.canonical(label64 + ".example"));
        assertEquals("xn--tda." + label64 + ".example", HostNames.canonical("ü." + label64 + ".example"));
        String long300 = "a.".repeat(150) + "example";
        assertEquals(long300, HostNames.canonical(long300));
        assertEquals("xn--tda." + long300, HostNames.canonical("ü." + long300));
    }

    /** ICU reports these errors although the URL Standard switches the checks off: exactly they are masked. */
    @Test
    void theMaskedErrorsAreTheOnesIcuReportsForTheSwitchedOffChecks() {
        IDNA idna = IDNA.getUTS46Instance(IDNA.NONTRANSITIONAL_TO_ASCII | IDNA.CHECK_BIDI | IDNA.CHECK_CONTEXTJ);
        assertEquals(Set.of(IDNA.Error.HYPHEN_3_4), errors(idna, "r3---sn-abc.googlevideo.com"));
        assertEquals(Set.of(IDNA.Error.LEADING_HYPHEN), errors(idna, "-leading.example"));
        assertEquals(Set.of(IDNA.Error.TRAILING_HYPHEN), errors(idna, "trailing-.example"));
        assertEquals(Set.of(IDNA.Error.LABEL_TOO_LONG), errors(idna, "a".repeat(64) + ".example"));
        assertEquals(Set.of(IDNA.Error.DOMAIN_NAME_TOO_LONG), errors(idna, "a.".repeat(127) + "example"));
        assertEquals(Set.of(IDNA.Error.EMPTY_LABEL), errors(idna, "a..b"));
        assertEquals(Set.of(), errors(idna, "example.com."));
        assertEquals(EnumSet.of(IDNA.Error.HYPHEN_3_4, IDNA.Error.LEADING_HYPHEN, IDNA.Error.TRAILING_HYPHEN,
                IDNA.Error.LABEL_TOO_LONG, IDNA.Error.DOMAIN_NAME_TOO_LONG, IDNA.Error.EMPTY_LABEL), HostNames.IGNORED);
    }

    private static Set<IDNA.Error> errors(IDNA idna, String name) {
        IDNA.Info info = new IDNA.Info();
        idna.nameToASCII(name, new StringBuilder(), info);
        return info.getErrors();
    }

    @Test
    void ipAddressesAndLocalhost() {
        assertTrue(HostNames.isIpAddress("127.0.0.1"));
        assertTrue(HostNames.isIpAddress("[::1]"));
        assertFalse(HostNames.isIpAddress("example.com"));
        assertTrue(HostNames.isLocalhost("localhost"));
        assertTrue(HostNames.isLocalhost("localhost."));
        assertTrue(HostNames.isLocalhost("app.localhost"));
        assertFalse(HostNames.isLocalhost("notlocalhost"));
        assertFalse(HostNames.isLocalhost("localhost.example"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "https://Example.COM/path?q=1#f          | https | example.com     | 443",
            "HTTPS://example.com:443/                | https | example.com     | 443",
            "https://user:pw@example.com:8443/x      | https | example.com     | 8443",
            "https://a@b@example.com/                | https | example.com     | 443",
            "http://example.com:80/                  | http  | example.com     | 80",
            "http://example.com:0443                 | http  | example.com     | 443",
            "https:\\\\example.com\\login            | https | example.com     | 443",
            "https:example.com                       | https | example.com     | 443",
            "'  https://exa\tmple.com/  '            | https | example.com     | 443",
            "https://faß.de/                         | https | xn--fa-hia.de   | 443",
            "https://[::1]:8443/                     | https | [::1]           | 8443",
            "http://localhost:3000/                  | http  | localhost       | 3000",
            "https://example.com:/                   | https | example.com     | 443",
    })
    void pageUrls(String url, String scheme, String host, int port) {
        assertEquals(Optional.of(new Origin(scheme, host, port)), Origin.parse(url));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "file:///etc/hosts", "data:text/html,<b>x</b>", "about:blank", "blob:https://example.com/1",
            "chrome-extension://abcdef/popup.html", "moz-extension://x/y", "javascript:alert(1)", "ftp://example.com/",
            "https://", "https://user@/", "https://:443/", "https://example.com:65536/", "https://example.com:12a/",
            "https://exa mple.com/", "https://xn--a.com/", "example.com", "",
    })
    void pageUrlsWithoutAnOrigin(String url) {
        assertEquals(Optional.empty(), Origin.parse(url), url);
    }

    @Test
    void originsFromTheBrowser() {
        assertEquals(Optional.of(new Origin("https", "xn--fa-hia.de", 443)), Origin.of("https", "xn--fa-hia.de", -1));
        assertEquals(Optional.of(new Origin("https", "xn--fa-hia.de", 443)), Origin.of("HTTPS", "faß.de", 443));
        assertEquals(Optional.of(new Origin("http", "example.com", 8080)), Origin.of("http", "Example.com", 8080));
        assertEquals(Optional.empty(), Origin.of("file", "example.com", -1));
        assertEquals(Optional.empty(), Origin.of("https", "example.com", 70000));
        assertEquals(Optional.empty(), Origin.of("https", "", -1));
        assertEquals(Optional.empty(), Origin.of("https", "a\u200Db.example", -1));
        assertEquals("https://example.com", Origin.of("https", "example.com", 443).orElseThrow().toString());
        assertEquals("http://example.com:8080", Origin.of("http", "example.com", 8080).orElseThrow().toString());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "null", value = {
            // without :// before the first /, ? or # a website has no scheme and is read as https
            "example.com/login                 | https   | example.com  | -1",
            "example.com:8443                  | https   | example.com  | 8443",
            "example.com:8443/x?y              | https   | example.com  | 8443",
            "Example.com?next=https://x.test   | https   | example.com  | -1",
            "http://example.com                | http    | example.com  | -1",
            "http://example.com:80/            | http    | example.com  | -1",
            "https://example.com:443           | https   | example.com  | -1",
            "android://hash@com.example.app/   | android | null         | -1",
            "iosapp://com.example              | iosapp  | null         | -1",
    })
    void storedWebsites(String url, String scheme, String host, int port) {
        assertEquals(new WebUrl(scheme, host, port), WebUrl.parseStored(url));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "https://", "exa mple.com", "1.2.3.4.5", "example.com:99999", "://example.com"})
    void storedWebsitesThatDoNotParse(String url) {
        assertNull(WebUrl.parseStored(url), url);
    }
}
