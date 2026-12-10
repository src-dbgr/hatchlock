package app.hatchlock.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** The registrable domain (eTLD+1) with the Public Suffix List in the jar, ICANN and PRIVATE sections. */
class PublicSuffixListTest {

    private final PublicSuffixList list = PublicSuffixList.get();

    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "null", value = {
            "www.example.com                         | example.com",
            "example.com                             | example.com",
            "a.b.c.example.com                       | example.com",
            "www.example.co.uk                       | example.co.uk",
            // PRIVATE section: every user of these hosts is a site of its own
            "alice.github.io                         | alice.github.io",
            "www.alice.github.io                     | alice.github.io",
            "foo.blogspot.com                        | foo.blogspot.com",
            "my-app.appspot.com                      | my-app.appspot.com",
            // wildcard and exception rules
            "a.b.ck                                  | a.b.ck",
            "www.ck                                  | www.ck",
            "a.city.kawasaki.jp                      | city.kawasaki.jp",
            "x.y.kawasaki.jp                         | x.y.kawasaki.jp",
            "a.ec2-1.us-east-1.compute.amazonaws.com | ec2-1.us-east-1.compute.amazonaws.com",
            // a Unicode rule (公司.cn), compared in ASCII
            "a.xn--55qx5d.cn                         | a.xn--55qx5d.cn",
            // a trailing dot belongs to the site, as in browsers
            "www.example.com.                        | example.com.",
            // no rule: the implicit rule * makes the last label the suffix
            "a.b.unknown-tld                         | b.unknown-tld",
            // public suffixes themselves and IP addresses have none
            "com                                     | null",
            "co.uk                                   | null",
            "github.io                               | null",
            "blogspot.com                            | null",
            "b.ck                                    | null",
            "xn--55qx5d.cn                           | null",
            "localhost                               | null",
            "127.0.0.1                               | null",
            "[::1]                                   | null",
    })
    void registrableDomains(String host, String expected) {
        assertEquals(expected, list.registrableDomain(host));
    }

    @Test
    void bothSectionsAreRead() {
        assertTrue(list.size() > 9000, "rules: " + list.size());
        assertEquals(PublicSuffixList.NORMAL, list.rulesOf("co.uk"));
        assertEquals(PublicSuffixList.NORMAL | PublicSuffixList.NORMAL << PublicSuffixList.PRIVATE_SHIFT,
                list.rulesOf("github.io"));
        assertEquals(PublicSuffixList.WILDCARD, list.rulesOf("ck"));
        assertEquals(PublicSuffixList.EXCEPTION, list.rulesOf("www.ck"));
        assertTrue(list.isPublicSuffix("github.io"));
        assertFalse(list.isPublicSuffix("127.0.0.1"));
    }

    @Test
    void theSnapshotNamesItsVersion() throws IOException {
        try (InputStream in = PublicSuffixList.class.getResourceAsStream(PublicSuffixList.RESOURCE)) {
            String head = new String(in.readNBytes(1024), UTF_8);
            assertTrue(head.contains("// VERSION: "), "the release step keeps the file as published");
            assertTrue(head.contains("Mozilla Public"), "MPL-2.0 header kept");
        }
    }

    @Test
    void anExceptionRulePrevails() throws IOException {
        PublicSuffixList small = read("""
                // ===BEGIN ICANN DOMAINS===
                example
                *.wild.example
                !keep.wild.example
                // ===END ICANN DOMAINS===
                // ===BEGIN PRIVATE DOMAINS===
                hosting.example
                // ===END PRIVATE DOMAINS===
                """);
        assertEquals("a.b.wild.example", small.registrableDomain("x.a.b.wild.example"));
        assertEquals("keep.wild.example", small.registrableDomain("x.keep.wild.example"));
        assertEquals("user.hosting.example", small.registrableDomain("www.user.hosting.example"));
        assertNull(small.registrableDomain("hosting.example"));
        assertEquals(PublicSuffixList.NORMAL << PublicSuffixList.PRIVATE_SHIFT | PublicSuffixList.NORMAL,
                small.rulesOf("hosting.example"));
    }

    @Test
    void anUnsupportedRuleIsAnError() {
        assertThrows(IOException.class, () -> read("a.*.example\n"));
        assertThrows(IOException.class, () -> read("a\u200Db.example\n"));
    }

    private static PublicSuffixList read(String text) throws IOException {
        return PublicSuffixList.read(new ByteArrayInputStream(text.getBytes(UTF_8)));
    }
}
