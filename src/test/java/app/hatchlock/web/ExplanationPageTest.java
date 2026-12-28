package app.hatchlock.web;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** The explanation pages of docs/concepts/unlock-and-recovery.md, section 6.8. */
class ExplanationPageTest {

    /** GitHub's anchor of a Markdown heading: lower case, punctuation dropped, spaces to dashes. */
    private static String anchor(String heading) {
        return heading.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9 -]", "").replace(' ', '-');
    }

    @Test
    void everyPageLinksToAnExistingTroubleshootingSection() throws Exception {
        String readme = Files.readString(Path.of("README.md"), UTF_8);
        assertTrue(readme.contains("\n## Troubleshooting\n"), "the README has the section");
        Set<String> anchors = readme.lines().filter(line -> line.startsWith("### "))
                .map(line -> anchor(line.substring(4))).collect(Collectors.toSet());
        for (ExplanationPage page : ExplanationPage.values()) {
            assertTrue(page.link().startsWith("https://github.com/src-dbgr/hatchlock#"), page.link());
            String anchor = page.link().substring(page.link().indexOf('#') + 1);
            assertTrue(anchors.contains(anchor), page + ": no README heading for #" + anchor + " in " + anchors);
        }
    }

    /** Static text of the app: nothing loaded, no script, no token, no port, no vault name. */
    @Test
    void pagesAreStaticText() {
        for (ExplanationPage page : ExplanationPage.values()) {
            String html = page.html();
            assertTrue(html.startsWith("<!doctype html>"), page.toString());
            assertTrue(html.contains("default-src 'none'"), "a CSP that loads nothing");
            assertFalse(html.contains("<script"), page.toString());
            assertFalse(html.contains("token"), page.toString());
            assertFalse(html.contains("http-equiv=\"refresh\""), "no redirect");
            assertTrue(html.contains(page.title().replace("\"", "&quot;")), page.toString());
            assertFalse(page.text().isBlank());
        }
    }

    @Test
    void everyRefusedHandOffHasItsPage() {
        assertEquals(ExplanationPage.ANOTHER_PROGRAM, ExplanationPage.forStatus(InstanceFile.Status.ALARM).orElseThrow());
        assertEquals(ExplanationPage.LOCALHOST_UNEXPECTED,
                ExplanationPage.forStatus(InstanceFile.Status.LOCALHOST_UNEXPECTED).orElseThrow());
        assertEquals(ExplanationPage.NEWER, ExplanationPage.forStatus(InstanceFile.Status.NEWER).orElseThrow());
        assertEquals(ExplanationPage.RESTART, ExplanationPage.forStatus(InstanceFile.Status.RESTART).orElseThrow());
        assertEquals(ExplanationPage.UNTRUSTED, ExplanationPage.forStatus(InstanceFile.Status.UNTRUSTED).orElseThrow());
        assertEquals(ExplanationPage.UNVERIFIABLE, ExplanationPage.forStatus(InstanceFile.Status.UNVERIFIABLE).orElseThrow());
        for (InstanceFile.Status status : Set.of(InstanceFile.Status.NONE, InstanceFile.Status.RUNNING,
                InstanceFile.Status.NO_ANSWER)) {
            assertTrue(ExplanationPage.forStatus(status).isEmpty(), status.toString());
        }
    }

    @Test
    void thePageFileIsPrivate() throws Exception {
        Path file = BrowserLauncher.writePage(ExplanationPage.NO_FREE_ADDRESS.html());
        try {
            assertEquals(ExplanationPage.NO_FREE_ADDRESS.html(), Files.readString(file, UTF_8));
            if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(
                        Files.getPosixFilePermissions(file)));
            }
        } finally {
            Files.deleteIfExists(file);
        }
    }
}
