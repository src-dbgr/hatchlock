package app.hatchlock.web;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class WeakenedJvmPageTest {

    @Test
    void thePageNamesTheWeakeningsAndTheVariables() {
        String html = WeakenedJvmPage.html(List.of("DisableAttachMechanism", "-javaagent:..."), List.of("_JAVA_OPTIONS"),
                "Mac OS X");
        assertTrue(html.startsWith("<!doctype html>"), html);
        assertTrue(html.contains("<title>Hatchlock: Hatchlock did not start</title>"), html);
        assertTrue(html.contains("<li><code>DisableAttachMechanism</code></li>"), html);
        assertTrue(html.contains("<li><code>-javaagent:...</code></li>"), html);
        assertTrue(html.contains("<code>_JAVA_OPTIONS</code>"), html);
        assertTrue(html.contains("default-src 'none'"), "a CSP that loads nothing: " + html);
        assertFalse(html.contains("<script") || html.contains("http-equiv=\"refresh\""), html);
    }

    @Test
    void eachSystemGetsItsOwnHint() {
        List<String> variables = List.of("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS");
        String mac = WeakenedJvmPage.html(List.of("DisableAttachMechanism"), variables, "Mac OS X");
        assertTrue(mac.contains("<code>launchctl unsetenv JAVA_TOOL_OPTIONS</code><br><code>launchctl unsetenv _JAVA_OPTIONS</code>"), mac);
        String windows = WeakenedJvmPage.html(List.of("DisableAttachMechanism"), variables, "Windows 11");
        assertTrue(windows.contains("Edit environment variables for your account"), windows);
        assertFalse(windows.contains("launchctl"), windows);
        String linux = WeakenedJvmPage.html(List.of("DisableAttachMechanism"), variables, "Linux");
        assertTrue(linux.contains("environment.d"), linux);
        String none = WeakenedJvmPage.html(List.of("java.class.path"), List.of(), "Linux");
        assertTrue(none.contains("No Java option variable that applies to Hatchlock is set"), none);
        assertFalse(none.contains("environment.d"), none);
    }

    /** Names come from fixed lists; still, nothing in one can become markup. */
    @Test
    void namesCannotBecomeMarkup() {
        assertEquals("?script?alert(1)?/script?", WeakenedJvmPage.name("<script>alert(1)</script>"));
        assertEquals("the JVM&#39;s options cannot be read (LinkageError)",
                WeakenedJvmPage.name("the JVM's options cannot be read (LinkageError)"));
        assertEquals("a?b?c", WeakenedJvmPage.name("a\"b&c"));
        assertEquals(120, WeakenedJvmPage.name("x".repeat(500)).length());
    }

    @Test
    void thePageGoesToTheBrowser() {
        List<String> shown = new ArrayList<>();
        assertTrue(WeakenedJvmPage.show(List.of("UsePerfData"), List.of(), "Linux", shown::add));
        assertEquals(List.of(WeakenedJvmPage.html(List.of("UsePerfData"), List.of(), "Linux")), shown);
        assertFalse(WeakenedJvmPage.show(List.of("UsePerfData"), List.of(), "Linux", html -> false),
                "no browser could be asked: the line on standard error is all there is");
    }
}
