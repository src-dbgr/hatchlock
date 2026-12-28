package app.hatchlock.web;

import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;

/**
 * The page that tells someone who started the app from the Finder, the Dock, the Start menu or a
 * desktop entry why it did not start because its JVM was weakened ({@code HardenedJvm.verify}): there
 * nobody sees standard error, and the app would just not appear.
 * <p>
 * It is delivered like the app's other static pages: a private temporary file opened in the default
 * browser, kept until the browser has read it ({@link BrowserLauncher#showPage}). The process that
 * shows it runs in a weakened JVM, so it does nothing else: no vault, no input, no server.
 * <p>
 * <b>Names only.</b> Unlike those pages it is not fixed text: it names the settings that were weakened
 * and the Java option variables that are set, never a value (a variable may hold a password). The
 * names come from fixed lists ({@code JvmOptions}); each is still reduced to a few plain characters
 * and escaped, so nothing in it can become markup. No script, nothing loaded.
 */
public final class WeakenedJvmPage {

    static final String TITLE = "Hatchlock did not start";

    private WeakenedJvmPage() {
    }

    /**
     * Opens the page in the default browser and waits until the browser has read it (the start exits
     * right afterwards).
     *
     * @param weakenings what is weaker than the hardening asks for (names, {@code JvmOptions.weakenings})
     * @param variables  the Java option variables that are set (names, {@code JvmOptions.setVariables})
     * @return true if a browser was asked to open the page
     */
    public static boolean show(List<String> weakenings, List<String> variables) {
        // the launcher that shows this page does not read JDK_JAVA_OPTIONS (only the java command does): not a cause
        List<String> applied = variables.stream().filter(name -> !name.equals("JDK_JAVA_OPTIONS")).toList();
        return show(weakenings, applied, System.getProperty("os.name", ""), html -> BrowserLauncher.showPage(html, true));
    }

    static boolean show(List<String> weakenings, List<String> variables, String osName, Predicate<String> showPage) {
        return showPage.test(html(weakenings, variables, osName));
    }

    /** The page: fixed text, the names, and where desktop apps get such variables on this system. */
    static String html(List<String> weakenings, List<String> variables, String osName) {
        StringBuilder page = new StringBuilder("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
                + "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
                + "<meta name=\"referrer\" content=\"no-referrer\"><title>Hatchlock: " + TITLE + "</title>"
                + "<body style=\"font-family:system-ui,sans-serif;max-width:40em;margin:4em auto;padding:0 1em;line-height:1.5\">"
                + "<h1 style=\"font-size:1.4em\">" + TITLE + "</h1>"
                + "<p>Hatchlock runs in a Java runtime set up to protect your secrets in memory: nothing can attach to"
                + " it, it writes no heap or core dumps, and it loads no code but its own. This time part of that"
                + " protection was undone, so it stopped before opening any vault.</p>"
                + "<p>Weakened:</p><ul>");
        for (String weakening : weakenings) {
            page.append("<li><code>").append(name(weakening)).append("</code></li>");
        }
        page.append("</ul>");
        if (variables.isEmpty()) {
            page.append("<p>No Java option variable that applies to Hatchlock is set, so the way it was started or"
                    + " installed was changed. Start it from its original shortcut, or install it again.</p>");
        } else {
            List<String> names = variables.stream().map(WeakenedJvmPage::name).toList();
            page.append("<p>The likely cause: these Java option variables are set in your environment, and Java"
                    + " applies them to every Java program: ")
                    .append(String.join(", ", names.stream().map(name -> "<code>" + name + "</code>").toList()))
                    .append(". Hatchlock does not need them. Remove them (or the options in them that change the Java"
                            + " runtime) and start Hatchlock again.</p>")
                    .append(whereSet(names, osName));
        }
        page.append("<p>This page shows names only, never the values of these variables (they can hold passwords)."
                + " Started from a terminal, Hatchlock prints the same reason.</p></body></html>");
        return page.toString();
    }

    /** Where programs started from the desktop get their environment on this system. */
    private static String whereSet(List<String> names, String osName) {
        String os = osName.toLowerCase(Locale.ROOT);
        if (os.startsWith("mac")) {
            return "<p>On macOS, apps started from the Finder or the Dock get such variables from <code>launchctl"
                    + " setenv</code> (often in a login script or a launch agent); a shell profile only reaches programs"
                    + " started in Terminal. To remove them until the next login, run in Terminal:</p><p>"
                    + String.join("<br>", names.stream().map(name -> "<code>launchctl unsetenv " + name + "</code>").toList())
                    + "</p><p>Then remove the setting where it is made, so it does not come back.</p>";
        }
        if (os.startsWith("windows")) {
            return "<p>On Windows, search the Start menu for \"Edit environment variables for your account\" (and, for"
                    + " variables set for all users, \"Edit the system environment variables\"), remove them there, then"
                    + " sign out and in again.</p>";
        }
        return "<p>On Linux, apps started from the desktop usually get such variables from <code>~/.profile</code>,"
                + " <code>~/.config/environment.d/</code>, <code>/etc/environment</code> or <code>/etc/profile.d/</code>."
                + " Remove them there, then log out and in again.</p>";
    }

    /**
     * A name for the page: letters, digits, {@code . _ : + - / ( )} and spaces are kept, {@code '} is escaped,
     * anything else becomes {@code ?}; at most 120 characters. The names come from fixed lists: this keeps any
     * surprise out of the markup.
     */
    static String name(String raw) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < raw.length() && i < 120; i++) {
            char c = raw.charAt(i);
            if (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || "._:+-/() ".indexOf(c) >= 0) {
                out.append(c);
            } else if (c == '\'') {
                out.append("&#39;");
            } else {
                out.append('?');
            }
        }
        return out.toString();
    }
}
