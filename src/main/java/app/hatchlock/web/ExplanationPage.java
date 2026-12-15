package app.hatchlock.web;

import java.util.Optional;

/**
 * Why the browser app does not start or a running one is not opened (docs/concepts/
 * unlock-and-recovery.md, section 6.8). A start from the Dock, the Start menu or a desktop
 * launcher has no terminal, so the explanation is also opened as a local page, through the same
 * private file as the app's own address ({@link BrowserLauncher#showPage}).
 * <p>
 * Every page is static text of the app: no token, no port, no vault name, nothing that came from
 * the network or from another process. Each links to its section of the README's
 * <i>Troubleshooting</i>.
 */
public enum ExplanationPage {

    NO_FREE_ADDRESS("Could not find a free address",
            "Hatchlock could not find a free address for the browser app: every port it tried was taken on one of"
                    + " the computer's own addresses (127.0.0.1 and ::1). Another program on this computer may be"
                    + " holding them. Try again in a moment; if it persists, restart the computer.",
            "could-not-find-a-free-address"),
    IPV4_ONLY_JAVA("IPv4-only Java setting",
            "Hatchlock does not start the browser app: the Java option java.net.preferIPv4Stack=true (for example"
                    + " from _JAVA_OPTIONS, which Hatchlock cannot override) keeps it from holding its IPv6 address (::1), which"
                    + " another program could then take. Remove the option and start again.",
            "ipv4-only-java-setting"),
    IPV6_LOOPBACK_MISSING("IPv6 loopback missing",
            "Hatchlock does not start the browser app: this computer has IPv6, but its loopback interface has no"
                    + " address ::1. That address could appear later and be taken by another program. Turn the IPv6"
                    + " loopback back on (see Troubleshooting in the README) and start again.",
            "ipv6-loopback-missing"),
    LOCALHOST_UNEXPECTED("localhost is not set up as expected",
            "\"localhost\" is not set up as expected on this computer: it must resolve to 127.0.0.1 and ::1 only,"
                    + " the computer's own addresses. Nothing was opened.",
            "localhost-is-not-set-up-as-expected"),
    ANOTHER_PROGRAM("Another program is listening on this app's address",
            "Another program is listening on this app's address, or Hatchlock is overloaded. Nothing was opened."
                    + " Try again in a moment; if it persists, quit Hatchlock and start it again.",
            "another-program-is-listening-on-this-apps-address"),
    NEWER("A newer Hatchlock is running",
            "A newer Hatchlock is running; update this one or quit the running one.",
            "a-newer-hatchlock-is-running"),
    UNTRUSTED("Hatchlock is running but cannot be reached safely",
            "Hatchlock is running but cannot be reached safely: its instance file, or the folder that holds it, is"
                    + " not private to you. Quit it and start again.",
            "hatchlock-is-running-but-cannot-be-reached-safely"),
    UNVERIFIABLE("Hatchlock is running but cannot be reached safely",
            "Hatchlock is running but cannot be reached safely: this start could not determine your user account"
                    + " to check its instance file. Use its window, or quit it and start again.",
            "hatchlock-is-running-but-cannot-be-reached-safely"),
    RESTART("Hatchlock must be restarted",
            "Hatchlock is running on 127.0.0.1 only, but this computer has an IPv6 loopback address (::1) that"
                    + " another program could take. Nothing was opened; quit Hatchlock and start it again.",
            "hatchlock-must-be-restarted");

    /** The README's troubleshooting sections. */
    static final String README = "https://github.com/src-dbgr/hatchlock#";

    private final String title;
    private final String text;
    private final String anchor;

    ExplanationPage(String title, String text, String anchor) {
        this.title = title;
        this.text = text;
        this.anchor = anchor;
    }

    public String title() {
        return title;
    }

    /** The explanation as one line, for the terminal. */
    public String text() {
        return text;
    }

    /** The README section that explains it. */
    public String link() {
        return README + anchor;
    }

    /** Why a second start does not open a running instance, for the statuses that end it without a hand-off. */
    public static Optional<ExplanationPage> forStatus(InstanceFile.Status status) {
        return switch (status) {
            case NEWER -> Optional.of(NEWER);
            case UNTRUSTED -> Optional.of(UNTRUSTED);
            case UNVERIFIABLE -> Optional.of(UNVERIFIABLE);
            case ALARM -> Optional.of(ANOTHER_PROGRAM);
            case LOCALHOST_UNEXPECTED -> Optional.of(LOCALHOST_UNEXPECTED);
            case RESTART -> Optional.of(RESTART);
            case NONE, RUNNING, NO_ANSWER -> Optional.empty();
        };
    }

    /** The page: static text and the link, nothing else (no script, nothing loaded). */
    String html() {
        return "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
                + "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
                + "<meta name=\"referrer\" content=\"no-referrer\"><title>Hatchlock: " + escape(title) + "</title>"
                + "<body style=\"font-family:system-ui,sans-serif;max-width:40em;margin:4em auto;padding:0 1em;line-height:1.5\">"
                + "<h1 style=\"font-size:1.4em\">" + escape(title) + "</h1><p>" + escape(text) + "</p>"
                + "<p>The command line (<code>hatch</code>) keeps working.</p>"
                + "<p><a href=\"" + escape(link()) + "\" rel=\"noreferrer\">Troubleshooting in the README</a></p>"
                + "</body></html>";
    }

    /**
     * Prints the explanation and, if asked, opens the page. For a start that exits right
     * afterwards: it waits until the browser has read the page.
     */
    public void show(boolean openBrowser) {
        System.err.println(text);
        if (openBrowser) {
            BrowserLauncher.showPage(html(), true);
        }
    }

    private static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
