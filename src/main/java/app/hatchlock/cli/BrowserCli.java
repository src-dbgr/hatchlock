package app.hatchlock.cli;

import app.hatchlock.bridge.host.BrowserHosts;

import java.io.PrintStream;
import java.util.List;

/**
 * {@code hatch browser [status|setup [--dev]|remove]}: the registration of the browser connection
 * (docs/concepts/browser-extension.md 10.2), without a vault. {@code setup --dev} registers the development ids of
 * the extension, after a warning; the web app does not offer it.
 */
public final class BrowserCli {

    private BrowserCli() {
    }

    /** Without {@code --dev}. */
    public static int run(List<String> positional, BrowserHosts hosts, PrintStream out, PrintStream err) {
        return run(positional, false, hosts, out, err);
    }

    /**
     * @param development {@code --dev}: setup registers the development ids
     * @return the exit code: 0, 1 if setup was refused, {@link VaultCli#USAGE} for an unknown action or
     * {@code --dev} with another action than setup
     */
    public static int run(List<String> positional, boolean development, BrowserHosts hosts, PrintStream out,
                          PrintStream err) {
        String action = positional.isEmpty() ? "status" : positional.getFirst();
        if (positional.size() > 1) {
            err.println("hatch browser takes one action: status, setup or remove.");
            return VaultCli.USAGE;
        }
        if (development && !action.equals("setup")) {
            err.println("--dev applies to hatch browser setup only; status and remove cover development"
                    + " registrations as well.");
            return VaultCli.USAGE;
        }
        BrowserHosts.Report report;
        switch (action) {
            case "status" -> report = hosts.status();
            case "setup" -> {
                if (development) {
                    err.println("WARNING: " + BrowserHosts.DEVELOPMENT_WARNING);
                    report = hosts.setupDevelopment();
                } else {
                    report = hosts.setup();
                }
            }
            case "remove" -> report = hosts.remove();
            default -> {
                err.println("Unknown action \"" + action + "\": use hatch browser status, setup or remove.");
                return VaultCli.USAGE;
            }
        }
        print(report, out);
        if (action.equals("setup") && report.refusal() != null) {
            err.println("Not set up: " + report.refusal());
            return 1;
        }
        return 0;
    }

    static void print(BrowserHosts.Report report, PrintStream out) {
        if (report.notice() != null) {
            out.println(report.notice());
        }
        for (String change : report.changes()) {
            out.println(change);
        }
        out.println("Installation: " + (report.installation() == null ? "none (not started from a package)"
                : report.installation()));
        for (BrowserHosts.BrowserStatus browser : report.browsers()) {
            out.printf("  %-9s %s%n", browser.browser(), describe(browser));
        }
        if (report.refusal() != null) {
            out.println(report.refusal());
        }
    }

    static String describe(BrowserHosts.BrowserStatus browser) {
        return switch (browser.state()) {
            case NOT_FOUND -> "not found";
            case NOT_SET_UP -> "not set up";
            case SET_UP -> "set up";
            case DEVELOPMENT -> "set up for the development build of the extension (hatch browser setup --dev)";
            case OTHER -> "registered for another copy of Hatchlock"
                    + (browser.relay() == null ? "" : ": " + browser.relay()) + " (set up again to use this one)";
        };
    }
}
