package app.hatchlock.vault;

import java.util.Locale;

/**
 * Extracts a site name from a URL. Deliberately lenient (no {@link java.net.URI}, which
 * rejects much of what browsers store): {@code https://www.example.com:8443/login} and
 * {@code example.com/login} both give {@code example.com}, {@code android://hash@com.app/}
 * gives {@code com.app}.
 */
public final class Hosts {

    private Hosts() {
    }

    /** Lower-case host without a leading {@code www.}, or "" if there is none. */
    public static String siteOf(String url) {
        String s = url.strip();
        int scheme = s.indexOf("://");
        if (scheme >= 0) {
            s = s.substring(scheme + 3);
        }
        s = s.substring(0, firstIndexOf(s, '/', '?', '#'));
        int at = s.lastIndexOf('@');
        if (at >= 0) {
            s = s.substring(at + 1);
        }
        if (s.startsWith("[")) { // IPv6 literal
            int close = s.indexOf(']');
            s = close > 0 ? s.substring(0, close + 1) : s;
        } else {
            int colon = s.indexOf(':');
            s = colon >= 0 ? s.substring(0, colon) : s;
        }
        s = s.toLowerCase(Locale.ROOT);
        return s.startsWith("www.") ? s.substring(4) : s;
    }

    private static int firstIndexOf(String s, char... candidates) {
        int first = s.length();
        for (char c : candidates) {
            int index = s.indexOf(c);
            if (index >= 0 && index < first) {
                first = index;
            }
        }
        return first;
    }
}
