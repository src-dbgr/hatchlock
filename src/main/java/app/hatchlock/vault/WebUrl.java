package app.hatchlock.vault;

import java.util.Locale;

/**
 * Scheme, host and port of a URL, parsed as the WHATWG URL Standard parses an absolute URL of the
 * special schemes {@code http} and {@code https}: leading and trailing C0 controls and spaces are
 * removed, tabs and newlines anywhere; any number of {@code /} or {@code \} may follow the scheme;
 * userinfo, path, query and fragment are skipped; the host is parsed by {@link HostNames}; a port
 * equal to the scheme's default is no port. Only what matching needs is kept.
 *
 * @param scheme lower case; null if the URL has none that this parser accepts
 * @param host   canonical host ({@link HostNames#canonical}); null unless the scheme is http or https
 * @param port   the explicit port, -1 if there is none or it is the scheme's default
 */
record WebUrl(String scheme, String host, int port) {

    static final String HTTP = "http";
    static final String HTTPS = "https";

    /** A page URL: null unless it is a valid {@code http:} or {@code https:} URL. */
    static WebUrl parse(String url) {
        WebUrl parsed = parseAny(url);
        return parsed == null || parsed.host == null ? null : parsed;
    }

    /**
     * A stored website: without {@code ://} before its first {@code /}, {@code ?} or {@code #} it has
     * no scheme ({@code example.com/login}, {@code example.com:8443}, as importers write them) and is
     * read with {@code https://} in front, so {@code example.com:8443} is never taken for a scheme.
     *
     * @return null if it does not parse; a result with a null host if its scheme is not http or https
     */
    static WebUrl parseStored(String url) {
        return parseAny(hasScheme(url) ? url : "https://" + url);
    }

    /** Whether {@code s} contains {@code ://} before its first {@code /}, {@code ?} or {@code #}. */
    static boolean hasScheme(String s) {
        int separator = s.indexOf("://");
        return separator >= 0 && separator <= firstOf(s, '/', '?', '#');
    }

    static int defaultPort(String scheme) {
        return HTTPS.equals(scheme) ? 443 : HTTP.equals(scheme) ? 80 : -1;
    }

    private static WebUrl parseAny(String input) {
        String s = trimmed(input);
        int colon = s.indexOf(':');
        if (colon <= 0 || !schemeStart(s.charAt(0))) {
            return null;
        }
        for (int i = 1; i < colon; i++) {
            if (!schemeChar(s.charAt(i))) {
                return null;
            }
        }
        String scheme = s.substring(0, colon).toLowerCase(Locale.ROOT);
        if (!scheme.equals(HTTP) && !scheme.equals(HTTPS)) {
            return new WebUrl(scheme, null, -1);
        }
        int start = colon + 1;
        while (start < s.length() && (s.charAt(start) == '/' || s.charAt(start) == '\\')) {
            start++;
        }
        int end = start;
        while (end < s.length() && "/\\?#".indexOf(s.charAt(end)) < 0) {
            end++;
        }
        int at = s.lastIndexOf('@', end - 1);
        if (at >= start) {
            start = at + 1;
        }
        int hostEnd = start;
        boolean inBrackets = false;
        while (hostEnd < end) {
            char c = s.charAt(hostEnd);
            if (c == '[') {
                inBrackets = true;
            } else if (c == ']') {
                inBrackets = false;
            } else if (c == ':' && !inBrackets) {
                break;
            }
            hostEnd++;
        }
        if (hostEnd == start) {
            return null; // no host
        }
        int port = -1;
        if (hostEnd < end) {
            port = port(s, hostEnd + 1, end);
            if (port == -2) {
                return null;
            }
        }
        if (port == defaultPort(scheme)) {
            port = -1;
        }
        String host = HostNames.canonical(s.substring(start, hostEnd));
        if (host == null) {
            return null;
        }
        return new WebUrl(scheme, host, port);
    }

    /** The port in {@code s[from, to)}: -1 if empty, -2 if invalid or above 65535. */
    private static int port(String s, int from, int to) {
        if (from == to) {
            return -1;
        }
        int port = 0;
        for (int i = from; i < to; i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return -2;
            }
            port = port * 10 + (c - '0');
            if (port > 65535) {
                return -2;
            }
        }
        return port;
    }

    /** Leading and trailing C0 controls and spaces removed, and every tab, LF and CR. */
    private static String trimmed(String input) {
        int from = 0;
        int to = input.length();
        while (from < to && input.charAt(from) <= 0x20) {
            from++;
        }
        while (to > from && input.charAt(to - 1) <= 0x20) {
            to--;
        }
        String s = from == 0 && to == input.length() ? input : input.substring(from, to);
        if (s.indexOf('\t') < 0 && s.indexOf('\n') < 0 && s.indexOf('\r') < 0) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\t' && c != '\n' && c != '\r') {
                out.append(c);
            }
        }
        return out.toString();
    }

    private static boolean schemeStart(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private static boolean schemeChar(char c) {
        return schemeStart(c) || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
    }

    private static int firstOf(String s, char... candidates) {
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
