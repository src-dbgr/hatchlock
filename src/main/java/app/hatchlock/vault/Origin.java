package app.hatchlock.vault;

import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * The origin of a web page that logins are matched against ({@link HostIndex}): scheme
 * ({@code http} or {@code https}), host as the WHATWG URL Standard serialises it (ASCII, A-labels,
 * IPv6 in brackets) and port (explicit or the scheme's default). Pages of any other scheme have no
 * origin here and get no logins. Paths and queries are never part of it.
 */
public record Origin(String scheme, String host, int port) {

    public Origin {
        Objects.requireNonNull(scheme, "scheme");
        Objects.requireNonNull(host, "host");
        if (!scheme.equals(WebUrl.HTTP) && !scheme.equals(WebUrl.HTTPS)) {
            throw new IllegalArgumentException("Only http and https origins");
        }
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("Invalid port");
        }
    }

    /**
     * The origin of scheme, host and port as a browser reports them; the host is parsed again as the URL
     * Standard parses it (idempotent for what a browser sends; a Unicode host is converted to ASCII).
     *
     * @param port the port, or -1 for the scheme's default
     * @return empty if the scheme is not http or https, the host is invalid or the port is out of range
     */
    public static Optional<Origin> of(String scheme, String host, int port) {
        String s = scheme.toLowerCase(Locale.ROOT);
        if (!s.equals(WebUrl.HTTP) && !s.equals(WebUrl.HTTPS)) {
            return Optional.empty();
        }
        if (port != -1 && (port < 0 || port > 65535)) {
            return Optional.empty();
        }
        String canonical = HostNames.canonical(host);
        if (canonical == null) {
            return Optional.empty();
        }
        return Optional.of(new Origin(s, canonical, port == -1 ? WebUrl.defaultPort(s) : port));
    }

    /**
     * The origin of a page URL, parsed as the URL Standard parses it.
     *
     * @return empty if the URL does not parse or its scheme is not http or https
     */
    public static Optional<Origin> parse(String url) {
        WebUrl parsed = WebUrl.parse(url);
        if (parsed == null || (!parsed.scheme().equals(WebUrl.HTTP) && !parsed.scheme().equals(WebUrl.HTTPS))) {
            return Optional.empty();
        }
        int port = parsed.port() == -1 ? WebUrl.defaultPort(parsed.scheme()) : parsed.port();
        return Optional.of(new Origin(parsed.scheme(), parsed.host(), port));
    }

    /** Whether the page is encrypted ({@code https}). */
    public boolean secure() {
        return scheme.equals(WebUrl.HTTPS);
    }

    /**
     * The site of the host: its registrable domain (Public Suffix List, both sections), or the host itself for an IP
     * address, {@code localhost} or a public suffix.
     */
    public String site() {
        String domain = PublicSuffixList.get().registrableDomain(host);
        return domain == null ? host : domain;
    }

    /** Whether the port is the scheme's default (443 or 80). */
    boolean defaultPort() {
        return port == WebUrl.defaultPort(scheme);
    }

    @Override
    public String toString() {
        return scheme + "://" + host + (defaultPort() ? "" : ":" + port);
    }
}
