package app.hatchlock.vault;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The Public Suffix List (https://publicsuffix.org/list/), both sections (ICANN and PRIVATE), as the
 * WHATWG URL Standard uses it for the registrable domain ("site") of a host: {@code alice.github.io}
 * and {@code bob.github.io} are different sites. The list is a snapshot in the jar
 * ({@code public_suffix_list.dat}, refreshed with every release, docs/RELEASING.md); Hatchlock never
 * fetches it.
 * <p>
 * The rules are read once, their Unicode labels converted to ASCII as hosts are ({@link HostNames}),
 * into one {@link HostTable}: the key is the rule without {@code *.} or {@code !}, the value the kinds
 * of rule with that key and the section of each. A lookup allocates nothing.
 */
final class PublicSuffixList {

    static final String RESOURCE = "public_suffix_list.dat";

    /** A rule {@code key}. */
    static final int NORMAL = 1;
    /** A rule {@code *.key}. */
    static final int WILDCARD = 2;
    /** A rule {@code !key}. */
    static final int EXCEPTION = 4;
    /** The {@code NORMAL}, {@code WILDCARD} and {@code EXCEPTION} rule of this key is in the PRIVATE section (shifted by 3). */
    static final int PRIVATE_SHIFT = 3;

    private static final class Holder {
        static final PublicSuffixList LIST = load();
    }

    private final HostTable rules;
    private final int size;

    private PublicSuffixList(HostTable rules, int size) {
        this.rules = rules;
        this.size = size;
    }

    /** The list in the jar, read on first use. */
    static PublicSuffixList get() {
        return Holder.LIST;
    }

    /** The number of distinct rule keys. */
    int size() {
        return size;
    }

    /** The kinds of rule for {@code key} ({@link #NORMAL} etc., with their PRIVATE bits), 0 if there is none. */
    int rulesOf(String key) {
        return Math.max(0, rules.get(key));
    }

    /**
     * Where the public suffix of {@code host[0, end)} starts: the start of its longest matching rule, an
     * exception rule winning, or of its last label if no rule matches (the implicit rule {@code *}).
     *
     * @param host a canonical domain (not an IP address)
     * @param end  the end of the host without a trailing dot
     */
    int publicSuffixStart(String host, int end) {
        // an exception rule prevails over any other: its suffix is the rule minus its first label
        for (int start = 0; start < end; start = next(host, start, end)) {
            int kinds = rules.get(host, start, end);
            if (kinds > 0 && (kinds & EXCEPTION) != 0) {
                return next(host, start, end);
            }
        }
        // else the matching rule with the most labels: the first one from the left
        for (int start = 0; start < end; start = next(host, start, end)) {
            int kinds = rules.get(host, start, end);
            if (kinds > 0 && (kinds & NORMAL) != 0) {
                return start;
            }
            int parent = next(host, start, end);
            if (parent < end) {
                int parentKinds = rules.get(host, parent, end);
                if (parentKinds > 0 && (parentKinds & WILDCARD) != 0) {
                    return start;
                }
            }
        }
        return host.lastIndexOf('.', end - 1) + 1;
    }

    /**
     * Where the registrable domain (eTLD+1) of {@code host} starts, or -1 if it has none: an IP
     * address, or a host that is itself a public suffix ({@code github.io}, {@code co.uk}). A trailing
     * dot belongs to the registrable domain ({@code example.com.} is another site than
     * {@code example.com}, as for browsers).
     *
     * @param host a canonical host
     */
    int registrableDomainStart(String host) {
        if (HostNames.isIpAddress(host)) {
            return -1;
        }
        int end = host.endsWith(".") ? host.length() - 1 : host.length();
        if (end == 0) {
            return -1;
        }
        int suffix = publicSuffixStart(host, end);
        if (suffix <= 0) {
            return -1;
        }
        return host.lastIndexOf('.', suffix - 2) + 1;
    }

    /** The registrable domain of {@code host} as a string, or null (see {@link #registrableDomainStart}). */
    String registrableDomain(String host) {
        int start = registrableDomainStart(host);
        return start < 0 ? null : host.substring(start);
    }

    /** Whether {@code host} is itself a public suffix (it has no registrable domain and is no IP address). */
    boolean isPublicSuffix(String host) {
        return !HostNames.isIpAddress(host) && registrableDomainStart(host) < 0;
    }

    /** The start of the next label after {@code start}, or {@code end}. */
    private static int next(String host, int start, int end) {
        int dot = host.indexOf('.', start);
        return dot < 0 || dot >= end ? end : dot + 1;
    }

    // ------------------------------------------------------------------ reading the list

    private static PublicSuffixList load() {
        try (InputStream in = PublicSuffixList.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("The Public Suffix List is missing from the jar");
            }
            return read(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Reads a list in the format of public_suffix_list.dat. */
    static PublicSuffixList read(InputStream in) throws IOException {
        Map<String, Integer> kinds = new LinkedHashMap<>();
        boolean privateSection = false;
        BufferedReader reader = new BufferedReader(new InputStreamReader(in, UTF_8));
        for (String line = reader.readLine(); line != null; line = reader.readLine()) {
            String text = line.strip();
            if (text.startsWith("//")) {
                if (text.contains("===BEGIN PRIVATE DOMAINS===")) {
                    privateSection = true;
                } else if (text.contains("===END PRIVATE DOMAINS===")) {
                    privateSection = false;
                }
                continue;
            }
            if (text.isEmpty()) {
                continue;
            }
            int space = indexOfWhitespace(text);
            String rule = space < 0 ? text : text.substring(0, space);
            int kind = NORMAL;
            if (rule.startsWith("!")) {
                kind = EXCEPTION;
                rule = rule.substring(1);
            } else if (rule.startsWith("*.")) {
                kind = WILDCARD;
                rule = rule.substring(2);
            }
            String key = HostNames.canonical(rule);
            if (key == null || key.contains("*")) {
                throw new IOException("Unsupported rule in the Public Suffix List: " + line);
            }
            int bits = kind | (privateSection ? kind << PRIVATE_SHIFT : 0);
            kinds.merge(key, bits, (a, b) -> a | b);
        }
        List<String> keys = new ArrayList<>(kinds.keySet());
        int[] values = new int[keys.size()];
        for (int i = 0; i < keys.size(); i++) {
            values[i] = kinds.get(keys.get(i));
        }
        return new PublicSuffixList(new HostTable(keys, values), keys.size());
    }

    private static int indexOfWhitespace(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (Character.isWhitespace(s.charAt(i))) {
                return i;
            }
        }
        return -1;
    }
}
