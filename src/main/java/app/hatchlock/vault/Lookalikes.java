package app.hatchlock.vault;

import com.ibm.icu.text.IDNA;
import com.ibm.icu.text.SpoofChecker;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * The registrable domains of the vault's logins that a page's host strongly resembles without being one of them
 * (docs/concepts/browser-extension.md 6.4): the popup warns "This is not github.com" on {@code g1thub.com} instead
 * of only saying that there are no logins. A lookalike never makes a candidate and never fills; it names one saved
 * registrable domain, nothing of an entry.
 * <p>
 * Hosts are compared by their confusable skeletons (UTS 39, ICU4J's {@link SpoofChecker}): {@code github.com}
 * with a Cyrillic i (U+0456), {@code paypa1.com} and {@code rnicrosoft.com} have the skeletons of
 * {@code github.com}, {@code paypal.com} and {@code microsoft.com}. A-labels are converted to Unicode first.
 * Everything a lookup needs is computed when the index is built, once per saved registrable domain; a lookup
 * computes one skeleton of the page's host and then does a number of table lookups bounded by the host's length,
 * never a scan of the vault.
 * <p>
 * For a page whose registrable domain is not saved (a saved one, on any scheme or port, is never a lookalike), the
 * first rule that finds a saved registrable domain decides:
 * <ol>
 *   <li><b>homograph:</b> the page's registrable domain has the skeleton of a saved one;</li>
 *   <li><b>other suffix:</b> its registrable label has the skeleton of a saved one's label of at least
 *       {@value #MIN_LABEL} characters ({@code github.co} for {@code github.com});</li>
 *   <li><b>embedded domain:</b> a saved registrable domain appears as whole labels, or between hyphens, in front of
 *       the page's public suffix ({@code github.com.evil.example}, {@code github.com-login.example});</li>
 *   <li><b>embedded label:</b> a saved registrable label of at least {@value #MIN_LABEL} characters is a proper part
 *       of the page's registrable label, between hyphens ({@code github-login.example},
 *       {@code login-github.example});</li>
 *   <li><b>one edit:</b> the page's registrable label is one substitution, insertion, deletion or transposition of
 *       two neighbours away from a saved registrable label of at least {@value #MIN_EDIT_LABEL} characters
 *       ({@code g1thub}, {@code githb}, {@code githubb}, {@code gihtub}).</li>
 * </ol>
 * Within a rule, the 3rd and 4th prefer the longest match; then the saved registrable domain that comes first by
 * length and then in ASCII order wins. IP addresses, {@code localhost}, hosts that are a public suffix and hosts
 * over {@value #MAX_HOST} characters have no lookalike.
 */
final class Lookalikes {

    /** The shortest saved registrable label that rules 2 to 4 consider. */
    static final int MIN_LABEL = 4;
    /** The shortest saved registrable label that rule 5 (one edit) considers. */
    static final int MIN_EDIT_LABEL = 5;
    /** The longest page host considered (the DNS limit). */
    static final int MAX_HOST = 253;
    /** The longest registrable label that rule 5 considers (the DNS limit). */
    static final int MAX_EDIT_LABEL = 63;
    /** The most labels and hyphen-separated parts a saved registrable domain may have to be found embedded. */
    static final int MAX_TOKENS = 8;

    private static final SpoofChecker SPOOF = new SpoofChecker.Builder().build();
    private static final IDNA TO_UNICODE = IDNA.getUTS46Instance(
            IDNA.NONTRANSITIONAL_TO_UNICODE | IDNA.CHECK_BIDI | IDNA.CHECK_CONTEXTJ);
    /** Stands for a dot that a skeleton made of another character (U+0660 ARABIC-INDIC DIGIT ZERO has the skeleton {@code .}). */
    private static final char NOT_A_DOT = '\uFFFD';

    /** The bits of an index into the saved domains in {@link #edits}; more domains are left out of rule 5. */
    private static final int SITE_BITS = 24;
    private static final long HASH_MASK = -1L << SITE_BITS;

    private static final Comparator<String> ORDER = Comparator.comparingInt(String::length)
            .thenComparing(Comparator.naturalOrder());

    private static final Lookalikes NONE = of(List.of());

    /** The saved registrable domains (ASCII, no trailing dot), in {@link #ORDER}; the value of every table is an index here. */
    private final String[] sites;
    private final HostTable siteTable;
    /** skeleton of a registrable domain → the first such domain */
    private final HostTable skeletonTable;
    /** skeleton of a registrable label of at least {@link #MIN_LABEL} characters → the first domain with it */
    private final HostTable labelTable;
    /** the skeleton of each domain's registrable label */
    private final String[] labelSkeletons;
    /**
     * Rule 5: for each label skeleton and for it with one character deleted, its hash in the upper
     * {@code 64 - SITE_BITS} bits and the domain's index in the lower ones, sorted.
     */
    private final long[] edits;
    /** the most tokens (parts between dots and hyphens) of a saved registrable domain, at most MAX_TOKENS */
    private final int maxTokens;

    private Lookalikes(String[] sites, HostTable siteTable, HostTable skeletonTable, HostTable labelTable,
                       String[] labelSkeletons, long[] edits, int maxTokens) {
        this.sites = sites;
        this.siteTable = siteTable;
        this.skeletonTable = skeletonTable;
        this.labelTable = labelTable;
        this.labelSkeletons = labelSkeletons;
        this.edits = edits;
        this.maxTokens = maxTokens;
    }

    static Lookalikes none() {
        return NONE;
    }

    /**
     * The lookalike table of saved registrable domains.
     *
     * @param registrableDomains canonical registrable domains (no IP address, not localhost), with or without a
     *                           trailing dot; duplicates are fine
     */
    static Lookalikes of(Collection<String> registrableDomains) {
        TreeSet<String> sorted = new TreeSet<>(ORDER);
        for (String domain : registrableDomains) {
            sorted.add(domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain);
        }
        sorted.remove("");
        String[] sites = sorted.toArray(new String[0]);
        Map<String, Integer> skeletons = new LinkedHashMap<>();
        Map<String, Integer> labels = new LinkedHashMap<>();
        String[] labelSkeletons = new String[sites.length];
        long[] edits = new long[16];
        int editCount = 0;
        int maxTokens = 0;
        for (int i = 0; i < sites.length; i++) {
            String skeleton = skeleton(sites[i], sites[i].length());
            int dot = skeleton.indexOf('.');
            String label = dot < 0 ? skeleton : skeleton.substring(0, dot);
            labelSkeletons[i] = label;
            skeletons.putIfAbsent(skeleton, i);
            int tokens = tokens(skeleton);
            if (tokens <= MAX_TOKENS) {
                maxTokens = Math.max(maxTokens, tokens);
            }
            if (label.length() >= MIN_LABEL) {
                labels.putIfAbsent(label, i);
            }
            if (label.length() >= MIN_EDIT_LABEL && label.length() <= MAX_EDIT_LABEL && i < 1 << SITE_BITS) {
                if (editCount + label.length() + 1 > edits.length) {
                    edits = Arrays.copyOf(edits, Math.max(edits.length * 2, editCount + label.length() + 1));
                }
                for (int skip = -1; skip < label.length(); skip++) {
                    edits[editCount++] = (hash(label, 0, label.length(), skip) & HASH_MASK) | i;
                }
            }
        }
        Arrays.sort(edits, 0, editCount);
        int count = 0;
        for (int i = 0; i < editCount; i++) {
            if (count == 0 || edits[count - 1] != edits[i]) {
                edits[count++] = edits[i];
            }
        }
        return new Lookalikes(sites, table(Arrays.asList(sites)), table(skeletons), table(labels), labelSkeletons,
                Arrays.copyOf(edits, count), maxTokens);
    }

    private static HostTable table(List<String> keys) {
        int[] values = new int[keys.size()];
        for (int i = 0; i < values.length; i++) {
            values[i] = i;
        }
        return new HostTable(keys, values);
    }

    private static HostTable table(Map<String, Integer> map) {
        List<String> keys = new ArrayList<>(map.keySet());
        int[] values = new int[keys.size()];
        for (int i = 0; i < values.length; i++) {
            values[i] = map.get(keys.get(i));
        }
        return new HostTable(keys, values);
    }

    /** The number of saved registrable domains. */
    int size() {
        return sites.length;
    }

    /**
     * The saved registrable domain that {@code host} resembles, or null.
     *
     * @param host a canonical host (as {@link Origin#host()})
     */
    String find(String host) {
        if (sites.length == 0 || HostNames.isIpAddress(host) || HostNames.isLocalhost(host)) {
            return null;
        }
        int end = host.endsWith(".") ? host.length() - 1 : host.length();
        if (end == 0 || end > MAX_HOST) {
            return null;
        }
        PublicSuffixList list = PublicSuffixList.get();
        int siteStart = list.registrableDomainStart(host);
        if (siteStart < 0) {
            return null;
        }
        if (siteTable.get(host, siteStart, end) >= 0) {
            return null; // a saved site: on another scheme or port it is no lookalike either
        }
        int suffixLabels = 1;
        for (int i = list.publicSuffixStart(host, end); i < end; i++) {
            if (host.charAt(i) == '.') {
                suffixLabels++;
            }
        }
        String s = skeleton(host, end);
        // the same labels in the skeleton: find the page's public suffix and registrable label from the right
        int suffix = s.length();
        for (int n = 0; n < suffixLabels; n++) {
            suffix = s.lastIndexOf('.', suffix - 1);
            if (suffix < 0) {
                return null;
            }
        }
        int labelEnd = suffix; // the dot before the public suffix
        int labelStart = s.lastIndexOf('.', labelEnd - 1) + 1;

        // 1. homograph
        int found = skeletonTable.get(s, labelStart, s.length());
        if (found >= 0) {
            return sites[found];
        }
        // 2. the same label under another public suffix
        if (labelEnd - labelStart >= MIN_LABEL) {
            found = labelTable.get(s, labelStart, labelEnd);
            if (found >= 0) {
                return sites[found];
            }
        }
        // 3. and 4. a saved domain or label embedded in front of the public suffix
        found = embedded(s, labelStart, labelEnd);
        if (found >= 0) {
            return sites[found];
        }
        // 5. one edit away
        found = oneEdit(s, labelStart, labelEnd);
        return found >= 0 ? sites[found] : null;
    }

    /** Rules 3 and 4 on {@code s[0, labelEnd)}: the best saved domain, or -1. */
    private int embedded(String s, int labelStart, int labelEnd) {
        int bestDomain = -1;
        int bestDomainLength = 0;
        int bestLabel = -1;
        int bestLabelLength = 0;
        for (int from = 0; from < labelEnd; from = nextToken(s, from, labelEnd)) {
            int to = from;
            for (int tokens = 0; tokens < maxTokens && to < labelEnd; tokens++) {
                to = tokenEnd(s, to, labelEnd);
                int length = to - from;
                int domain = skeletonTable.get(s, from, to);
                if (domain >= 0 && better(length, domain, bestDomainLength, bestDomain)) {
                    bestDomain = domain;
                    bestDomainLength = length;
                }
                if (bestDomain < 0 && from >= labelStart && length >= MIN_LABEL
                        && (from > labelStart || to < labelEnd)) {
                    int label = labelTable.get(s, from, to);
                    if (label >= 0 && better(length, label, bestLabelLength, bestLabel)) {
                        bestLabel = label;
                        bestLabelLength = length;
                    }
                }
                to++; // over the separator
            }
        }
        return bestDomain >= 0 ? bestDomain : bestLabel;
    }

    private static boolean better(int length, int site, int bestLength, int best) {
        return best < 0 || length > bestLength || (length == bestLength && site < best);
    }

    /** The end of the token that starts at {@code from}: the next dot or hyphen, or {@code end}. */
    private static int tokenEnd(String s, int from, int end) {
        int i = from;
        while (i < end && s.charAt(i) != '.' && s.charAt(i) != '-') {
            i++;
        }
        return i;
    }

    /** The start of the token after the one at {@code from}, or {@code end}. */
    private static int nextToken(String s, int from, int end) {
        int i = tokenEnd(s, from, end);
        return i < end ? i + 1 : end;
    }

    private static int tokens(String s) {
        int count = 1;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '.' || s.charAt(i) == '-') {
                count++;
            }
        }
        return count;
    }

    /** Rule 5 on the page's registrable label {@code s[from, to)}: the first saved domain one edit away, or -1. */
    private int oneEdit(String s, int from, int to) {
        int length = to - from;
        if (length < MIN_EDIT_LABEL - 1 || length > MAX_EDIT_LABEL) {
            return -1;
        }
        int best = -1;
        for (int skip = -1; skip < length; skip++) {
            long h = hash(s, from, to, skip) & HASH_MASK;
            for (int i = lowerBound(edits, h); i < edits.length && (edits[i] & HASH_MASK) == h; i++) {
                int site = (int) (edits[i] & ~HASH_MASK);
                if ((best < 0 || site < best) && oneEditApart(s, from, to, labelSkeletons[site])) {
                    best = site;
                }
            }
        }
        return best;
    }

    private static int lowerBound(long[] sorted, long key) {
        int low = 0;
        int high = sorted.length;
        while (low < high) {
            int mid = (low + high) >>> 1;
            if (sorted[mid] < key) {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        return low;
    }

    /**
     * Whether {@code a[from, to)} and {@code b} differ by exactly one substitution, insertion, deletion or
     * transposition of two neighbouring characters (optimal string alignment distance 1).
     */
    static boolean oneEditApart(String a, int from, int to, String b) {
        int m = to - from;
        int n = b.length();
        if (Math.abs(m - n) > 1) {
            return false;
        }
        int i = 0;
        while (i < m && i < n && a.charAt(from + i) == b.charAt(i)) {
            i++;
        }
        if (i == m && i == n) {
            return false; // equal
        }
        if (m == n) {
            if (a.regionMatches(from + i + 1, b, i + 1, m - i - 1)) {
                return true; // substitution
            }
            return i + 1 < m && a.charAt(from + i) == b.charAt(i + 1) && a.charAt(from + i + 1) == b.charAt(i)
                    && a.regionMatches(from + i + 2, b, i + 2, m - i - 2); // transposition
        }
        if (m == n + 1) {
            return a.regionMatches(from + i + 1, b, i, n - i); // a has one character more
        }
        return a.regionMatches(from + i, b, i + 1, m - i); // b has one character more
    }

    /** FNV-1a over {@code s[from, to)} without the character at {@code from + skip} (none for -1), and the length. */
    private static long hash(String s, int from, int to, int skip) {
        long h = 0xcbf29ce484222325L;
        int length = 0;
        for (int i = from; i < to; i++) {
            if (i - from == skip) {
                continue;
            }
            h = (h ^ s.charAt(i)) * 0x100000001b3L;
            length++;
        }
        return (h ^ length) * 0x100000001b3L;
    }

    /**
     * The confusable skeleton of {@code host[0, end)} (UTS 39) with exactly the host's dots: A-labels in Unicode
     * first; a character whose skeleton is a dot stands as U+FFFD, so labels stay where they are; {@code rn} as
     * {@code m} ({@link #fold}).
     */
    static String skeleton(String host, int end) {
        CharSequence unicode = host.length() == end ? host : host.substring(0, end);
        if (hasAceLabel(host, end)) {
            StringBuilder out = new StringBuilder(end);
            IDNA.Info info = new IDNA.Info();
            TO_UNICODE.nameToUnicode(unicode, out, info);
            if (!info.hasErrors()) {
                unicode = out;
            }
        }
        String skeleton = SPOOF.getSkeleton(unicode);
        if (dots(skeleton) == dots(unicode)) {
            return fold(skeleton);
        }
        StringBuilder out = new StringBuilder(skeleton.length());
        int start = 0;
        while (true) {
            int dot = indexOf(unicode, '.', start);
            int labelEnd = dot < 0 ? unicode.length() : dot;
            out.append(SPOOF.getSkeleton(unicode.subSequence(start, labelEnd)).replace('.', NOT_A_DOT));
            if (dot < 0) {
                return fold(out.toString());
            }
            out.append('.');
            start = dot + 1;
        }
    }

    /**
     * The skeleton of {@code m} is {@code rn}: folded back, so that an edit next to an {@code m} stays one edit
     * ({@code exmaple} and {@code example}); equal skeletons stay equal.
     */
    private static String fold(String skeleton) {
        return skeleton.contains("rn") ? skeleton.replace("rn", "m") : skeleton;
    }

    private static boolean hasAceLabel(String host, int end) {
        for (int i = 0; i + 4 <= end; i++) {
            if ((i == 0 || host.charAt(i - 1) == '.') && host.startsWith("xn--", i)) {
                return true;
            }
        }
        return false;
    }

    private static int dots(CharSequence s) {
        int count = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '.') {
                count++;
            }
        }
        return count;
    }

    private static int indexOf(CharSequence s, char c, int from) {
        for (int i = from; i < s.length(); i++) {
            if (s.charAt(i) == c) {
                return i;
            }
        }
        return -1;
    }
}
