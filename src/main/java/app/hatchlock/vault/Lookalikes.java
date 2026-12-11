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
 * The registrable domain of the vault's logins that a page's host strongly resembles without being it
 * (docs/concepts/browser-extension.md 6.4): the popup warns "This is not github.com" on {@code g1thub.com} instead
 * of only saying that there are no logins. A lookalike never makes a candidate and never fills; it names one saved
 * registrable domain, nothing of an entry, and how strong the resemblance is.
 * <p>
 * Hosts are compared by their confusable skeletons (UTS 39, ICU4J's {@link SpoofChecker}): {@code github.com}
 * with a Cyrillic i (U+0456), {@code paypa1.com} and {@code rnicrosoft.com} have the skeletons of
 * {@code github.com}, {@code paypal.com} and {@code microsoft.com}. Each A-label is converted to Unicode on its
 * own. Everything a check needs is computed when the index is built, once per saved registrable domain; a check
 * computes one skeleton of the page's host and then does a small, fixed number of table lookups at fixed places of
 * the host, never a scan of the vault.
 * <p>
 * A page whose registrable domain is saved (on any scheme or port) never gets a lookalike. Otherwise these rules
 * look, each only at the places named, for saved registrable domains ("labels" are those in front of the page's
 * public suffix; the registrable label is the last of them):
 * <ol>
 *   <li><b>homograph</b> (strong): the page's registrable domain has the skeleton of a saved one;</li>
 *   <li><b>embedded domain</b> (strong): the first label and the following ones, up to {@value #MAX_LABELS}
 *       labels, the last of them whole or up to its first hyphen, are a saved registrable domain
 *       ({@code github.com.evil.example}, {@code github.com-login.example});</li>
 *   <li><b>brand label</b> (strong): the first or the second label, if it is not the registrable label, is a saved
 *       registrable label of at least {@value #MIN_BRAND} characters ({@code paypal.secure-login.com},
 *       {@code login.github.evil.com});</li>
 *   <li><b>other suffix</b> (weak): the registrable label is a saved one of at least {@value #MIN_LABEL}
 *       characters ({@code github.co}, {@code amazon.de} for {@code amazon.com});</li>
 *   <li><b>hyphen part</b> (weak): the hyphen-separated parts at the start or at the end of the registrable label,
 *       or of the first label, are a saved registrable label of at least {@value #MIN_LABEL} characters
 *       ({@code github-login.example}, {@code login-github.example});</li>
 *   <li><b>one edit</b> (weak): the registrable label is one substitution, insertion, deletion or transposition of
 *       two neighbours away from a saved registrable label of at least {@value #MIN_EDIT_LABEL} characters
 *       ({@code githb}, {@code githubb}, {@code gihtub}); at most {@value #MAX_EDIT_CHECKS} index entries are
 *       checked, and a page that reaches that many gets nothing.</li>
 * </ol>
 * If the rules find more than one distinct saved registrable domain, the page gets nothing: one check names at
 * most one domain and tests only the fixed places above, so a probing extension cannot test many sites with one
 * long host. The resemblance is strong if a strong rule found the domain. IP addresses, {@code localhost}, hosts
 * that are a public suffix and hosts over {@value #MAX_HOST} characters have no lookalike.
 */
final class Lookalikes {

    /** The shortest saved registrable label that rules 4 and 5 consider. */
    static final int MIN_LABEL = 4;
    /** The shortest saved registrable label that rule 3 (brand label) considers. */
    static final int MIN_BRAND = 5;
    /** The shortest saved registrable label that rule 6 (one edit) considers. */
    static final int MIN_EDIT_LABEL = 6;
    /** The longest page host considered (the DNS limit). */
    static final int MAX_HOST = 253;
    /** The longest registrable label that rule 6 considers (the DNS limit). */
    static final int MAX_EDIT_LABEL = 63;
    /** The most labels of a saved registrable domain that rule 2 finds embedded. */
    static final int MAX_LABELS = 4;
    /** The most hyphen-separated parts that rule 5 takes from either end of a label. */
    static final int MAX_PARTS = 4;
    /** The most entries of the edit index that rule 6 checks for one page. */
    static final int MAX_EDIT_CHECKS = 32;

    private static final SpoofChecker SPOOF = new SpoofChecker.Builder().build();
    private static final IDNA TO_UNICODE = IDNA.getUTS46Instance(
            IDNA.NONTRANSITIONAL_TO_UNICODE | IDNA.CHECK_BIDI | IDNA.CHECK_CONTEXTJ);
    /** Stands for a dot that a skeleton made of another character (U+0660 has the skeleton {@code .}). */
    private static final char NOT_A_DOT = '\uFFFD';
    /** The value of a table key that more than one saved registrable domain has. */
    private static final int SEVERAL = -2;

    /** The bits of an index into the saved domains in {@link #edits}; more domains are left out of rule 6. */
    private static final int SITE_BITS = 24;
    private static final long HASH_MASK = -1L << SITE_BITS;

    private static final Comparator<String> ORDER = Comparator.comparingInt(String::length)
            .thenComparing(Comparator.naturalOrder());

    private static final Lookalikes NONE = of(List.of());

    /** A saved registrable domain (ASCII) that a page resembles; strong for rules 1 to 3, weak for 4 to 6. */
    record Match(String site, boolean strong) {
    }

    /** The saved registrable domains (ASCII, no trailing dot); the value of every table is an index here. */
    private final String[] sites;
    private final HostTable siteTable;
    /** skeleton of a registrable domain → its index, or {@link #SEVERAL} */
    private final HostTable skeletonTable;
    /** skeleton of a registrable label of at least {@link #MIN_LABEL} characters → its domain, or SEVERAL */
    private final HostTable labelTable;
    /** the skeleton of each domain's registrable label */
    private final String[] labelSkeletons;
    /**
     * Rule 6: for each label skeleton of at least {@link #MIN_EDIT_LABEL} characters and for it with one character
     * deleted, its hash in the upper {@code 64 - SITE_BITS} bits and the domain's index in the lower ones, sorted.
     */
    private final long[] edits;
    /** the most labels of a saved registrable domain, at most {@link #MAX_LABELS} */
    private final int maxLabels;

    private Lookalikes(String[] sites, HostTable siteTable, HostTable skeletonTable, HostTable labelTable,
                       String[] labelSkeletons, long[] edits, int maxLabels) {
        this.sites = sites;
        this.siteTable = siteTable;
        this.skeletonTable = skeletonTable;
        this.labelTable = labelTable;
        this.labelSkeletons = labelSkeletons;
        this.edits = edits;
        this.maxLabels = maxLabels;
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
        int maxLabels = 2;
        for (int i = 0; i < sites.length; i++) {
            String skeleton = skeleton(sites[i], sites[i].length());
            int dot = skeleton.indexOf('.');
            String label = dot < 0 ? skeleton : skeleton.substring(0, dot);
            labelSkeletons[i] = label;
            skeletons.merge(skeleton, i, (a, b) -> SEVERAL);
            maxLabels = Math.max(maxLabels, Math.min(MAX_LABELS, count(skeleton, '.') + 1));
            if (label.length() >= MIN_LABEL) {
                labels.merge(label, i, (a, b) -> SEVERAL);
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
                Arrays.copyOf(edits, count), maxLabels);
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

    /** What the rules found: one domain, or several (then the page gets nothing). */
    private static final class Hits {
        int site = -1;
        boolean strong;
        boolean several;

        /** Adds the value of a table lookup (an index, -1 for none, {@link #SEVERAL}). */
        void add(int value, boolean strongRule) {
            if (value == -1) {
                return;
            }
            if (value == SEVERAL || (site >= 0 && site != value)) {
                several = true;
                return;
            }
            site = value;
            strong |= strongRule;
        }
    }

    /**
     * The saved registrable domain that {@code host} resembles, or null.
     *
     * @param host a canonical host (as {@link Origin#host()})
     */
    Match find(String host) {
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
        int suffixLabels = count(host.substring(list.publicSuffixStart(host, end), end), '.') + 1;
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
        int firstEnd = labelEnd(s, 0, labelEnd);
        boolean firstIsRegistrable = labelStart == 0;

        Hits hits = new Hits();
        // 1. homograph
        hits.add(skeletonTable.get(s, labelStart, s.length()), true);
        // 2. a saved domain made of the first labels, the last of them whole or up to its first hyphen
        if (!firstIsRegistrable) {
            int to = firstEnd;
            for (int labels = 2; labels <= maxLabels && to < labelEnd; labels++) {
                int next = labelEnd(s, to + 1, labelEnd);
                int hyphen = s.indexOf('-', to + 1);
                if (hyphen > to + 1 && hyphen < next) {
                    hits.add(skeletonTable.get(s, 0, hyphen), true);
                }
                hits.add(skeletonTable.get(s, 0, next), true);
                to = next;
            }
        }
        // 3. the first or the second label, if it is not the registrable label, is a saved brand
        if (!firstIsRegistrable) {
            brand(s, 0, firstEnd, hits);
            if (firstEnd + 1 < labelStart) {
                brand(s, firstEnd + 1, labelEnd(s, firstEnd + 1, labelEnd), hits);
            }
        }
        // 4. the registrable label under another public suffix
        if (labelEnd - labelStart >= MIN_LABEL) {
            hits.add(labelTable.get(s, labelStart, labelEnd), false);
        }
        // 5. hyphen parts at either end of the registrable label and of the first label
        hyphenParts(s, labelStart, labelEnd, hits);
        if (!firstIsRegistrable) {
            hyphenParts(s, 0, firstEnd, hits);
        }
        // 6. one edit away
        if (!hits.several) {
            oneEdit(s, labelStart, labelEnd, hits);
        }
        return hits.several || hits.site < 0 ? null : new Match(sites[hits.site], hits.strong);
    }

    private void brand(String s, int from, int to, Hits hits) {
        if (to - from >= MIN_BRAND) {
            hits.add(labelTable.get(s, from, to), true);
        }
    }

    /** Rule 5 on the label {@code s[from, to)}: up to MAX_PARTS parts from its start and from its end. */
    private void hyphenParts(String s, int from, int to, Hits hits) {
        int cut = from;
        for (int n = 0; n < MAX_PARTS; n++) {
            cut = s.indexOf('-', cut + (n == 0 ? 0 : 1));
            if (cut < 0 || cut >= to) {
                break;
            }
            if (cut - from >= MIN_LABEL) {
                hits.add(labelTable.get(s, from, cut), false);
            }
        }
        cut = to;
        for (int n = 0; n < MAX_PARTS; n++) {
            cut = s.lastIndexOf('-', cut - 1);
            if (cut < from) {
                break;
            }
            if (to - cut - 1 >= MIN_LABEL) {
                hits.add(labelTable.get(s, cut + 1, to), false);
            }
        }
    }

    /** The end of the label that starts at {@code from}: the next dot, or {@code end}. */
    private static int labelEnd(String s, int from, int end) {
        int dot = s.indexOf('.', from);
        return dot < 0 || dot > end ? end : dot;
    }

    private static int count(CharSequence s, char c) {
        int count = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == c) {
                count++;
            }
        }
        return count;
    }

    /** Rule 6 on the registrable label {@code s[from, to)}: every saved domain one edit away, at most a few checks. */
    private void oneEdit(String s, int from, int to, Hits hits) {
        int length = to - from;
        if (length < MIN_EDIT_LABEL - 1 || length > MAX_EDIT_LABEL) {
            return;
        }
        int checks = 0;
        for (int skip = -1; skip < length; skip++) {
            long h = hash(s, from, to, skip) & HASH_MASK;
            for (int i = lowerBound(edits, h); i < edits.length && (edits[i] & HASH_MASK) == h; i++) {
                if (++checks > MAX_EDIT_CHECKS) {
                    hits.several = true; // a crowded neighbourhood: no single answer
                    return;
                }
                int site = (int) (edits[i] & ~HASH_MASK);
                if (oneEditApart(s, from, to, labelSkeletons[site])) {
                    hits.add(site, false);
                }
            }
        }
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
     * The confusable skeleton of {@code host[0, end)} (UTS 39) with exactly the host's dots. Each A-label is
     * converted to Unicode on its own (an error in another label, or one that the URL Standard ignores, does not
     * keep it in ASCII); a character whose skeleton is a dot stands as U+FFFD, so labels stay where they are;
     * {@code rn} as {@code m} ({@link #fold}).
     */
    static String skeleton(String host, int end) {
        CharSequence unicode = host.length() == end ? host : host.substring(0, end);
        if (hasAceLabel(host, end)) {
            StringBuilder out = new StringBuilder(end);
            int start = 0;
            while (true) {
                int labelEnd = labelEnd(host, start, end);
                if (host.startsWith("xn--", start)) {
                    StringBuilder label = new StringBuilder(labelEnd - start);
                    IDNA.Info info = new IDNA.Info();
                    TO_UNICODE.labelToUnicode(host.subSequence(start, labelEnd), label, info);
                    if (HostNames.IGNORED.containsAll(info.getErrors())) {
                        out.append(label);
                    } else {
                        out.append(host, start, labelEnd);
                    }
                } else {
                    out.append(host, start, labelEnd);
                }
                if (labelEnd >= end) {
                    break;
                }
                out.append('.');
                start = labelEnd + 1;
            }
            unicode = out;
        }
        String skeleton = SPOOF.getSkeleton(unicode);
        if (count(skeleton, '.') == count(unicode, '.')) {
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

    private static int indexOf(CharSequence s, char c, int from) {
        for (int i = from; i < s.length(); i++) {
            if (s.charAt(i) == c) {
                return i;
            }
        }
        return -1;
    }
}
