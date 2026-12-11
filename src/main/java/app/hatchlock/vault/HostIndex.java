package app.hatchlock.vault;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * The logins of an unlocked vault by the hosts of their websites, to find the logins of a web page's
 * origin (docs/concepts/browser-extension.md, section 6). Built once from the entries; a lookup walks
 * one bucket of exact hosts and one of registrable domains and allocates only its result, at most
 * {@link #MAX_CANDIDATES} candidates, however large the vault or the bucket.
 * <p>
 * Only logins outside the trash are indexed, every website of each. A website is parsed as the URL
 * Standard parses a URL ({@link WebUrl#parseStored}, a URL without {@code ://} has no scheme); one that
 * does not parse, has a scheme other than {@code http} or {@code https}, or whose {@code ext.match} is
 * {@code "never"} or a value this version does not know, matches nothing. {@code "match": "host"}
 * allows only exact matches.
 * <p>
 * For a page with scheme S, host H and port P and a website with scheme S', host H' and port P', the
 * scheme and port must fit first: an {@code https} page takes {@code https} websites, websites
 * without a scheme and {@code http} websites (the upgrade), an {@code http} page only {@code http}
 * websites; a website with a port needs P equal to it, one without needs P to be the page scheme's
 * default. Then the first rule that applies decides:
 * <ol>
 *   <li>H equals H': an {@linkplain Kind#EXACT exact} match;</li>
 *   <li>H or H' is an IP address or {@code localhost} (or a name below it), H' is itself a public
 *       suffix, the website says {@code "match": "host"}, or the page is {@code http}: no match;</li>
 *   <li>H and H' have the same registrable domain (Public Suffix List, both sections): a
 *       {@linkplain Kind#SITE site} match;</li>
 *   <li>otherwise no match.</li>
 * </ol>
 * Each entry appears once, with its best match. Order: exact before site; within each, a match of the
 * main website (the first) before others; then favourites; then title.
 * <p>
 * A page that gets no candidate may still resemble a saved site: {@link #lookalike} names the registrable
 * domain it imitates ({@link Lookalikes}). Every indexed website counts for that, {@code "match": "host"}
 * included; IP addresses, {@code localhost} and public suffixes do not.
 */
public final class HostIndex {

    /** The most candidates a lookup returns. */
    public static final int MAX_CANDIDATES = 50;

    /** The key of a URL object's {@code ext} that holds its matching rule (concept 6.5). */
    static final String MATCH = "match";
    static final String MATCH_HOST = "host";
    static final String MATCH_NEVER = "never";

    /** How a candidate matched. */
    public enum Kind {
        /** the page's host is the website's host */
        EXACT,
        /** another host of the same registrable domain: needs a confirmation that names both hosts */
        SITE
    }

    /**
     * A login for a page.
     *
     * @param entry       the entry's id
     * @param matchedHost the host of the entry's website that matched (ASCII), never the whole URL
     * @param kind        exact or site
     */
    public record Candidate(UUID entry, String matchedHost, Kind kind) {

        public Candidate {
            Objects.requireNonNull(entry, "entry");
            Objects.requireNonNull(matchedHost, "matchedHost");
            Objects.requireNonNull(kind, "kind");
        }
    }

    private static final int SCHEME_NONE = 0;
    private static final int SCHEME_HTTP = 1;
    private static final int SCHEME_HTTPS = 2;

    /** One website of one login, parsed. */
    private record Target(UUID entry, String host, int scheme, int port, boolean main, boolean favorite,
                          String title, int position) {
    }

    private static final Comparator<Target> ORDER = Comparator
            .comparing((Target t) -> !t.main())
            .thenComparing(t -> !t.favorite())
            .thenComparing(Target::title, String.CASE_INSENSITIVE_ORDER)
            .thenComparing(Target::title)
            .thenComparing(Target::entry)
            .thenComparingInt(Target::position);

    private static final HostIndex EMPTY = new HostIndex(new HostTable(List.of(), new int[0]), new Target[0][],
            new HostTable(List.of(), new int[0]), new Target[0][], Lookalikes.none(), 0);

    private final HostTable exactTable;
    private final Target[][] exactBuckets;
    private final HostTable siteTable;
    private final Target[][] siteBuckets;
    private final Lookalikes lookalikes;
    private final int websites;

    private HostIndex(HostTable exactTable, Target[][] exactBuckets, HostTable siteTable, Target[][] siteBuckets,
                      Lookalikes lookalikes, int websites) {
        this.exactTable = exactTable;
        this.exactBuckets = exactBuckets;
        this.siteTable = siteTable;
        this.siteBuckets = siteBuckets;
        this.lookalikes = lookalikes;
        this.websites = websites;
    }

    /** An index of no logins. */
    static HostIndex empty() {
        return EMPTY;
    }

    /** The index of the logins among {@code entries} that are not in the trash. */
    static HostIndex of(Collection<StoredEntry> entries) {
        PublicSuffixList list = PublicSuffixList.get();
        Map<String, List<Target>> byHost = new LinkedHashMap<>();
        Map<String, List<Target>> bySite = new LinkedHashMap<>();
        Set<String> savedSites = new HashSet<>();
        int websites = 0;
        for (StoredEntry stored : entries) {
            EntryV2 entry = stored.v2();
            if (!entry.kind().equals(EntryV2.LOGIN) || entry.trashed() != null) {
                continue;
            }
            List<EntryV2.Url> urls = entry.urls();
            for (int i = 0; i < urls.size(); i++) {
                EntryV2.Url url = urls.get(i);
                JsonValue rule = url.ext().get(MATCH);
                boolean hostOnly;
                if (rule == null) {
                    hostOnly = false;
                } else if (rule instanceof JsonValue.Str(String value) && value.equals(MATCH_HOST)) {
                    hostOnly = true;
                } else {
                    continue; // "never", or a rule this version does not know: fails closed
                }
                WebUrl parsed = WebUrl.parseStored(url.url());
                if (parsed == null || parsed.host() == null) {
                    continue;
                }
                int scheme = !WebUrl.hasScheme(url.url()) ? SCHEME_NONE
                        : parsed.scheme().equals(WebUrl.HTTPS) ? SCHEME_HTTPS : SCHEME_HTTP;
                Target target = new Target(stored.id(), parsed.host(), scheme, parsed.port(), i == 0, entry.favorite(),
                        entry.title(), i);
                websites++;
                byHost.computeIfAbsent(target.host(), h -> new ArrayList<>()).add(target);
                if (siteMatchable(target.host())) {
                    String site = list.registrableDomain(target.host());
                    if (site != null) {
                        savedSites.add(site);
                        if (!hostOnly) {
                            bySite.computeIfAbsent(site, h -> new ArrayList<>()).add(target);
                        }
                    }
                }
            }
        }
        if (websites == 0) {
            return EMPTY;
        }
        List<String> exactKeys = new ArrayList<>(byHost.keySet());
        Target[][] exactBuckets = buckets(exactKeys, byHost);
        List<String> siteKeys = new ArrayList<>(bySite.keySet());
        Target[][] siteBuckets = buckets(siteKeys, bySite);
        return new HostIndex(new HostTable(exactKeys, indexes(exactKeys.size())), exactBuckets,
                new HostTable(siteKeys, indexes(siteKeys.size())), siteBuckets, Lookalikes.of(savedSites), websites);
    }

    private static Target[][] buckets(List<String> keys, Map<String, List<Target>> byKey) {
        Target[][] buckets = new Target[keys.size()][];
        for (int i = 0; i < keys.size(); i++) {
            List<Target> bucket = byKey.get(keys.get(i));
            bucket.sort(ORDER);
            buckets[i] = bucket.toArray(new Target[0]);
        }
        return buckets;
    }

    private static int[] indexes(int count) {
        int[] values = new int[count];
        for (int i = 0; i < count; i++) {
            values[i] = i;
        }
        return values;
    }

    /** Whether a host may match other hosts of its registrable domain (rule 2: not an IP address, not localhost). */
    private static boolean siteMatchable(String host) {
        return !HostNames.isIpAddress(host) && !HostNames.isLocalhost(host);
    }

    /** The number of websites indexed. */
    public int websites() {
        return websites;
    }

    /**
     * The logins for a page, best first; at most {@link #MAX_CANDIDATES}.
     */
    public List<Candidate> match(Origin page) {
        List<Candidate> out = new ArrayList<>();
        int exact = exactTable.get(page.host());
        if (exact >= 0) {
            collect(exactBuckets[exact], page, Kind.EXACT, out);
        }
        if (page.secure() && out.size() < MAX_CANDIDATES && siteMatchable(page.host())) {
            int start = PublicSuffixList.get().registrableDomainStart(page.host());
            if (start >= 0) {
                int site = siteTable.get(page.host(), start, page.host().length());
                if (site >= 0) {
                    collect(siteBuckets[site], page, Kind.SITE, out);
                }
            }
        }
        return Collections.unmodifiableList(out);
    }

    /**
     * The registrable domain of a saved website that the page's host strongly resembles, for a page that got no
     * candidates ({@link Lookalikes}); never a site the page belongs to, never anything of an entry, and nothing if
     * the page resembles more than one saved site.
     *
     * @return the saved registrable domain (ASCII) and whether the resemblance is strong, or empty
     */
    public Optional<Lookalike> lookalike(Origin page) {
        Lookalikes.Match match = lookalikes.find(page.host());
        return match == null ? Optional.empty() : Optional.of(new Lookalike(match.site(), match.strong()));
    }

    /**
     * A saved registrable domain that a page imitates.
     *
     * @param site   the registrable domain (ASCII, no trailing dot)
     * @param strong a homograph, the domain embedded in the host, or its label as one of the host's first labels;
     *               otherwise (another suffix, a hyphen part, one edit) a weaker resemblance that may be a sister site
     */
    public record Lookalike(String site, boolean strong) {

        public Lookalike {
            Objects.requireNonNull(site, "site");
        }
    }

    private static void collect(Target[] bucket, Origin page, Kind kind, List<Candidate> out) {
        for (Target target : bucket) {
            if (out.size() == MAX_CANDIDATES) {
                return;
            }
            if (kind == Kind.SITE && target.host().equals(page.host())) {
                continue; // rule 1 decided for this website already (or its scheme or port did not fit)
            }
            if (!schemeFits(page, target) || !portFits(page, target) || contains(out, target.entry())) {
                continue;
            }
            out.add(new Candidate(target.entry(), target.host(), kind));
        }
    }

    /** An https page takes every website; an http page only http websites (never a downgrade). */
    private static boolean schemeFits(Origin page, Target target) {
        return page.secure() || target.scheme() == SCHEME_HTTP;
    }

    /** A website's port must be the page's; a website without one needs the page scheme's default port. */
    private static boolean portFits(Origin page, Target target) {
        return target.port() == -1 ? page.defaultPort() : target.port() == page.port();
    }

    private static boolean contains(List<Candidate> out, UUID entry) {
        for (int i = 0; i < out.size(); i++) {
            if (out.get(i).entry().equals(entry)) {
                return true;
            }
        }
        return false;
    }
}
