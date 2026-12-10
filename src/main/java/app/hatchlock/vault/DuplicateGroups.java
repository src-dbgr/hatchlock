package app.hatchlock.vault;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Groups entries that are possibly for the same account, by the rule of the import
 * ({@link ImportDuplicates}) applied in both directions: two entries are duplicates if they have
 * <ul>
 *   <li>the same site and username ({@link AccountKey}: trimmed, case-insensitive), or</li>
 *   <li>the same username, and the host of one entry's URL equals the other's site or the host of
 *       its URL (case-insensitive, without a leading {@code www.}, see {@link Hosts}).</li>
 * </ul>
 * Duplicates of duplicates belong to one group (transitively). Linear in the number of entries:
 * each entry is looked up by its keys, never compared with every other.
 */
final class DuplicateGroups {

    /** An entry to group: its site, URL and username. */
    record Candidate(String site, String url, String username) {
    }

    private DuplicateGroups() {
    }

    /**
     * The groups of two or more candidates, as indexes into {@code candidates}; each group in the
     * order of the list, the groups in the order of their first member.
     */
    static List<List<Integer>> of(List<Candidate> candidates) {
        int[] parent = new int[candidates.size()];
        for (int i = 0; i < parent.length; i++) {
            parent[i] = i;
        }
        Map<AccountKey, Integer> accounts = new HashMap<>();
        Map<AccountKey, Integer> urlHosts = new HashMap<>();
        for (int i = 0; i < candidates.size(); i++) {
            Candidate c = candidates.get(i);
            Integer same = accounts.putIfAbsent(AccountKey.of(c.site(), c.username()), i);
            if (same != null) {
                union(parent, same, i);
            }
            String host = Hosts.siteOf(c.url());
            if (!host.isEmpty()) {
                Integer sameHost = urlHosts.putIfAbsent(AccountKey.of(host, c.username()), i);
                if (sameHost != null) {
                    union(parent, sameHost, i);
                }
            }
        }
        // the site of an entry against the URL hosts of all (every URL host is known by now)
        for (int i = 0; i < candidates.size(); i++) {
            Candidate c = candidates.get(i);
            Integer byUrl = urlHosts.get(AccountKey.of(Hosts.siteOf(c.site()), c.username()));
            if (byUrl != null) {
                union(parent, byUrl, i);
            }
        }
        Map<Integer, List<Integer>> groups = new LinkedHashMap<>();
        for (int i = 0; i < candidates.size(); i++) {
            groups.computeIfAbsent(root(parent, i), r -> new ArrayList<>()).add(i);
        }
        return groups.values().stream().filter(group -> group.size() > 1).toList();
    }

    private static int root(int[] parent, int i) {
        while (parent[i] != i) {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        return i;
    }

    private static void union(int[] parent, int a, int b) {
        int ra = root(parent, a);
        int rb = root(parent, b);
        if (ra != rb) {
            parent[Math.max(ra, rb)] = Math.min(ra, rb);
        }
    }
}
