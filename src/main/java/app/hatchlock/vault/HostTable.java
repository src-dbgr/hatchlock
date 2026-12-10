package app.hatchlock.vault;

import java.util.List;

/**
 * An immutable hash table from host names (ASCII strings) to {@code int} values that is looked up by
 * a region of a string, {@code host[from, to)}, without allocating: the suffixes of a host that the
 * Public Suffix List and the host index look for are never cut out as strings. Open addressing with
 * linear probing, at most half full.
 */
final class HostTable {

    private final String[] keys;
    private final int[] values;
    private final int mask;

    /**
     * @param keys   distinct keys
     * @param values the value of each key, aligned with {@code keys}
     */
    HostTable(List<String> keys, int[] values) {
        if (keys.size() != values.length) {
            throw new IllegalArgumentException("One value per key");
        }
        int capacity = Integer.highestOneBit(Math.max(4, keys.size() * 2 - 1)) << 1;
        this.keys = new String[capacity];
        this.values = new int[capacity];
        this.mask = capacity - 1;
        for (int i = 0; i < keys.size(); i++) {
            String key = keys.get(i);
            int slot = hash(key, 0, key.length()) & mask;
            while (this.keys[slot] != null) {
                if (this.keys[slot].equals(key)) {
                    throw new IllegalArgumentException("Duplicate key " + key);
                }
                slot = (slot + 1) & mask;
            }
            this.keys[slot] = key;
            this.values[slot] = values[i];
        }
    }

    /** The value of {@code s[from, to)}, or -1 if it is not a key. */
    int get(String s, int from, int to) {
        int length = to - from;
        int slot = hash(s, from, to) & mask;
        while (true) {
            String key = keys[slot];
            if (key == null) {
                return -1;
            }
            if (key.length() == length && key.regionMatches(0, s, from, length)) {
                return values[slot];
            }
            slot = (slot + 1) & mask;
        }
    }

    int get(String s) {
        return get(s, 0, s.length());
    }

    private static int hash(String s, int from, int to) {
        int h = 0;
        for (int i = from; i < to; i++) {
            h = 31 * h + s.charAt(i);
        }
        return h ^ (h >>> 16);
    }
}
