package app.hatchlock.vault;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The values of some fields of a card or an identity for one fill by the browser bridge, by role ({@code card.number},
 * {@code id.address} …), each in an owned array (a hidden value never becomes a {@link String}). Closing it wipes
 * every array. Only the roles asked for are here, and of those only the ones the entry has.
 */
public final class BridgeFields implements AutoCloseable {

    private final LinkedHashMap<String, char[]> values;

    BridgeFields(LinkedHashMap<String, char[]> values) {
        this.values = values;
    }

    /** A copy of the map's structure; the arrays are this object's own (do not keep them beyond {@link #close}). */
    public Map<String, char[]> values() {
        return Collections.unmodifiableMap(values);
    }

    /** The value of a role, or null if the entry has none. */
    public char[] get(String role) {
        return values.get(role);
    }

    @Override
    public void close() {
        for (char[] value : values.values()) {
            Arrays.fill(value, '\0');
        }
        values.clear();
    }

    /** For tests and other packages that build one (the bridge's tests). */
    public static BridgeFields of(Map<String, char[]> values) {
        return new BridgeFields(new LinkedHashMap<>(values));
    }
}
