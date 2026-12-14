package app.hatchlock.sync;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Which master slots of unauthenticated envelopes one typed passphrase is tried on
 * (docs/sync-1.md, section 14.5): at most three, canonical files of registered devices first.
 */
public final class UnlockCandidates {

    public static final int MAX_RUNS = 3;
    private static final Pattern CANONICAL = Pattern.compile("([0-9a-f]{8})\\.hlsync");

    private UnlockCandidates() {
    }

    /** A file of the exchange folder and the master slot of its envelope's {@code unlock} block (hex). */
    public record FileSlot(String name, String epoch, String slotId, String params) {
    }

    /** One Argon2id run: the slot, and the first file (in the order of trial) that carries it. */
    public record Candidate(String file, String epoch, String slotId, String params) {
    }

    /**
     * @param registered the device ids of this device's registry, or null when joining (then every
     *                   canonical name counts as registered)
     */
    public static List<Candidate> choose(List<FileSlot> files, Set<String> registered) {
        List<FileSlot> first = new ArrayList<>();
        List<FileSlot> rest = new ArrayList<>();
        for (FileSlot f : files) {
            var m = CANONICAL.matcher(f.name());
            boolean canonical = m.matches() && (registered == null || registered.contains(m.group(1)));
            (canonical ? first : rest).add(f);
        }
        Comparator<FileSlot> byName = (a, b) -> Json.compareUtf8(a.name(), b.name());
        first.sort(byName);
        rest.sort(byName);
        first.addAll(rest);
        List<Candidate> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (FileSlot f : first) {
            if (out.size() == MAX_RUNS) {
                break;
            }
            if (seen.add(f.epoch() + "/" + f.slotId() + "/" + f.params())) {
                out.add(new Candidate(f.name(), f.epoch(), f.slotId(), f.params()));
            }
        }
        return out;
    }
}
