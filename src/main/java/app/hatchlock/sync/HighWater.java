package app.hatchlock.sync;

import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The high-water file {@code sync/<sha256>.hw} (concept folder-sync 3.3): how far this device got with its vault. It
 * is kept out of backups, so that a restored vault meets a file that is missing or ahead of it.
 *
 * @param device     this device's id
 * @param epoch      the epoch of {@code sequence}, 16 hex digits
 * @param sequence   the last sequence number published in it, 0 if none
 * @param given      the sum of all counters given out under the id
 * @param generation the vault's manifest generation after the last write
 */
public record HighWater(String device, String epoch, long sequence, long given, long generation) {

    private static final Pattern TEXT = Pattern.compile("(\\{\"device\":\"([0-9a-f]{8})\",\"epoch\":\"([0-9a-f]{16})\","
            + "\"sequence\":(0|[1-9][0-9]{0,15}),\"given\":(0|[1-9][0-9]{0,18}),"
            + "\"generation\":(0|[1-9][0-9]{0,18})),\"check\":\"([0-9a-f]{64})\"}\n");

    public String toText() {
        String members = "{\"device\":\"" + device + "\",\"epoch\":\"" + epoch + "\",\"sequence\":" + sequence
                + ",\"given\":" + given + ",\"generation\":" + generation;
        return members + ",\"check\":\"" + check(members) + "\"}\n";
    }

    /** The record of a text {@link #toText} wrote; null for anything else. */
    public static HighWater parse(String text) {
        Matcher m = TEXT.matcher(text);
        if (!m.matches() || !check(m.group(1)).equals(m.group(7))) {
            return null;
        }
        try {
            return new HighWater(m.group(2), m.group(3), Long.parseLong(m.group(4)), Long.parseLong(m.group(5)),
                    Long.parseLong(m.group(6)));
        } catch (NumberFormatException e) { // 19 digits beyond a long
            return null;
        }
    }

    private static String check(String members) {
        return HexFormat.of().formatHex(SyncHashes.sha256(members.getBytes(US_ASCII)));
    }

    /** How far this device got with folder sync, by its own record and a commit of the vault. */
    public static HighWater of(LocalRecord record, LiveState live) {
        return new HighWater(record.device(), live.epoch(), record.folder().lastSequence(live.epoch()),
                record.counters().total(), live.generation());
    }

    /**
     * Whether the vault is the one that this device last wrote, or a later one. The numbers are compared only while the
     * vault names this device as its publisher: where two computers take turns on one file, it names the other one.
     */
    boolean allows(String id, LiveState live) {
        return device.equals(id) && generation <= live.generation() && live.chain().contains(epoch)
                && (!epoch.equals(live.epoch()) || !id.equals(live.publisher()) || sequence <= live.sequence());
    }
}
