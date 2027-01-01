package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * A file in the exchange folder whose header names a key epoch that the vault never had (concept folder-sync 7.2). All of it
 * is what the folder says: anyone who can write there can make one.
 *
 * @param file  its name
 * @param epoch 16 hex digits
 * @param dev   the device that the header names, 8 hex digits
 * @param ident 64 hex digits
 */
public record Stranger(String file, String epoch, String dev, long seq, String ident) {

    private static final Pattern HEX = Pattern.compile("[0-9a-f]+");
    private static final int MAX_NAME = 1024;

    /** What the user picks it by: another one for another header. 32 hex digits. */
    public String id() {
        return HexFormat.of().formatHex(SyncHashes.sha256(String.join("\0", file, epoch, dev, Long.toString(seq), ident)
                .getBytes(StandardCharsets.UTF_8)), 0, 16);
    }

    Obj toJson() {
        return Json.object("file", new Str(file), "epoch", new Str(epoch), "dev", new Str(dev), "seq", Num.of(seq),
                "ident", new Str(ident));
    }

    /** @throws RuntimeException if it is not what {@link #toJson} makes */
    static Stranger of(Obj json) {
        Stranger one = new Stranger(((Str) json.get("file")).value(), ((Str) json.get("epoch")).value(),
                ((Str) json.get("dev")).value(), Json.integer(json.get("seq")), ((Str) json.get("ident")).value());
        if (json.members().size() != 5 || one.file.isEmpty() || one.file.length() > MAX_NAME || !isHex(one.epoch, 16)
                || !isHex(one.dev, 8) || !isHex(one.ident, 64)) {
            throw new IllegalArgumentException("not a file of another epoch");
        }
        return one;
    }

    private static boolean isHex(String text, int length) {
        return text.length() == length && HEX.matcher(text).matches();
    }
}
