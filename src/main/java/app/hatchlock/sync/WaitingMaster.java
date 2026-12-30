package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.util.regex.Pattern;

/**
 * A copy of the master slot that another device set and that waits for the user (concept folder-sync 5.8 step 4), in the
 * local configuration: at the unlock the sync index is still sealed. The same bytes are plain text in every snapshot.
 * The configuration is not sealed, so this only says what to try; the index decides.
 *
 * @param slot    the slot id, 32 hex digits
 * @param params  the slot's parameters, hex
 * @param wrapped the wrapped data key, hex
 */
public record WaitingMaster(String slot, String params, String wrapped) {

    private static final Pattern SLOT = Pattern.compile("[0-9a-f]{32}");
    /** More than any master slot has. */
    private static final Pattern BYTES = Pattern.compile("(?:[0-9a-f]{2}){1,512}");

    public WaitingMaster {
        if (!SLOT.matcher(slot).matches() || !BYTES.matcher(params).matches() || !BYTES.matcher(wrapped).matches()) {
            throw new IllegalArgumentException("not a waiting master slot");
        }
    }

    Obj toJson() {
        return Json.object("slot", new Str(slot), "params", new Str(params), "wrapped", new Str(wrapped));
    }

    /** @throws RuntimeException if it is not what {@link #toJson} makes */
    static WaitingMaster of(Obj json) {
        if (json.members().size() != 3) {
            throw new IllegalArgumentException("not a waiting master slot");
        }
        return new WaitingMaster(((Str) json.get("slot")).value(), ((Str) json.get("params")).value(),
                ((Str) json.get("wrapped")).value());
    }
}
