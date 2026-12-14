package app.hatchlock.vault;

import com.fasterxml.jackson.databind.JsonNode;

import java.time.Instant;
import java.util.Optional;

/**
 * One key slot of an unlocked vault as the user sees it, without secrets (docs/concepts/device-slot.md,
 * section 7): its kind, id, label and date, and for a device slot what the native app that wrote it says
 * about the device. The meta values come from the vault's slot meta records, which whoever holds the data
 * key can write: they are informational, never a security decision.
 *
 * @param id           the slot id, 32 lower-case hex digits; users match the first {@value #SHORT_ID} of them
 * @param kindCode     the {@code kind} column (1 to 255)
 * @param kind         {@code master}, {@code passkey}, {@code recovery}, {@code device}, or {@code unknown} for a
 *                     kind this version does not know
 * @param newer        written by a newer version: an unknown kind, or parameters this version does not understand
 *                     (another version byte, a reserved platform); kept as they are, never removed
 * @param label        what the user calls the slot; "" if none
 * @param created      when the slot was written; null if the meta has no date
 * @param platform     device slots: {@code macOS} or {@code iOS}; otherwise null
 * @param protection   device slots: {@code biometry}, {@code passcode}, or {@code unknown} (missing, not a string,
 *                     or a value this version does not know); otherwise null
 * @param model        device slots: the device family the app wrote, cut to {@value #MAX_MODEL} code units;
 *                     {@code unknown} if it is not a string; null if absent
 * @param construction device slots: {@code se-hybrid-1}, or {@code unknown} (not a string or another value);
 *                     null if absent
 * @param removable    whether {@link VaultService#removeDeviceSlot} may remove it: device slots of version 1 only
 */
public record SlotInfo(String id, int kindCode, String kind, boolean newer, String label, Instant created,
                       String platform, String protection, String model, String construction, boolean removable) {

    /** Hex digits of the id that the lists show and the native apps show too. */
    public static final int SHORT_ID = 8;
    /** At most this many UTF-16 code units of {@code model} are shown (the writer rule of the concept, 5.1). */
    public static final int MAX_MODEL = 64;
    /** What the slot list shows for a meta value of the wrong type or one this version does not know. */
    public static final String UNKNOWN = "unknown";

    /** The first {@value #SHORT_ID} hex digits of the id. */
    public String shortId() {
        return id.substring(0, SHORT_ID);
    }

    /** The slot as listed: its meta judged by the reader rules of the concept (5.1, 6), never refused. */
    static SlotInfo of(Slot slot, SlotMeta meta) {
        Optional<SlotKind> known = slot.knownKind();
        Optional<SlotParams> params;
        try {
            params = slot.decodedParams();
        } catch (IllegalArgumentException e) {
            params = Optional.empty(); // a verified vault has none; listed as newer rather than failing the list
        }
        boolean newer = params.isEmpty();
        String label = meta == null ? "" : meta.label();
        Instant created = meta == null ? null : meta.created();
        String kind = known.map(SlotKind::label).orElse(UNKNOWN);
        if (known.orElse(null) != SlotKind.DEVICE) {
            return new SlotInfo(slot.idHex(), slot.kind(), kind, newer, label, created, null, null, null, null, false);
        }
        String platform = params.map(p -> ((SlotParams.Device) p).platform() == SlotParams.Device.MACOS ? "macOS" : "iOS")
                .orElse(null);
        String protection = oneOf(meta == null ? null : meta.protection(), "biometry", "passcode");
        String construction = meta == null || meta.construction() == null ? null
                : oneOf(meta.construction(), "se-hybrid-1");
        String model = meta == null ? null : model(meta.model());
        return new SlotInfo(slot.idHex(), slot.kind(), kind, newer, label, created, platform,
                protection == null ? UNKNOWN : protection, model, construction, !newer);
    }

    /** The text of {@code value} if it is one of {@code known}; {@link #UNKNOWN} for any other value; null if absent. */
    private static String oneOf(JsonNode value, String... known) {
        if (value == null) {
            return null;
        }
        if (value.isTextual()) {
            for (String candidate : known) {
                if (candidate.equals(value.textValue())) {
                    return candidate;
                }
            }
        }
        return UNKNOWN;
    }

    private static String model(JsonNode value) {
        if (value == null) {
            return null;
        }
        if (!value.isTextual()) {
            return UNKNOWN;
        }
        String text = value.textValue();
        if (text.length() <= MAX_MODEL) {
            return text;
        }
        int end = Character.isHighSurrogate(text.charAt(MAX_MODEL - 1)) ? MAX_MODEL - 1 : MAX_MODEL; // never half a pair
        return text.substring(0, end);
    }
}
