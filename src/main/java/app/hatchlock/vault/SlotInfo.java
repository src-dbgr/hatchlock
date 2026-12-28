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
 * @param platform            device slots: {@code macOS} or {@code iOS}; otherwise null
 * @param protection          device slots: {@code biometry} or {@code passcode}; null if missing, not a string, or a
 *                            value this version does not know (then {@code protectionUnknown})
 * @param protectionUnknown   device slots: the protection is not one this version can name (missing included): shown as
 *                            "protection unknown", never as biometric
 * @param model               device slots: the device family the app wrote, cut to {@value #MAX_MODEL} code units;
 *                            null if absent or not a string
 * @param modelUnknown        device slots: {@code model} is present but not a string
 * @param construction        device slots: {@code se-hybrid-1}; null if absent or another value
 * @param constructionUnknown device slots: {@code construction} is present but not a value this version knows
 * @param removable           whether {@link VaultService#removeSlot} may remove it: passkeys and device slots of
 *                            version 1; whether the slot policy allows it is checked then
 */
public record SlotInfo(String id, int kindCode, String kind, boolean newer, String label, Instant created,
                       String platform, String protection, boolean protectionUnknown, String model, boolean modelUnknown,
                       String construction, boolean constructionUnknown, boolean removable) {

    /** Hex digits of the id that the lists show and the native apps show too. */
    public static final int SHORT_ID = 8;
    /** At most this many UTF-16 code units of {@code model} are shown (the writer rule of the concept, 5.1). */
    public static final int MAX_MODEL = 64;
    /** The kind of a slot whose kind this version does not know. */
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
            return new SlotInfo(slot.idHex(), slot.kind(), kind, newer, label, created, null, null, false, null, false, null,
                    false, !newer && known.orElse(null) == SlotKind.PASSKEY);
        }
        String platform = params.map(p -> ((SlotParams.Device) p).platform() == SlotParams.Device.MACOS ? "macOS" : "iOS")
                .orElse(null);
        JsonNode protectionValue = meta == null ? null : meta.protection();
        String protection = oneOf(protectionValue, "biometry", "passcode");
        JsonNode constructionValue = meta == null ? null : meta.construction();
        String construction = oneOf(constructionValue, "se-hybrid-1");
        JsonNode modelValue = meta == null ? null : meta.model();
        return new SlotInfo(slot.idHex(), slot.kind(), kind, newer, label, created, platform,
                protection, protection == null, model(modelValue), modelValue != null && !modelValue.isTextual(),
                construction, constructionValue != null && construction == null, !newer);
    }

    /** The text of {@code value} if it is one of {@code known}; null for any other value, or if absent. */
    private static String oneOf(JsonNode value, String... known) {
        if (value != null && value.isTextual()) {
            for (String candidate : known) {
                if (candidate.equals(value.textValue())) {
                    return candidate;
                }
            }
        }
        return null;
    }

    private static String model(JsonNode value) {
        if (value == null || !value.isTextual()) {
            return null;
        }
        String text = value.textValue();
        if (text.length() <= MAX_MODEL) {
            return text;
        }
        int end = Character.isHighSurrogate(text.charAt(MAX_MODEL - 1)) ? MAX_MODEL - 1 : MAX_MODEL; // never half a pair
        return text.substring(0, end);
    }
}
