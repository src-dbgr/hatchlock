package app.hatchlock.vault;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;

/**
 * The plaintext of a slot's meta record (docs/vault-format-7.md, 4.5): a JSON object, sealed under
 * the record key with aad {@code "vault-slot-meta/" || hex(slot id)}. Keys, all
 * optional:
 * <pre>
 *   label       string            what the user calls the slot ("iPhone", "YubiKey blue"); "" if none
 *   created     string            when the slot was written (ISO-8601 instant, UTC)
 *   transports  array of strings  WebAuthn transports of a passkey ("usb", "internal", ...)
 * </pre>
 * Readers ignore keys they do not know. A meta record is written once, with its slot, and
 * never rewritten: a slot is replaced as a whole (new id), so unknown keys are never dropped.
 * <p>
 * Device slots of the native apps add {@code protection}, {@code model} and {@code construction}
 * (docs/concepts/device-slot.md, 5.1). Their rules bind writers only: a reader accepts any JSON
 * value under them and never refuses a vault because of one, so they are kept here as they were
 * read ({@link #protection}, …) and judged only where they are shown ({@link SlotInfo}).
 *
 * @param label        "" if none
 * @param created      null if absent
 * @param transports   empty if absent
 * @param protection   the value of {@code protection} as read, any JSON type; null if absent
 * @param model        the value of {@code model} as read, any JSON type; null if absent
 * @param construction the value of {@code construction} as read, any JSON type; null if absent
 */
record SlotMeta(String label, Instant created, List<String> transports, JsonNode protection, JsonNode model,
                JsonNode construction) {

    /** The keys with reader rules of their own; every other value follows the rules of undefined values. */
    private static final java.util.Set<String> DEFINED = java.util.Set.of("label", "created", "transports");

    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    SlotMeta {
        label = label == null ? "" : label;
        transports = List.copyOf(transports == null ? List.of() : transports);
        protection = protection == null ? null : protection.deepCopy();
        model = model == null ? null : model.deepCopy();
        construction = construction == null ? null : construction.deepCopy();
    }

    SlotMeta(String label, Instant created, List<String> transports) {
        this(label, created, transports, null, null, null);
    }

    @Override
    public JsonNode protection() {
        return protection == null ? null : protection.deepCopy();
    }

    @Override
    public JsonNode model() {
        return model == null ? null : model.deepCopy();
    }

    @Override
    public JsonNode construction() {
        return construction == null ? null : construction.deepCopy();
    }

    /** {@code {"label": …, "created": …}} and, if any, {@code "transports"}: the encoding this version writes. */
    byte[] encode() {
        ObjectNode json = JsonNodeFactory.instance.objectNode();
        json.put("label", label);
        if (created != null) {
            json.put("created", created.toString());
        }
        if (!transports.isEmpty()) {
            transports.forEach(json.putArray("transports")::add);
        }
        putIfPresent(json, "protection", protection);
        putIfPresent(json, "model", model);
        putIfPresent(json, "construction", construction);
        try {
            return MAPPER.writeValueAsBytes(json);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Slot meta cannot be serialised", e);
        }
    }

    private static void putIfPresent(ObjectNode json, String key, JsonNode value) {
        if (value != null) {
            json.set(key, value.deepCopy());
        }
    }

    /**
     * @throws IllegalArgumentException if it is not a JSON object or a known key has the wrong type
     *                                  ({@code protection}, {@code model} and {@code construction} excepted:
     *                                  they take any value)
     */
    static SlotMeta parse(byte[] utf8) {
        // the reader rules of 8.1 first (UTF-8, duplicates, number literals, surrogates, depth); every value other than
        // label, created and transports is an undefined value here: at most 32 deep, counted from the value
        JsonValue.Obj checked = JsonValue.parse(utf8, 1 + EntryV2Codec.MAX_EXT_DEPTH);
        for (JsonValue.Member member : checked.members()) {
            if (!DEFINED.contains(member.key())) {
                Format7Json.undefined(member.value(), "The slot meta key " + member.key());
            }
        }
        JsonNode node;
        try {
            node = MAPPER.readTree(utf8);
        } catch (IOException e) {
            throw new IllegalArgumentException("Slot meta is not valid JSON", e);
        }
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("Slot meta is not a JSON object");
        }
        JsonNode label = node.get("label");
        JsonNode created = node.get("created");
        JsonNode transports = node.get("transports");
        if ((label != null && !label.isTextual()) || (created != null && !created.isTextual())
                || (transports != null && !transports.isArray())) {
            throw new IllegalArgumentException("Slot meta has a key of the wrong type");
        }
        List<String> list = new ArrayList<>();
        if (transports != null) {
            for (JsonNode transport : transports) {
                if (!transport.isTextual()) {
                    throw new IllegalArgumentException("Slot meta has an invalid transport");
                }
                list.add(transport.textValue());
            }
        }
        try {
            return new SlotMeta(label == null ? "" : label.textValue(),
                    created == null ? null : Instant.parse(created.textValue()), list,
                    node.get("protection"), node.get("model"), node.get("construction"));
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Slot meta has an invalid time", e);
        }
    }
}
