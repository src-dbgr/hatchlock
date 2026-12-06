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
 * The plaintext of a slot's meta record (docs/vault-format-6.md, 4.5): a JSON object, sealed under
 * the record key with aad {@code "vault-slot-meta/" || hex(slot id)}. Keys of format 6, all
 * optional:
 * <pre>
 *   label       string            what the user calls the slot ("iPhone", "YubiKey blue"); "" if none
 *   created     string            when the slot was written (ISO-8601 instant, UTC)
 *   transports  array of strings  WebAuthn transports of a passkey ("usb", "internal", ...)
 * </pre>
 * Readers ignore keys they do not know. A meta record is written once, with its slot, and
 * never rewritten: a slot is replaced as a whole (new id), so unknown keys are never dropped.
 *
 * @param label      "" if none
 * @param created    null if absent
 * @param transports empty if absent
 */
record SlotMeta(String label, Instant created, List<String> transports) {

    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    SlotMeta {
        label = label == null ? "" : label;
        transports = List.copyOf(transports == null ? List.of() : transports);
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
        try {
            return MAPPER.writeValueAsBytes(json);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Slot meta cannot be serialised", e);
        }
    }

    /**
     * @throws IllegalArgumentException if it is not a JSON object or a known key has the wrong type
     */
    static SlotMeta parse(byte[] utf8) {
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
                    created == null ? null : Instant.parse(created.textValue()), list);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Slot meta has an invalid time", e);
        }
    }
}
