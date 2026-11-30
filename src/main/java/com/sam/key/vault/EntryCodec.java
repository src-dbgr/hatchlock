package com.sam.key.vault;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sam.key.token.InvalidTokenException;
import com.sam.key.token.Token;
import com.sam.key.token.TokenCodec;

import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * UTF-8 JSON form of the decrypted part of an {@link Entry} (everything but the id, which is
 * the record's associated data). Tokens are stored in their "spm1:" text form, times as
 * ISO-8601. The JSON contains no key and no password.
 */
final class EntryCodec {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private EntryCodec() {
    }

    record Payload(String site, String url, String username, String notes, String token, List<String> history,
                   String created, String updated) {
    }

    /** @return the JSON bytes; the caller wipes them */
    static byte[] encode(Entry entry) {
        EntryDraft draft = entry.draft();
        List<String> history = entry.history().stream().map(TokenCodec::encode).toList();
        Payload payload = new Payload(draft.site(), draft.url(), draft.username(), draft.notes(),
                TokenCodec.encode(entry.token()), history, entry.created().toString(), entry.updated().toString());
        try {
            return MAPPER.writeValueAsBytes(payload);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Entry cannot be serialised", e);
        }
    }

    /**
     * @throws VaultCorruptedException if the JSON is malformed (only possible after a
     *                                 successful authentication if the data was written by a buggy version)
     */
    static Entry decode(UUID id, byte[] json) {
        try {
            Payload payload = MAPPER.readValue(json, Payload.class);
            if (payload == null || payload.token() == null || payload.created() == null || payload.updated() == null) {
                throw new VaultCorruptedException("Entry " + id + " is incomplete");
            }
            List<Token> history = new ArrayList<>();
            if (payload.history() != null) {
                for (String text : payload.history()) {
                    history.add(TokenCodec.decode(text));
                }
            }
            EntryDraft draft = new EntryDraft(payload.site(), payload.url(), payload.username(), payload.notes());
            return new Entry(id, draft, TokenCodec.decode(payload.token()), history,
                    Instant.parse(payload.created()), Instant.parse(payload.updated()));
        } catch (IOException | InvalidTokenException | DateTimeParseException | IllegalArgumentException e) {
            throw new VaultCorruptedException("Entry " + id + " cannot be read", e);
        }
    }
}
