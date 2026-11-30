package com.sam.key.vault;

import com.sam.key.token.Token;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * A decrypted vault entry. Contains no password - only the token it is derived from.
 *
 * @param id      stable identifier
 * @param draft   descriptive fields
 * @param token   current token
 * @param history previous tokens, newest first, at most {@link #MAX_HISTORY}
 * @param created creation time
 * @param updated time of the last change (fields or token)
 */
public record Entry(UUID id, EntryDraft draft, Token token, List<Token> history, Instant created, Instant updated) {

    public static final int MAX_HISTORY = 5;

    public Entry {
        history = List.copyOf(history);
        if (history.size() > MAX_HISTORY) {
            throw new IllegalArgumentException("At most " + MAX_HISTORY + " previous tokens");
        }
    }
}
