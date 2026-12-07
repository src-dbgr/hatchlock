package app.hatchlock.vault;

import java.util.List;

/**
 * The result of turning the card number hint on or off (docs/vault-format-7.md, section 16): the
 * setting now, how many entries were rewritten, and the titles of the entries that were skipped
 * and left as they are (byte limit, largest revision, a damaged secret, or read-only).
 */
public record CardNumberHintChange(boolean enabled, int changed, List<String> skipped) {

    public CardNumberHintChange {
        skipped = List.copyOf(skipped);
    }
}
