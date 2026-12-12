package app.hatchlock.vault;

import java.util.Objects;
import java.util.UUID;

/**
 * What the browser bridge lists of a card or an identity (docs/concepts/browser-extension.md 5.7): its title, the
 * re-prompt flag, and for a card the brand and the last four digits of the number as the vault's card number hint
 * shows them (empty when the vault turned the hint off). Never a number, a security code, a name, an address or
 * anything else of the entry's fields.
 *
 * @param kind  {@code card} or {@code identity}
 * @param brand the card's brand ({@code card.brand}), trimmed; empty for none, an identity, or one longer than
 *              {@link #MAX_BRAND}
 * @param last4 the hint of the card number ({@code card.number}): four ASCII digits, or empty
 */
public record BridgeItem(UUID id, String kind, String title, String brand, String last4, boolean reprompt,
                         boolean favorite) {

    /** The longest brand the bridge shows; a longer one is not a brand but some other text, and is left out. */
    public static final int MAX_BRAND = 40;

    public BridgeItem {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(kind, "kind");
        Objects.requireNonNull(title, "title");
        Objects.requireNonNull(brand, "brand");
        Objects.requireNonNull(last4, "last4");
    }
}
