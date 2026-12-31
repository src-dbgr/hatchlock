package app.hatchlock.vault;

import java.util.UUID;

/**
 * A field of an entry as clients see it (docs/vault-format-7.md, 9.3), never with a hidden or
 * TOTP value: those are secret records, opened only on request
 * ({@link VaultService#fieldValue}, {@link VaultService#oneTimeCode}).
 *
 * @param kind  {@code text}, {@code hidden}, {@code totp}, {@code date}, or a kind of a later version
 * @param role  {@code ""} or a role such as {@code card.number}
 * @param value the value of a text or date field; null otherwise, also for a field of a later kind, which is
 *              shown as "a field of a newer Hatchlock" without its value (section 12)
 * @param hint  what lists show of a hidden card number (its last four digits), {@code ""} if none; null
 *              for every kind but hidden
 * @param secretId the id of the secret record that holds a hidden or TOTP value, null if the field has none. A
 *              changed value always has a new id, so it tells that a value changed, never anything about it
 * @param known whether this version knows the kind; a field of a later kind is shown but not changed
 */
public record EntryField(UUID id, String kind, String label, String role, String value, String hint, UUID secretId,
                         boolean known) {

    static EntryField of(EntryV2.Field field) {
        boolean known = field.knownKind();
        return new EntryField(field.id(), field.kind(), field.label(), field.role(), known ? field.value() : null,
                known ? field.hint() : null, field.secret(), known);
    }
}
