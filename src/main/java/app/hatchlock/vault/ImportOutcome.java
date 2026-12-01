package app.hatchlock.vault;

import java.util.List;

/**
 * Result of {@link VaultService#importAll(List, DuplicateMode)}.
 *
 * @param imported          the new entries, in the order of the items
 * @param duplicatesSkipped items not imported because the vault already had the account
 *                          (always 0 with {@link DuplicateMode#ADD})
 */
public record ImportOutcome(List<Entry> imported, int duplicatesSkipped) {

    public ImportOutcome {
        imported = List.copyOf(imported);
    }
}
