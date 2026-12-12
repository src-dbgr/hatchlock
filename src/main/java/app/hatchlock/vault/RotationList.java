package app.hatchlock.vault;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * The open rotation list after a re-key (concept unlock-and-recovery, 9.3): the entries whose secrets were readable
 * with the former data key and that the user has not yet checked off ("Changed at the site"), sorted by title.
 *
 * @param since when the re-key was made
 * @param items the open entries
 */
public record RotationList(Instant since, List<Item> items) {

    public RotationList {
        items = List.copyOf(items);
    }

    /** When the re-key was made and how many entries are open. */
    public record Summary(Instant since, int open) {
    }

    /**
     * One open entry, without any secret.
     *
     * @param kind        the entry's kind ({@code login}, {@code note}, ...; an unknown kind as written)
     * @param title       its title (the site of a login)
     * @param username    its username ({@code ""} if none)
     * @param url         its first website ({@code ""} if none)
     * @param password    it has a password (a login): rotate it in the vault, then at the site
     * @param generated   its current password is generated (a token), else stored or none
     * @param rotated     its current password was set after the re-key (rotated in the vault, still to be changed
     *                    at the site and checked off)
     * @param trashed     it is in the trash
     * @param readOnly    a newer Hatchlock wrote it: this version can neither rotate nor check it off
     */
    public record Item(UUID id, String kind, String title, String username, String url, boolean password,
                       boolean generated, boolean rotated, boolean trashed, boolean readOnly) {
    }
}
