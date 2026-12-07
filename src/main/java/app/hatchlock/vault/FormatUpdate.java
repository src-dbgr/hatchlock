package app.hatchlock.vault;

import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/**
 * The update of a vault to the current format by the last unlock, told to the user once
 * ("Vault updated. A copy of the previous version was saved in …").
 *
 * @param fromFormat the format before
 * @param backup     the verified copy of the vault from before the update (in the format it had); for an
 *                   update over several formats (5 to 6 to 7) the copy of the original file, the only one
 *                   the state record lists (the format 6 file in between is made from it and verified)
 * @param movedNotes the titles of the entries whose notes the update to format 7 moved into a hidden
 *                   field "Notes", because the entry would otherwise not leave room for later changes
 *                   (docs/vault-format-7.md, section 20, step 3); usually empty
 */
public record FormatUpdate(int fromFormat, Path backup, List<String> movedNotes) {

    public FormatUpdate {
        Objects.requireNonNull(backup, "backup");
        movedNotes = List.copyOf(movedNotes);
    }

    public FormatUpdate(int fromFormat, Path backup) {
        this(fromFormat, backup, List.of());
    }
}
