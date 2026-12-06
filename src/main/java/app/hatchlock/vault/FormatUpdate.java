package app.hatchlock.vault;

import java.nio.file.Path;

/**
 * The update of a vault to the current format by the last unlock, told to the user once
 * ("Vault updated. A copy of the previous version was saved in …").
 *
 * @param fromFormat the format before
 * @param backup     the verified copy of the vault from before the update
 */
public record FormatUpdate(int fromFormat, Path backup) {
}
