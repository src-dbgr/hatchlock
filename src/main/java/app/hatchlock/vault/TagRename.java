package app.hatchlock.vault;

import java.util.List;

/**
 * The result of renaming a tag on every entry ({@link VaultService#renameTag}): the new name as written, how
 * many entries were rewritten, and the titles of the entries that have the tag but were left as they are
 * (read-only, the byte limit or the largest revision).
 */
public record TagRename(String tag, int changed, List<String> skipped) {

    public TagRename {
        skipped = List.copyOf(skipped);
    }
}
