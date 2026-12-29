package app.hatchlock.vault;

import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;

import java.util.Map;

/**
 * A conflict copy is not moved to the trash because it is no longer the file that was merged: a sync service may
 * have replaced it since, with changes that nobody has merged. Contract reason {@code COPY_CHANGED}.
 */
public final class CopyChangedException extends VaultStorageException implements Coded {

    private final String file;

    public CopyChangedException(String file) {
        super("The file \"" + file + "\" has changed since it was merged. It was not moved: merge it again first.");
        this.file = file;
    }

    @Override
    public Code code() {
        return Code.COPY_CHANGED;
    }

    @Override
    public Map<String, Object> data() {
        return Map.of("file", file);
    }
}
