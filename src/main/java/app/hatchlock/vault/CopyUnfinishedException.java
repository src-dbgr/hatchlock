package app.hatchlock.vault;

import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;

import java.util.Map;

/**
 * A conflict copy is not moved to the trash because a hot {@code -journal} file lies next to it (see
 * {@link UnfinishedTransactionException}). The app cannot open a copy to finish the change, so the message differs.
 * Contract reason {@code COPY_UNFINISHED}.
 */
public final class CopyUnfinishedException extends VaultStorageException implements Coded {

    private final String file;

    public CopyUnfinishedException(String file) {
        super("Next to the file \"" + file + "\" lies \"" + file + "-journal\" with an unfinished change. It was not"
                + " moved. If your sync service is still working, try again later; otherwise move both files yourself.");
        this.file = file;
    }

    @Override
    public Code code() {
        return Code.COPY_UNFINISHED;
    }

    @Override
    public Map<String, Object> data() {
        return Map.of("file", file);
    }
}
