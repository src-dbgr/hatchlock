package app.hatchlock.vault;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.Locale;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * Keeps a file out of Time Machine, with the attribute that {@code tmutil addexclusion} sets. The attribute belongs to
 * the file: it moves along with a rename, and a file that replaces this one needs its own. Does nothing on other
 * systems.
 */
final class BackupExclusion {

    private static final String NAME = "com.apple.metadata:com_apple_backup_excludeItem";
    /** The string "com.apple.backupd" as a binary property list. */
    private static final byte[] VALUE = HexFormat.of().parseHex("62706c6973743030" + "5f1011"
            + "636f6d2e6170706c652e6261636b757064" + "08"
            + "000000000000" + "01" + "01" + "0000000000000001" + "0000000000000000" + "000000000000001c");

    private BackupExclusion() {
    }

    /** Best effort: a file in a backup costs the detection of a restored vault, nothing else. */
    static void set(Path file) {
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("mac")) {
            return;
        }
        try (Arena arena = Arena.ofConfined()) {
            int ignored = (int) Mac.SETXATTR.invokeExact(arena.allocateFrom(file.toString()), arena.allocateFrom(NAME),
                    arena.allocateFrom(JAVA_BYTE, VALUE), (long) VALUE.length, 0, 0);
        } catch (Throwable e) {
            // as if it were another system
        }
    }

    private static final class Mac {
        /** {@code int setxattr(const char *path, const char *name, const void *value, size_t size, u_int32_t position, int options)} */
        static final MethodHandle SETXATTR = Linker.nativeLinker().downcallHandle(
                Linker.nativeLinker().defaultLookup().findOrThrow("setxattr"),
                FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, JAVA_INT, JAVA_INT));
    }
}
