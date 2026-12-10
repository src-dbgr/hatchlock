package app.hatchlock.bridge.host;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.Optional;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.nio.charset.StandardCharsets.UTF_16LE;

/**
 * The default values of keys under {@code HKEY_CURRENT_USER}, where Windows browsers look for native messaging hosts
 * (docs/concepts/browser-extension.md 10.2). Only the user's own hive is ever written: no administrator rights.
 */
public interface Registry {

    /** The default value of a key, if the key exists and has a string as its default value. */
    Optional<String> defaultValue(String key) throws IOException;

    /** Creates the key if needed and sets its default value. */
    void setDefaultValue(String key, String value) throws IOException;

    /** Deletes the key (it has no subkeys); nothing if it does not exist. */
    void delete(String key) throws IOException;

    /** The registry of Windows, through the Foreign Function API ({@code advapi32}). */
    static Registry windows() {
        return new WindowsRegistry();
    }

    /** Windows' registry functions; loaded on first use. */
    final class WindowsRegistry implements Registry {
        /** {@code HKEY_CURRENT_USER}, the predefined handle 0x80000001 sign-extended to 64 bits. */
        private static final MemorySegment HKEY_CURRENT_USER = MemorySegment.ofAddress(0xFFFF_FFFF_8000_0001L);
        private static final int REG_SZ = 1;
        private static final int RRF_RT_REG_SZ = 0x2;
        private static final int ERROR_FILE_NOT_FOUND = 2;
        private static final int MAX_VALUE_BYTES = 64 * 1024;

        private static final class Native {
            static final MethodHandle GET_VALUE;
            static final MethodHandle SET_KEY_VALUE;
            static final MethodHandle DELETE_KEY;

            static {
                Linker linker = Linker.nativeLinker();
                SymbolLookup advapi = SymbolLookup.libraryLookup("advapi32", Arena.global());
                GET_VALUE = linker.downcallHandle(advapi.findOrThrow("RegGetValueW"),
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
                SET_KEY_VALUE = linker.downcallHandle(advapi.findOrThrow("RegSetKeyValueW"),
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT));
                DELETE_KEY = linker.downcallHandle(advapi.findOrThrow("RegDeleteKeyW"),
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
            }
        }

        @Override
        public Optional<String> defaultValue(String key) throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment name = arena.allocateFrom(key, UTF_16LE);
                MemorySegment size = arena.allocate(JAVA_INT);
                size.set(JAVA_INT, 0, MAX_VALUE_BYTES);
                MemorySegment data = arena.allocate(MAX_VALUE_BYTES, 2);
                int status = (int) Native.GET_VALUE.invokeExact(HKEY_CURRENT_USER, name, MemorySegment.NULL,
                        RRF_RT_REG_SZ, MemorySegment.NULL, data, size);
                if (status == ERROR_FILE_NOT_FOUND) {
                    return Optional.empty();
                }
                if (status != 0) {
                    throw new IOException("RegGetValueW failed (" + status + ")");
                }
                int bytes = size.get(JAVA_INT, 0);
                String value = new String(data.asSlice(0, Math.max(0, Math.min(bytes, MAX_VALUE_BYTES)))
                        .toArray(java.lang.foreign.ValueLayout.JAVA_BYTE), UTF_16LE);
                int end = value.indexOf('\0');
                return Optional.of(end >= 0 ? value.substring(0, end) : value);
            } catch (IOException e) {
                throw e;
            } catch (Throwable e) {
                throw failure(e);
            }
        }

        @Override
        public void setDefaultValue(String key, String value) throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment name = arena.allocateFrom(key, UTF_16LE);
                MemorySegment data = arena.allocateFrom(value, UTF_16LE); // with the terminating zero
                int status = (int) Native.SET_KEY_VALUE.invokeExact(HKEY_CURRENT_USER, name, MemorySegment.NULL, REG_SZ,
                        data, (int) data.byteSize());
                if (status != 0) {
                    throw new IOException("RegSetKeyValueW failed (" + status + ")");
                }
            } catch (IOException e) {
                throw e;
            } catch (Throwable e) {
                throw failure(e);
            }
        }

        @Override
        public void delete(String key) throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment name = arena.allocateFrom(key, UTF_16LE);
                int status = (int) Native.DELETE_KEY.invokeExact(HKEY_CURRENT_USER, name);
                if (status != 0 && status != ERROR_FILE_NOT_FOUND) {
                    throw new IOException("RegDeleteKeyW failed (" + status + ")");
                }
            } catch (IOException e) {
                throw e;
            } catch (Throwable e) {
                throw failure(e);
            }
        }

        private static IOException failure(Throwable e) {
            if (e instanceof VirtualMachineError fatal && !(e instanceof StackOverflowError)) {
                throw fatal;
            }
            return new IOException("Windows registry: " + e, e);
        }
    }
}
