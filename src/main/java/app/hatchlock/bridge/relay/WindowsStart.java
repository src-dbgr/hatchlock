package app.hatchlock.bridge.relay;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.nio.charset.StandardCharsets.UTF_16LE;

/**
 * The detached start on Windows through the Foreign Function API (docs/concepts/browser-extension.md 3.3, review
 * finding N6). Browsers end a native host together with its Job object (Firefox kills the Job, and its children
 * survive only with {@code CREATE_BREAKAWAY_FROM_JOB}), so the app is started with
 * {@code CreateProcessW(lpApplicationName = the launcher's absolute path, the command line = the path quoted by the
 * rules of CommandLineToArgvW, no arguments)} and {@code CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS |
 * CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT}, no handles inherited, no standard handles, the home folder
 * as working folder and the cleaned environment. If the Job object does not allow a breakaway (the call fails with
 * access denied), {@code ShellExecuteExW} on the launcher's path asks the shell to start it, outside the Job. If that
 * fails too, the extension says "Start Hatchlock from the Start menu". Windows x64 only (the packages are x64).
 */
final class WindowsStart {

    static final int CREATE_BREAKAWAY_FROM_JOB = 0x0100_0000;
    static final int DETACHED_PROCESS = 0x0000_0008;
    static final int CREATE_NEW_PROCESS_GROUP = 0x0000_0200;
    static final int CREATE_UNICODE_ENVIRONMENT = 0x0000_0400;
    static final int FLAGS = CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
            | CREATE_UNICODE_ENVIRONMENT;
    static final int ERROR_ACCESS_DENIED = 5;
    static final int STARTF_USESTDHANDLES = 0x100;
    static final int SEE_MASK_NOASYNC = 0x100;
    static final int SEE_MASK_FLAG_NO_UI = 0x400;
    static final int SW_SHOWNORMAL = 1;

    /** sizeof(STARTUPINFOW), sizeof(PROCESS_INFORMATION), sizeof(SHELLEXECUTEINFOW) on x64. */
    static final int STARTUPINFO_SIZE = 104;
    static final int PROCESS_INFORMATION_SIZE = 24;
    static final int SHELLEXECUTEINFO_SIZE = 112;

    private WindowsStart() {
    }

    /**
     * {@code path} quoted as one argument by the rules of {@code CommandLineToArgvW}: in double quotes, a quote
     * escaped by a backslash, and backslashes doubled where they come before a quote (also the closing one).
     */
    static String quote(String path) {
        StringBuilder out = new StringBuilder("\"");
        int backslashes = 0;
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == '\\') {
                backslashes++;
                continue;
            }
            if (c == '"') {
                out.append("\\".repeat(backslashes * 2 + 1)).append('"');
            } else {
                out.append("\\".repeat(backslashes)).append(c);
            }
            backslashes = 0;
        }
        out.append("\\".repeat(backslashes * 2)).append('"');
        return out.toString();
    }

    /**
     * The environment block of {@code CreateProcessW} with {@code CREATE_UNICODE_ENVIRONMENT}: {@code NAME=value}
     * strings sorted by name without regard to case, each ended by a zero, and one more zero at the end.
     */
    static String environmentBlock(Map<String, String> environment) {
        Map<String, String> sorted = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        sorted.putAll(environment);
        StringBuilder block = new StringBuilder();
        for (Map.Entry<String, String> entry : sorted.entrySet()) {
            if (entry.getKey().isEmpty() || entry.getKey().indexOf('=') >= 0 || entry.getKey().indexOf('\0') >= 0
                    || entry.getValue().indexOf('\0') >= 0) {
                continue;
            }
            block.append(entry.getKey()).append('=').append(entry.getValue()).append('\0');
        }
        if (block.isEmpty()) {
            block.append('\0');
        }
        return block.append('\0').toString();
    }

    /** Loaded on first use, so other systems never touch the Windows libraries. */
    private static final class Native {
        static final StructLayout CAPTURED = Linker.Option.captureStateLayout();
        static final VarHandle LAST_ERROR = CAPTURED.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
        static final MethodHandle CREATE_PROCESS;
        static final MethodHandle CLOSE_HANDLE;
        static final MethodHandle SHELL_EXECUTE_EX;

        static {
            Linker linker = Linker.nativeLinker();
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32", Arena.global());
            SymbolLookup shell = SymbolLookup.libraryLookup("shell32", Arena.global());
            CREATE_PROCESS = linker.downcallHandle(kernel.findOrThrow("CreateProcessW"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS,
                            ADDRESS, ADDRESS, ADDRESS),
                    Linker.Option.captureCallState("GetLastError"));
            CLOSE_HANDLE = linker.downcallHandle(kernel.findOrThrow("CloseHandle"), FunctionDescriptor.of(JAVA_INT, ADDRESS));
            SHELL_EXECUTE_EX = linker.downcallHandle(shell.findOrThrow("ShellExecuteExW"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS));
        }
    }

    /** Starts {@code launcher} detached; false if neither way worked. */
    static boolean start(Path launcher, Map<String, String> environment, Path home) {
        try {
            int error = createProcess(launcher, environment, home);
            if (error == 0) {
                return true;
            }
            if (error != ERROR_ACCESS_DENIED) {
                return false;
            }
            return shellExecute(launcher, home); // the Job object does not allow a breakaway
        } catch (Throwable e) {
            if (e instanceof VirtualMachineError fatal && !(e instanceof StackOverflowError)) {
                throw fatal;
            }
            return false;
        }
    }

    /** @return 0 on success, else the error of {@code CreateProcessW} */
    private static int createProcess(Path launcher, Map<String, String> environment, Path home) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment application = arena.allocateFrom(launcher.toString(), UTF_16LE);
            MemorySegment commandLine = arena.allocateFrom(quote(launcher.toString()), UTF_16LE); // writable copy
            MemorySegment block = arena.allocateFrom(environmentBlock(environment), UTF_16LE);
            MemorySegment directory = arena.allocateFrom(home.toString(), UTF_16LE);
            MemorySegment startup = arena.allocate(STARTUPINFO_SIZE, 8); // zeroed: no standard handles
            startup.set(JAVA_INT, 0, STARTUPINFO_SIZE);
            startup.set(JAVA_INT, 60, STARTF_USESTDHANDLES); // dwFlags; hStdInput, hStdOutput, hStdError stay NULL
            MemorySegment information = arena.allocate(PROCESS_INFORMATION_SIZE, 8);
            MemorySegment state = arena.allocate(Native.CAPTURED);
            int ok = (int) Native.CREATE_PROCESS.invokeExact(state, application, commandLine, MemorySegment.NULL,
                    MemorySegment.NULL, 0, FLAGS, block, directory, startup, information);
            if (ok == 0) {
                int error = (int) Native.LAST_ERROR.get(state, 0L);
                return error == 0 ? -1 : error;
            }
            closeHandle(information.get(ADDRESS, 0));
            closeHandle(information.get(ADDRESS, 8));
            return 0;
        }
    }

    private static boolean shellExecute(Path launcher, Path home) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment info = arena.allocate(SHELLEXECUTEINFO_SIZE, 8);
            info.set(JAVA_INT, 0, SHELLEXECUTEINFO_SIZE);
            info.set(JAVA_INT, 4, SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI);
            info.set(ADDRESS, 16, arena.allocateFrom("open", UTF_16LE));
            info.set(ADDRESS, 24, arena.allocateFrom(launcher.toString(), UTF_16LE));
            info.set(ADDRESS, 40, arena.allocateFrom(home.toString(), UTF_16LE));
            info.set(JAVA_INT, 48, SW_SHOWNORMAL);
            int ok = (int) Native.SHELL_EXECUTE_EX.invokeExact(info);
            MemorySegment process = info.get(ADDRESS, 104);
            if (!process.equals(MemorySegment.NULL)) {
                closeHandle(process);
            }
            return ok != 0;
        }
    }

    private static void closeHandle(MemorySegment handle) throws Throwable {
        if (!handle.equals(MemorySegment.NULL)) {
            int ignored = (int) Native.CLOSE_HANDLE.invokeExact(handle);
        }
    }
}
