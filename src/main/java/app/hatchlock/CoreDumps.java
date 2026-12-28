package app.hatchlock;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.OptionalInt;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * Keeps the memory of this process, and with it every key it holds, out of core dumps, through the Foreign
 * Function API at the start of every process that may hold a key (the hardened app and {@code hatch} JVM, the
 * relay):
 * <ul>
 *   <li><b>Linux:</b> {@code prctl(PR_SET_DUMPABLE, 0)}: the kernel writes no core dump of this process, whatever
 *       the signal or the {@code core_pattern} (a crash handler such as systemd-coredump included), and other
 *       processes of the same user without {@code CAP_SYS_PTRACE} can no longer {@code ptrace} it or read
 *       {@code /proc/<pid>/mem}. In addition {@code setrlimit(RLIMIT_CORE, {0, 0})}.</li>
 *   <li><b>macOS:</b> {@code setrlimit(RLIMIT_CORE, {0, 0})}: no core file in {@code /cores} from any signal.
 *       {@code ptrace(PT_DENY_ATTACH)} is not used: it has nothing to do with core dumps, it only refuses a later
 *       {@code ptrace} attach and leaves the task port (through which a debugger or another process reads memory)
 *       open, and it is a well-known anti-debugging trick that is easy to get around. Keeping other processes out
 *       of the memory on macOS is the hardened runtime of a signed app (concept 11 and 15.2).</li>
 *   <li><b>Windows:</b> nothing (see {@link #prevent()}).</li>
 * </ul>
 * The JVM flag {@code -XX:-CreateCoredumpOnCrash} only stops the JVM from asking for a dump when it crashes itself
 * (it handles {@code SIGQUIT} as a thread dump, and a {@code SIGSEGV} goes into its crash handler); these calls also
 * cover the signals it leaves to their default action: {@code SIGABRT} (also {@code abort()} in native code, such as
 * SQLite's heap checks), {@code SIGSYS}, {@code SIGTRAP}, {@code SIGXCPU}, and a crash inside the JVM's own error
 * handler.
 * <p>
 * The hard limit is lowered as well, so nothing in the process can raise it again; programs this process starts
 * (the browser opener, and on Linux the browser itself when {@code xdg-open} starts it) inherit the limit, the
 * "not dumpable" state ends at their {@code exec}. A failure stops nothing: it is returned, and the caller shows it.
 */
public final class CoreDumps {

    static final int PR_GET_DUMPABLE = 3;
    static final int PR_SET_DUMPABLE = 4;
    /** {@code RLIMIT_CORE} on Linux (every 64-bit architecture) and on macOS. */
    static final int RLIMIT_CORE = 4;

    /** The outcome: which system it ran on and every step that failed (empty: all applied and read back). */
    public record Result(String system, List<String> failures) {

        public Result {
            failures = List.copyOf(failures);
        }

        /** Whether core dumps are off as intended, or nothing was to be done on this system. */
        public boolean ok() {
            return failures.isEmpty();
        }

        /** One line for the user, or empty if all went well. */
        public String warning() {
            return ok() ? "" : "Warning: core dumps could not be turned off on " + system + " ("
                    + String.join("; ", failures) + "). If this process crashes, its memory, keys included, may be"
                    + " written to disk.";
        }
    }

    private CoreDumps() {
    }

    /**
     * Turns core dumps off for this process, as far as this system allows, and reads the result back. Never throws
     * (but a {@link VirtualMachineError} other than a stack overflow).
     * <p>
     * Windows has no per-process switch that a program may set for itself: crash dumps there come from Windows
     * Error Reporting, if a crash ever gets past the JVM's own handler (for example where an administrator
     * configured {@code LocalDumps}, or a registered debugger such as ProcDump), and its only exclusion,
     * {@code WerAddExcludedApplication}, is a lasting registry setting for every process of that name, which a
     * program should not write behind the user's back. The JVM handles its own crashes
     * ({@code -XX:-CreateCoredumpOnCrash}: no minidump), and other processes of the same user can read the memory
     * of this one on Windows anyway (process DACLs are deferred, concept 11). So nothing is done there.
     */
    public static Result prevent() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.startsWith("linux")) {
            return apply("Linux", true);
        }
        if (os.startsWith("mac")) {
            return apply("macOS", false);
        }
        return new Result(System.getProperty("os.name", "unknown"), List.of());
    }

    private static Result apply(String system, boolean linux) {
        List<String> failures = new ArrayList<>();
        if (ADDRESS.byteSize() != 8) {
            return new Result(system, List.of("not a 64-bit system"));
        }
        if (linux) {
            step(failures, "prctl(PR_SET_DUMPABLE)", () -> {
                int errno = Native.prctl(PR_SET_DUMPABLE);
                if (errno != 0) {
                    return "errno " + errno;
                }
                OptionalInt dumpable = dumpable();
                return dumpable.isPresent() && dumpable.getAsInt() == 0 ? null : "still dumpable";
            });
        }
        step(failures, "setrlimit(RLIMIT_CORE)", () -> {
            int errno = Native.setCoreLimitZero();
            if (errno != 0) {
                return "errno " + errno;
            }
            long[] limit = Native.coreLimit();
            return limit != null && limit[0] == 0 && limit[1] == 0 ? null : "limit not 0";
        });
        return new Result(system, failures);
    }

    private interface Step {
        /** @return null if it worked, else why not */
        String run() throws Throwable;
    }

    private static void step(List<String> failures, String name, Step step) {
        String failure;
        try {
            failure = step.run();
        } catch (Throwable e) {
            if (e instanceof VirtualMachineError fatal && !(e instanceof StackOverflowError)) {
                throw fatal;
            }
            // e.g. IllegalCallerException without native access, a missing symbol, an unsupported linker
            Throwable cause = e instanceof ExceptionInInitializerError && e.getCause() != null ? e.getCause() : e;
            failure = cause.getClass().getSimpleName();
        }
        if (failure != null) {
            failures.add(name + ": " + failure);
        }
    }

    /** Linux: {@code prctl(PR_GET_DUMPABLE)} (0: not dumpable), empty elsewhere or if it cannot be read. */
    static OptionalInt dumpable() {
        try {
            int value = Native.prctlGet(PR_GET_DUMPABLE);
            return value < 0 ? OptionalInt.empty() : OptionalInt.of(value);
        } catch (Throwable e) {
            if (e instanceof VirtualMachineError fatal && !(e instanceof StackOverflowError)) {
                throw fatal;
            }
            return OptionalInt.empty();
        }
    }

    /** Linux and macOS: {@code RLIMIT_CORE} as {soft, hard}, null if it cannot be read. */
    static long[] coreLimit() {
        try {
            return Native.coreLimit();
        } catch (Throwable e) {
            if (e instanceof VirtualMachineError fatal && !(e instanceof StackOverflowError)) {
                throw fatal;
            }
            return null;
        }
    }

    /** The native calls, linked on first use (only on Linux and macOS). */
    private static final class Native {
        private static final Linker LINKER = Linker.nativeLinker();
        private static final StructLayout CAPTURED = Linker.Option.captureStateLayout();
        private static final VarHandle ERRNO = CAPTURED.varHandle(MemoryLayout.PathElement.groupElement("errno"));
        /** {@code struct rlimit}: {@code rlim_t} is 64 bits on 64-bit Linux and on macOS. */
        private static final StructLayout RLIMIT = MemoryLayout.structLayout(
                JAVA_LONG.withName("rlim_cur"), JAVA_LONG.withName("rlim_max"));
        private static final MethodHandle SETRLIMIT = LINKER.downcallHandle(
                LINKER.defaultLookup().findOrThrow("setrlimit"),
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS), Linker.Option.captureCallState("errno"));
        private static final MethodHandle GETRLIMIT = LINKER.downcallHandle(
                LINKER.defaultLookup().findOrThrow("getrlimit"),
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS), Linker.Option.captureCallState("errno"));

        /** {@code int prctl(int option, ...)}: variadic, called with four {@code unsigned long} arguments. */
        private static final class Prctl {
            static final MethodHandle PRCTL = LINKER.downcallHandle(
                    LINKER.defaultLookup().findOrThrow("prctl"),
                    FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG),
                    Linker.Option.firstVariadicArg(1), Linker.Option.captureCallState("errno"));
        }

        /** {@code prctl(option, 0, 0, 0, 0)}; 0 or the errno. */
        static int prctl(int option) throws Throwable {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment state = arena.allocate(CAPTURED);
                int result = (int) Prctl.PRCTL.invokeExact(state, option, 0L, 0L, 0L, 0L);
                return result == 0 ? 0 : errno(state);
            }
        }

        /** {@code prctl(option, 0, 0, 0, 0)}'s result, -1 on failure. */
        static int prctlGet(int option) throws Throwable {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment state = arena.allocate(CAPTURED);
                return (int) Prctl.PRCTL.invokeExact(state, option, 0L, 0L, 0L, 0L);
            }
        }

        /** {@code setrlimit(RLIMIT_CORE, {0, 0})}; 0 or the errno. */
        static int setCoreLimitZero() throws Throwable {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment state = arena.allocate(CAPTURED);
                MemorySegment limit = arena.allocate(RLIMIT); // zeroed: {0, 0}
                int result = (int) SETRLIMIT.invokeExact(state, RLIMIT_CORE, limit);
                return result == 0 ? 0 : errno(state);
            }
        }

        /** {@code getrlimit(RLIMIT_CORE)} as {soft, hard}, null on failure. */
        static long[] coreLimit() throws Throwable {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment state = arena.allocate(CAPTURED);
                MemorySegment limit = arena.allocate(RLIMIT);
                int result = (int) GETRLIMIT.invokeExact(state, RLIMIT_CORE, limit);
                if (result != 0) {
                    return null;
                }
                return new long[]{limit.get(JAVA_LONG, 0), limit.get(JAVA_LONG, 8)};
            }
        }

        private static int errno(MemorySegment state) {
            int errno = (int) ERRNO.get(state, 0L);
            return errno == 0 ? -1 : errno;
        }
    }
}
