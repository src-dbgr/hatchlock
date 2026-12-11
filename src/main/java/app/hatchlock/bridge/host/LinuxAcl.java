package app.hatchlock.bridge.host;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.file.Path;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * Whether a file or folder on Linux has a POSIX access control list ({@code setfacl}), which the JDK does not show:
 * with one, the group bits of the mode are the ACL's mask, so a group write bit may stand for named users or groups
 * as well as the owning group. Read as the extended attributes {@code system.posix_acl_access} and (folders)
 * {@code system.posix_acl_default} with {@code lgetxattr} through the Foreign Function API, not following links.
 * Fails closed: any answer but "no such attribute" or "attributes not supported" counts as an ACL.
 */
final class LinuxAcl {

    static final int ENODATA = 61;
    static final int EOPNOTSUPP = 95;

    private LinuxAcl() {
    }

    private static final class Native {
        static final StructLayout CAPTURED = Linker.Option.captureStateLayout();
        static final VarHandle ERRNO = CAPTURED.varHandle(MemoryLayout.PathElement.groupElement("errno"));
        static final MethodHandle LGETXATTR = Linker.nativeLinker().downcallHandle(
                Linker.nativeLinker().defaultLookup().findOrThrow("lgetxattr"),
                FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG),
                Linker.Option.captureCallState("errno"));
    }

    /** Whether {@code path} has an access or default ACL; true if that cannot be told. */
    static boolean present(Path path) {
        return has(path, "system.posix_acl_access") || has(path, "system.posix_acl_default");
    }

    private static boolean has(Path path, String name) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment state = arena.allocate(Native.CAPTURED);
            long size = (long) Native.LGETXATTR.invokeExact(state, arena.allocateFrom(path.toString()),
                    arena.allocateFrom(name), MemorySegment.NULL, 0L);
            if (size >= 0) {
                return true;
            }
            int errno = (int) Native.ERRNO.get(state, 0L);
            return errno != ENODATA && errno != EOPNOTSUPP;
        } catch (Throwable e) {
            if (e instanceof VirtualMachineError fatal && !(e instanceof StackOverflowError)) {
                throw fatal;
            }
            return true;
        }
    }
}
