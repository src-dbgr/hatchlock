package app.hatchlock.web;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_INT_UNALIGNED;
import static java.lang.foreign.ValueLayout.JAVA_SHORT_UNALIGNED;
import static java.nio.charset.StandardCharsets.UTF_16LE;

/**
 * Owner and access control list of a file on Windows, read with the Windows API itself
 * ({@code GetNamedSecurityInfoW}) instead of {@code AclFileAttributeView}: the JDK's view drops
 * generic access bits and every entry type it does not know (object and callback entries), so a
 * check built on it could not fail closed. Here every entry is seen as stored.
 * <p>
 * The decision itself ({@link #onlyTrustedMayWrite}) is plain Java and tested on every system;
 * reading the descriptor is tested on Windows.
 */
public final class WindowsSecurity {

    /** {@code S-1-5-18}, LocalSystem. */
    public static final byte[] SYSTEM = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    /** {@code S-1-5-32-544}, BUILTIN\Administrators. */
    public static final byte[] ADMINISTRATORS = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0};

    public static final int ACCESS_ALLOWED_ACE_TYPE = 0;
    public static final int ACCESS_DENIED_ACE_TYPE = 1;
    public static final int ACCESS_DENIED_OBJECT_ACE_TYPE = 6;
    public static final int ACCESS_DENIED_CALLBACK_ACE_TYPE = 10;
    public static final int ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE = 12;
    public static final int INHERIT_ONLY_ACE = 0x08;

    /**
     * The only rights that do not count as write: read data, read extended attributes,
     * execute, read attributes, read the security descriptor, synchronize. Every other bit
     * counts as write, including write data, append, delete, delete child, write DAC, write
     * owner, the write-attribute bits, and the generic, maximum-allowed and unknown bits.
     */
    static final int READ_ONLY_RIGHTS = 0x0001 | 0x0008 | 0x0020 | 0x0080 | 0x0002_0000 | 0x0010_0000;

    private WindowsSecurity() {
    }

    /** One access control entry as stored; {@code sid} is null for entry types without a plain SID. */
    public record Ace(int type, int flags, int mask, byte[] sid) {
    }

    /** Owner SID and the entries of the DACL; {@code aces} is null for a NULL DACL (full access for everyone). */
    public record Descriptor(byte[] owner, List<Ace> aces) {
    }

    /**
     * Whether nobody but {@code user}, SYSTEM and Administrators may write: fails closed. Entries
     * that only apply to children ({@code INHERIT_ONLY}) are skipped, deny entries only take
     * rights away and are skipped as well; any other entry type than a plain allow entry, and an
     * allow entry with any right beyond {@link #READ_ONLY_RIGHTS} for anybody else, is a refusal.
     */
    static boolean onlyTrustedMayWrite(Descriptor descriptor, byte[] user) {
        if (descriptor.aces() == null) {
            return false;
        }
        for (Ace ace : descriptor.aces()) {
            if ((ace.flags() & INHERIT_ONLY_ACE) != 0) {
                continue;
            }
            switch (ace.type()) {
                case ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE, ACCESS_DENIED_CALLBACK_ACE_TYPE,
                     ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE -> {
                    // takes rights away
                }
                case ACCESS_ALLOWED_ACE_TYPE -> {
                    boolean trusted = ace.sid() != null && (Arrays.equals(ace.sid(), user)
                            || Arrays.equals(ace.sid(), SYSTEM) || Arrays.equals(ace.sid(), ADMINISTRATORS));
                    if (!trusted && (ace.mask() & ~READ_ONLY_RIGHTS) != 0) {
                        return false;
                    }
                }
                default -> {
                    return false; // allowed-object, callback, compound or unknown: not understood, refused
                }
            }
        }
        return true;
    }

    /** Whether {@code sid} is the user, SYSTEM or Administrators. */
    static boolean isUserSystemOrAdministrators(byte[] sid, byte[] user) {
        return Arrays.equals(sid, user) || Arrays.equals(sid, SYSTEM) || Arrays.equals(sid, ADMINISTRATORS);
    }

    /**
     * The strict check for the folder that holds token files: every entry counts, also those
     * that only apply to children (they decide what a new file in it gets), and an allow entry
     * of any kind, reading included, for anybody but {@code trusted} is a refusal. Deny entries
     * only take rights away.
     */
    static boolean onlyTrustedHaveAccess(Descriptor descriptor, List<byte[]> trusted) {
        if (descriptor.aces() == null) {
            return false;
        }
        for (Ace ace : descriptor.aces()) {
            switch (ace.type()) {
                case ACCESS_DENIED_ACE_TYPE, ACCESS_DENIED_OBJECT_ACE_TYPE, ACCESS_DENIED_CALLBACK_ACE_TYPE,
                     ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE -> {
                    // takes rights away
                }
                case ACCESS_ALLOWED_ACE_TYPE -> {
                    if (ace.mask() != 0 && (ace.sid() == null || trusted.stream().noneMatch(t -> Arrays.equals(t, ace.sid())))) {
                        return false;
                    }
                }
                default -> {
                    return false;
                }
            }
        }
        return true;
    }

    // ---- native part (Windows only) ----

    private static final int SE_FILE_OBJECT = 1;
    private static final int OWNER_SECURITY_INFORMATION = 0x1;
    private static final int DACL_SECURITY_INFORMATION = 0x4;
    private static final int TOKEN_QUERY = 0x8;
    private static final int TOKEN_USER = 1;
    private static final int TOKEN_OWNER = 4;
    private static final int PROTECTED_DACL_SECURITY_INFORMATION = 0x8000_0000;
    private static final int ACL_REVISION = 2;
    private static final int OBJECT_INHERIT_ACE = 0x1;
    private static final int CONTAINER_INHERIT_ACE = 0x2;
    private static final int FILE_ALL_ACCESS = 0x001f_01ff;
    private static final int MAX_SID_BYTES = 8 + 4 * 15;

    /** Loaded on first use, so other systems never touch the Windows libraries. */
    private static final class Native {
        static final MethodHandle GET_NAMED_SECURITY_INFO;
        static final MethodHandle LOCAL_FREE;
        static final MethodHandle GET_CURRENT_PROCESS;
        static final MethodHandle OPEN_PROCESS_TOKEN;
        static final MethodHandle GET_TOKEN_INFORMATION;
        static final MethodHandle CLOSE_HANDLE;
        static final MethodHandle SET_NAMED_SECURITY_INFO;
        static final MethodHandle INITIALIZE_ACL;
        static final MethodHandle ADD_ACCESS_ALLOWED_ACE_EX;

        static {
            Linker linker = Linker.nativeLinker();
            SymbolLookup advapi = SymbolLookup.libraryLookup("advapi32", Arena.global());
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32", Arena.global());
            GET_NAMED_SECURITY_INFO = linker.downcallHandle(advapi.findOrThrow("GetNamedSecurityInfoW"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
            LOCAL_FREE = linker.downcallHandle(kernel.findOrThrow("LocalFree"), FunctionDescriptor.of(ADDRESS, ADDRESS));
            GET_CURRENT_PROCESS = linker.downcallHandle(kernel.findOrThrow("GetCurrentProcess"), FunctionDescriptor.of(ADDRESS));
            OPEN_PROCESS_TOKEN = linker.downcallHandle(advapi.findOrThrow("OpenProcessToken"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
            GET_TOKEN_INFORMATION = linker.downcallHandle(advapi.findOrThrow("GetTokenInformation"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
            CLOSE_HANDLE = linker.downcallHandle(kernel.findOrThrow("CloseHandle"), FunctionDescriptor.of(JAVA_INT, ADDRESS));
            SET_NAMED_SECURITY_INFO = linker.downcallHandle(advapi.findOrThrow("SetNamedSecurityInfoW"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS));
            INITIALIZE_ACL = linker.downcallHandle(advapi.findOrThrow("InitializeAcl"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT));
            ADD_ACCESS_ALLOWED_ACE_EX = linker.downcallHandle(advapi.findOrThrow("AddAccessAllowedAceEx"),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS));
        }
    }

    /** The SID of the user this process runs as (from its access token). */
    public static byte[] currentUser() throws IOException {
        return tokenSid(TOKEN_USER);
    }

    /**
     * The SID that this process's new files and folders get as owner (the token's default
     * owner): the user, or Administrators for an elevated administrator.
     */
    static byte[] defaultOwner() throws IOException {
        return tokenSid(TOKEN_OWNER);
    }

    /** TOKEN_USER and TOKEN_OWNER both start with a pointer to the SID. */
    private static byte[] tokenSid(int informationClass) throws IOException {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment process = (MemorySegment) Native.GET_CURRENT_PROCESS.invokeExact();
            MemorySegment tokenOut = arena.allocate(ADDRESS);
            if ((int) Native.OPEN_PROCESS_TOKEN.invokeExact(process, TOKEN_QUERY, tokenOut) == 0) {
                throw new IOException("OpenProcessToken failed");
            }
            MemorySegment token = tokenOut.get(ADDRESS, 0);
            try {
                int size = 1024;
                MemorySegment buffer = arena.allocate(size, 8);
                MemorySegment returned = arena.allocate(JAVA_INT);
                if ((int) Native.GET_TOKEN_INFORMATION.invokeExact(token, informationClass, buffer, size, returned) == 0) {
                    throw new IOException("GetTokenInformation failed");
                }
                return sid(buffer.get(ADDRESS, 0));
            } finally {
                int ignored = (int) Native.CLOSE_HANDLE.invokeExact(token);
            }
        } catch (Throwable e) {
            throw asIoException(e);
        }
    }

    /**
     * Gives a file or folder a protected DACL (nothing inherited from above, now or when the
     * parent changes later) with full access for {@code sids} only; for a folder the entries are
     * inherited by every file and folder created in it, so a new file is private from its first
     * moment.
     */
    public static void setPrivate(Path path, boolean folder, List<byte[]> sids) throws IOException {
        try (Arena arena = Arena.ofConfined()) {
            long size = 8;
            for (byte[] sid : sids) {
                size += 8 + sid.length;
            }
            size = (size + 3) & ~3L;
            MemorySegment acl = arena.allocate(size, 8);
            if ((int) Native.INITIALIZE_ACL.invokeExact(acl, (int) size, ACL_REVISION) == 0) {
                throw new IOException("InitializeAcl failed");
            }
            int inheritance = folder ? OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE : 0;
            for (byte[] sid : sids) {
                MemorySegment nativeSid = arena.allocate(sid.length, 4);
                nativeSid.copyFrom(MemorySegment.ofArray(sid));
                if ((int) Native.ADD_ACCESS_ALLOWED_ACE_EX.invokeExact(acl, ACL_REVISION, inheritance, FILE_ALL_ACCESS,
                        nativeSid) == 0) {
                    throw new IOException("AddAccessAllowedAceEx failed");
                }
            }
            MemorySegment name = arena.allocateFrom(path.toAbsolutePath().toString(), UTF_16LE);
            int status = (int) Native.SET_NAMED_SECURITY_INFO.invokeExact(name, SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, MemorySegment.NULL,
                    MemorySegment.NULL, acl, MemorySegment.NULL);
            if (status != 0) {
                throw new IOException("SetNamedSecurityInfo failed (" + status + ")");
            }
        } catch (Throwable e) {
            throw asIoException(e);
        }
    }

    /**
     * Every failure of the native part (a missing library or function, native access refused,
     * a malformed structure) becomes an IOException, so that callers treat it as "cannot be
     * trusted" or "cannot be written": they never let an unexpected error escape.
     */
    private static IOException asIoException(Throwable e) {
        if (e instanceof IOException io) {
            return io;
        }
        if (e instanceof VirtualMachineError fatal && !(e instanceof StackOverflowError)) {
            throw fatal; // out of memory: not a property of the file
        }
        return new IOException("Windows security check failed: " + e, e);
    }

    /** Owner and DACL of a file or folder (links are not followed by callers: they refuse links first). */
    public static Descriptor read(Path path) throws IOException {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment name = arena.allocateFrom(path.toAbsolutePath().toString(), UTF_16LE);
            MemorySegment ownerOut = arena.allocate(ADDRESS);
            MemorySegment daclOut = arena.allocate(ADDRESS);
            MemorySegment descriptorOut = arena.allocate(ADDRESS);
            int status = (int) Native.GET_NAMED_SECURITY_INFO.invokeExact(name, SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, ownerOut, MemorySegment.NULL, daclOut,
                    MemorySegment.NULL, descriptorOut);
            if (status != 0) {
                throw new IOException("GetNamedSecurityInfo failed (" + status + ")");
            }
            MemorySegment descriptor = descriptorOut.get(ADDRESS, 0);
            try {
                byte[] owner = sid(ownerOut.get(ADDRESS, 0));
                MemorySegment dacl = daclOut.get(ADDRESS, 0);
                return new Descriptor(owner, dacl.equals(MemorySegment.NULL) ? null : aces(dacl));
            } finally {
                MemorySegment ignored = (MemorySegment) Native.LOCAL_FREE.invokeExact(descriptor);
            }
        } catch (Throwable e) {
            throw asIoException(e);
        }
    }

    /** Parses an ACL: header (revision, size, count) and then each entry by its own size. */
    private static List<Ace> aces(MemorySegment aclPointer) throws IOException {
        MemorySegment header = aclPointer.reinterpret(8);
        int size = Short.toUnsignedInt(header.get(JAVA_SHORT_UNALIGNED, 2));
        int count = Short.toUnsignedInt(header.get(JAVA_SHORT_UNALIGNED, 4));
        if (size < 8) {
            throw new IOException("malformed ACL");
        }
        MemorySegment acl = aclPointer.reinterpret(size);
        List<Ace> aces = new ArrayList<>(count);
        long offset = 8;
        for (int i = 0; i < count; i++) {
            if (offset + 8 > size) {
                throw new IOException("malformed ACL");
            }
            int type = Byte.toUnsignedInt(acl.get(JAVA_BYTE, offset));
            int flags = Byte.toUnsignedInt(acl.get(JAVA_BYTE, offset + 1));
            int aceSize = Short.toUnsignedInt(acl.get(JAVA_SHORT_UNALIGNED, offset + 2));
            int mask = acl.get(JAVA_INT_UNALIGNED, offset + 4);
            if (aceSize < 8 || offset + aceSize > size) {
                throw new IOException("malformed ACL");
            }
            byte[] sid = null;
            if (type == ACCESS_ALLOWED_ACE_TYPE || type == ACCESS_DENIED_ACE_TYPE) {
                sid = sidWithin(acl.asSlice(offset + 8, aceSize - 8));
            }
            aces.add(new Ace(type, flags, mask, sid));
            offset += aceSize;
        }
        return aces;
    }

    private static byte[] sid(MemorySegment pointer) throws IOException {
        if (pointer.equals(MemorySegment.NULL)) {
            throw new IOException("no SID");
        }
        return sidWithin(pointer.reinterpret(MAX_SID_BYTES));
    }

    /** The SID at the start of {@code region}: 8 bytes and 4 per sub-authority. */
    private static byte[] sidWithin(MemorySegment region) throws IOException {
        if (region.byteSize() < 8) {
            throw new IOException("malformed SID");
        }
        int subAuthorities = Byte.toUnsignedInt(region.get(JAVA_BYTE, 1));
        long length = 8 + 4L * subAuthorities;
        if (subAuthorities > 15 || length > region.byteSize()) {
            throw new IOException("malformed SID");
        }
        return region.asSlice(0, length).toArray(JAVA_BYTE);
    }
}
