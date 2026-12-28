package app.hatchlock.web;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/**
 * The addresses the web app listens on (docs/concepts/unlock-and-recovery.md, section 6.2). The
 * browser opens {@code http://localhost:<port>}, and a browser may resolve {@code localhost} to
 * {@code ::1} first: if the app held only {@code 127.0.0.1:P}, any local process could take
 * {@code [::1]:P} and receive the first page load (with the token in its fragment) and every API
 * request. So the app holds both loopback addresses on one port.
 * <ul>
 *   <li><b>Decided before binding, never from a bind error.</b> The JDK reports "address in use"
 *       and "address not available" alike, so a failed bind is never read as "no IPv6". Only on
 *       Linux does a probe decide once, at start, whether the system has an IPv6 loopback.</li>
 *   <li><b>Both, or no start.</b> Where {@code ::1} exists (always on macOS and Windows), any
 *       failure of the second bind closes the first and tries a new port; after
 *       {@value #ATTEMPTS} attempts web mode does not start. There is never an IPv4-only start
 *       in this branch, whatever the error.</li>
 *   <li><b>IPv4 only</b> just on Linux without any IPv6 stack ({@code /proc/net/if_inet6}
 *       absent), where {@code ::1} cannot appear without a reboot. An IPv6 stack whose loopback
 *       has no {@code ::1} (it could appear while the app runs) refuses web mode, and so does
 *       {@code java.net.preferIPv4Stack=true}, under which no probe can be trusted.</li>
 *   <li>Never a wildcard address. Exclusive binds on Windows come from the JDK's default
 *       ({@code sun.net.useExclusiveBind}), which nothing here changes.</li>
 * </ul>
 */
final class LoopbackListeners {

    /** Ports tried before web mode gives up ("Could not find a free address"). */
    static final int ATTEMPTS = 10;

    private LoopbackListeners() {
    }

    /** Which addresses to hold. */
    enum Plan {
        /** {@code 127.0.0.1:P} and {@code [::1]:P}; {@code hosts=127.0.0.1,::1}. */
        DUAL(InstanceFile.HOSTS_DUAL),
        /** {@code 127.0.0.1:P} only (Linux without any IPv6 stack); {@code hosts=127.0.0.1}. */
        IPV4_ONLY(InstanceFile.HOSTS_IPV4);

        private final String hosts;

        Plan(String hosts) {
            this.hosts = hosts;
        }

        /** The {@code hosts=} line of the instance file. */
        String hosts() {
            return hosts;
        }
    }

    /** What the plan is decided from; tests replace it. */
    interface Platform {
        /** {@code os.name} */
        String osName();

        /** {@code java.net.preferIPv4Stack}, null if not set. */
        String preferIPv4Stack();

        /** Linux probe: a bind of {@code [::1]:0} succeeds (the socket is closed again at once). */
        boolean ipv6LoopbackBindable();

        /** Linux: {@code /proc/net/if_inet6} exists, i.e. the kernel has an IPv6 stack. */
        boolean ipv6StackPresent();

        Platform SYSTEM = new Platform() {
            @Override
            public String osName() {
                return System.getProperty("os.name", "");
            }

            @Override
            public String preferIPv4Stack() {
                return System.getProperty("java.net.preferIPv4Stack");
            }

            @Override
            public boolean ipv6LoopbackBindable() {
                try (ServerSocket socket = new ServerSocket()) {
                    socket.bind(new InetSocketAddress(ipv6Loopback(), 0));
                    return true;
                } catch (IOException | RuntimeException e) {
                    return false;
                }
            }

            @Override
            public boolean ipv6StackPresent() {
                return Files.exists(Path.of("/proc/net/if_inet6"));
            }
        };
    }

    /**
     * Steps 1 to 3 of section 6.2: which addresses to hold, decided before any bind. The probe
     * runs on Linux only; macOS and Windows always take both addresses.
     *
     * @throws WebModeRefusedException for {@code preferIPv4Stack}, or a Linux IPv6 stack without {@code ::1}
     */
    static Plan plan(Platform platform) throws WebModeRefusedException {
        // the JDK reads the property as on for "true" in any case
        if (platform.preferIPv4Stack() != null && Boolean.parseBoolean(platform.preferIPv4Stack())) {
            throw new WebModeRefusedException(ExplanationPage.IPV4_ONLY_JAVA, null);
        }
        if (!isLinux(platform.osName()) || platform.ipv6LoopbackBindable()) {
            return Plan.DUAL;
        }
        if (!platform.ipv6StackPresent()) {
            return Plan.IPV4_ONLY; // no IPv6 stack: ::1 cannot appear without a reboot
        }
        throw new WebModeRefusedException(ExplanationPage.IPV6_LOOPBACK_MISSING, null);
    }

    /**
     * The IPv4-only case of step 3, also asked by a starter before it hands off to an instance
     * whose file says {@code hosts=127.0.0.1} (section 6.6, step 5): Linux, no IPv6 stack
     * ({@code /proc/net/if_inet6} absent) and {@code [::1]:0} cannot be bound, so {@code ::1}
     * cannot appear without a reboot. False on every other system.
     */
    static boolean ipv6LoopbackAbsentForGood(Platform platform) {
        return isLinux(platform.osName()) && !platform.ipv6StackPresent() && !platform.ipv6LoopbackBindable();
    }

    static boolean isLinux(String osName) {
        return osName != null && osName.toLowerCase(Locale.ROOT).startsWith("linux");
    }

    /** Creates a server bound to an address (the real one: {@link HttpServer#create}); tests replace it. */
    @FunctionalInterface
    interface Binder {
        HttpServer bind(InetSocketAddress address) throws IOException;

        Binder SYSTEM = address -> HttpServer.create(address, 0);
    }

    /**
     * The bound listeners: the IPv4 one first, then the IPv6 one (for {@link Plan#DUAL}), all on
     * {@code port}. Each has its constant listener string ({@link SessionToken#listener}).
     */
    record Bound(List<Listener> listeners, int port, Plan plan) {
        String hosts() {
            return plan.hosts();
        }
    }

    /** A bound server and the fixed text of its address for challenge v2. */
    record Listener(HttpServer server, String address) {
    }

    /**
     * Step 2 (or the IPv4-only branch of step 3): binds {@code 127.0.0.1:0}, the system picks
     * {@code P}, then binds {@code [::1]:P}. Any failure of the second bind closes the first and
     * tries again with a new port.
     *
     * @throws WebModeRefusedException ({@link ExplanationPage#NO_FREE_ADDRESS}) after {@value #ATTEMPTS} failed attempts
     */
    static Bound bind(Plan plan, Binder binder) throws WebModeRefusedException {
        IOException last = null;
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            HttpServer ipv4;
            try {
                ipv4 = binder.bind(new InetSocketAddress(ipv4Loopback(), 0));
            } catch (IOException | RuntimeException e) {
                last = e instanceof IOException io ? io : new IOException(e);
                continue;
            }
            int port = ipv4.getAddress().getPort();
            Listener first = new Listener(ipv4, SessionToken.listener(false, port));
            if (plan == Plan.IPV4_ONLY) {
                return new Bound(List.of(first), port, plan);
            }
            try {
                HttpServer ipv6 = binder.bind(new InetSocketAddress(ipv6Loopback(), port));
                return new Bound(List.of(first, new Listener(ipv6, SessionToken.listener(true, port))), port, plan);
            } catch (IOException | RuntimeException e) {
                // whatever the error (taken by someone else, or not available): never IPv4 only here
                last = e instanceof IOException io ? io : new IOException(e);
                release(ipv4);
            }
        }
        throw new WebModeRefusedException(ExplanationPage.NO_FREE_ADDRESS, last);
    }

    /**
     * Closes a bound server that may never have been started. The JDK's {@link HttpServer#stop}
     * releases the address only of a started server: an unstarted one keeps its socket open. So
     * it is started first; it has no context yet, and it is stopped at once.
     */
    static void release(HttpServer server) {
        try {
            server.start();
        } catch (IllegalStateException alreadyStarted) {
            // started before: stop releases it
        }
        server.stop(0);
    }

    /** Decides and binds with the real system. */
    static Bound open() throws WebModeRefusedException {
        return bind(plan(Platform.SYSTEM), Binder.SYSTEM);
    }

    static InetAddress ipv4Loopback() {
        try {
            return InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    static InetAddress ipv6Loopback() {
        try {
            return InetAddress.getByAddress(new byte[] {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }
}
