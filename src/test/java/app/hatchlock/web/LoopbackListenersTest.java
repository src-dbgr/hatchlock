package app.hatchlock.web;

import app.hatchlock.web.LoopbackListeners.Binder;
import app.hatchlock.web.LoopbackListeners.Bound;
import app.hatchlock.web.LoopbackListeners.Plan;
import app.hatchlock.web.LoopbackListeners.Platform;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.SocketException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The bind cases of docs/concepts/unlock-and-recovery.md, section 6.2: decided before binding,
 * both loopback addresses or no start, IPv4 only just on Linux without any IPv6 stack, exclusive
 * binds, never a wildcard.
 */
class LoopbackListenersTest {

    private static final String OS = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);

    private final List<HttpServer> servers = new ArrayList<>();
    private final List<ServerSocket> sockets = new ArrayList<>();

    @AfterEach
    void stop() throws IOException {
        servers.forEach(LoopbackListeners::release);
        for (ServerSocket socket : sockets) {
            socket.close();
        }
    }

    /** A platform for {@link LoopbackListeners#plan}; a probe that must not run fails the test. */
    private static Platform platform(String os, String preferIPv4Stack, Boolean bindable, Boolean stack) {
        return new Platform() {
            @Override
            public String osName() {
                return os;
            }

            @Override
            public String preferIPv4Stack() {
                return preferIPv4Stack;
            }

            @Override
            public boolean ipv6LoopbackBindable() {
                assertNotNull(bindable, "no probe on " + os);
                return bindable;
            }

            @Override
            public boolean ipv6StackPresent() {
                assertNotNull(stack, "not asked");
                return stack;
            }
        };
    }

    private static ExplanationPage refusal(Platform platform) {
        return assertThrows(WebModeRefusedException.class, () -> LoopbackListeners.plan(platform)).page();
    }

    @Test
    void macOsAndWindowsAlwaysTakeBothAddressesWithoutAProbe() throws Exception {
        for (String os : List.of("Mac OS X", "Windows 11", "Windows Server 2025")) {
            assertEquals(Plan.DUAL, LoopbackListeners.plan(platform(os, null, null, null)), os);
            assertEquals(Plan.DUAL, LoopbackListeners.plan(platform(os, "false", null, null)), os);
        }
    }

    @Test
    void onLinuxTheProbeDecides() throws Exception {
        assertEquals(Plan.DUAL, LoopbackListeners.plan(platform("Linux", null, true, null)), "::1 exists");
        assertEquals(Plan.IPV4_ONLY, LoopbackListeners.plan(platform("Linux", null, false, false)),
                "no IPv6 stack at all: ::1 cannot appear without a reboot");
        assertEquals(ExplanationPage.IPV6_LOOPBACK_MISSING, refusal(platform("Linux", null, false, true)),
                "an IPv6 stack whose loopback has no ::1: it could appear later and be taken");
    }

    /** A starter's question before a hand-off to {@code hosts=127.0.0.1} (6.6, step 5) is the instance's IPv4-only case. */
    @Test
    void theStarterAsksTheSameProbe() throws Exception {
        assertTrue(LoopbackListeners.ipv6LoopbackAbsentForGood(platform("Linux", null, false, false)));
        assertEquals(Plan.IPV4_ONLY, LoopbackListeners.plan(platform("Linux", null, false, false)));
        assertFalse(LoopbackListeners.ipv6LoopbackAbsentForGood(platform("Linux", null, null, true)), "an IPv6 stack");
        assertFalse(LoopbackListeners.ipv6LoopbackAbsentForGood(platform("Linux", null, true, false)), "::1 bindable");
        for (String os : List.of("Mac OS X", "Windows 11")) {
            assertFalse(LoopbackListeners.ipv6LoopbackAbsentForGood(platform(os, null, null, null)), "no probe on " + os);
        }
    }

    @Test
    void anIpv4OnlyJavaSettingRefusesWebModeEverywhere() {
        for (String os : List.of("Linux", "Mac OS X", "Windows 11")) {
            for (String value : List.of("true", "TRUE", "True")) {
                assertEquals(ExplanationPage.IPV4_ONLY_JAVA, refusal(platform(os, value, true, true)), os + " " + value);
            }
        }
    }

    @Test
    void theRealProbeRunsOnLinuxOnly() throws Exception {
        if (!LoopbackListeners.isLinux(System.getProperty("os.name"))) {
            // macOS and Windows: skipped, ::1 is always there and the dual branch is always taken
            assertEquals(Plan.DUAL, LoopbackListeners.plan(new Platform() {
                @Override
                public String osName() {
                    return System.getProperty("os.name");
                }

                @Override
                public String preferIPv4Stack() {
                    return null;
                }

                @Override
                public boolean ipv6LoopbackBindable() {
                    throw new AssertionError("no probe outside Linux");
                }

                @Override
                public boolean ipv6StackPresent() {
                    throw new AssertionError("no probe outside Linux");
                }
            }));
            return;
        }
        boolean bindable = Platform.SYSTEM.ipv6LoopbackBindable();
        boolean stack = Platform.SYSTEM.ipv6StackPresent();
        assertEquals(stack, java.nio.file.Files.exists(Path.of("/proc/net/if_inet6")));
        if (bindable) {
            assertTrue(stack, "::1 needs an IPv6 stack");
            assertEquals(Plan.DUAL, LoopbackListeners.plan(Platform.SYSTEM));
        }
    }

    // ---- binding ----

    /** The real binder, keeping what it bound for the clean-up. */
    private HttpServer bindReal(InetSocketAddress address) throws IOException {
        HttpServer server = HttpServer.create(address, 0);
        servers.add(server);
        return server;
    }

    private Bound dual(Binder binder) throws IOException {
        try {
            return LoopbackListeners.bind(Plan.DUAL, binder);
        } catch (WebModeRefusedException e) {
            assumeTrue(false, "no IPv6 loopback here: " + e.getCause());
            throw e;
        }
    }

    @Test
    void bothLoopbackAddressesOnOnePortNeverAWildcard() throws Exception {
        Bound bound = dual(this::bindReal);
        assertEquals(InstanceFile.HOSTS_DUAL, bound.hosts());
        assertEquals(2, bound.listeners().size());
        assertEquals(List.of("127.0.0.1:" + bound.port(), "[::1]:" + bound.port()),
                bound.listeners().stream().map(LoopbackListeners.Listener::address).toList(), "the constant A strings");
        for (LoopbackListeners.Listener listener : bound.listeners()) {
            InetSocketAddress address = listener.server().getAddress();
            assertEquals(bound.port(), address.getPort());
            assertTrue(address.getAddress().isLoopbackAddress(), address.toString());
            assertFalse(address.getAddress().isAnyLocalAddress(), address.toString());
        }
        assertArrayEquals(new byte[] {127, 0, 0, 1}, bound.listeners().get(0).server().getAddress().getAddress().getAddress());
        assertArrayEquals(InetAddress.getByName("::1").getAddress(),
                bound.listeners().get(1).server().getAddress().getAddress().getAddress());
    }

    /** Someone holds [::1]:P when the app wants it: a new port, never an IPv4-only start. */
    @Test
    void aSquattedIpv6AddressMeansANewPort() throws Exception {
        List<Integer> squatted = new ArrayList<>();
        Bound bound = dual(address -> {
            if (address.getAddress().getAddress().length == 16 && squatted.isEmpty()) {
                ServerSocket squatter = new ServerSocket();
                try {
                    squatter.bind(new InetSocketAddress(address.getAddress(), address.getPort()));
                } catch (IOException e) {
                    squatter.close();
                    assumeTrue(false, "no IPv6 loopback here: " + e);
                }
                sockets.add(squatter);
                squatted.add(address.getPort());
            }
            return bindReal(address);
        });
        assertEquals(1, squatted.size());
        assertNotEquals(squatted.getFirst(), bound.port(), "another port");
        assertEquals(InstanceFile.HOSTS_DUAL, bound.hosts(), "both addresses, never hosts=127.0.0.1");
        assertEquals(2, bound.listeners().size());
        assertDoesNotThrow(() -> new ServerSocket(squatted.getFirst(), 0, InetAddress.getByName("127.0.0.1")).close(),
                "the IPv4 listener of the squatted port was closed again");
    }

    /** Every IPv6 bind fails, whatever the error: no start after ten ports, and nothing is left bound. */
    @Test
    void tenFailuresOfTheSecondBindStopWebModeAndNeverFallBackToIpv4() {
        for (IOException failure : List.of(new BindException("Address already in use"),
                new BindException("Can't assign requested address"), new SocketException("Protocol family unavailable"))) {
            List<HttpServer> ipv4 = new ArrayList<>();
            WebModeRefusedException e = assertThrows(WebModeRefusedException.class,
                    () -> LoopbackListeners.bind(Plan.DUAL, address -> {
                        if (address.getAddress().getAddress().length == 16) {
                            throw failure;
                        }
                        HttpServer server = bindReal(address);
                        ipv4.add(server);
                        return server;
                    }));
            assertEquals(ExplanationPage.NO_FREE_ADDRESS, e.page());
            assertEquals(LoopbackListeners.ATTEMPTS, ipv4.size());
            for (HttpServer server : ipv4) {
                int port = server.getAddress().getPort();
                assertDoesNotThrow(() -> new ServerSocket(port, 0, InetAddress.getByName("127.0.0.1")).close(),
                        "released: " + port);
            }
        }
    }

    @Test
    void withoutAnyIpv6StackOnlyIpv4IsHeld() throws Exception {
        Bound bound = LoopbackListeners.bind(Plan.IPV4_ONLY, this::bindReal);
        assertEquals(InstanceFile.HOSTS_IPV4, bound.hosts());
        assertEquals(List.of("127.0.0.1:" + bound.port()),
                bound.listeners().stream().map(LoopbackListeners.Listener::address).toList());
    }

    /**
     * Exclusive binds (section 6.2, step 5): another process cannot bind 127.0.0.1:P or [::1]:P
     * while the app holds them, on every system (on Windows only because of the JDK's
     * SO_EXCLUSIVEADDRUSE default, which nothing changes).
     */
    @Test
    void anotherProcessCannotBindEitherAddress() throws Exception {
        Bound bound = dual(this::bindReal);
        for (String address : List.of("127.0.0.1", "::1")) {
            assertEquals(3, bindInAnotherProcess(address, bound.port()), address + " is ours alone");
        }
        int free;
        try (ServerSocket probe = new ServerSocket(0, 0, InetAddress.getByName("127.0.0.1"))) {
            free = probe.getLocalPort();
        }
        assertEquals(0, bindInAnotherProcess("127.0.0.1", free), "the helper can bind a free port");
    }

    private static int bindInAnotherProcess(String address, int port) throws Exception {
        String javaBinary = ProcessHandle.current().info().command().orElseThrow();
        Process process = new ProcessBuilder(javaBinary, "-cp", System.getProperty("java.class.path"),
                BindAttempt.class.getName(), address, Integer.toString(port)).redirectErrorStream(true).start();
        process.getInputStream().transferTo(java.io.OutputStream.nullOutputStream());
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        return process.exitValue();
    }

    /**
     * Step 4: a specific bind takes precedence over another program's wildcard bind for traffic
     * to the loopback address. Where the system lets the wildcard bind succeed at all, requests to
     * 127.0.0.1:P and [::1]:P still reach the app.
     */
    @Test
    void aWildcardBindOfAnotherProgramDoesNotTakeTheLoopbackTraffic() throws Exception {
        Bound bound = dual(this::bindReal);
        for (LoopbackListeners.Listener listener : bound.listeners()) {
            listener.server().createContext("/", exchange -> {
                byte[] body = "ours".getBytes(US_ASCII);
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            listener.server().start();
        }
        for (String wildcard : List.of("0.0.0.0", "::")) {
            ServerSocket other = new ServerSocket();
            try {
                other.setReuseAddress(true);
                other.bind(new InetSocketAddress(InetAddress.getByName(wildcard), bound.port()));
                sockets.add(other);
            } catch (IOException e) {
                other.close(); // refused outright on this system: nothing to take
            }
        }
        try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build()) {
            for (String origin : List.of("http://127.0.0.1:", "http://[::1]:")) {
                HttpResponse<String> response = client.send(HttpRequest.newBuilder(URI.create(origin + bound.port() + "/"))
                        .timeout(java.time.Duration.ofSeconds(5)).build(), HttpResponse.BodyHandlers.ofString());
                assertEquals("ours", response.body(), origin + " on " + OS);
            }
        }
    }
}
