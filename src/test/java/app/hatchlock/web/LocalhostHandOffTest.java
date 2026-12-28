package app.hatchlock.web;

import app.hatchlock.vault.VaultLock;
import app.hatchlock.web.InstanceFile.Address;
import app.hatchlock.web.InstanceFile.Lookup;
import app.hatchlock.web.InstanceFile.Network;
import app.hatchlock.web.InstanceFile.Running;
import app.hatchlock.web.InstanceFile.Status;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.UnaryOperator;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The starter side of the hand-off to an instance on {@code http://localhost} ({@code proto=2},
 * docs/concepts/unlock-and-recovery.md, section 6.6), against fake instances on
 * {@code 127.0.0.1:P} and {@code [::1]:P}. The real server side is covered by
 * {@link LocalhostServerTest}.
 */
class LocalhostHandOffTest {

    private static final String TOKEN = "L".repeat(43);

    @TempDir
    Path temp;

    private final List<HttpServer> servers = new ArrayList<>();
    /** Every request a fake instance received: listener, Host header, Authorization header. */
    private final List<String> requests = new CopyOnWriteArrayList<>();
    /** Everything any fake instance received: request line, every header, the body. */
    private final List<String> received = new CopyOnWriteArrayList<>();

    @AfterEach
    void stop() {
        servers.forEach(server -> server.stop(0));
    }

    /** A system whose localhost is 127.0.0.1 and ::1, with or without an IPv6 loopback for good. */
    private static Network network(boolean ipv6AbsentForGood, String... localhost) {
        return new Network() {
            @Override
            public InetAddress[] resolve(String name) throws UnknownHostException {
                assertEquals("localhost", name);
                InetAddress[] addresses = new InetAddress[localhost.length];
                for (int i = 0; i < localhost.length; i++) {
                    addresses[i] = InetAddress.getByName(localhost[i]);
                }
                return addresses;
            }

            @Override
            public boolean ipv6LoopbackAbsentForGood() {
                return ipv6AbsentForGood;
            }
        };
    }

    private static final Network LOOPBACK = network(false, "127.0.0.1", "::1");

    /**
     * A fake instance on one address: answers challenge v2 as {@code answer} computes it from
     * the nonce (by default its own listener string), naming {@code vault} and version 9.9.9.
     */
    private HttpServer instance(String address, int port, UnaryOperator<String> answer, String vault) throws IOException {
        JdkServerLimits.apply();
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getByName(address), port), 0);
        server.createContext("/", exchange -> {
            received.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                    + exchange.getRequestHeaders().entrySet() + " "
                    + new String(exchange.getRequestBody().readAllBytes(), US_ASCII));
            requests.add(address + " " + exchange.getRequestMethod() + " " + exchange.getRequestURI() + " Host="
                    + exchange.getRequestHeaders().getFirst("Host") + " Authorization="
                    + exchange.getRequestHeaders().getFirst("Authorization"));
            String proof = answer.apply(exchange.getRequestHeaders().getFirst(WebServer.NONCE_HEADER));
            byte[] body = ("{\"proof\":\"" + proof + "\",\"vault\":\"" + vault + "\",\"version\":\"9.9.9\"}").getBytes(US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        servers.add(server);
        return server;
    }

    private static UnaryOperator<String> v2(boolean ipv6, int port) {
        return nonce -> SessionToken.proofV2(TOKEN, nonce, SessionToken.listener(ipv6, port));
    }

    /** Both loopback addresses on one free port, like an instance of phase L; skipped without IPv6. */
    private int dual(UnaryOperator<String> ipv4Answer, UnaryOperator<String> ipv6Answer, String ipv4Vault, String ipv6Vault)
            throws IOException {
        for (int attempt = 0; attempt < 10; attempt++) {
            HttpServer ipv4 = instance("127.0.0.1", 0, ipv4Answer, ipv4Vault);
            int port = ipv4.getAddress().getPort();
            try {
                instance("::1", port, ipv6Answer, ipv6Vault);
                return port;
            } catch (BindException e) {
                ipv4.stop(0);
                servers.remove(ipv4);
            } catch (IOException e) {
                assumeTrue(false, "no IPv6 loopback here: " + e);
            }
        }
        assumeTrue(false, "no free port on both loopback addresses (no IPv6 loopback?)");
        throw new IllegalStateException("unreachable");
    }

    private int dual() throws IOException {
        int[] port = new int[1];
        // the answers need the port, which is known only after the first bind
        port[0] = dual(nonce -> v2(false, port[0]).apply(nonce), nonce -> v2(true, port[0]).apply(nonce), "vault", "vault");
        return port[0];
    }

    @Test
    void bothAddressesProveTheTokenForTheirOwnAddressThenLocalhostIsOpened() throws Exception {
        int port = dual();
        Lookup found = InstanceFile.handOffToLocalhost(new Address(port, TOKEN), true, LOOPBACK);
        assertEquals(new Lookup(Status.RUNNING, new Running("http://localhost:" + port + "/#token=" + TOKEN, "vault",
                "9.9.9")), found);
        assertEquals(List.of(
                "127.0.0.1 POST /api/instance Host=127.0.0.1:" + port + " Authorization=null",
                "::1 POST /api/instance Host=[::1]:" + port + " Authorization=null"), requests,
                "one challenge per address, the IP literal as Host, never the token");
    }

    @Test
    void aProofForTheOtherAddressIsARelayAndOpensNothing() throws Exception {
        int[] port = new int[1];
        // the squatter on ::1 relays the nonce to our IPv4 listener and passes its answer on
        port[0] = dual(nonce -> v2(false, port[0]).apply(nonce), nonce -> v2(false, port[0]).apply(nonce), "vault", "vault");
        assertEquals(Lookup.of(Status.ALARM), InstanceFile.handOffToLocalhost(new Address(port[0], TOKEN), true, LOOPBACK));
    }

    @Test
    void theOldProofOrAnotherVaultOnOneAddressOpensNothing() throws Exception {
        int[] port = new int[1];
        port[0] = dual(nonce -> v2(false, port[0]).apply(nonce), nonce -> SessionToken.proof(TOKEN, nonce), "vault", "vault");
        assertEquals(Lookup.of(Status.ALARM), InstanceFile.handOffToLocalhost(new Address(port[0], TOKEN), true, LOOPBACK),
                "challenge v1 under proto=2");
        stop();
        servers.clear();
        int[] second = new int[1];
        second[0] = dual(nonce -> v2(false, second[0]).apply(nonce), nonce -> v2(true, second[0]).apply(nonce), "vault", "work");
        assertEquals(Lookup.of(Status.ALARM), InstanceFile.handOffToLocalhost(new Address(second[0], TOKEN), true, LOOPBACK),
                "both must name the same vault");
    }

    @Test
    void nobodyOnTheIpv6AddressOpensNothing() throws Exception {
        int[] port = new int[1];
        HttpServer ipv4 = instance("127.0.0.1", 0, nonce -> v2(false, port[0]).apply(nonce), "vault");
        port[0] = ipv4.getAddress().getPort();
        assertEquals(Lookup.of(Status.ALARM), InstanceFile.handOffToLocalhost(new Address(port[0], TOKEN), true, LOOPBACK));
    }

    @Test
    void localhostMustResolveToLoopbackOnly() throws Exception {
        int port = dual();
        for (Network wrong : List.of(network(false, "127.0.0.1", "::1", "192.0.2.7"), network(false, "fe80::1%1"),
                network(false, "127.0.0.2"), network(false))) {
            assertEquals(Lookup.of(Status.LOCALHOST_UNEXPECTED), InstanceFile.handOffToLocalhost(new Address(port, TOKEN), true, wrong));
        }
        assertTrue(InstanceFile.resolvesToLoopbackOnly(network(false, "::1")));
        assertTrue(InstanceFile.resolvesToLoopbackOnly(network(false, "127.0.0.1")));
        Network failing = new Network() {
            @Override
            public InetAddress[] resolve(String name) throws UnknownHostException {
                throw new UnknownHostException(name);
            }

            @Override
            public boolean ipv6LoopbackAbsentForGood() {
                return false;
            }
        };
        assertFalse(InstanceFile.resolvesToLoopbackOnly(failing));
    }

    @Test
    void anIpv4OnlyInstanceNeedsASystemWithoutIpv6Loopback() throws Exception {
        int[] port = new int[1];
        HttpServer ipv4 = instance("127.0.0.1", 0, nonce -> v2(false, port[0]).apply(nonce), "vault");
        port[0] = ipv4.getAddress().getPort();
        assertEquals(Lookup.of(Status.RESTART), InstanceFile.handOffToLocalhost(new Address(port[0], TOKEN), false, LOOPBACK));
        assertEquals(List.of(), requests, "nothing is asked before the probe passed");

        Lookup found = InstanceFile.handOffToLocalhost(new Address(port[0], TOKEN), false, network(true, "127.0.0.1"));
        assertEquals(new Lookup(Status.RUNNING, new Running("http://localhost:" + port[0] + "/#token=" + TOKEN, "vault",
                "9.9.9")), found);
        assertEquals(1, requests.size());
    }

    /** A recording listener on every address: no starter path, successful or refused, ever sends the token. */
    @Test
    void noStarterEverSendsTheToken() throws Exception {
        int good = dual();
        assertEquals(Status.RUNNING, InstanceFile.handOffToLocalhost(new Address(good, TOKEN), true, LOOPBACK).status());
        assertEquals(Status.LOCALHOST_UNEXPECTED,
                InstanceFile.handOffToLocalhost(new Address(good, TOKEN), true, network(false, "192.0.2.7")).status());
        assertEquals(Status.RUNNING,
                InstanceFile.handOffToLocalhost(new Address(good, TOKEN), false, network(true, "127.0.0.1")).status());
        int[] relay = new int[1];
        relay[0] = dual(nonce -> v2(false, relay[0]).apply(nonce), nonce -> v2(false, relay[0]).apply(nonce), "vault", "vault");
        assertEquals(Status.ALARM, InstanceFile.handOffToLocalhost(new Address(relay[0], TOKEN), true, LOOPBACK).status());

        // an older instance (proto=1), through the instance file
        HttpServer old = instance("127.0.0.1", 0, nonce -> SessionToken.proof(TOKEN, nonce), "vault");
        Path folder = Files.createDirectories(temp.resolve("old-vaults"));
        InstanceDirectory local = local();
        try (VaultLock lock = VaultLock.acquireFile(local.create().resolve(InstanceFile.id(folder) + ".lock"))) {
            assertNotNull(lock);
            write(local.path().resolve(InstanceFile.id(folder) + ".instance"),
                    "proto=1\nport=" + old.getAddress().getPort() + "\ntoken=" + TOKEN + "\n");
            Running running = InstanceFile.find(local, folder, LOOPBACK).running();
            assertTrue(running.older());
            assertEquals("http://127.0.0.1:" + old.getAddress().getPort() + "/#token=" + TOKEN, running.url());
        }
        assertTrue(received.size() >= 7, received.toString());
        for (String request : received) {
            assertFalse(request.contains(TOKEN), request);
            assertTrue(request.startsWith("POST /api/instance "), request);
        }
    }

    @Test
    void theSystemProbeFindsAnIpv6LoopbackOutsideLinux() {
        if (!System.getProperty("os.name").toLowerCase(java.util.Locale.ROOT).startsWith("linux")) {
            assertFalse(Network.SYSTEM.ipv6LoopbackAbsentForGood(), "macOS and Windows always have ::1");
        }
    }

    // ---- through the instance file ----

    private InstanceDirectory local() throws IOException {
        return new InstanceDirectory(Files.createDirectories(temp.resolve("home")),
                List.of(".local", "state", "hatchlock", "instances"), PrivateFiles.forCurrentUser());
    }

    @Test
    void aProto2FileIsReadAndUnknownLinesAreIgnored() throws Exception {
        int port = dual();
        Path folder = Files.createDirectories(temp.resolve("vaults"));
        InstanceDirectory local = local();
        Path file = local.create().resolve(InstanceFile.id(folder) + ".instance");
        try (VaultLock localLock = VaultLock.acquireFile(local.create().resolve(InstanceFile.id(folder) + ".lock"))) {
            assertNotNull(localLock);
            write(file, "proto=2\nport=" + port + "\ntoken=" + TOKEN + "\nhosts=127.0.0.1,::1\nlater=1\n");
            assertEquals(new Running("http://localhost:" + port + "/#token=" + TOKEN, "vault", "9.9.9"),
                    InstanceFile.find(local, folder, LOOPBACK).running());

            for (String hosts : List.of("::1", "127.0.0.1,::1,::2", "::1,127.0.0.1", "localhost")) {
                write(file, "proto=2\nport=" + port + "\ntoken=" + TOKEN + "\nhosts=" + hosts + "\n");
                assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder, LOOPBACK), hosts);
            }
            write(file, "proto=2\nport=" + port + "\ntoken=" + TOKEN + "\n");
            assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder, LOOPBACK), "proto=2 needs hosts");

            int before = requests.size();
            write(file, "proto=3\nport=" + port + "\ntoken=" + TOKEN + "\nhosts=127.0.0.1,::1\n");
            assertEquals(Lookup.of(Status.NEWER), InstanceFile.find(local, folder, LOOPBACK));
            assertEquals(before, requests.size(), "newer is decided from the file alone");
        }
    }

    /** A proto=2 file that others could have written is never used: no challenge, nothing opened. */
    @Test
    void anUntrustedProto2FileIsNeverUsed() throws Exception {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
                "Windows: the owner and ACL checks are covered by WindowsSecurityTest");
        int port = dual();
        Path folder = Files.createDirectories(temp.resolve("vaults"));
        InstanceDirectory local = local();
        Path file = local.create().resolve(InstanceFile.id(folder) + ".instance");
        try (VaultLock localLock = VaultLock.acquireFile(local.create().resolve(InstanceFile.id(folder) + ".lock"))) {
            assertNotNull(localLock);
            write(file, "proto=2\nport=" + port + "\ntoken=" + TOKEN + "\nhosts=127.0.0.1,::1\n");
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-rw-rw-"));
            assertEquals(Lookup.of(Status.UNTRUSTED), InstanceFile.find(local, folder, LOOPBACK));
            assertEquals(List.of(), requests, "never challenged");
        }
    }

    private static void write(Path file, String content) throws IOException {
        Files.writeString(file, content, US_ASCII);
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
    }
}
