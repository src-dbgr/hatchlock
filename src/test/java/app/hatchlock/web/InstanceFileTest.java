package app.hatchlock.web;

import app.hatchlock.vault.VaultLock;
import app.hatchlock.web.InstanceFile.Lookup;
import app.hatchlock.web.InstanceFile.Running;
import app.hatchlock.web.InstanceFile.Status;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class InstanceFileTest {

    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    @TempDir
    Path temp;

    /** The vault folder of a test. */
    /** What the app's instances name in their challenge answer. */
    private static final String VERSION = app.hatchlock.Version.current().orElseThrow();

    private Path folder() throws IOException {
        return Files.createDirectories(temp.resolve("vaults"));
    }

    /** The local instance folder of a test: below a home folder of its own. */
    private InstanceDirectory local() throws IOException {
        return new InstanceDirectory(Files.createDirectories(temp.resolve("home")),
                List.of(".local", "state", "hatchlock", "instances"), PrivateFiles.forCurrentUser());
    }

    private Path localFile(Path folder) throws IOException {
        return local().path().resolve(InstanceFile.id(folder) + ".instance");
    }

    private Path localLock(Path folder) throws IOException {
        return local().path().resolve(InstanceFile.id(folder) + ".lock");
    }

    @Test
    void aSecondStartFindsTheRunningInstance() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false)) {
            assertEquals(Status.NONE, InstanceFile.find(local, folder).status(), "nothing runs yet");
            try (InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken())) {
                assertNotNull(instance);
                Path file = localFile(folder);
                assertEquals("proto=2\nport=" + server.port() + "\ntoken=" + server.sessionToken() + "\nhosts=127.0.0.1,::1\nfolder="
                        + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                                folder.toRealPath().toString().getBytes(UTF_8)) + "\n", Files.readString(file, US_ASCII));
                if (POSIX) {
                    assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
                    for (Path dir = local.path(); !dir.equals(temp.resolve("home")); dir = dir.getParent()) {
                        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)), dir.toString());
                    }
                }
                assertTrue(VaultLock.isFileHeld(localLock(folder)), "the local lock is held");
                assertEquals(new Lookup(Status.RUNNING, new Running(server.launchUrl(), "vault", VERSION)),
                        InstanceFile.find(local, folder));
                try (Stream<Path> files = Files.list(local.path())) {
                    String id = InstanceFile.id(folder);
                    assertEquals(List.of(id + ".instance", id + ".lock"),
                            files.map(path -> path.getFileName().toString()).sorted().toList(), "no temporary file left behind");
                }
                assertThrows(InstanceFile.AlreadyRunningException.class,
                        () -> InstanceFile.publish(local, folder, 1234, "B".repeat(43)), "a second instance for the same folder");
            }
            assertFalse(Files.exists(localFile(folder)), "deleted when the server stops");
            assertFalse(VaultLock.isFileHeld(localLock(folder)));
            assertEquals(Status.NONE, InstanceFile.find(local, folder).status());
        }
    }

    @Test
    void theNameIsTheHashOfTheRealPathOfTheFolder() throws Exception {
        Path folder = folder();
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(folder.toRealPath().toString().getBytes(UTF_8));
        assertEquals(HexFormat.of().formatHex(digest), InstanceFile.id(folder));
        assertEquals(64, InstanceFile.id(folder).length());
        if (POSIX) {
            Path link = Files.createSymbolicLink(temp.resolve("link"), folder);
            assertEquals(InstanceFile.id(folder), InstanceFile.id(link), "links are resolved");
        }
    }

    /**
     * A synced vault folder: whatever the instance writes, nothing in the vault folder carries the
     * session token (or the port), so a sync client never copies it to other devices or users.
     */
    @Test
    void theVaultFolderNeverHoldsTheToken() throws Exception {
        Path folder = folder();
        Files.writeString(folder.resolve("vault.db"), "not a real vault");
        String token = "S".repeat(43);
        try (InstanceFile instance = InstanceFile.publish(local(), folder, 45678, token)) {
            assertNotNull(instance);
            try (Stream<Path> files = Files.walk(folder)) {
                for (Path file : files.filter(Files::isRegularFile).toList()) {
                    String content = Files.readString(file, java.nio.charset.StandardCharsets.ISO_8859_1);
                    assertFalse(content.contains(token), file + " holds the token");
                    assertFalse(content.contains("45678"), file + " holds the port");
                }
            }
            try (Stream<Path> files = Files.list(folder)) {
                assertEquals(List.of("vault.db"), files.map(path -> path.getFileName().toString()).sorted().toList(),
                        "nothing of the instance in the vault folder");
            }
        }
    }

    /**
     * Neither the vault nor the web app puts a file of its own into the (possibly synced) vault
     * folder: no lock file, no instance file.
     */
    @Test
    void anOpenVaultAndARunningInstanceLeaveNothingInTheVaultFolder() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        try (app.hatchlock.vault.SqliteVault vault = app.hatchlock.vault.SqliteVault.open(folder.resolve("vault.db"),
                new app.hatchlock.FastTestKdf(), new SecureRandom());
             VaultLock other = VaultLock.acquire(folder.resolve("work.db"));
             WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false);
             InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken())) {
            assertNotNull(vault);
            assertNotNull(other);
            assertTrue(instance.failure().isEmpty());
            assertTrue(VaultLock.isHeld(folder.resolve("vault.db")));
            try (Stream<Path> files = Files.list(folder)) {
                List<String> names = files.map(path -> path.getFileName().toString()).toList();
                assertTrue(names.stream().noneMatch(name -> name.endsWith(".lock") || name.startsWith(".instance")),
                        names.toString());
            }
        }
    }

    /**
     * Files that older versions left in a vault folder are neither read nor deleted: a two-line
     * {@code .instance} that points to a server proving its token is never even tried.
     */
    @Test
    void filesOfOlderVersionsInTheVaultFolderAreIgnored() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        List<String> requests = new CopyOnWriteArrayList<>();
        HttpServer planted = answering(PLANTED_TOKEN, "\"vault\"", requests);
        String plantedFile = "port=" + planted.getAddress().getPort() + "\ntoken=" + PLANTED_TOKEN + "\n";
        try {
            writePrivate(folder.resolve(".instance"), plantedFile);
            for (String leftover : List.of(".instance.lock", ".instance-p1.lock", "vault.db.lock")) {
                Files.createFile(folder.resolve(leftover));
            }
            assertEquals(Lookup.of(Status.NONE), InstanceFile.find(local, folder));
            try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false);
                 InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken())) {
                assertNotNull(instance);
                assertEquals(server.launchUrl(), InstanceFile.find(local, folder).running().url());
            }
            assertEquals(Lookup.of(Status.NONE), InstanceFile.find(local, folder));
            assertEquals(List.of(), requests, "the file in the vault folder was never used");
            assertEquals(plantedFile, Files.readString(folder.resolve(".instance"), US_ASCII), "not deleted");
            try (Stream<Path> files = Files.list(folder)) {
                assertEquals(List.of(".instance", ".instance-p1.lock", ".instance.lock", "vault.db.lock"),
                        files.map(path -> path.getFileName().toString()).sorted().toList(), "nothing added, nothing deleted");
            }
        } finally {
            planted.stop(0);
        }
    }

    @Test
    void aLocalFileWithoutItsLockIsStaleEvenIfTheServerAnswers() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false)) {
            // left behind by a crash: the right port and token, but nobody holds either lock
            local.create();
            writePrivate(localFile(folder), "proto=1\nport=" + server.port() + "\ntoken=" + server.sessionToken() + "\n");
            assertEquals(Status.NONE, InstanceFile.find(local, folder).status());

            try (InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken())) {
                assertNotNull(instance);
                assertEquals(server.launchUrl(), InstanceFile.find(local, folder).running().url(), "replaced");
            }
        }
    }

    /**
     * Forward compatibility: lines this version does not know are ignored, and a protocol it
     * does not know means that a newer version runs; nothing is sent to its port then.
     */
    @Test
    void unknownLinesAreIgnoredAndAnUnknownProtoMeansNewer() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        List<String> requests = new CopyOnWriteArrayList<>();
        String token = "N".repeat(43);
        HttpServer newer = answering(token, "\"vault\"", requests);
        int port = newer.getAddress().getPort();
        try (VaultLock localLock = VaultLock.acquireFile(local.create().resolve(InstanceFile.id(folder) + ".lock"))) {
            assertNotNull(localLock);
            writePrivate(localFile(folder), "proto=3\nport=" + port + "\ntoken=" + token + "\nhosts=127.0.0.1,::1\n");
            assertEquals(Lookup.of(Status.NEWER), InstanceFile.find(local, folder), "2 is known (LocalhostHandOffTest), 3 is not");
            writePrivate(localFile(folder), "proto=7\nsomething=else\n");
            assertEquals(Lookup.of(Status.NEWER), InstanceFile.find(local, folder), "port and token do not matter then");
            assertEquals(List.of(), requests, "never challenged: newer is decided from the file alone");

            writePrivate(localFile(folder), "future=1\nproto=1\nport=" + port + "\ntoken=" + token + "\nhosts=127.0.0.1\n");
            assertEquals(new Lookup(Status.RUNNING, new Running("http://127.0.0.1:" + port + "/#token=" + token, "vault", null,
                    true)), InstanceFile.find(local, folder), "an older instance: its own page on 127.0.0.1");
            assertEquals(1, requests.size());

            writePrivate(localFile(folder), "port=" + port + "\ntoken=" + token + "\n");
            assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder), "a local file needs its proto");
        } finally {
            newer.stop(0);
        }
    }

    /** After a crash another local user may bind the old port: it must never receive the token. */
    @Test
    void anImpostorOnThePortNeverReceivesTheToken() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        List<String> authorizations = new CopyOnWriteArrayList<>();
        HttpServer impostor = plainServer();
        impostor.createContext("/", exchange -> {
            authorizations.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
            byte[] body = "{\"vault\":{\"name\":\"vault\"}}".getBytes(US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        impostor.start();
        try (InstanceFile instance = InstanceFile.publish(local, folder, impostor.getAddress().getPort(), "A".repeat(43))) {
            assertNotNull(instance); // even with the lock held (e.g. a hung instance)
            assertEquals(Lookup.of(Status.ALARM), InstanceFile.find(local, folder),
                    "it cannot answer the challenge: under a known proto that is the alarm, nothing is opened");
            assertEquals(List.of("null"), authorizations, "one challenge, never the token");
        } finally {
            impostor.stop(0);
        }

        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false);
             InstanceFile instance = InstanceFile.publish(local, folder, server.port(), "A".repeat(43))) {
            assertNotNull(instance);
            assertEquals(Lookup.of(Status.ALARM), InstanceFile.find(local, folder), "a server with another token is not this one");
        }
    }

    /** The hand-off is one request, the challenge; its answer names the vault, the token is never sent. */
    @Test
    void theHandOffNeverSendsTheToken() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        String token = "T".repeat(43);
        List<String> requests = new CopyOnWriteArrayList<>();
        String[] vaultName = {"\"work\""};
        HttpServer instance = plainServer();
        instance.createContext("/", exchange -> {
            requests.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                    + exchange.getRequestHeaders().getFirst("Authorization"));
            String proof = SessionToken.proof(token, exchange.getRequestHeaders().getFirst(WebServer.NONCE_HEADER));
            byte[] body = ("{\"proof\":\"" + proof + "\",\"vault\":" + vaultName[0] + "}").getBytes(US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        instance.start();
        // an older instance (proto=1, 127.0.0.1 only); LocalhostHandOffTest covers proto=2
        try (VaultLock file = VaultLock.acquireFile(local.create().resolve(InstanceFile.id(folder) + ".lock"))) {
            assertNotNull(file);
            writePrivate(localFile(folder), "proto=1\nport=" + instance.getAddress().getPort() + "\ntoken=" + token + "\n");
            String url = "http://127.0.0.1:" + instance.getAddress().getPort() + "/#token=" + token;
            assertEquals(new Running(url, "work", null, true), InstanceFile.find(local, folder).running());
            assertEquals(List.of("POST /api/instance null"), requests);

            vaultName[0] = "\"../evil\"";
            assertEquals(new Running(url, null, null, true), InstanceFile.find(local, folder).running(),
                    "an invalid vault name is never printed");
        } finally {
            instance.stop(0);
        }
    }

    /**
     * An older instance ({@code proto=1}) that fails its proof is the alarm, as under {@code proto=2}:
     * something else answers on its port, so nothing is opened (concept 6.6, step 6).
     */
    @Test
    void aFailedProofOfAnOlderInstanceIsTheAlarm() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        String token = "T".repeat(43);
        HttpServer impostor = plainServer();
        impostor.createContext("/", exchange -> {
            String proof = SessionToken.proof("U".repeat(43), exchange.getRequestHeaders().getFirst(WebServer.NONCE_HEADER));
            byte[] body = ("{\"proof\":\"" + proof + "\",\"vault\":\"work\"}").getBytes(US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        impostor.start();
        try (VaultLock file = VaultLock.acquireFile(local.create().resolve(InstanceFile.id(folder) + ".lock"))) {
            assertNotNull(file);
            writePrivate(localFile(folder), "proto=1\nport=" + impostor.getAddress().getPort() + "\ntoken=" + token + "\n");
            assertEquals(Lookup.of(Status.ALARM), InstanceFile.find(local, folder), "a wrong proof under proto=1");
        } finally {
            impostor.stop(0);
        }
    }

    /** A local file that someone else could have written is never used. */
    @Test
    void untrustworthyFilesAreRefused() throws Exception {
        assumeTrue(POSIX, "Windows: WindowsSecurityTest");
        Path folder = folder();
        InstanceDirectory local = local();
        try (InstanceFile instance = InstanceFile.publish(local, folder, 1234, "A".repeat(43))) {
            assertNotNull(instance);
            Path file = localFile(folder);
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-rw-r--"));
            assertEquals(Lookup.of(Status.UNTRUSTED), InstanceFile.find(local, folder), "writable by others");

            Path target = temp.resolve("elsewhere");
            writePrivate(target, "proto=1\nport=1234\ntoken=" + "A".repeat(43) + "\n");
            Files.delete(file);
            Files.createSymbolicLink(file, target);
            assertEquals(Lookup.of(Status.UNTRUSTED), InstanceFile.find(local, folder), "a symbolic link");
        }
    }

    @Test
    void localFilesAreKeyValueLines() {
        String token = "A".repeat(43);
        assertEquals(Optional.of(new InstanceFile.Address(80, token)),
                InstanceFile.readLocalFormat("token=" + token + "\nproto=1\nport=80\n"), "any order");
        assertEquals(Optional.of(new InstanceFile.Address(80, token)),
                InstanceFile.readLocalFormat("proto=1\nport=80\ntoken=" + token + "\nhosts=127.0.0.1\nlater_key=value\n"),
                "unknown lines ignored");
        for (String content : new String[]{"", "proto=1\n", "proto=1\nport=80\n", "proto=2\nport=80\ntoken=" + token + "\n",
                "proto=1\nport=80\nport=81\ntoken=" + token + "\n", "proto=1\nport=80\ntoken=" + token + "\n\n",
                "proto=1\nport=80\ntoken=" + token + "\nno line\n", "proto=1\nport=80\ntoken=" + token + "\nKey=x\n",
                "proto=1\nport=0\ntoken=" + token + "\n", "proto=1\nport=80\ntoken=" + token + "x\n"}) {
            assertTrue(InstanceFile.readLocalFormat(content).isEmpty(), content);
        }
        assertEquals(Optional.of(Map.of("proto", "2", "hosts", "127.0.0.1,::1")), InstanceFile.fields("proto=2\nhosts=127.0.0.1,::1\n"));
        assertTrue(InstanceFile.fields("proto=two\n").isEmpty(), "proto is a number");
        assertTrue(InstanceFile.fields("proto=1\nnote=with space\n").isEmpty(), "values are printable ASCII without spaces");
    }

    @Test
    void closeKeepsAFileItDidNotWrite() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        InstanceFile first = InstanceFile.publish(local, folder, 1234, "A".repeat(43));
        String other = "proto=1\nport=5678\ntoken=" + "B".repeat(43) + "\n";
        writePrivate(localFile(folder), other);
        first.close();
        assertEquals(other, Files.readString(localFile(folder), US_ASCII));
        assertFalse(VaultLock.isFileHeld(localLock(folder)), "the lock is released");

        InstanceFile second = InstanceFile.publish(local, folder, 5678, "B".repeat(43));
        second.close();
        second.close();
        assertFalse(Files.exists(localFile(folder)));
    }

    /**
     * Case variants of the folder path on a case-insensitive volume (macOS, Windows): either they
     * give the same name, or the second start finds the instance through its {@code folder=}
     * line. It never starts a second instance for the folder.
     */
    @Test
    void caseVariantsOfTheFolderPathFailSafe() throws Exception {
        Path folder = Files.createDirectories(temp.resolve("Vaults"));
        Path variant = temp.resolve("VAULTS");
        assumeTrue(Files.isDirectory(variant), "skipped: this file system is case-sensitive");
        InstanceDirectory local = local();
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false);
             InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken())) {
            assertNotNull(instance);
            assertEquals(server.launchUrl(), InstanceFile.find(local, variant).running().url());
            assertThrows(InstanceFile.AlreadyRunningException.class, () -> InstanceFile.publish(local, variant, 1, "C".repeat(43)));
        }
    }

    private static final String PLANTED_TOKEN = "Z".repeat(43);

    /**
     * The same folder under another name: what a spelling that the real path does not unify
     * computes. A live instance is found through its {@code folder=} line, and a start under that
     * spelling does not run a second instance.
     */
    @Test
    void anInstanceUnderAnotherNameOfTheFolderIsFound() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        String otherId = "f".repeat(64);
        Path directory = local.create();
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false);
             VaultLock otherLock = VaultLock.acquireFile(directory.resolve(otherId + ".lock"))) {
            assertNotNull(otherLock);
            assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder),
                    "a live instance without its file yet: it may be this folder's");

            writePrivate(directory.resolve(otherId + ".instance"), "proto=2\nport=" + server.port() + "\ntoken="
                    + server.sessionToken() + "\nhosts=127.0.0.1,::1\nfolder=" + InstanceFile.encodeFolder(folder) + "\n");
            assertEquals(new Lookup(Status.RUNNING, new Running(server.launchUrl(), "vault", VERSION)),
                    InstanceFile.find(local, folder), "found through its folder= line");
            assertThrows(InstanceFile.AlreadyRunningException.class, () -> InstanceFile.publish(local, folder, 1, "C".repeat(43)));
            assertFalse(VaultLock.isFileHeld(localLock(folder)), "the refused start released its lock");
            assertFalse(Files.exists(localFile(folder)), "and deleted its file");

            Path elsewhere = Files.createDirectory(temp.resolve("elsewhere-vaults"));
            writePrivate(directory.resolve(otherId + ".instance"), "proto=2\nport=" + server.port() + "\ntoken="
                    + server.sessionToken() + "\nhosts=127.0.0.1,::1\nfolder=" + InstanceFile.encodeFolder(elsewhere) + "\n");
            assertEquals(Lookup.of(Status.NONE), InstanceFile.find(local, folder), "an instance for another folder");

            writePrivate(directory.resolve(otherId + ".instance"), "proto=2\nport=" + server.port() + "\ntoken="
                    + server.sessionToken() + "\nhosts=127.0.0.1,::1\n");
            assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder), "no folder= line: may be this one");
        }
    }

    /**
     * A starter's look at the locks takes a free lock for a moment; a starting instance must not
     * take that for another instance (it retries briefly).
     */
    @Test
    void aStarterLookingAtTheLocksDoesNotStopAStartingInstance() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        Path localLock = local.create().resolve(InstanceFile.id(folder) + ".lock");
        VaultLock probe = VaultLock.acquireFile(localLock); // a starter's isFileHeld() at the wrong moment
        Thread release = Thread.ofVirtual().start(() -> {
            try {
                Thread.sleep(30);
            } catch (InterruptedException ignored) {
                // released at once
            }
            probe.close();
        });
        try (InstanceFile instance = InstanceFile.publish(local, folder, 1234, "A".repeat(43))) {
            assertTrue(instance.failure().isEmpty());
            assertTrue(Files.exists(localFile(folder)));
        } finally {
            release.join();
        }
    }

    /**
     * The local instance folder cannot be used (here: a file is in the way of its base): the
     * start fails with an IOException (the app then runs without an instance file) and holds
     * nothing.
     */
    @Test
    void anUnusableLocalFolderHoldsNothing() throws Exception {
        Path folder = folder();
        Path base = Files.writeString(temp.resolve("not-a-folder"), "x");
        InstanceDirectory unusable = new InstanceDirectory(base, List.of("instances"), PrivateFiles.forCurrentUser());
        IOException e = assertThrows(IOException.class, () -> InstanceFile.publish(unusable, folder, 1234, "A".repeat(43)));
        assertFalse(e instanceof InstanceFile.AlreadyRunningException || e instanceof InstanceFile.NotPrivateException, e.toString());
        try (Stream<Path> files = Files.list(folder)) {
            assertEquals(List.of(), files.toList());
        }
    }

    /**
     * The local file cannot be written (here: a folder is in its way): the instance keeps its
     * lock without a file, so no second instance starts for the folder, and a starter gets no
     * answer.
     */
    @Test
    void withoutItsLocalFileAnInstanceStillHoldsTheFolder() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        Files.createDirectories(local.create().resolve(InstanceFile.id(folder) + ".instance").resolve("in-the-way"));
        try (InstanceFile instance = InstanceFile.publish(local, folder, 1234, "A".repeat(43))) {
            assertTrue(instance.failure().isPresent(), "the file could not be written");
            assertTrue(VaultLock.isFileHeld(localLock(folder)), "the lock stays held");
            assertThrows(InstanceFile.AlreadyRunningException.class, () -> InstanceFile.publish(local, folder, 1, "B".repeat(43)));
            assertNotEquals(Status.RUNNING, InstanceFile.find(local, folder).status());
            assertNotEquals(Status.NONE, InstanceFile.find(local, folder).status());
        }
        assertFalse(VaultLock.isFileHeld(localLock(folder)), "released when it stops");
    }

    @Test
    void leftoverTemporaryFilesOfACrashAreDeleted() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        String id = InstanceFile.id(folder);
        Path leftover = local.create().resolve(id + "-" + java.util.UUID.randomUUID() + ".tmp");
        Path otherFolders = local.path().resolve("0".repeat(64) + "-" + java.util.UUID.randomUUID() + ".tmp");
        writePrivate(leftover, "proto=1\nport=1\ntoken=" + "A".repeat(43) + "\n");
        writePrivate(otherFolders, "x");
        try (InstanceFile instance = InstanceFile.publish(local, folder, 1234, "A".repeat(43))) {
            assertNotNull(instance);
            assertFalse(Files.exists(leftover));
            assertTrue(Files.exists(otherFolders), "another folder's instance may be writing it");
        }
    }

    /** A server that proves {@code token} like a running instance and names {@code vaultJson}. */
    private static HttpServer answering(String token, String vaultJson, List<String> requests) throws IOException {
        HttpServer server = plainServer();
        server.createContext("/", exchange -> {
            requests.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            String proof = SessionToken.proof(token, exchange.getRequestHeaders().getFirst(WebServer.NONCE_HEADER));
            byte[] body = ("{\"proof\":\"" + proof + "\",\"vault\":" + vaultJson + "}").getBytes(US_ASCII);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        return server;
    }

    /**
     * A plain JDK server on a free port. The JDK reads its limits once, with the first server of
     * the JVM: without them first, every WebServer of later tests ran without its limits (and a
     * rejected request with a slow body pinned a worker thread).
     */
    private static HttpServer plainServer() throws IOException {
        JdkServerLimits.apply();
        return HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
    }

    private static void writePrivate(Path file, String content) throws IOException {
        Files.writeString(file, content, US_ASCII);
        if (POSIX) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
    }
}
