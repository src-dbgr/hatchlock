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

    @Test
    void aSecondStartFindsTheRunningInstance() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false)) {
            assertEquals(Status.NONE, InstanceFile.find(local, folder).status(), "nothing runs yet");
            try (InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken())) {
                assertNotNull(instance);
                Path file = localFile(folder);
                assertEquals("proto=1\nport=" + server.port() + "\ntoken=" + server.sessionToken() + "\nfolder="
                        + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                                folder.toRealPath().toString().getBytes(UTF_8)) + "\n", Files.readString(file, US_ASCII));
                if (POSIX) {
                    assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
                    for (Path dir = local.path(); !dir.equals(temp.resolve("home")); dir = dir.getParent()) {
                        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)), dir.toString());
                    }
                }
                assertTrue(VaultLock.isHeld(local.path().resolve(InstanceFile.id(folder))), "the local lock is held");
                assertTrue(VaultLock.isHeld(folder.resolve(InstanceFile.NAME)), "the folder's lock is held");
                assertEquals(new Lookup(Status.RUNNING, new Running(server.launchUrl(), "vault", false, null)),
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
            assertFalse(VaultLock.isHeld(folder.resolve(InstanceFile.NAME)));
            assertFalse(VaultLock.isHeld(local.path().resolve(InstanceFile.id(folder))));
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
                // The lock files are held (Windows refuses to read a locked range); their size is checked below.
                for (Path file : files.filter(Files::isRegularFile)
                        .filter(path -> !path.getFileName().toString().endsWith(".lock")).toList()) {
                    String content = Files.readString(file, java.nio.charset.StandardCharsets.ISO_8859_1);
                    assertFalse(content.contains(token), file + " holds the token");
                    assertFalse(content.contains("45678"), file + " holds the port");
                }
            }
            try (Stream<Path> files = Files.list(folder)) {
                assertEquals(List.of(".instance-p1.lock", ".instance.lock", "vault.db"),
                        files.map(path -> path.getFileName().toString()).sorted().toList());
            }
            assertEquals(0, Files.size(folder.resolve(".instance.lock")), "the folder's lock file stays empty");
            assertEquals(0, Files.size(folder.resolve(".instance-p1.lock")), "the new-instance lock file stays empty");
        }
    }

    /**
     * Starters up to 1.3 look for {@code .instance} in the vault folder: they find none, but the
     * folder's lock is held, so they neither start a second instance for it nor open anything.
     */
    @Test
    void oldStartersFindTheFolderInUseAndNoFile() throws Exception {
        Path folder = folder();
        Files.writeString(folder.resolve(InstanceFile.NAME), "port=1234\ntoken=" + "O".repeat(43) + "\n"); // a crashed 1.3
        try (InstanceFile instance = InstanceFile.publish(local(), folder, 45678, "S".repeat(43))) {
            assertNotNull(instance);
            // what a 1.3 starter does: InstanceFile.running() of 1.3
            assertTrue(VaultLock.isHeld(folder.resolve(InstanceFile.NAME)), "the folder is in use");
            assertFalse(Files.exists(folder.resolve(InstanceFile.NAME)), "no file for it: the stale one is deleted too");
            assertThrows(app.hatchlock.vault.VaultInUseException.class, () -> VaultLock.acquire(folder.resolve(InstanceFile.NAME)),
                    "an old instance cannot take the folder");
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
     * A crash left a local file behind, and then version 1.3 was started for the folder: the stale
     * local file (its lock is free) is ignored without any alarm, and the 1.3 instance is found
     * through its own file in the vault folder.
     */
    @Test
    void aStaleLocalFileGivesWayToAnOldVersionThatHoldsTheFolder() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        String oldToken = "O".repeat(43);
        HttpServer old = answering(oldToken, "\"vault\"", new CopyOnWriteArrayList<>());
        try (WebServer crashed = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false);
             VaultLock folderLock = VaultLock.acquire(folder.resolve(InstanceFile.NAME))) {
            local.create();
            // the stale file even points to a server that would prove its token
            writePrivate(localFile(folder), "proto=1\nport=" + crashed.port() + "\ntoken=" + crashed.sessionToken() + "\n");
            writePrivate(folder.resolve(InstanceFile.NAME), "port=" + old.getAddress().getPort() + "\ntoken=" + oldToken + "\n");
            assertNotNull(folderLock);

            Lookup found = InstanceFile.find(local, folder);
            assertEquals(new Lookup(Status.RUNNING, new Running("http://127.0.0.1:" + old.getAddress().getPort()
                    + "/#token=" + oldToken, "vault", true, null)), found);
        } finally {
            old.stop(0);
        }
    }

    /** A live local file wins over a two-line file in the vault folder, which is never read then. */
    @Test
    void aLiveLocalFileWinsOverTheFileOfOldVersions() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        List<String> requests = new CopyOnWriteArrayList<>();
        String otherToken = "P".repeat(43);
        HttpServer other = answering(otherToken, "\"other\"", requests);
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false);
             InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken())) {
            assertNotNull(instance);
            writePrivate(folder.resolve(InstanceFile.NAME), "port=" + other.getAddress().getPort() + "\ntoken=" + otherToken + "\n");
            assertEquals(new Lookup(Status.RUNNING, new Running(server.launchUrl(), "vault", false, null)), InstanceFile.find(local, folder));
            assertEquals(List.of(), requests, "the folder's file was not even tried");
        } finally {
            other.stop(0);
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
        try (VaultLock folderLock = VaultLock.acquire(folder.resolve(InstanceFile.NAME));
             VaultLock localLock = VaultLock.acquire(local.create().resolve(InstanceFile.id(folder)))) {
            assertNotNull(folderLock);
            assertNotNull(localLock);
            writePrivate(localFile(folder), "proto=3\nport=" + port + "\ntoken=" + token + "\nhosts=127.0.0.1,::1\n");
            assertEquals(Lookup.of(Status.NEWER), InstanceFile.find(local, folder), "2 is known (LocalhostHandOffTest), 3 is not");
            writePrivate(localFile(folder), "proto=7\nsomething=else\n");
            assertEquals(Lookup.of(Status.NEWER), InstanceFile.find(local, folder), "port and token do not matter then");
            assertEquals(List.of(), requests, "never challenged: newer is decided from the file alone");

            writePrivate(localFile(folder), "future=1\nproto=1\nport=" + port + "\ntoken=" + token + "\nhosts=127.0.0.1\n");
            assertEquals(new Lookup(Status.RUNNING, new Running("http://127.0.0.1:" + port + "/#token=" + token, "vault", false, null)),
                    InstanceFile.find(local, folder));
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
            assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder), "it cannot answer the challenge");
            assertEquals(List.of("null"), authorizations, "one challenge, never the token");
        } finally {
            impostor.stop(0);
        }

        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false);
             InstanceFile instance = InstanceFile.publish(local, folder, server.port(), "A".repeat(43))) {
            assertNotNull(instance);
            assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder), "a server with another token is not this one");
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
        try (InstanceFile file = InstanceFile.publish(local, folder, instance.getAddress().getPort(), token)) {
            assertNotNull(file);
            String url = "http://127.0.0.1:" + instance.getAddress().getPort() + "/#token=" + token;
            assertEquals(new Running(url, "work", false, null), InstanceFile.find(local, folder).running());
            assertEquals(List.of("POST /api/instance null"), requests);

            vaultName[0] = "\"../evil\"";
            assertEquals(new Running(url, null, false, null), InstanceFile.find(local, folder).running(),
                    "an invalid vault name is never printed");
        } finally {
            instance.stop(0);
        }
    }

    /** A file that someone else could have written is never used: neither the local one nor the folder's. */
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

        try (VaultLock oldInstance = VaultLock.acquire(folder.resolve(InstanceFile.NAME))) {
            assertNotNull(oldInstance);
            Path old = folder.resolve(InstanceFile.NAME);
            writePrivate(old, "port=1234\ntoken=" + "A".repeat(43) + "\n");
            Files.setPosixFilePermissions(old, PosixFilePermissions.fromString("rw-r--r--"));
            assertEquals(Lookup.of(Status.UNTRUSTED), InstanceFile.find(local, folder), "the folder's file, readable by others");
        }
    }

    @Test
    void theFileOfOldVersionsMustHaveExactlyTheOldForm() throws Exception {
        String token = "A".repeat(43);
        for (String content : new String[]{"", "port=80\n", "port=x\ntoken=" + token + "\n",
                "port=0\ntoken=" + token + "\n", "port=99999\ntoken=" + token + "\n",
                "port=80\ntoken=short\n", "port=80\ntoken=" + token + "\nmore\n", "x".repeat(1000),
                "proto=1\nport=80\ntoken=" + token + "\n", "token=" + token + "\nport=80\n"}) {
            assertTrue(InstanceFile.readOldFormat(content).isEmpty(), content);
        }
        assertEquals(Optional.of(new InstanceFile.Address(80, token)), InstanceFile.readOldFormat("port=80\ntoken=" + token + "\n"));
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
        assertFalse(VaultLock.isHeld(folder.resolve(InstanceFile.NAME)), "the folder's lock is released");
        assertFalse(VaultLock.isHeld(local.path().resolve(InstanceFile.id(folder))), "the local lock is released");

        InstanceFile second = InstanceFile.publish(local, folder, 5678, "B".repeat(43));
        second.close();
        second.close();
        assertFalse(Files.exists(localFile(folder)));
    }

    /**
     * Case variants of the folder path on a case-insensitive volume (macOS, Windows): either they
     * give the same name, or the second start finds no local file and meets the instance at the
     * folder's lock ("in use"). It never starts a second instance for the folder.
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
            // a lookalike behind a file planted in the (synced) vault folder
            List<String> requests = new CopyOnWriteArrayList<>();
            HttpServer planted = answering(PLANTED_TOKEN, "\"vault\"", requests);
            try {
                writePrivate(folder.resolve(InstanceFile.NAME), "port=" + planted.getAddress().getPort()
                        + "\ntoken=" + PLANTED_TOKEN + "\n");
                Lookup found = InstanceFile.find(local, variant);
                assertNotEquals(Status.NONE, found.status(), "the folder's lock is found under any spelling");
                if (found.status() == Status.RUNNING) {
                    assertEquals(server.launchUrl(), found.running().url(), "the same name: the real instance");
                } else {
                    assertEquals(Status.NO_ANSWER, found.status());
                }
                assertEquals(List.of(), requests, "the planted file is never used");
            } finally {
                planted.stop(0);
            }
            assertThrows(InstanceFile.AlreadyRunningException.class, () -> InstanceFile.publish(local, variant, 1, "C".repeat(43)));
        }
    }

    private static final String PLANTED_TOKEN = "Z".repeat(43);

    /**
     * Whenever an instance of this version holds the folder but its local file is not live (it is
     * starting, it is stopping, or the starter computes another name for the folder), a two-line
     * file in the vault folder is never read: in a synced folder it may have been planted, and on
     * Windows the user's own sync client writes it with the user as owner.
     */
    @Test
    void aPlantedFileOfOldVersionsIsNeverReadWhileANewInstanceHoldsTheFolder() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        List<String> requests = new CopyOnWriteArrayList<>();
        HttpServer planted = answering(PLANTED_TOKEN, "\"vault\"", requests);
        String plantedFile = "port=" + planted.getAddress().getPort() + "\ntoken=" + PLANTED_TOKEN + "\n";
        try {
            // the publish window: .instance-p1.lock held, the local and the folder's lock not yet
            Lookup[] duringPublish = new Lookup[1];
            try (InstanceFile instance = InstanceFile.publish(() -> {
                writePrivate(folder.resolve(InstanceFile.NAME), plantedFile);
                duringPublish[0] = InstanceFile.find(local, folder);
                return local;
            }, folder, 1234, "A".repeat(43))) {
                assertNotNull(instance);
            }
            assertEquals(Lookup.of(Status.NONE), duringPublish[0], "while it starts: the folder is free, nothing is read");

            // the close window: the local lock is released first, the folder's locks last; a
            // crashed instance's local file is still there
            local.create();
            writePrivate(localFile(folder), "proto=1\nport=1234\ntoken=" + "A".repeat(43) + "\n");
            try (VaultLock newInstance = VaultLock.acquire(folder.resolve(InstanceFile.NEW_INSTANCE));
                 VaultLock folderLock = VaultLock.acquire(folder.resolve(InstanceFile.NAME))) {
                assertNotNull(newInstance);
                assertNotNull(folderLock);
                writePrivate(folder.resolve(InstanceFile.NAME), plantedFile);
                assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder), "while it stops");

                // another spelling: the starter computes a name that has no local file at all
                Files.delete(localFile(folder));
                assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder), "no local file under this name");
            }
            assertEquals(List.of(), requests, "the planted file was never used");

            // only a version up to 1.3 (folder lock without the new instance's lock) is found through it
            try (VaultLock oldInstance = VaultLock.acquire(folder.resolve(InstanceFile.NAME))) {
                assertNotNull(oldInstance);
                writePrivate(folder.resolve(InstanceFile.NAME), plantedFile);
                assertTrue(InstanceFile.find(local, folder).running().older());
            }
        } finally {
            planted.stop(0);
        }
    }

    /**
     * A sync peer deletes {@code .instance-p1.lock} in the vault folder (deleting an open, locked
     * file works on POSIX, and on Windows the JDK opens it with FILE_SHARE_DELETE) and plants a
     * two-line file: the starter still never reads it, because a live instance of this version
     * for the folder is found in the user's own local folder, under its name or under another
     * one (a spelling of the folder that toRealPath does not unify).
     */
    @Test
    void deletingTheNewInstanceLockInTheVaultFolderChangesNothing() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        List<String> requests = new CopyOnWriteArrayList<>();
        HttpServer planted = answering(PLANTED_TOKEN, "\"vault\"", requests);
        String plantedFile = "port=" + planted.getAddress().getPort() + "\ntoken=" + PLANTED_TOKEN + "\n";
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test", null, () -> false)) {
            try (InstanceFile instance = InstanceFile.publish(local, folder, server.port(), server.sessionToken())) {
                assertNotNull(instance);
                Files.delete(folder.resolve(".instance-p1.lock"));
                writePrivate(folder.resolve(InstanceFile.NAME), plantedFile);
                assertEquals(server.launchUrl(), InstanceFile.find(local, folder).running().url(), "found under its name");
                Files.createFile(folder.resolve(".instance-p1.lock")); // replaced by a fresh, unlocked file
                assertEquals(server.launchUrl(), InstanceFile.find(local, folder).running().url(), "still");
            }

            // the same instance under another name: what a spelling the real path does not unify computes
            String otherId = "f".repeat(64);
            Path directory = local.create();
            try (VaultLock folderLock = VaultLock.acquire(folder.resolve(InstanceFile.NAME));
                 VaultLock otherLock = VaultLock.acquire(directory.resolve(otherId))) {
                assertNotNull(folderLock);
                assertNotNull(otherLock);
                writePrivate(folder.resolve(InstanceFile.NAME), plantedFile);
                assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder),
                        "a live instance without its file yet: it may be this folder's");

                writePrivate(directory.resolve(otherId + ".instance"), "proto=1\nport=" + server.port() + "\ntoken="
                        + server.sessionToken() + "\nfolder=" + InstanceFile.encodeFolder(folder) + "\n");
                assertEquals(new Lookup(Status.RUNNING, new Running(server.launchUrl(), "vault", false, null)),
                        InstanceFile.find(local, folder), "found through its folder= line");

                Path elsewhere = Files.createDirectory(temp.resolve("elsewhere-vaults"));
                writePrivate(directory.resolve(otherId + ".instance"), "proto=1\nport=" + server.port() + "\ntoken="
                        + server.sessionToken() + "\nfolder=" + InstanceFile.encodeFolder(elsewhere) + "\n");
                assertTrue(InstanceFile.find(local, folder).running().older(),
                        "an instance for another folder does not hold back a version up to 1.3 of this one");
                requests.clear();

                writePrivate(directory.resolve(otherId + ".instance"), "proto=1\nport=" + server.port() + "\ntoken="
                        + server.sessionToken() + "\n");
                assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local, folder), "no folder= line: may be this one");
            }
            assertEquals(List.of(), requests, "the planted file was never used while an instance of this version ran");
        } finally {
            planted.stop(0);
        }
    }

    /** The file of versions up to 1.3 is not used from a vault folder that others may write (it could be swapped while read). */
    @Test
    void theFileOfOldVersionsNeedsAVaultFolderOthersCannotWrite() throws Exception {
        assumeTrue(POSIX);
        Path folder = folder();
        InstanceDirectory local = local();
        String token = "O".repeat(43);
        HttpServer old = answering(token, "\"vault\"", new CopyOnWriteArrayList<>());
        try (VaultLock oldInstance = VaultLock.acquire(folder.resolve(InstanceFile.NAME))) {
            assertNotNull(oldInstance);
            writePrivate(folder.resolve(InstanceFile.NAME), "port=" + old.getAddress().getPort() + "\ntoken=" + token + "\n");
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwxrwxrwx"));
            assertEquals(Lookup.of(Status.UNTRUSTED), InstanceFile.find(local, folder));
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwxr-xr-x"));
            assertTrue(InstanceFile.find(local, folder).running().older());
        } finally {
            old.stop(0);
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
        Path localLock = local.create().resolve(InstanceFile.id(folder));
        VaultLock probe = VaultLock.acquire(localLock); // a starter's isHeld() at the wrong moment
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
     * If only the local file cannot be written, the instance keeps the folder's locks: no second
     * instance starts for the folder (a second start reports it in use instead).
     */
    @Test
    void anInstanceWithoutItsLocalFileStillHoldsTheFolder() throws Exception {
        Path folder = folder();
        try (InstanceFile instance = InstanceFile.publish(() -> {
            throw new IOException("disk full");
        }, folder, 1234, "A".repeat(43))) {
            assertEquals("disk full", instance.failure().orElseThrow().getMessage());
            assertTrue(VaultLock.isHeld(folder.resolve(InstanceFile.NAME)));
            assertTrue(VaultLock.isHeld(folder.resolve(InstanceFile.NEW_INSTANCE)));
            assertThrows(InstanceFile.AlreadyRunningException.class, () -> InstanceFile.publish(local(), folder, 1, "B".repeat(43)));
            assertEquals(Lookup.of(Status.NO_ANSWER), InstanceFile.find(local(), folder));
        }
        assertFalse(VaultLock.isHeld(folder.resolve(InstanceFile.NAME)), "released with the instance");
        assertFalse(VaultLock.isHeld(folder.resolve(InstanceFile.NEW_INSTANCE)));
    }

    /**
     * The local file cannot be written (here: a folder is in its way): the instance keeps its
     * local lock without a file, so even with .instance-p1.lock deleted by a sync peer a starter
     * never falls back to a planted file in the vault folder; it gets no answer.
     */
    @Test
    void withoutItsLocalFileAnInstanceStillHoldsBackTheFallback() throws Exception {
        Path folder = folder();
        InstanceDirectory local = local();
        Files.createDirectories(local.create().resolve(InstanceFile.id(folder) + ".instance").resolve("in-the-way"));
        List<String> requests = new CopyOnWriteArrayList<>();
        HttpServer planted = answering(PLANTED_TOKEN, "\"vault\"", requests);
        try (InstanceFile instance = InstanceFile.publish(local, folder, 1234, "A".repeat(43))) {
            assertTrue(instance.failure().isPresent(), "the file could not be written");
            assertTrue(VaultLock.isHeld(local.path().resolve(InstanceFile.id(folder))), "the local lock stays held");
            Files.delete(folder.resolve(".instance-p1.lock"));
            writePrivate(folder.resolve(InstanceFile.NAME), "port=" + planted.getAddress().getPort() + "\ntoken="
                    + PLANTED_TOKEN + "\n");
            assertNotEquals(Status.RUNNING, InstanceFile.find(local, folder).status());
            assertEquals(List.of(), requests, "the planted file is never used");
        } finally {
            planted.stop(0);
        }
        assertFalse(VaultLock.isHeld(local.path().resolve(InstanceFile.id(folder))), "released when it stops");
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
