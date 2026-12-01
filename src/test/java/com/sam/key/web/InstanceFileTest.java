package com.sam.key.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Optional;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class InstanceFileTest {

    @Test
    void aSecondStartFindsTheRunningInstance(@TempDir Path dir) throws Exception {
        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test")) {
            assertTrue(InstanceFile.running(dir).isEmpty(), "no file yet");
            try (InstanceFile instance = InstanceFile.publish(dir, server)) {
                assertNotNull(instance);
                Path file = dir.resolve(InstanceFile.NAME);
                assertEquals("port=" + server.port() + "\ntoken=" + server.sessionToken() + "\n", Files.readString(file, US_ASCII));
                if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                    assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
                }
                assertEquals(Optional.of(new InstanceFile.Running(server.launchUrl(), "vault")), InstanceFile.running(dir));
                try (var files = Files.list(dir)) {
                    assertEquals(1, files.count(), "no temporary file left behind");
                }
            }
            assertFalse(Files.exists(dir.resolve(InstanceFile.NAME)), "deleted when the server stops");
        }
    }

    @Test
    void aStaleFileIsIgnoredAndReplaced(@TempDir Path dir) throws Exception {
        int freePort;
        try (ServerSocket socket = new ServerSocket(0)) {
            freePort = socket.getLocalPort();
        }
        String token = "A".repeat(43);
        InstanceFile.publish(dir, freePort, token); // a crashed instance: never deleted
        assertTrue(InstanceFile.running(dir).isEmpty(), "nobody answers there");

        try (WebServer server = WebServer.start(new InMemoryVault(), new SecureRandom(), 600, "/web-test")) {
            InstanceFile.publish(dir, server.port(), token);
            assertTrue(InstanceFile.running(dir).isEmpty(), "a server that rejects the token is not ours");

            try (InstanceFile instance = InstanceFile.publish(dir, server)) {
                assertNotNull(instance);
                assertEquals(server.launchUrl(), InstanceFile.running(dir).orElseThrow().url(), "replaced");
            }
        }
    }

    @Test
    void malformedFilesAreIgnored(@TempDir Path dir) throws Exception {
        Path file = dir.resolve(InstanceFile.NAME);
        for (String content : new String[]{"", "port=80\n", "port=x\ntoken=" + "A".repeat(43) + "\n",
                "port=0\ntoken=" + "A".repeat(43) + "\n", "port=99999\ntoken=" + "A".repeat(43) + "\n",
                "port=80\ntoken=short\n", "port=80\ntoken=" + "A".repeat(43) + "\nmore\n", "x".repeat(1000)}) {
            Files.writeString(file, content, US_ASCII);
            assertTrue(InstanceFile.read(file).isEmpty(), content);
        }
        Files.writeString(file, "port=80\ntoken=" + "A".repeat(43) + "\n", US_ASCII);
        assertEquals(Optional.of(new InstanceFile.Address(80, "A".repeat(43))), InstanceFile.read(file));
    }

    @Test
    void closeKeepsAFileThatAnotherInstanceHasWritten(@TempDir Path dir) throws Exception {
        InstanceFile first = InstanceFile.publish(dir, 1234, "A".repeat(43));
        InstanceFile second = InstanceFile.publish(dir, 5678, "B".repeat(43));
        first.close();
        assertEquals(Optional.of(new InstanceFile.Address(5678, "B".repeat(43))), InstanceFile.read(dir.resolve(InstanceFile.NAME)));
        second.close();
        second.close();
        assertFalse(Files.exists(dir.resolve(InstanceFile.NAME)));
    }
}
