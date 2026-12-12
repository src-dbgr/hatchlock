import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.StandardProtocolFamily;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * The AOT cache of the relay {@code hatchlock-bridge} (JDK 25, JEP 483/514/515), made while packaging from the app
 * image's own runtime and its exact jar (DESIGN.md 9.19). Part of packaging/Package.java (a multi-file source
 * program: {@code java packaging/Package.java} compiles this file with it).
 * <p>
 * The image has no {@code java} (jlink {@code --strip-native-commands}), so the relay launcher itself runs the
 * training and the assembly, with its own JVM options from {@code hatchlock-bridge.cfg} and only the AOT options
 * added. That happens in a copy of the image in a temporary home folder ({@code ~/Applications} on macOS, so that
 * the relay's installation check passes and the training takes the relay's real start path), next to a stand-in
 * instance of the app (its bridge file, lock and socket, made private by the app's own code). The relay is driven
 * like a browser drives it: {@code status}, {@code attach}, a message for the instance, {@code detach} and a request
 * of the first protocol. The cache records the jar's path relative to the runtime, its size and its modification
 * time: it is accepted where the image is installed as long as the jar keeps its modification time (see
 * {@link #postImageScript}); if not, or if the cache is missing or from another JVM build, the JVM says so on standard
 * error and starts without it.
 */
final class RelayCache {

    static final String FILE = "hatchlock-bridge.aot";
    /** The relay launcher's option that names the cache; {@code $APPDIR} is the image's app folder. */
    static final String OPTION = "-XX:AOTCache=$APPDIR/" + FILE;

    private static final String CALLER = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";
    /** A stand-in instance id (the hash of a vault folder in the app); its handle is the first 16 characters. */
    private static final String ID = "0123456789abcdef".repeat(4);
    private static final String HANDLE = ID.substring(0, 16);
    private static final long TIMEOUT_SECONDS = 60;

    private RelayCache() {
    }

    /** The relay launcher in an image. */
    static Path launcher(Path image) {
        return switch (Package.OS) {
            case MAC -> image.resolve("Contents").resolve("MacOS").resolve(Package.RELAY_NAME);
            case WINDOWS -> image.resolve(Package.RELAY_NAME + ".exe");
            case LINUX -> image.resolve("bin").resolve(Package.RELAY_NAME);
        };
    }

    /** The folder with the jar, the launchers' .cfg files and the cache. */
    static Path appFolder(Path image) {
        return switch (Package.OS) {
            case MAC -> image.resolve("Contents").resolve("app");
            case WINDOWS -> image.resolve("app");
            case LINUX -> image.resolve("lib").resolve("app");
        };
    }

    /**
     * Trains the relay, writes the cache into the image and checks that the relay's JVM uses it
     * ({@code -XX:AOTMode=on} fails the start otherwise).
     *
     * @return the size of the cache in bytes
     */
    static long create(Path image) throws Exception {
        Path jar = appFolder(image).resolve(Package.JAR);
        // whole even seconds: a zip entry's DOS time keeps exactly that (the cache checks the jar's time in seconds)
        long seconds = Files.getLastModifiedTime(jar).to(TimeUnit.SECONDS) / 2 * 2;
        Files.setLastModifiedTime(jar, FileTime.from(seconds, TimeUnit.SECONDS));
        Path cache = appFolder(image).resolve(FILE);
        Files.deleteIfExists(cache);
        try (Sandbox sandbox = new Sandbox(image); Instance instance = sandbox.startInstance()) {
            Path configuration = sandbox.home.resolve("relay.aotconf");
            sandbox.writeConfig(false, List.of("-XX:AOTMode=record", "-XX:AOTConfiguration=" + configuration));
            sandbox.conversation(true);
            sandbox.writeConfig(false, List.of("-XX:AOTMode=create", "-XX:AOTConfiguration=" + configuration,
                    "-XX:AOTCache=" + sandbox.cache()));
            sandbox.assemble();
            Files.copy(sandbox.cache(), cache);
            System.out.println("Relay AOT cache: " + Package.ROOT.relativize(cache) + ", " + megabytes(Files.size(cache))
                    + "; " + sandbox.classesFromCache(instance));
        }
        return Files.size(cache);
    }

    /**
     * Prints how long the relay takes from its start to its first {@code status} answer, with and without the cache,
     * with no instance and with one running, and fails if the JVM does not use the cache.
     */
    static void measure(Path image, int runs) throws Exception {
        Path cache = appFolder(image).resolve(FILE);
        if (!Files.isRegularFile(cache)) {
            Package.fail("No relay AOT cache in " + image + " - build the image first.");
        }
        try (Sandbox sandbox = new Sandbox(image); Instance instance = sandbox.startInstance()) {
            System.out.println("Relay AOT cache: " + megabytes(Files.size(cache)) + "; "
                    + sandbox.classesFromCache(instance));
            System.out.println("Relay start to its first status answer, median of " + runs + " starts ("
                    + Package.OS + " " + Package.arch() + "):");
            for (boolean running : List.of(false, true)) {
                if (running) {
                    instance.start();
                } else {
                    instance.stop();
                }
                List<Long> with = new ArrayList<>();
                List<Long> without = new ArrayList<>();
                for (int i = 0; i < runs; i++) { // alternating, so that a slow phase of the machine hits both
                    sandbox.writeConfig(true, List.of());
                    with.add(sandbox.firstStatus(running));
                    sandbox.writeConfig(true, List.of("-XX:AOTMode=off"));
                    without.add(sandbox.firstStatus(running));
                }
                System.out.printf("  %-28s with the cache %4d ms, without %4d ms%n",
                        running ? "one instance running:" : "no instance running:", median(with), median(without));
            }
        }
    }

    /**
     * The post-image script for the installers (jpackage runs it in its copy of the image, before it is packed):
     * jpackage copies the image without the files' times, and the cache is only accepted with the jar's own
     * modification time.
     */
    static String postImageScript(Path image) {
        Path jar = appFolder(image).resolve(Package.JAR);
        if (jar.toString().contains("'") || jar.toString().contains("\"")) {
            Package.fail("The image path must not contain a quote: " + image);
        }
        if (Package.OS == Package.Os.WINDOWS) {
            // a Windows Script File (jpackage runs it with cscript in the image copy); PowerShell sets the time
            return """
                    <?xml version="1.0" ?>
                    <package>
                      <job id="postImage">
                        <script language="JScript">
                        <![CDATA[
                          var shell = new ActiveXObject("WScript.Shell");
                          var files = new ActiveXObject("Scripting.FileSystemObject");
                          var jar = files.BuildPath(files.BuildPath(shell.CurrentDirectory, "app"), "%1$s");
                          if (!files.FileExists(jar)) {
                            WScript.Echo("post-image: no app\\%1$s in " + shell.CurrentDirectory);
                            WScript.Quit(1);
                          }
                          var exit = shell.Run("powershell -NoProfile -NonInteractive -Command \"(Get-Item -LiteralPath '"
                              + jar + "').LastWriteTimeUtc = (Get-Item -LiteralPath '%2$s').LastWriteTimeUtc\"", 0, true);
                          WScript.Quit(exit);
                        ]]>
                        </script>
                      </job>
                    </package>
                    """.formatted(Package.JAR, jar.toString().replace("\\", "\\\\"));
        }
        return """
                #!/bin/sh
                # The relay's AOT cache checks the jar's modification time; jpackage copies the image without it.
                set -e
                found=$(find . -path '*/app/%1$s' -type f)
                if [ -z "$found" ]; then
                  echo "post-image: no app/%1$s below $(pwd)" >&2
                  exit 1
                fi
                for jar in $found; do
                  touch -r '%2$s' "$jar"
                done
                """.formatted(Package.JAR, jar);
    }

    /** Fails if the jar in an installer lost the image jar's modification time (the cache would not be used). */
    static void checkJarTime(Path image, Path jarInPackage, String packageName) throws IOException {
        long expected = Files.getLastModifiedTime(appFolder(image).resolve(Package.JAR)).to(TimeUnit.SECONDS);
        long actual = Files.getLastModifiedTime(jarInPackage).to(TimeUnit.SECONDS);
        checkJarTime(expected, actual, packageName);
    }

    static void checkJarTime(long expected, long actual, String packageName) {
        if (expected != actual) {
            Package.fail("The jar in " + packageName + " has the modification time " + actual + ", not " + expected
                    + " as in the app image: the relay's AOT cache would not be used.");
        }
        System.out.println("The jar in " + packageName + " keeps its modification time (the relay's AOT cache holds)");
    }

    /** The modification time (seconds) of a file in a tar stream, e.g. {@code dpkg-deb --fsys-tarfile}. */
    static long tarEntryTime(InputStream tar, String nameSuffix) throws IOException {
        byte[] header = new byte[512];
        while (tar.readNBytes(header, 0, 512) == 512) {
            if (header[0] == 0) {
                break;
            }
            String name = new String(header, 0, 100, StandardCharsets.UTF_8).replaceFirst("\0.*", "");
            long size = Long.parseLong(new String(header, 124, 12, StandardCharsets.US_ASCII).replaceAll("[\0 ]", ""), 8);
            long time = Long.parseLong(new String(header, 136, 12, StandardCharsets.US_ASCII).replaceAll("[\0 ]", ""), 8);
            if (name.endsWith(nameSuffix)) {
                return time;
            }
            tar.skipNBytes((size + 511) / 512 * 512);
        }
        throw new IOException("no " + nameSuffix + " in the package");
    }

    private static long median(List<Long> values) {
        List<Long> sorted = values.stream().sorted().toList();
        return sorted.get(sorted.size() / 2);
    }

    private static String megabytes(long bytes) {
        return String.format(java.util.Locale.ROOT, "%.1f MB", bytes / 1e6);
    }

    /**
     * A copy of the image in a temporary home folder, its relay's .cfg rewritten per run. On macOS the copy is in
     * {@code <home>/Applications}, where the relay's installation check accepts it; the home folder is the relay's
     * {@code user.home} (macOS, Linux) and holds {@code %LOCALAPPDATA%} (Windows), so the relay sees only the
     * stand-in instance. The socket goes to a short folder {@code <home>/hatchlock} (a socket path is limited to
     * about 100 characters), which the relay accepts like the app's fallback folder.
     */
    private static final class Sandbox implements AutoCloseable {
        final Path home;
        final Path image;
        final Path config;
        final String original;
        final Map<String, String> environment = new HashMap<>();

        Sandbox(Path source) throws Exception {
            // short and without links (macOS: /tmp is a link to /private/tmp); POSIX: created owner-only
            Path base = Package.OS == Package.Os.WINDOWS ? Path.of(System.getProperty("java.io.tmpdir")) : Path.of("/tmp");
            home = Files.createTempDirectory(base, "hl").toRealPath();
            // not straight in the home folder: on Windows "Hatchlock" and the socket folder "hatchlock" are one name
            Path parent = home.resolve(Package.OS == Package.Os.MAC ? "Applications" : "image");
            if (Package.OS == Package.Os.WINDOWS) {
                // owner-only and protected (the app's own code), so the copy does not inherit the temporary folder's
                // entries for others, which the relay's installation check refuses
                createPrivateFolder(appFolder(source).resolve(Package.JAR), parent);
            } else {
                Files.createDirectory(parent);
            }
            image = parent.resolve(source.getFileName());
            copyTree(source, image);
            config = appFolder(image).resolve(Package.RELAY_NAME + ".cfg");
            original = Files.readString(config);
            if (Package.OS == Package.Os.WINDOWS) {
                Path localAppData = Files.createDirectories(home.resolve("AppData").resolve("Local"));
                environment.put("LOCALAPPDATA", localAppData.toString());
            }
        }

        Path cache() {
            return appFolder(image).resolve(FILE);
        }

        /** {@code PrivateFiles.createPrivateFolder} of the app, from its jar. */
        private static void createPrivateFolder(Path jar, Path folder) throws Exception {
            try (URLClassLoader loader = new URLClassLoader(new URL[] {jar.toUri().toURL()}, null)) {
                Class<?> files = loader.loadClass("app.hatchlock.web.PrivateFiles");
                Method forCurrentUser = files.getDeclaredMethod("forCurrentUser");
                forCurrentUser.setAccessible(true);
                Method create = files.getDeclaredMethod("createPrivateFolder", Path.class);
                create.setAccessible(true);
                create.invoke(forCurrentUser.invoke(null), folder);
            }
        }

        /**
         * The relay's .cfg as packaged, with the cache option kept or dropped, the sandbox's home folder and the
         * given JVM options after the relay's own.
         */
        void writeConfig(boolean keepCache, List<String> options) throws IOException {
            List<String> extra = new ArrayList<>();
            extra.add("-Duser.home=" + home);
            extra.addAll(options);
            List<String> lines = new ArrayList<>(original.lines().toList());
            if (!keepCache) {
                lines.removeIf(line -> line.equals("java-options=" + OPTION));
            }
            int last = -1;
            for (int i = 0; i < lines.size(); i++) {
                if (lines.get(i).startsWith("java-options=")) {
                    last = i;
                }
            }
            if (last < 0) {
                throw new IllegalStateException("no java-options in " + config);
            }
            for (String option : extra.reversed()) {
                lines.add(last + 1, "java-options=" + option);
            }
            Files.writeString(config, String.join("\n", lines) + "\n");
        }

        Instance startInstance() throws Exception {
            Instance instance = new Instance(this);
            instance.start();
            return instance;
        }

        Process start() throws IOException {
            ProcessBuilder builder = new ProcessBuilder(launcher(image).toString(), CALLER)
                    .directory(home.toFile())
                    .redirectError(home.resolve("relay-stderr.txt").toFile());
            builder.environment().putAll(environment);
            return builder.start();
        }

        /** The training: a browser's requests, each answered as the relay answers them. */
        void conversation(boolean running) throws Exception {
            Process relay = start();
            try (Exchange browser = new Exchange(relay)) {
                String state = browser.ask("{\"type\":\"status\",\"proto\":2}");
                expect(state, running ? "\"instances\":[{\"instance\":\"" + HANDLE + "\",\"state\":\"LOCKED\"}]"
                        : "\"state\":\"NOT_RUNNING\"", relay);
                if (running) {
                    expect(browser.ask("{\"type\":\"attach\",\"proto\":2,\"instance\":\"" + HANDLE + "\"}"),
                            "\"type\":\"attached\"", relay);
                    expect(browser.ask("{\"instance\":\"" + HANDLE + "\",\"message\":{\"type\":\"status\"}}"),
                            "{\"instance\":\"" + HANDLE + "\",\"message\":{\"type\":\"status\"", relay);
                    expect(browser.ask("{\"type\":\"detach\",\"proto\":2,\"instance\":\"" + HANDLE + "\"}"),
                            "\"type\":\"ok\"", relay);
                }
                expect(browser.ask("{\"type\":\"status\"}"), "\"error\":\"PROTO_MISMATCH\"", relay);
            }
            ended(relay, 0);
        }

        /** Milliseconds from the relay's start to its first status answer. */
        long firstStatus(boolean running) throws Exception {
            long start = System.nanoTime();
            Process relay = start();
            try (Exchange browser = new Exchange(relay)) {
                String state = browser.ask("{\"type\":\"status\",\"proto\":2}");
                long millis = (System.nanoTime() - start) / 1_000_000;
                expect(state, running ? "\"state\":\"RUNNING\"" : "\"state\":\"NOT_RUNNING\"", relay);
                return millis;
            } finally {
                ended(relay, 0);
            }
        }

        /** The assembly phase: the JVM writes the cache and exits; the relay's main method does not run. */
        void assemble() throws Exception {
            Process relay = start();
            relay.getOutputStream().close();
            String out = new String(relay.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            ended(relay, 0);
            if (!out.isEmpty()) {
                throw new IllegalStateException("The assembly wrote to standard output: " + out);
            }
            if (!Files.isRegularFile(cache())) {
                throw new IllegalStateException("No AOT cache written:\n" + stderr());
            }
        }

        /**
         * One start with the cache required ({@code -XX:AOTMode=on}: the JVM refuses to start without it) and the
         * class loading logged: how many classes came from the cache.
         */
        String classesFromCache(Instance instance) throws Exception {
            Path log = home.resolve("classes.log");
            Files.deleteIfExists(log);
            // relative to the relay's working folder: a Windows path's colon would end -Xlog's file name
            writeConfig(true, List.of("-XX:AOTMode=on", "-Xlog:class+load=info:file=" + log.getFileName()));
            instance.start();
            conversation(true);
            long all;
            long cached;
            try (Stream<String> lines = Files.lines(log)) {
                List<String> loaded = lines.filter(line -> line.contains(" source: ")).toList();
                all = loaded.size();
                cached = loaded.stream().filter(line -> line.contains("source: shared objects file")).count();
            }
            if (cached == 0 || cached * 2 < all) {
                throw new IllegalStateException("The relay loaded only " + cached + " of " + all
                        + " classes from its AOT cache");
            }
            return cached + " of " + all + " classes of a start with an instance loaded from it (-XX:AOTMode=on)";
        }

        String stderr() {
            try {
                return Files.readString(home.resolve("relay-stderr.txt"));
            } catch (IOException e) {
                return "(no standard error: " + e + ")";
            }
        }

        void expect(String answer, String part, Process relay) {
            if (!answer.contains(part)) {
                relay.destroyForcibly();
                throw new IllegalStateException("The relay answered " + answer + ", expected " + part
                        + "\nIts standard error:\n" + stderr());
            }
        }

        void ended(Process relay, int expected) throws InterruptedException {
            if (!relay.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                relay.destroyForcibly();
                throw new IllegalStateException("The relay did not end\n" + stderr());
            }
            if (relay.exitValue() != expected) {
                throw new IllegalStateException("The relay ended with " + relay.exitValue() + "\n" + stderr());
            }
        }

        @Override
        public void close() throws IOException {
            deleteTree(home);
        }
    }

    /** The browser's end of the native messaging pipe: native byte order, 4-byte length, UTF-8 JSON. */
    private static final class Exchange implements AutoCloseable {
        final Process relay;
        final OutputStream in;
        final InputStream out;

        Exchange(Process relay) {
            this.relay = relay;
            this.in = relay.getOutputStream();
            this.out = relay.getInputStream();
        }

        String ask(String message) throws IOException {
            byte[] bytes = message.getBytes(StandardCharsets.UTF_8);
            in.write(ByteBuffer.allocate(4).order(ByteOrder.nativeOrder()).putInt(bytes.length).array());
            in.write(bytes);
            in.flush();
            Thread watchdog = Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(TimeUnit.SECONDS.toMillis(TIMEOUT_SECONDS));
                    relay.destroyForcibly();
                } catch (InterruptedException e) {
                    // answered
                }
            });
            try {
                byte[] head = out.readNBytes(4);
                if (head.length < 4) {
                    return "(no answer, the relay ended)";
                }
                int length = ByteBuffer.wrap(head).order(ByteOrder.nativeOrder()).getInt();
                return new String(out.readNBytes(length), StandardCharsets.UTF_8);
            } finally {
                watchdog.interrupt();
            }
        }

        @Override
        public void close() throws IOException {
            in.close(); // the browser closes the port: the relay ends with 0
            byte[] rest = out.readAllBytes();
            if (rest.length > 0) {
                throw new IllegalStateException("The relay wrote more than its answers: "
                        + new String(rest, StandardCharsets.UTF_8));
            }
        }
    }

    /**
     * A stand-in for a running app as the relay finds it: {@code <id>.bridge} (owner-only, naming the socket) and a
     * held {@code <id>.lock} in the instances folder, both made by the app's own code (loaded from the jar), and a
     * socket that answers {@code status} with LOCKED and every other frame with an error, as a locked app does.
     */
    private static final class Instance implements AutoCloseable {
        final URLClassLoader loader;
        // set once by setUp
        Path instances;
        Path socket;
        Object privateFiles;
        Method createPrivateFile;
        FileChannel lockFile;
        FileLock lock;
        ServerSocketChannel server;

        Instance(Sandbox sandbox) throws Exception {
            Path jar = appFolder(sandbox.image).resolve(Package.JAR);
            // the app's own classes (package-private); the loader stays open until the stand-in ends, as they load
            // more classes when used
            loader = new URLClassLoader(new URL[] {jar.toUri().toURL()}, null);
            try {
                setUp(sandbox);
            } catch (Exception | Error e) {
                loader.close();
                throw e;
            }
        }

        private void setUp(Sandbox sandbox) throws Exception {
            Class<?> files = loader.loadClass("app.hatchlock.web.PrivateFiles");
            Method forCurrentUser = accessible(files.getDeclaredMethod("forCurrentUser"));
            privateFiles = forCurrentUser.invoke(null);
            createPrivateFile = accessible(files.getDeclaredMethod("createPrivateFile", Path.class));
            Method createPrivateFolder = accessible(files.getDeclaredMethod("createPrivateFolder", Path.class));
            Class<?> directory = loader.loadClass("app.hatchlock.web.InstanceDirectory");
            Map<String, String> environment = new HashMap<>(System.getenv());
            environment.putAll(sandbox.environment);
            Object location = accessible(directory.getDeclaredMethod("location", String.class, String.class, Map.class))
                    .invoke(null, System.getProperty("os.name"), sandbox.home.toString(), environment);
            Path base = (Path) accessible(location.getClass().getDeclaredMethod("base")).invoke(location);
            List<?> components = (List<?>) accessible(location.getClass().getDeclaredMethod("components"))
                    .invoke(location);
            Constructor<?> constructor = directory.getDeclaredConstructor(Path.class, List.class, files);
            constructor.setAccessible(true);
            Object local = constructor.newInstance(base, components, privateFiles);
            instances = (Path) accessible(directory.getDeclaredMethod("create")).invoke(local);
            Path socketFolder = sandbox.home.resolve("hatchlock");
            createPrivateFolder.invoke(privateFiles, socketFolder);
            socket = socketFolder.resolve("b" + HANDLE + ".s");
        }

        private static Method accessible(Method method) {
            method.setAccessible(true);
            return method;
        }

        void start() throws Exception {
            if (server != null) {
                return;
            }
            Path bridge = instances.resolve(ID + ".bridge");
            if (!Files.exists(bridge)) {
                createPrivateFile.invoke(privateFiles, bridge);
                Files.writeString(bridge, "proto=1\nsocket=" + Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(socket.toString().getBytes(StandardCharsets.UTF_8)) + "\n");
            }
            lockFile = FileChannel.open(instances.resolve(ID + ".lock"), StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE);
            lock = lockFile.lock();
            Files.deleteIfExists(socket);
            server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
            server.bind(UnixDomainSocketAddress.of(socket));
            ServerSocketChannel listening = server;
            Thread.ofPlatform().daemon().name("stand-in-instance").start(() -> {
                while (true) {
                    SocketChannel connection;
                    try {
                        connection = listening.accept();
                    } catch (IOException e) {
                        return; // stopped
                    }
                    Thread.ofVirtual().start(() -> serve(connection));
                }
            });
        }

        /** The connect frame, then an answer to each frame: 4-byte big-endian length and the bytes. */
        private static void serve(SocketChannel connection) {
            try (connection) {
                while (true) {
                    ByteBuffer head = ByteBuffer.allocate(4);
                    if (!readFully(connection, head)) {
                        return;
                    }
                    ByteBuffer body = ByteBuffer.allocate(head.flip().getInt());
                    if (!readFully(connection, body)) {
                        return;
                    }
                    String frame = new String(body.array(), StandardCharsets.UTF_8);
                    if (frame.contains("\"type\":\"connect\"")) {
                        continue;
                    }
                    String answer = frame.contains("\"type\":\"status\"")
                            ? "{\"type\":\"status\",\"instance\":\"" + HANDLE + "\",\"state\":\"LOCKED\"}"
                            : "{\"type\":\"error\",\"error\":\"NO_SESSION\"}";
                    byte[] bytes = answer.getBytes(StandardCharsets.UTF_8);
                    ByteBuffer out = ByteBuffer.allocate(4 + bytes.length).putInt(bytes.length).put(bytes).flip();
                    while (out.hasRemaining()) {
                        connection.write(out);
                    }
                }
            } catch (IOException e) {
                // the relay closed the connection
            }
        }

        private static boolean readFully(SocketChannel channel, ByteBuffer buffer) throws IOException {
            while (buffer.hasRemaining()) {
                if (channel.read(buffer) < 0) {
                    return false;
                }
            }
            return true;
        }

        /** The app quits: no socket, the lock free, the bridge file gone. */
        void stop() throws IOException {
            if (server != null) {
                server.close();
                server = null;
            }
            if (lock != null) {
                lock.release();
                lockFile.close();
                lock = null;
            }
            Files.deleteIfExists(socket);
            Files.deleteIfExists(instances.resolve(ID + ".bridge"));
        }

        @Override
        public void close() throws IOException {
            stop();
            loader.close(); // Windows: the sandbox can only be deleted with the jar closed
        }
    }

    /** Copies a tree with the files' times and (POSIX) modes; links stay links. */
    static void copyTree(Path source, Path target) throws IOException {
        Files.walkFileTree(source, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attributes) throws IOException {
                Path copy = target.resolve(source.relativize(dir).toString());
                if (Package.OS == Package.Os.WINDOWS) {
                    Files.createDirectories(copy);
                } else {
                    Files.copy(dir, copy, StandardCopyOption.COPY_ATTRIBUTES, LinkOption.NOFOLLOW_LINKS);
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
                Path copy = target.resolve(source.relativize(file).toString());
                if (Package.OS == Package.Os.WINDOWS) {
                    // with COPY_ATTRIBUTES Windows copies the access control list too; without it the copy inherits
                    // the private folder's, and only the time (which the cache checks) is set
                    Files.copy(file, copy);
                    Files.setLastModifiedTime(copy, attributes.lastModifiedTime());
                } else {
                    Files.copy(file, copy, StandardCopyOption.COPY_ATTRIBUTES, LinkOption.NOFOLLOW_LINKS);
                }
                return FileVisitResult.CONTINUE;
            }
        });
    }

    static void deleteTree(Path dir) throws IOException {
        if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (Stream<Path> files = Files.walk(dir)) {
            for (Path file : files.sorted(Comparator.reverseOrder()).toList()) {
                if (Package.OS == Package.Os.WINDOWS) {
                    Files.setAttribute(file, "dos:readonly", false, LinkOption.NOFOLLOW_LINKS); // jlink's legal notices
                }
                Files.delete(file);
            }
        }
    }
}
