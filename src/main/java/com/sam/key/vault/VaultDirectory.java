package com.sam.key.vault;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * The folder that holds the vaults: one file {@code <name>.db} per vault.
 * <p>
 * Names are restricted to {@code a-z 0-9 - _} (1-40 characters), so a name can never
 * become a path ("..", "/", drive letters) or clash with case-insensitive file systems.
 */
public final class VaultDirectory {

    public static final String DEFAULT_NAME = "vault";
    static final String SUFFIX = ".db";
    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9_-]{0,39}");

    private final Path directory;

    public VaultDirectory(Path directory) {
        this.directory = directory.toAbsolutePath().normalize();
    }

    public Path path() {
        return directory;
    }

    /**
     * @throws IllegalArgumentException if the name is not allowed
     */
    public static String requireValidName(String name) {
        if (name == null || !NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("A vault name has 1-40 characters: a-z, 0-9, - and _, starting with a letter or digit");
        }
        return name;
    }

    public Path fileOf(String name) {
        return directory.resolve(requireValidName(name) + SUFFIX);
    }

    public boolean exists(String name) {
        return Files.isRegularFile(fileOf(name));
    }

    /** Names of all vault files in the directory, sorted. Files with other names are ignored. */
    public List<String> names() {
        List<String> names = new ArrayList<>();
        if (!Files.isDirectory(directory)) {
            return names;
        }
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory, "*" + SUFFIX)) {
            for (Path file : files) {
                String fileName = file.getFileName().toString();
                String name = fileName.substring(0, fileName.length() - SUFFIX.length());
                if (NAME.matcher(name).matches() && Files.isRegularFile(file)) {
                    names.add(name);
                }
            }
        } catch (IOException e) {
            throw new VaultStorageException("Cannot list the vaults in " + directory, e);
        }
        names.sort(null);
        return names;
    }

    /**
     * Splits a vault file given on the command line into directory and name.
     *
     * @throws IllegalArgumentException if the file name is not {@code <valid name>.db}
     */
    public static VaultDirectory.Location locate(Path file) {
        Path absolute = file.toAbsolutePath().normalize();
        String fileName = absolute.getFileName().toString();
        if (!fileName.endsWith(SUFFIX)) {
            throw new IllegalArgumentException("A vault file must end with " + SUFFIX + ": " + file);
        }
        String name = fileName.substring(0, fileName.length() - SUFFIX.length());
        requireValidName(name);
        return new Location(new VaultDirectory(absolute.getParent()), name);
    }

    public record Location(VaultDirectory directory, String name) {
    }
}
