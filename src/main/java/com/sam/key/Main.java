package com.sam.key;

import com.sam.key.cli.Cli;
import com.sam.key.cli.ConsoleTerminal;
import com.sam.key.crypto.KdfParameters;
import com.sam.key.legacy.LegacyTokenReader;

public final class Main {

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        if (!HardenedJvm.isActive()) {
            // Before any input is read: restart with the memory-hardening JVM flags
            System.exit(HardenedJvm.relaunch(args));
        }
        ConsoleTerminal terminal = ConsoleTerminal.create();
        try {
            new Cli(terminal, PasswordManager.createDefault(), new LegacyTokenReader(), KdfParameters.DEFAULT).run();
        } catch (OutOfMemoryError e) {
            terminal.error("Not enough memory for Argon2id.");
        }
    }
}
