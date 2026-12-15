package app.hatchlock.web;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;

/**
 * Run as another process by {@link LoopbackListenersTest}: tries to bind {@code args[0]} (an
 * address) on port {@code args[1]}. Exit code 0: bound; 3: refused.
 */
public final class BindAttempt {

    private BindAttempt() {
    }

    public static void main(String[] args) {
        try (ServerSocket socket = new ServerSocket()) {
            socket.bind(new InetSocketAddress(InetAddress.getByName(args[0]), Integer.parseInt(args[1])));
        } catch (Exception e) {
            System.exit(3);
        }
        System.exit(0);
    }
}
