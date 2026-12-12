package app.hatchlock.cli;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class SystemClipboardTest {

    private static SystemClipboard.Tool tool(String os, Map<String, String> environment, String... installed) {
        Set<String> there = Set.of(installed);
        return SystemClipboard.toolFor(os, environment, name -> there.contains(name) ? "/usr/bin/" + name : null);
    }

    @Test
    void choosesThePlatformTool() {
        assertEquals(List.of("/usr/bin/pbcopy"), tool("Mac OS X", Map.of()).write());
        assertEquals(List.of("/usr/bin/pbpaste"), tool("Mac OS X", Map.of()).read());

        SystemClipboard.Tool windows = tool("Windows 11", Map.of("SystemRoot", "D:\\Win"));
        assertEquals(List.of("D:\\Win\\System32\\clip.exe"), windows.write());
        assertEquals("D:\\Win\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", windows.read().getFirst());
        assertTrue(windows.utf16());
        assertEquals("C:\\Windows\\System32\\clip.exe", tool("Windows 11", Map.of()).write().getFirst());

        Map<String, String> wayland = Map.of("WAYLAND_DISPLAY", "wayland-0");
        assertEquals(List.of("/usr/bin/wl-copy"), tool("Linux", wayland, "wl-copy", "wl-paste", "xclip").write());
        assertEquals(List.of("/usr/bin/wl-copy", "--clear"), tool("Linux", wayland, "wl-copy", "wl-paste").clear());
        assertEquals("/usr/bin/xclip", tool("Linux", Map.of(), "wl-copy", "wl-paste", "xclip").write().getFirst(),
                "X11 session");
        assertEquals("/usr/bin/xsel", tool("Linux", wayland, "xsel").write().getFirst(),
                "Wayland without wl-clipboard (XWayland)");

        IllegalStateException none = assertThrows(IllegalStateException.class, () -> tool("Linux", Map.of()));
        assertTrue(none.getMessage().contains("xclip") && none.getMessage().contains("--show"), none.getMessage());
    }

    @Test
    void theSecretGoesThroughStandardInputOnly() {
        for (SystemClipboard.Tool tool : List.of(tool("Mac OS X", Map.of()), tool("Windows", Map.of()),
                tool("Linux", Map.of("WAYLAND_DISPLAY", "w"), "wl-copy", "wl-paste"), tool("Linux", Map.of(), "xclip"),
                tool("Linux", Map.of(), "xsel"))) {
            assertTrue(tool.write().stream().allMatch(word -> word.startsWith("-") || !word.contains(" ")),
                    "fixed arguments only: " + tool.write());
        }
    }

    @Test
    void everyToolIsStartedByItsAbsolutePathNeverFromThePath() {
        assertEquals(List.of("/usr/bin", "/bin", "/usr/local/bin"), SystemClipboard.SYSTEM_DIRECTORIES);
        for (SystemClipboard.Tool tool : List.of(tool("Mac OS X", Map.of()), tool("Windows", Map.of()),
                tool("Linux", Map.of(), "xclip"), tool("Linux", Map.of(), "xsel"))) {
            for (List<String> command : java.util.Arrays.asList(tool.write(), tool.read(), tool.clear())) {
                if (command != null) {
                    String program = command.getFirst();
                    assertTrue(program.startsWith("/") || program.matches("[A-Z]:\\\\.*"), program);
                }
            }
        }
    }

    @Test
    void clipExeGetsUtf16WithByteOrderMark() {
        assertArrayEquals(new byte[]{(byte) 0xFF, (byte) 0xFE, 'a', 0, (byte) 0xE4, 0, (byte) 0xAC, 0x20},
                SystemClipboard.utf16WithByteOrderMark("aä€".toCharArray()));
    }
}
