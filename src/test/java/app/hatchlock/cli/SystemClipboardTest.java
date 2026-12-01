package app.hatchlock.cli;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class SystemClipboardTest {

    private static SystemClipboard.Tool tool(String os, Map<String, String> environment, String... installed) {
        return SystemClipboard.toolFor(os, environment, Set.of(installed)::contains);
    }

    @Test
    void choosesThePlatformTool() {
        assertEquals(List.of("pbcopy"), tool("Mac OS X", Map.of()).write());
        assertEquals(List.of("pbpaste"), tool("Mac OS X", Map.of()).read());

        SystemClipboard.Tool windows = tool("Windows 11", Map.of());
        assertEquals(List.of("clip.exe"), windows.write());
        assertTrue(windows.utf16());

        Map<String, String> wayland = Map.of("WAYLAND_DISPLAY", "wayland-0");
        assertEquals(List.of("wl-copy"), tool("Linux", wayland, "wl-copy", "wl-paste", "xclip").write());
        assertEquals(List.of("wl-copy", "--clear"), tool("Linux", wayland, "wl-copy", "wl-paste").clear());
        assertEquals("xclip", tool("Linux", Map.of(), "wl-copy", "wl-paste", "xclip").write().getFirst(), "X11 session");
        assertEquals("xsel", tool("Linux", wayland, "xsel").write().getFirst(), "Wayland without wl-clipboard (XWayland)");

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
    void clipExeGetsUtf16WithByteOrderMark() {
        assertArrayEquals(new byte[]{(byte) 0xFF, (byte) 0xFE, 'a', 0, (byte) 0xE4, 0, (byte) 0xAC, 0x20},
                SystemClipboard.utf16WithByteOrderMark("aä€".toCharArray()));
    }
}
