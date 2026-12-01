// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseUnlockFrame } from "../lib/unlockFrame";
import { DEV_KEY_FILE, formError, installMock, renderApp, SAMPLE_MASTER, text, waitForVault } from "./harness";

describe("unlock", () => {
  it("unlocks a vault with key file and sends master and trimmed key file in the frame", async () => {
    const mock = installMock({ keyFile: "required" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    expect(window.location.hash).toBe(""); // token stripped from the address bar

    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(formError()).toBe("Choose your key file."));
    expect(mock.callsTo("POST", "/api/unlock")).toHaveLength(0);

    await user.upload(screen.getByLabelText("Key file"), new File([`\n${DEV_KEY_FILE}\n`], "hatchlock.key"));
    await user.clear(screen.getByLabelText("Master passphrase"));
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitForVault();

    const [call] = mock.callsTo("POST", "/api/unlock");
    const frame = parseUnlockFrame(call!.body);
    expect(text(frame.keyFile)).toBe(DEV_KEY_FILE);
    expect(text(frame.passphrase)).toBe(SAMPLE_MASTER);
  });

  it("shows a wrong master passphrase and keeps the key file picker", async () => {
    installMock({ keyFile: "required" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    await user.upload(screen.getByLabelText("Key file"), new File([DEV_KEY_FILE], "hatchlock.key"));
    await user.type(screen.getByLabelText("Master passphrase"), "wrong passphrase!");
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(formError()).toBe("Wrong master passphrase"));
    expect((screen.getByLabelText("Master passphrase") as HTMLInputElement).value).toBe("");
  });

  it("reports a wrong key file by its reason", async () => {
    installMock({ keyFile: "required" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    await user.upload(screen.getByLabelText("Key file"), new File([`spmk1:${"A".repeat(48)}`], "other.key"));
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(formError()).toBe("Wrong key file"));
  });
});

describe("lock screen", () => {
  it("keeps the typed master passphrase when the server asks for the key file", async () => {
    const mock = installMock({ initial: "locked" });
    mock.overrides.push((method, url) =>
      method === "POST" && url === "/api/unlock"
        ? new Response(JSON.stringify({ error: "This vault needs its key file", reason: "KEY_FILE_REQUIRED" }), {
            status: 400,
            headers: { "Content-Type": "application/json" },
          })
        : null,
    );
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    await user.type(screen.getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    await waitFor(() => expect(formError()).toBe("This vault needs its key file"));
    expect((screen.getByLabelText("Master passphrase") as HTMLInputElement).value).toBe(SAMPLE_MASTER);
    expect(screen.getByLabelText("Key file")).toBeTruthy();
    // The key file is named after the vault.
    expect(screen.getByText("vault.key")).toBeTruthy();
  });

  it("can quit the app while locked", async () => {
    const mock = installMock({ initial: "locked" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    await user.click(screen.getByRole("button", { name: /Quit the app/ }));
    const dialog = await screen.findByRole("dialog", { name: "Quit the app?" });
    await user.click(within(dialog).getByRole("button", { name: "Quit" }));
    await screen.findByRole("heading", { name: "The app has been closed" });
    expect(mock.callsTo("POST", "/api/quit")).toHaveLength(1);
  });
});
