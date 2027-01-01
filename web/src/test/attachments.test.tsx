// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

async function openEntry(title: string) {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await user.click(await screen.findByRole("button", { name: `Show details for ${title}` }));
  const section = await screen.findByRole("region", { name: `Attachments of ${title}` });
  const input = await within(section).findByLabelText("Attach a file");
  // disabled until the list is loaded (and a full one stays so): an upload before that does nothing
  await waitFor(() => expect(within(section).queryByText("None.") !== null || within(section).queryAllByRole("listitem").length > 0 || !input.hasAttribute("disabled")).toBe(true));
  return { user, section };
}

describe("attachments", () => {
  it("uploads a file as a secret frame (name, content) and lists it with its size", async () => {
    const mock = installMock();
    const { user, section } = await openEntry("Bank");
    expect(within(section).getByText("None.")).toBeTruthy();
    await user.upload(within(section).getByLabelText("Attach a file"), new File(["recovery codes\n"], "codes.txt", { type: "text/plain" }));
    expect(await within(section).findByText("codes.txt")).toBeTruthy();
    expect(within(section).getByText(/^15 bytes · /)).toBeTruthy();
    const id = mock.server.dir.current.idOf("Bank");
    const [call] = mock.callsTo("POST", `/api/entries/${id}/attachments`);
    expect(parseSecretFrame(call!.body, 2).map(text)).toEqual(["codes.txt", "recovery codes\n"]);
    expect(toasts()).toContain("codes.txt attached to Bank.");
  });

  it("refuses a file over 1 MiB before sending anything", async () => {
    const mock = installMock();
    const { user, section } = await openEntry("Bank");
    await user.upload(within(section).getByLabelText("Attach a file"), new File([new Uint8Array(1024 * 1024 + 1)], "scan.pdf"));
    expect(await within(section).findByText("“scan.pdf” has 1.0 MiB. An attachment can have at most 1 MiB; nothing was sent.")).toBeTruthy();
    expect(mock.calls.filter((c) => c.url.endsWith("/attachments") && c.method === "POST")).toHaveLength(0);
  });

  it("downloads through a Blob of application/octet-stream and <a download>, never by opening the blob", async () => {
    const mock = installMock();
    const id = mock.server.dir.current.idOf("Bank");
    mock.server.dir.current.attach(id, "passport.pdf", new TextEncoder().encode("%PDF-1.7 secret"));
    const blobs: Blob[] = [];
    vi.spyOn(URL, "createObjectURL").mockImplementation((blob) => {
      blobs.push(blob as Blob);
      return "blob:test";
    });
    const clicks: HTMLAnchorElement[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      clicks.push(this);
    });
    const open = vi.spyOn(window, "open").mockImplementation(() => null);
    const { user, section } = await openEntry("Bank");
    await user.click(await within(section).findByRole("button", { name: "Download passport.pdf" }));
    await waitFor(() => expect(clicks).toHaveLength(1));
    expect(clicks[0]!.download).toBe("passport.pdf");
    expect(blobs[0]!.type).toBe("application/octet-stream");
    expect(await blobs[0]!.text()).toBe("%PDF-1.7 secret");
    expect(open).not.toHaveBeenCalled();
    expect(document.body.textContent).not.toContain("%PDF");
    expect(mock.callsTo("POST", `/api/entries/${id}/attachments/${mock.server.dir.current.attachments(id)[0]!.id}/content`)).toHaveLength(1);
  });

  it("asks for the master passphrase before saving an attachment of a re-prompt entry", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const id = vault.idOf("Jane Doe");
    vault.attach(id, "passport.pdf", new TextEncoder().encode("scan"));
    const clicks: string[] = [];
    vi.spyOn(URL, "createObjectURL").mockImplementation(() => "blob:test");
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      clicks.push(this.download);
    });
    const { user, section } = await openEntry("Jane Doe");
    const download = await within(section).findByRole("button", { name: "Download passport.pdf" });
    await user.click(download);
    const dialog = await screen.findByRole("dialog", { name: "Master passphrase needed" });
    expect(clicks).toEqual([]);
    await user.type(within(dialog).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(clicks).toEqual(["passport.pdf"]));
    await waitFor(() => expect(document.activeElement).toBe(download));
  });

  it("deletes after a confirmation", async () => {
    const mock = installMock();
    const id = mock.server.dir.current.idOf("Bank");
    mock.server.dir.current.attach(id, "old.txt", new Uint8Array([1, 2, 3]));
    const { user, section } = await openEntry("Bank");
    await user.click(await within(section).findByRole("button", { name: "Delete old.txt" }));
    const dialog = await screen.findByRole("dialog", { name: "Delete old.txt?" });
    expect(within(dialog).getByText(/This cannot be undone/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(within(section).getByText("None.")).toBeTruthy());
    expect(mock.server.dir.current.attachments(id)).toEqual([]);
  });

  it("shows the server's message for a name it refuses", async () => {
    installMock();
    const { user, section } = await openEntry("Bank");
    await user.upload(within(section).getByLabelText("Attach a file"), new File(["x"], "a|b.txt"));
    expect(await within(section).findByText(/A file name must not contain/)).toBeTruthy();
  });
});
