// @vitest-environment jsdom
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import { RepromptProvider, useReprompt } from "../components/Reprompt";
import { AppContext, type AppServices } from "../context";
import { RepromptCancelled } from "../lib/reprompt";
import { parseSecretFrame } from "../lib/secretFrame";
import { REVEAL_TEXT_MS } from "../lib/useReveal";
import { formError, installMock, renderApp, SAMPLE_MASTER, text, toasts, waitForVault } from "./harness";

async function openEntry(title: string, user = userEvent.setup()) {
  renderApp();
  await waitForVault();
  await user.click(await screen.findByRole("button", { name: `Show details for ${title}` }));
  const card = document.getElementById(screen.getByRole("button", { name: `Hide details for ${title}` }).getAttribute("aria-controls")!)!;
  return { user, card };
}

function setVisibility(state: "visible" | "hidden") {
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state });
  document.dispatchEvent(new Event("visibilitychange"));
}

/** The fields of the dialog can be changed once their details are loaded. */
async function enabledButton(dialog: HTMLElement, name: string): Promise<HTMLElement> {
  await waitFor(() => expect((within(dialog).getByRole("button", { name }) as HTMLButtonElement).disabled).toBe(false));
  return within(dialog).getByRole("button", { name });
}

async function changeCombination(user: ReturnType<typeof userEvent.setup>, card: HTMLElement) {
  await user.click(within(card).getByRole("button", { name: /Fields/ }));
  const dialog = await screen.findByRole("dialog", { name: "Fields of Gym locker" });
  await user.click(await enabledButton(dialog, "Change Combination"));
  await user.selectOptions(within(dialog).getByLabelText("Kind of field"), "text");
  return dialog;
}

const fieldPuts = (mock: ReturnType<typeof installMock>) => mock.calls.filter((c) => c.method === "PUT" && /\/fields\/[^/]+$/.test(c.url));

describe("changing the kind of a hidden field (F1)", () => {
  it("says that the hidden value is deleted and saves only after a confirmation", async () => {
    const mock = installMock();
    const { user, card } = await openEntry("Gym locker");
    const dialog = await changeCombination(user, card);
    expect(within(dialog).getByText(/The hidden value is deleted when you save; copy it first/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Save field" }));
    expect(within(dialog).getByText("Confirm that the hidden value is deleted, or use “Show and convert”.")).toBeTruthy();
    expect(fieldPuts(mock)).toHaveLength(0);
    await user.click(within(dialog).getByRole("checkbox", { name: "Delete the hidden value" }));
    await user.click(within(dialog).getByRole("button", { name: "Save field" }));
    await waitFor(() => expect(fieldPuts(mock)).toHaveLength(1));
    expect(JSON.parse(text(parseSecretFrame(fieldPuts(mock)[0]!.body, 2)[0]!))).toMatchObject({ kind: "text", value: "" });
  });

  it("Show and convert puts the value into the new field, through the re-prompt", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const id = vault.idOf("Gym locker");
    vault.editContent(id, { ...vault.getDetails(id), reprompt: true });
    const { user, card } = await openEntry("Gym locker");
    const dialog = await changeCombination(user, card);
    await user.click(within(dialog).getByRole("button", { name: /Show and convert/ }));
    const ask = await screen.findByRole("dialog", { name: "Master passphrase needed" });
    await user.type(within(ask).getByLabelText("Master passphrase"), SAMPLE_MASTER);
    await user.click(within(ask).getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect((within(dialog).getByLabelText(/^Value/) as HTMLTextAreaElement).value).toBe("4-19-27"));
    expect(within(dialog).queryByRole("checkbox", { name: "Delete the hidden value" })).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: "Save field" }));
    await waitFor(() => expect(fieldPuts(mock)).toHaveLength(1));
    expect(JSON.parse(text(parseSecretFrame(fieldPuts(mock)[0]!.body, 2)[0]!))).toMatchObject({ kind: "text", value: "4-19-27" });
  });
});

describe("secret notes (F3)", () => {
  it("hide again after a minute and when the tab is hidden", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const mock = installMock();
      mock.server.dir.current.createKind({ kind: "note", title: "Diary", fields: [{ kind: "hidden", label: "Note", role: "note.body", value: null }] }, ["Dear diary"]);
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const { card } = await openEntry("Diary", user);
      await user.click(within(card).getByRole("button", { name: "Show Note of Diary" }));
      expect(await within(card).findByText(/Dear diary/)).toBeTruthy();
      act(() => vi.advanceTimersByTime(REVEAL_TEXT_MS - 1000));
      expect(within(card).getByText(/Dear diary/)).toBeTruthy(); // long text: a minute, not 10 s
      act(() => vi.advanceTimersByTime(1000));
      expect(within(card).queryByText(/Dear diary/)).toBeNull();

      await user.click(within(card).getByRole("button", { name: "Show Note of Diary" }));
      expect(await within(card).findByText(/Dear diary/)).toBeTruthy();
      act(() => setVisibility("hidden"));
      expect(within(card).queryByText(/Dear diary/)).toBeNull();
    } finally {
      setVisibility("visible");
      vi.useRealTimers();
    }
  });

  it("are created with their text in a note.body field, kept with line breaks and shown on request", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
    const dialog = await screen.findByRole("dialog", { name: "New entry" });
    await user.selectOptions(within(dialog).getByLabelText("Kind"), "note");
    expect(within(dialog).getAllByText(/its text is listed and searched/).length).toBeGreaterThan(0);
    await user.type(within(dialog).getByLabelText("Title"), "Diary");
    await user.type(within(dialog).getByLabelText(/^Notes/), "line one");
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    const body = within(dialog).getByLabelText("Secret note", { selector: "textarea" }) as HTMLTextAreaElement;
    expect(body.value).toBe("line one"); // carried over, out of React state
    await user.type(body, "{Enter}line two");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const [json, secret] = parseSecretFrame(mock.callsTo("POST", "/api/entries/kinds")[0]!.body, 2).map(text);
    expect(JSON.parse(json!)).toMatchObject({ kind: "note", notes: "", fields: [{ kind: "hidden", label: "Note", role: "note.body", value: null }] });
    expect(secret).toBe("line one\nline two");

    await user.type(screen.getByLabelText("Search entries"), "line");
    expect(screen.queryByText("Diary", { selector: ".entry-site" })).toBeNull(); // never searched
    await user.clear(screen.getByLabelText("Search entries"));
    await user.click(screen.getByRole("button", { name: "Show Note of Diary" }));
    const shown = await screen.findByText(/line one/);
    expect(shown.className).toContain("secret-note");
    expect(shown.textContent).toBe("line one\nline two");
  });

  it("keeps all of a long new text when it is no longer to be secret, and says that it is too long for notes", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
    const dialog = await screen.findByRole("dialog", { name: "New entry" });
    await user.selectOptions(within(dialog).getByLabelText("Kind"), "note");
    await user.type(within(dialog).getByLabelText("Title"), "Diary");
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    const long = "n".repeat(5000);
    fireEvent.input(within(dialog).getByLabelText("Secret note", { selector: "textarea" }), { target: { value: long } });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    expect((within(dialog).getByLabelText(/^Notes/) as HTMLTextAreaElement).value).toBe(long);
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    expect(within(dialog).getByRole("alert").textContent).toContain("Notes can have at most 4,000 characters");
    expect(mock.callsTo("POST", "/api/entries/kinds")).toHaveLength(0);
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const [, secret] = parseSecretFrame(mock.callsTo("POST", "/api/entries/kinds")[0]!.body, 2).map(text);
    expect(secret).toBe(long);
  });

  it("asks for the text of a new secret note instead of making an ordinary one", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await screen.findByText("Visa");
    await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
    const dialog = await screen.findByRole("dialog", { name: "New entry" });
    await user.selectOptions(within(dialog).getByLabelText("Kind"), "note");
    await user.type(within(dialog).getByLabelText("Title"), "Diary");
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    const body = within(dialog).getByLabelText("Secret note", { selector: "textarea" });
    for (const empty of ["", " \n "]) {
      fireEvent.input(body, { target: { value: empty } });
      await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
      expect(within(dialog).getByRole("alert").textContent).toContain("Write the note before you mark it secret.");
    }
    expect(mock.callsTo("POST", "/api/entries/kinds")).toHaveLength(0);
    fireEvent.input(body, { target: { value: "dear diary" } });
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(mock.callsTo("POST", "/api/entries/kinds")).toHaveLength(1);
  });

  it("accepts up to 16 000 bytes in Fields, and refuses more before sending", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    vault.createKind({ kind: "note", title: "Diary", fields: [{ kind: "hidden", label: "Note", role: "note.body", value: null }] }, ["short"]);
    const { user, card } = await openEntry("Diary");
    await user.click(within(card).getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Diary" });
    await user.click(await enabledButton(dialog, "Change Note"));
    const area = within(dialog).getByLabelText(/^Secret note/) as HTMLTextAreaElement;
    expect(area.tagName).toBe("TEXTAREA");
    fireEvent.input(area, { target: { value: "ä".repeat(8001) } }); // 16 002 bytes
    await user.click(within(dialog).getByRole("button", { name: "Save field" }));
    expect(within(dialog).getByText(/at most 16,000 bytes|at most 16.000 bytes/)).toBeTruthy();
    expect(fieldPuts(mock)).toHaveLength(0);
    fireEvent.input(area, { target: { value: `${"ä".repeat(4000)}\nend` } });
    await user.click(within(dialog).getByRole("button", { name: "Save field" }));
    await waitFor(() => expect(fieldPuts(mock)).toHaveLength(1));
    expect(text(parseSecretFrame(fieldPuts(mock)[0]!.body, 2)[1]!)).toBe(`${"ä".repeat(4000)}\nend`);
  });

  it("are marked and unmarked in Edit; unmarking is refused above 4 000 characters", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    vault.createKind({ kind: "note", title: "Long", fields: [{ kind: "hidden", label: "Note", role: "note.body", value: null }] }, ["x".repeat(4001)]);
    const { user, card } = await openEntry("Wi-Fi guest network");
    const id = vault.idOf("Wi-Fi guest network");

    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    let dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const added = mock.callsTo("POST", `/api/entries/${id}/fields`);
    expect(text(parseSecretFrame(added[0]!.body, 2)[1]!)).toBe("Network: guest\nAsk at the desk for the password.");
    const notes = () => mock.callsTo("PUT", `/api/entries/${id}/content`).map((c) => JSON.parse(text(c.body)).notes);
    expect(notes()).toEqual(["Network: guest\nAsk at the desk for the password.", ""]);

    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(notes()[2]).toBe("Network: guest\nAsk at the desk for the password.");
    expect(mock.calls.filter((c) => c.method === "DELETE" && c.url.includes(`/api/entries/${id}/fields/`))).toHaveLength(1);
    expect(vault.getDetails(id).fields).toEqual([]);

    // a long secret note stays secret
    await user.click(screen.getByRole("button", { name: "Show details for Long" }));
    await user.click(screen.getAllByRole("button", { name: /Edit/ }).find((b) => !b.hasAttribute("disabled") && b.closest("#entry-" + vault.idOf("Long")))!);
    dialog = await screen.findByRole("dialog", { name: "Edit Long" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(formError()).toMatch(/notes can have at most 4,000|notes can have at most 4.000/));
    expect(vault.getDetails(vault.idOf("Long")).fields).toHaveLength(1);
  });
});

describe("QR codes (F4)", () => {
  async function openTotpForm() {
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(await screen.findByRole("button", { name: "Show details for Bank" }));
    await user.click(screen.getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Bank" });
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await user.selectOptions(within(dialog).getByLabelText("Kind of field"), "totp");
    return { user, dialog };
  }

  function stubDetector(formats: string[], codes: { rawValue: string }[]) {
    vi.stubGlobal("BarcodeDetector", Object.assign(class { detect = async () => codes; }, { getSupportedFormats: async () => formats }));
    vi.stubGlobal("createImageBitmap", vi.fn(async () => ({ close: () => undefined })));
  }

  it("offers no image when the detector reads no QR codes", async () => {
    stubDetector([], []);
    installMock();
    const { dialog } = await openTotpForm();
    await act(async () => undefined);
    expect(within(dialog).queryByLabelText(/QR code from an image/)).toBeNull();
  });

  it("says when the image has no QR code", async () => {
    stubDetector(["qr_code"], []);
    installMock();
    const { user, dialog } = await openTotpForm();
    await user.upload(await within(dialog).findByLabelText(/QR code from an image/), new File([new Uint8Array([1])], "x.png", { type: "image/png" }));
    expect(await within(dialog).findByText(/No QR code was found in this image/)).toBeTruthy();
  });
});

describe("one-time codes (F5)", () => {
  it("are not asked again within their period: tab shown again, entry changed", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true, now: new Date("2026-12-07T10:00:01Z") });
    try {
      const mock = installMock();
      const codeCalls = () => mock.calls.filter((c) => c.method === "GET" && c.url.endsWith("/code"));
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const { card } = await openEntry("github.com", user);
      await within(card).findByText(/^\d{3} \d{3}$/);
      expect(codeCalls()).toHaveLength(1);
      act(() => setVisibility("hidden"));
      await act(async () => vi.advanceTimersByTime(5_000));
      act(() => setVisibility("visible"));
      expect(await within(card).findByText(/^\d{3} \d{3}$/)).toBeTruthy();
      expect(codeCalls()).toHaveLength(1);
      // a change of the entry (rev) keeps the code view
      await user.click(screen.getByRole("button", { name: "Favourite: github.com" }));
      await waitFor(() => expect(mock.callsTo("PUT", `/api/entries/${mock.server.dir.current.idOf("github.com")}/content`)).toHaveLength(1));
      await act(async () => vi.advanceTimersByTime(1_000));
      expect(codeCalls()).toHaveLength(1);
    } finally {
      setVisibility("visible");
      vi.useRealTimers();
    }
  });
});

describe("undo of a move to the trash (F7)", () => {
  it("stays while hovered, returns the focus to the restored entry, and takes a 409 calmly", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const mock = installMock();
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const { card } = await openEntry("Visa", user);
      await user.click(within(card).getByRole("button", { name: /Delete/ }));
      const toast = (await screen.findByRole("button", { name: "Undo" })).closest(".toast")!;
      fireEvent.mouseEnter(toast);
      await act(async () => vi.advanceTimersByTime(20_000));
      expect(screen.getByRole("button", { name: "Undo" })).toBeTruthy();
      fireEvent.mouseLeave(toast);
      await user.click(screen.getByRole("button", { name: "Undo" }));
      await screen.findByText("Visa", { selector: ".entry-site" });
      await waitFor(() => expect(document.activeElement).toBe(document.getElementById(`entry-${mock.server.dir.current.idOf("Visa")}`)!.querySelector(".entry-main")));

      // restored meanwhile elsewhere: a neutral message, the list is read again
      await user.click(screen.getAllByRole("button", { name: /Delete/ }).find((b) => b.closest(`#entry-${mock.server.dir.current.idOf("Visa")}`))!);
      const undo = await screen.findByRole("button", { name: "Undo" }); // the entry is in the trash now
      mock.server.dir.current.restore(mock.server.dir.current.idOf("Visa"));
      await user.click(undo);
      await waitFor(() => expect(toasts()).toContain("Visa is not in the trash."));
      expect(await screen.findByText("Visa", { selector: ".entry-site" })).toBeTruthy();
      expect(document.querySelector(".toast-error")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("entries written by a newer version (F9)", () => {
  it("disable Edit, Fields, Delete, the star and attachment changes with one explanation", async () => {
    const mock = installMock();
    mock.server.dir.current.makeEntryReadOnly("Visa");
    const { card } = await openEntry("Visa");
    const note = within(card).getByText(/Written by a newer Hatchlock version/);
    for (const name of [/Edit/, /Fields/, /Delete/]) {
      const button = within(card).getByRole("button", { name }) as HTMLButtonElement;
      expect(button.disabled).toBe(true);
      expect(button.getAttribute("aria-describedby")).toBe(note.id);
    }
    const star = screen.getByRole("button", { name: "Favourite: Visa" }) as HTMLButtonElement;
    expect(star.disabled).toBe(true);
    expect(star.title).toMatch(/newer Hatchlock/);
    expect(within(card).queryByLabelText("Attach a file")).toBeNull();
    // reading stays
    expect(within(card).getByRole("button", { name: "Show Number of Visa" })).toBeTruthy();
  });
});

describe("the re-prompt dialog (lock while it is open)", () => {
  it("ends a waiting request as cancelled when the vault screen goes away", async () => {
    const services = { info: { keyFile: { required: false, preloaded: false }, readOnly: null }, clipboard: {}, notify: () => undefined, handleError: () => undefined } as unknown as AppServices;
    let waiting: Promise<unknown> | null = null;
    function Asker() {
      const confirm = useReprompt();
      const [, setAsked] = useState(false);
      return (
        <button
          type="button"
          onClick={() => {
            waiting = confirm(() => Promise.reject(new ApiError(400, "asks first", "RE_ENTRY_REQUIRED")));
            waiting.catch(() => undefined);
            setAsked(true);
          }}
        >
          ask
        </button>
      );
    }
    const view = render(
      <AppContext.Provider value={services}>
        <RepromptProvider>
          <Asker />
        </RepromptProvider>
      </AppContext.Provider>,
    );
    fireEvent.click(screen.getByRole("button", { name: "ask" }));
    await screen.findByRole("dialog", { name: "Master passphrase needed", hidden: true });
    view.unmount();
    await expect(waiting!).rejects.toBeInstanceOf(RepromptCancelled);
  });
});
