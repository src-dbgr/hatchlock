// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { HttpError } from "../../mock/errors";
import { REVEAL_MS } from "../lib/useReveal";
import { installMock, renderApp, text, toasts, waitForVault } from "./harness";

async function openEntry(title: string, user = userEvent.setup()) {
  renderApp();
  await waitForVault();
  await user.click(await screen.findByRole("button", { name: `Show details for ${title}` }));
  const card = document.getElementById(screen.getByRole("button", { name: `Hide details for ${title}` }).getAttribute("aria-controls")!)!;
  return { user, card };
}

const valueCalls = (mock: ReturnType<typeof installMock>) => mock.calls.filter((c) => c.method === "POST" && /\/fields\/[^/]+\/value$/.test(c.url));

describe("entry details", () => {
  it("shows text, dates, websites and the card number hint; a hidden value only on Show", async () => {
    const mock = installMock();
    const { user, card } = await openEntry("Visa");
    expect(within(card).getByText("Jane Doe")).toBeTruthy();
    expect(within(card).getByLabelText("Number, hidden, ending in 4242").textContent).toBe("•••• 4242");
    expect(within(card).getByLabelText("CVV, hidden")).toBeTruthy();
    expect(within(card).getByRole("link", { name: /bank\.example\/cards/ })).toBeTruthy();
    expect(within(card).queryByText("Password")).toBeNull();
    expect(valueCalls(mock)).toHaveLength(0);

    await user.click(within(card).getByRole("button", { name: "Show Number of Visa" }));
    expect(await within(card).findByText("4242 4242 4242 4242")).toBeTruthy();
    expect(valueCalls(mock)).toHaveLength(1);
    await user.click(within(card).getByRole("button", { name: "Hide Number of Visa" }));
    expect(within(card).queryByText("4242 4242 4242 4242")).toBeNull();
  });

  it("hides a shown value again after 10 seconds", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      installMock();
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const { card } = await openEntry("Gym locker", user);
      await user.click(within(card).getByRole("button", { name: "Show Combination of Gym locker" }));
      expect(await within(card).findByText("4-19-27")).toBeTruthy();
      act(() => vi.advanceTimersByTime(REVEAL_MS));
      expect(within(card).queryByText("4-19-27")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("copies a hidden value like a password (cleared after 20 s) and a text value as it is", async () => {
    installMock();
    const { user, card } = await openEntry("Visa");
    await user.click(within(card).getByRole("button", { name: "Copy CVV of Visa" }));
    await waitFor(() => expect(toasts()).toContain("CVV copied. The clipboard clears in 20 s."));
    expect(await navigator.clipboard.readText()).toBe("123");
    await user.click(within(card).getByRole("button", { name: "Copy Holder of Visa" }));
    await waitFor(() => expect(toasts()).toContain("Holder copied."));
    expect(await navigator.clipboard.readText()).toBe("Jane Doe");
  });

  it("lists several websites with the main one first", async () => {
    installMock();
    const { card } = await openEntry("github.com");
    const items = within(card).getAllByRole("listitem").filter((li) => li.closest(".url-list"));
    expect(items.map((li) => li.textContent)).toEqual(["https://github.com/login main", "https://gist.github.com "]);
  });
});

describe("editing an entry of format 7", () => {
  it("changes kind, title, websites and notes with PUT …/content; fields and password stay", async () => {
    const mock = installMock();
    const { user, card } = await openEntry("Gym locker");
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Gym locker" });
    await user.selectOptions(within(dialog).getByLabelText("Kind"), "note");
    expect(within(dialog).getByText(/The fields stay as they are/)).toBeTruthy();
    await user.clear(within(dialog).getByLabelText("Title"));
    await user.type(within(dialog).getByLabelText("Title"), "Locker 117");
    await user.type(within(dialog).getByLabelText("Main website"), "https://gym.example");
    await user.click(within(dialog).getByRole("button", { name: "Add website" }));
    await user.type(within(dialog).getByLabelText("Website 2"), "https://booking.example");
    await user.click(within(dialog).getByRole("button", { name: "Make website 2 the main website" }));
    expect(document.activeElement).toBe(within(dialog).getByLabelText("Main website"));
    await user.type(within(dialog).getByLabelText(/^Notes/), "Second floor");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const [call] = mock.callsTo("PUT", `/api/entries/${mock.server.dir.current.idOf("Locker 117")}/content`);
    const { was, ...sent } = JSON.parse(text(call!.body));
    expect(was).toMatchObject({ kind: "other", title: "Gym locker", favorite: false, reprompt: false });
    expect(sent).toEqual({
      kind: "note",
      title: "Locker 117",
      username: "",
      urls: ["https://booking.example", "https://gym.example"],
      notes: "Second floor",
      tags: [],
      favorite: false,
      expires: "2026-01-31",
      reprompt: null,
    });
    expect(within(card.closest("li")!).getByText("Secure note")).toBeTruthy();
    expect(within(card).getByText("117")).toBeTruthy();
  });
});

describe("an entry that was changed elsewhere", () => {
  it("is not overwritten: the form keeps what was typed, and the next edit begins with the entry as it is now", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const { user, card } = await openEntry("Gym locker");
    const id = vault.idOf("Gym locker");
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Gym locker" });
    await user.type(within(dialog).getByLabelText(/^Notes/), "typed here");
    vault.editContent(id, { ...vault.getDetails(id), notes: "from another tab" });
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain("“Gym locker” was changed elsewhere");
    expect(within(dialog).getByRole("button", { name: "Copy Notes" })).toBeTruthy();
    expect((within(dialog).getByLabelText(/^Notes/) as HTMLTextAreaElement).value).toContain("typed here");
    expect(vault.getDetails(id).notes).toBe("from another tab");

    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const again = await screen.findByRole("dialog", { name: "Edit Gym locker" });
    expect((within(again).getByLabelText(/^Notes/) as HTMLTextAreaElement).value).toBe("from another tab");
    await user.type(within(again).getByLabelText(/^Notes/), ", and here");
    await user.click(within(again).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vault.getDetails(id).notes).toBe("from another tab, and here"));
  });

  it("writes nothing when such a note is marked secret", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const { user, card } = await openEntry("Wi-Fi guest network");
    const id = vault.idOf("Wi-Fi guest network");
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    vault.editContent(id, { ...vault.getDetails(id), notes: "from another tab" });
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await within(dialog).findByRole("alert");
    expect(vault.getDetails(id).notes).toBe("from another tab");
    expect(vault.getDetails(id).fields).toEqual([]);
  });

  it("keeps a secret text that another tab wrote when this one marks the note secret too", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const { user, card } = await openEntry("Wi-Fi guest network");
    const id = vault.idOf("Wi-Fi guest network");
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    const theirs = vault.addField(id, { kind: "hidden", label: "Note", role: "note.body", value: null }, "theirs").fields[0]!.id;
    const { rev } = vault.getDetails(id);
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain("was changed elsewhere");
    expect(vault.fieldValue(id, theirs)).toBe("theirs");
    expect(vault.getDetails(id).rev).toBe(rev);
  });

  it("leaves no secret text behind if the note is unmarked again after a save that failed half way", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const { user, card } = await openEntry("Wi-Fi guest network");
    const id = vault.idOf("Wi-Fi guest network");
    const text = vault.getDetails(id).notes;
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
    const secret = within(dialog).getByRole("checkbox", { name: "Secret note" });
    await user.click(secret);
    const editContent = vault.editContent.bind(vault);
    let calls = 0;
    vault.editContent = (entry, body) => {
      if (++calls === 2) throw new HttpError(409, "not this time");
      return editContent(entry, body);
    };
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await within(dialog).findByRole("alert");
    expect(vault.getDetails(id).fields).toHaveLength(1);
    await user.click(secret);
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(vault.getDetails(id)).toMatchObject({ notes: text, fields: [] });
  });

  it("keeps the notes a secret note already has when it is unmarked, also after a save that failed half way", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const id = vault.idOf("Wi-Fi guest network");
    vault.addField(id, { kind: "hidden", label: "Note", role: "note.body", value: null }, "the secret text");
    vault.editContent(id, { ...vault.getDetails(id), notes: "visible notes" });
    const { user, card } = await openEntry("Wi-Fi guest network");
    const removeField = vault.removeField.bind(vault);
    let calls = 0;
    vault.removeField = (entry, field) => {
      if (++calls === 1) throw new HttpError(409, "not this time");
      return removeField(entry, field);
    };
    const unmark = async () => {
      await user.click(within(card).getByRole("button", { name: /Edit/ }));
      const dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
      await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
      expect(within(dialog).getByText(/put before the notes this entry already has/)).toBeTruthy();
      await user.click(within(dialog).getByRole("button", { name: "Save" }));
      return dialog;
    };
    const dialog = await unmark();
    await within(dialog).findByRole("alert");
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await unmark();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(vault.getDetails(id)).toMatchObject({ notes: "the secret text\n\nvisible notes", fields: [] });
  });

  it("stays secret if its text and its notes are too long together", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const id = vault.idOf("Wi-Fi guest network");
    vault.addField(id, { kind: "hidden", label: "Note", role: "note.body", value: null }, "s".repeat(3000));
    vault.editContent(id, { ...vault.getDetails(id), notes: "n".repeat(3000) });
    const { user, card } = await openEntry("Wi-Fi guest network");
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain("6,002 characters together");
    expect(vault.getDetails(id)).toMatchObject({ notes: "n".repeat(3000), fields: [{ role: "note.body" }] });
  });

  it("does not hinder this page's own saves: a second try after one that failed half way", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const { user, card } = await openEntry("Wi-Fi guest network");
    const id = vault.idOf("Wi-Fi guest network");
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    const editContent = vault.editContent.bind(vault);
    let calls = 0;
    vault.editContent = (entry, body) => {
      if (++calls === 2) throw new HttpError(409, "not this time");
      return editContent(entry, body);
    };
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await within(dialog).findByRole("alert");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(vault.getDetails(id).notes).toBe("");
    expect(vault.getDetails(id).fields).toHaveLength(1);
  });

  it("is not overwritten by the star of an old list, which is loaded again; the same star twice is no conflict", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const { user } = await openEntry("Gym locker");
    const id = vault.idOf("Gym locker");
    const star = () => screen.getByRole("button", { name: "Favourite: Gym locker" });
    vault.editContent(id, { ...vault.getDetails(id), notes: "from another tab" });
    await user.click(star());
    await screen.findByText(/“Gym locker” was changed elsewhere.*loaded again/);
    expect(vault.getDetails(id)).toMatchObject({ notes: "from another tab", favorite: false });
    await waitFor(async () => {
      await user.click(star());
      expect(vault.getDetails(id).favorite).toBe(true);
    });
    const { was, ...sent } = JSON.parse(text(mock.callsTo("PUT", `/api/entries/${id}/content`).at(-1)!.body));
    expect(was.favorite).toBe(false);
    expect(() => vault.editContent(id, { ...sent, was })).not.toThrow();
  });
});

/** The note "Wi-Fi guest network" is marked secret, and the save fails when it empties the notes: the secret is written. */
async function markedHalfWay() {
  const mock = installMock();
  const vault = mock.server.dir.current;
  const { user, card } = await openEntry("Wi-Fi guest network");
  const id = vault.idOf("Wi-Fi guest network");
  await user.click(within(card).getByRole("button", { name: /Edit/ }));
  const dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
  const secret = within(dialog).getByRole("checkbox", { name: "Secret note" });
  await user.click(secret);
  const editContent = vault.editContent.bind(vault);
  let calls = 0;
  vault.editContent = (entry, body) => {
    if (++calls === 2) throw new HttpError(409, "not this time");
    return editContent(entry, body);
  };
  const save = () => user.click(within(dialog).getByRole("button", { name: "Save" }));
  await save();
  expect((await within(dialog).findByRole("alert")).textContent).toContain("not this time");
  return { user, vault, id, dialog, secret, save, mine: vault.getDetails(id).fields[0]! };
}

const NOTE = { kind: "hidden", label: "Note", role: "note.body", value: null };

describe("a secret note that another tab changed after a save that failed half way", () => {
  it.each(["before", "during"])("is not replaced by the next save (changed %s it)", async (when) => {
    const { vault, id, dialog, save, mine } = await markedHalfWay();
    const { rev } = vault.getDetails(id);
    const theirs = () => vault.updateField(id, mine.id, { ...NOTE, label: mine.label }, "theirs");
    if (when === "before") theirs();
    else {
      // after the form looked at the secret: the answer to its own edit of the content has theirs already
      const editContent = vault.editContent;
      vault.editContent = (entry, body) => {
        vault.editContent = editContent;
        theirs();
        return editContent(entry, body);
      };
    }
    await save();
    await waitFor(() => expect(within(dialog).getByRole("alert").textContent).toContain("was changed elsewhere"));
    expect(vault.fieldValue(id, mine.id)).toBe("theirs");
    if (when === "before") expect(vault.getDetails(id).rev).toBe(rev + 1); // nothing was written
  });

  it.each(["before", "during"])("is not removed when the note is unmarked again (changed %s it)", async (when) => {
    const { user, vault, id, dialog, secret, save, mine } = await markedHalfWay();
    const { rev } = vault.getDetails(id);
    const theirs = () => vault.updateField(id, mine.id, { ...NOTE, label: mine.label }, "theirs");
    if (when === "before") theirs();
    else {
      const editContent = vault.editContent;
      vault.editContent = (entry, body) => {
        vault.editContent = editContent;
        theirs();
        return editContent(entry, body);
      };
    }
    await user.click(secret);
    await save();
    await waitFor(() => expect(within(dialog).getByRole("alert").textContent).toContain("was changed elsewhere"));
    expect(vault.fieldValue(id, mine.id)).toBe("theirs");
    if (when === "before") expect(vault.getDetails(id).rev).toBe(rev + 1);
  });

  it("writes nothing if another tab removed the secret", async () => {
    const { vault, id, dialog, save, mine } = await markedHalfWay();
    vault.removeField(id, mine.id);
    const { rev } = vault.getDetails(id);
    await save();
    await waitFor(() => expect(within(dialog).getByRole("alert").textContent).toContain("was changed elsewhere"));
    expect(vault.getDetails(id).rev).toBe(rev);
  });

  it("does not hinder the save of the note, unmarked again, if another tab removed the secret", async () => {
    const { user, vault, id, secret, save, mine } = await markedHalfWay();
    const { notes } = vault.getDetails(id);
    vault.removeField(id, mine.id);
    await user.click(secret);
    await save();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(vault.getDetails(id)).toMatchObject({ notes, fields: [] });
  });

  it("stays when a note is unmarked and its text changes while it is read", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const id = vault.idOf("Wi-Fi guest network");
    const field = vault.addField(id, NOTE, "the secret text").fields[0]!.id;
    const { user, card } = await openEntry("Wi-Fi guest network");
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    const fieldValue = vault.fieldValue.bind(vault);
    vault.fieldValue = (entry, f) => {
      const read = fieldValue(entry, f);
      vault.fieldValue = fieldValue;
      vault.updateField(id, field, NOTE, "theirs");
      return read;
    };
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain("was changed elsewhere");
    expect(vault.fieldValue(id, field)).toBe("theirs");
  });
});

describe("an entry that another tab changes between two steps of marking a note secret", () => {
  /** Another tab changes the content after this form's edit of it and before its secret is added. */
  async function markWhileChanged() {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const { user, card } = await openEntry("Wi-Fi guest network");
    const id = vault.idOf("Wi-Fi guest network");
    await user.click(within(card).getByRole("button", { name: /Edit/ }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Wi-Fi guest network" });
    await user.click(within(dialog).getByRole("checkbox", { name: "Secret note" }));
    const addField = vault.addField.bind(vault);
    vault.addField = (entry, body, secret) => {
      vault.addField = addField;
      vault.editContent(id, { ...vault.getDetails(id), notes: "theirs", tags: ["theirs"] });
      return addField(entry, body, secret);
    };
    const save = () => user.click(within(dialog).getByRole("button", { name: "Save" }));
    const refused = () => waitFor(() => expect(within(dialog).getByRole("alert").textContent).toContain("was changed elsewhere"));
    return { vault, id, dialog, save, refused };
  }

  it("keeps the other tab's notes, and says that a part was saved", async () => {
    const { vault, id, dialog, save, refused } = await markWhileChanged();
    await save();
    await refused();
    expect(vault.getDetails(id)).toMatchObject({ notes: "theirs", tags: ["theirs"] });
    expect(within(dialog).queryByText(/Nothing was saved/)).toBeNull();
    expect(within(dialog).getByText(/Only a part was saved/)).toBeTruthy();
  });

  it("keeps them also in a second save after the last step failed for another reason", async () => {
    const { vault, id, dialog, save, refused } = await markWhileChanged();
    const editContent = vault.editContent.bind(vault);
    vault.editContent = (entry, body) => {
      if ((body as { notes: string }).notes !== "") return editContent(entry, body);
      vault.editContent = editContent;
      throw new HttpError(409, "not this time");
    };
    await save();
    expect((await within(dialog).findByRole("alert")).textContent).toContain("not this time");
    await save();
    await refused();
    expect(vault.getDetails(id)).toMatchObject({ notes: "theirs", tags: ["theirs"] });
  });
});

describe("a field that was changed elsewhere", () => {
  const text = (label: string, value: string) => ({ kind: "text", label, role: "", value });
  const hidden = (label: string) => ({ kind: "hidden", label, role: "", value: null });
  const labels = (dialog: HTMLElement) => [...dialog.querySelectorAll(".field-list-name strong")].map((s) => s.textContent);

  async function openFields() {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const id = vault.idOf("Gym locker");
    vault.addField(id, text("Room", "one"), "");
    vault.addField(id, hidden("PIN"), "1111");
    const [room, pin] = vault.getDetails(id).fields.slice(-2).map((f) => f.id) as [string, string];
    const { user, card } = await openEntry("Gym locker");
    await user.click(within(card).getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Gym locker" });
    const click = async (name: string) => {
      await waitFor(() => expect((within(dialog).getByRole("button", { name }) as HTMLButtonElement).disabled).toBe(false));
      await user.click(within(dialog).getByRole("button", { name }));
    };
    const refused = async () => expect(await within(dialog).findByText(/^“Gym locker” was changed elsewhere/)).toBeTruthy();
    return { mock, vault, id, room, pin, user, dialog, click, refused };
  }

  it("is not overwritten, also on a second try; opened again, the form has the field as it is now", async () => {
    const { mock, vault, id, room, user, dialog, click, refused } = await openFields();
    await click("Change Room");
    const value = () => within(dialog).getByLabelText(/^Value/) as HTMLInputElement;
    await user.type(value(), " typed");
    vault.updateField(id, room, text("Room", "theirs"), "");
    for (let tries = 1; tries <= 2; tries++) {
      await click("Save field");
      await waitFor(() => expect(mock.callsTo("PUT", `/api/entries/${id}/fields/${room}`)).toHaveLength(tries));
      await refused();
      expect(vault.getDetails(id).fields.find((f) => f.id === room)!.value).toBe("theirs");
    }
    expect(value().value).toBe("one typed");
    expect(within(dialog).getByRole("button", { name: "Copy Value" })).toBeTruthy();

    await click("Back");
    await click("Change Room");
    expect(value().value).toBe("theirs");
    await user.type(value(), " and mine");
    await click("Save field");
    await within(dialog).findByRole("button", { name: "Change Room" });
    expect(vault.getDetails(id).fields.find((f) => f.id === room)!.value).toBe("theirs and mine");
  });

  it("keeps a hidden value from another tab; the typed one can be copied like a password", async () => {
    const { vault, id, pin, user, dialog, click, refused } = await openFields();
    await click("Change PIN");
    await user.type(within(dialog).getByLabelText(/^Hidden value/, { selector: "input" }), "3333");
    vault.updateField(id, pin, hidden("PIN"), "2222");
    await click("Save field");
    await refused();
    expect(vault.fieldValue(id, pin)).toBe("2222");
    expect((within(dialog).getByLabelText(/^Hidden value/, { selector: "input" }) as HTMLInputElement).value).toBe("3333");
    await click("Copy Hidden value");
    await waitFor(() => expect(toasts().join(" ")).toContain("The clipboard clears in 20 s"));
  });

  it("copies a value that was shown and converted like a password as well", async () => {
    const { vault, id, pin, user, dialog, click, refused } = await openFields();
    await click("Change PIN");
    await user.selectOptions(within(dialog).getByLabelText("Kind of field"), "text");
    await click("Show and convert");
    await waitFor(() => expect((within(dialog).getByLabelText(/^Value/) as HTMLInputElement).value).toBe("1111"));
    vault.updateField(id, pin, hidden("PIN"), "2222");
    await click("Save field");
    await refused();
    expect(vault.fieldValue(id, pin)).toBe("2222");
    await click("Copy Value");
    await waitFor(() => expect(toasts().join(" ")).toContain("The clipboard clears in 20 s"));
  });

  it("is not removed; a field that is gone already is no conflict", async () => {
    const { vault, id, room, pin, dialog, click, refused } = await openFields();
    await click("Remove PIN");
    vault.updateField(id, pin, hidden("PIN"), "2222");
    await click("Remove field");
    await refused();
    expect(vault.fieldValue(id, pin)).toBe("2222");
    await click("Cancel");
    await click("Remove Room");
    vault.removeField(id, room);
    await click("Remove field");
    await within(dialog).findByRole("button", { name: "Done" });
    expect(labels(dialog)).not.toContain("Room");
  });

  it("notices a change that was made before the dialog was opened, in a tab with an old list", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    const id = vault.idOf("Gym locker");
    const { user, card } = await openEntry("Gym locker");
    vault.addField(id, text("Room", "theirs"), "");
    await user.click(within(card).getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Gym locker" });
    await within(dialog).findByRole("button", { name: "Change Room" });
  });

  it("cannot be changed until the fields are loaded; if that fails, the dialog says so and tries again", async () => {
    const mock = installMock();
    const vault = mock.server.dir.current;
    vault.addField(vault.idOf("Gym locker"), text("Room", "one"), "");
    const { user, card } = await openEntry("Gym locker");
    const getDetails = vault.getDetails.bind(vault);
    const change = () => screen.getByRole("button", { name: "Change Room" }) as HTMLButtonElement;
    const list = () => change().closest("ul")!;
    let whileLoading: { busy: string | null; disabled: boolean } | null = null;
    vault.getDetails = () => {
      whileLoading ??= { busy: list().getAttribute("aria-busy"), disabled: change().disabled };
      throw new HttpError(409, "not this time");
    };
    await user.click(within(card).getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Gym locker" });
    expect((await within(dialog).findByRole("alert")).textContent).toContain("could not be loaded");
    expect(whileLoading).toEqual({ busy: "true", disabled: true });
    expect(change().disabled).toBe(true);
    expect(list().getAttribute("aria-busy")).toBe("false");
    vault.getDetails = getDetails;
    await user.click(within(dialog).getByRole("button", { name: "Load again" }));
    await waitFor(() => expect(change().disabled).toBe(false));
    expect(within(dialog).queryByRole("alert")).toBeNull();
  });

  it("keeps an order from another tab, shows it, and moves on from there", async () => {
    const { mock, vault, id, room, pin, dialog, click, refused } = await openFields();
    const extra = vault.getDetails(id).fields.map((f) => f.id).filter((f) => f !== room && f !== pin);
    await click("Move PIN up");
    await waitFor(() => expect(labels(dialog).slice(-2)).toEqual(["PIN", "Room"]));
    vault.reorderFields(id, { order: [room, ...extra, pin] });
    vault.addField(id, text("New", "x"), "");
    await click("Move Room up");
    await refused();
    await waitFor(() => expect(labels(dialog)).toEqual(vault.getDetails(id).fields.map((f) => f.label)));
    expect(labels(dialog).at(-1)).toBe("New");
    await click("Move New up");
    await waitFor(() => expect(labels(dialog).slice(-2)).toEqual(["New", "PIN"]));
    expect(vault.getDetails(id).fields.slice(-2).map((f) => f.label)).toEqual(["New", "PIN"]);
    expect(mock.callsTo("PUT", `/api/entries/${id}/fields`)).toHaveLength(3);
  });
});

describe("fields", () => {
  it("adds, changes, reorders and removes fields; a hidden value goes in the frame", async () => {
    const mock = installMock();
    const { user, card } = await openEntry("Wi-Fi guest network");
    const id = mock.server.dir.current.idOf("Wi-Fi guest network");
    await user.click(within(card).getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Wi-Fi guest network" });
    expect(within(dialog).getByText("No fields yet.")).toBeTruthy();

    // a text field
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await user.type(within(dialog).getByLabelText(/^Label/), "Network");
    await user.type(within(dialog).getByLabelText(/^Value/), "guest");
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await within(dialog).findByRole("button", { name: "Move Network up" });

    // a hidden field
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await user.selectOptions(within(dialog).getByLabelText("Kind of field"), "hidden");
    await user.type(within(dialog).getByLabelText(/^Label/), "Password");
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    expect(within(dialog).getByText("Enter the hidden value.")).toBeTruthy();
    await user.type(within(dialog).getByLabelText("Hidden value"), "letmein-2026");
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await within(dialog).findByRole("button", { name: "Move Password up" });
    const added = mock.callsTo("POST", `/api/entries/${id}/fields`);
    expect(added).toHaveLength(2);
    const [spec, secret] = parseSecretFrame(added[1]!.body, 2).map(text);
    expect(JSON.parse(spec!)).toEqual({ kind: "hidden", label: "Password", role: "", value: null });
    expect(secret).toBe("letmein-2026");

    // reorder: the hidden field first; its up arrow is disabled now, so the focus goes to its down arrow
    await user.click(within(dialog).getByRole("button", { name: "Move Password up" }));
    await waitFor(() => expect(mock.callsTo("PUT", `/api/entries/${id}/fields`)).toHaveLength(1));
    await waitFor(() => expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Move Password down" })));
    expect([...dialog.querySelectorAll(".field-list-name strong")].map((s) => s.textContent)).toEqual(["Password", "Network"]);

    // change the label of the hidden field, keeping its value (empty secret)
    await user.click(within(dialog).getByRole("button", { name: "Change Password" }));
    expect(within(dialog).getByText("Leave it empty to keep the current value.")).toBeTruthy();
    await user.clear(within(dialog).getByLabelText(/^Label/));
    await user.type(within(dialog).getByLabelText(/^Label/), "Wi-Fi password");
    await user.click(within(dialog).getByRole("button", { name: "Save field" }));
    await within(dialog).findByRole("button", { name: "Change Wi-Fi password" });
    const [changed] = mock.calls.filter((c) => c.method === "PUT" && /\/fields\/[^/]+$/.test(c.url));
    expect(text(parseSecretFrame(changed!.body, 2)[1]!)).toBe("");

    // remove the text field after a confirmation
    await user.click(within(dialog).getByRole("button", { name: "Remove Network" }));
    expect(within(dialog).getByText(/This cannot be undone/)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Remove field" }));
    const done = await within(dialog).findByRole("button", { name: "Done" }); // back in the list: the field is removed
    await waitFor(() => expect(within(dialog).queryByRole("button", { name: "Remove Network" })).toBeNull());
    await user.click(done);

    // the card shows the hidden field, masked
    expect(within(card).getByLabelText("Wi-Fi password, hidden")).toBeTruthy();
    expect(within(card).queryByText("guest", { selector: ".detail-value" })).toBeNull();
  });

  it("refuses an invalid date inline", async () => {
    installMock();
    const { user, card } = await openEntry("Gym locker");
    await user.click(within(card).getByRole("button", { name: /Fields/ }));
    const dialog = await screen.findByRole("dialog", { name: "Fields of Gym locker" });
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    await user.selectOptions(within(dialog).getByLabelText("Kind of field"), "date");
    await user.type(within(dialog).getByLabelText(/^Date/), "someday");
    await user.click(within(dialog).getByRole("button", { name: "Add field" }));
    expect(within(dialog).getByText("Enter the date as YYYY-MM-DD, YYYY-MM or MM/YY.")).toBeTruthy();
  });
});
