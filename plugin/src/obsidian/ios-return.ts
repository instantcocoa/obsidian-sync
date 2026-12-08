/**
 * Obsidian for iOS sometimes answers one press of Return with two new
 * lines (seen on 1.15.1 with every community plugin off, 2026-12-08). It
 * happens when the word before the cursor is one iOS autocorrect has
 * flagged but leaves as typed, and the cursor is not at the end of the note.
 *
 * What the editor is sent for a normal press:
 *
 *   keydown Enter (real)  →  beforeinput insertParagraph  →  the editor
 *   replays the key as its own Enter (a synthetic keydown), which makes the
 *   new line and discards the browser's.
 *
 * and for a doubled one:
 *
 *   keydown Enter (real)  →  beforeinput insertReplacementText with no text
 *   (autocorrect "replacing" the word with itself)  →  the editor takes that
 *   for the change it was waiting for and replays its Enter: new line one  →
 *   beforeinput insertParagraph, which now has no key waiting and is applied
 *   as typed text: new line two.
 *
 * So: a paragraph insert that arrives after the editor has already replayed
 * the Enter of the same key press is the duplicate, and is cancelled. The
 * order is what tells the two apart; a normal press never has the replay
 * first. This has nothing to do with sync. It is here because the plugin is
 * where its author's phone can be fixed today; the defect is the editor's.
 */

export interface SeenEvent {
  type: "keydown" | "keyup" | "beforeinput";
  /** KeyboardEvent.key, for key events. */
  key?: string;
  /** InputEvent.inputType, for beforeinput. */
  inputType?: string;
  /** Event.isTrusted: false for the Enter the editor dispatches itself. */
  trusted: boolean;
}

export class DoubledReturnGuard {
  /** A real Enter is down and has not had its paragraph yet; since when. */
  private held = false;
  private down = 0;
  /** The editor has replayed that Enter already. */
  private replayed = false;
  /** A press is over within this long, whether or not its keyup is seen. */
  static readonly PRESS_MS = 1000;

  /** Feed every Enter key event and every beforeinput, in order. True: cancel this event. */
  see(ev: SeenEvent, now: number): boolean {
    if (this.held && now - this.down > DoubledReturnGuard.PRESS_MS) this.reset();
    if (ev.type === "beforeinput") {
      if (ev.inputType !== "insertParagraph" || !ev.trusted) return false;
      const duplicate = this.held && this.replayed;
      // Either way this press has had its paragraph: a second one is the user's.
      this.reset();
      return duplicate;
    }
    if (ev.key !== "Enter") return false;
    if (ev.type === "keydown") {
      if (ev.trusted) {
        this.held = true;
        this.down = now;
        this.replayed = false;
      } else if (this.held) this.replayed = true;
    } else if (ev.trusted) this.reset();
    return false;
  }

  private reset(): void {
    this.held = false;
    this.replayed = false;
  }
}

/** Watch the editor's input on this document; `on` registers a listener the plugin removes on unload. */
export function installDoubledReturnGuard(
  on: (type: "keydown" | "keyup" | "beforeinput", cb: (ev: Event) => void) => void,
  report: (msg: string) => void = () => {},
): void {
  const guard = new DoubledReturnGuard();
  const inEditor = (ev: Event) => ev.target instanceof Element && ev.target.closest(".cm-content") !== null;
  const key = (type: "keydown" | "keyup") => (ev: Event) => {
    if (inEditor(ev)) guard.see({ type, key: (ev as KeyboardEvent).key, trusted: ev.isTrusted }, Date.now());
  };
  on("keydown", key("keydown"));
  on("keyup", key("keyup"));
  on("beforeinput", (ev) => {
    if (!inEditor(ev)) return;
    if (guard.see({ type: "beforeinput", inputType: (ev as InputEvent).inputType, trusted: ev.isTrusted }, Date.now())) {
      ev.preventDefault();
      report("dropped the second new line of one Return (iOS autocorrect)");
    }
  });
}
