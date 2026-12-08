/**
 * The event orders below are copied from the debug log of a phone
 * (Obsidian iOS 1.15.1, 2026-12-08): one press of Return that made one new
 * line, and one that made two.
 */
import { describe, expect, it } from "vitest";
import { DoubledReturnGuard, type SeenEvent } from "../src/obsidian/ios-return";

const down = (trusted: boolean): SeenEvent => ({ type: "keydown", key: "Enter", trusted });
const up = (trusted: boolean): SeenEvent => ({ type: "keyup", key: "Enter", trusted });
const input = (inputType: string): SeenEvent => ({ type: "beforeinput", inputType, trusted: true });

/** Feed [ms, event] pairs; the indexes of the events the guard cancels. */
function cancelled(g: DoubledReturnGuard, seq: [number, SeenEvent][]): number[] {
  const out: number[] = [];
  seq.forEach(([t, ev], i) => g.see(ev, t) && out.push(i));
  return out;
}

describe("the doubled Return of Obsidian for iOS", () => {
  it("leaves a normal press alone: the paragraph insert comes before the editor's replay", () => {
    const g = new DoubledReturnGuard();
    expect(cancelled(g, [[0, down(true)], [26, input("insertParagraph")], [27, down(false)], [31, up(false)], [44, up(true)]])).toEqual([]);
  });

  it("leaves an autocorrected word alone: replacement, paragraph, then the replay", () => {
    const g = new DoubledReturnGuard();
    expect(cancelled(g, [[0, down(true)], [3, input("insertReplacementText")], [26, input("insertParagraph")], [27, down(false)], [31, up(false)], [44, up(true)]])).toEqual([]);
  });

  it("cancels the paragraph insert that follows the editor's own replay of the same press", () => {
    const g = new DoubledReturnGuard();
    const seq: [number, SeenEvent][] = [[0, down(true)], [5, input("insertReplacementText")], [7, down(false)], [15, up(false)], [37, input("insertParagraph")], [66, up(true)]];
    expect(cancelled(g, seq)).toEqual([4]);
  });

  it("does not carry over: the next press is judged on its own", () => {
    const g = new DoubledReturnGuard();
    cancelled(g, [[0, down(true)], [5, input("insertReplacementText")], [7, down(false)], [15, up(false)], [37, input("insertParagraph")], [66, up(true)]]);
    expect(cancelled(g, [[900, down(true)], [926, input("insertParagraph")], [927, down(false)], [931, up(false)], [944, up(true)]])).toEqual([]);
    // Two quick doubled presses: one cancellation each.
    const twice: [number, SeenEvent][] = [];
    for (const t of [2000, 2200]) twice.push([t, down(true)], [t + 5, input("insertReplacementText")], [t + 7, down(false)], [t + 15, up(false)], [t + 37, input("insertParagraph")], [t + 66, up(true)]);
    expect(cancelled(g, twice)).toEqual([4, 10]);
  });

  it("cancels at most one paragraph per press, and none once the key is up or the press is old", () => {
    const g = new DoubledReturnGuard();
    expect(cancelled(g, [[0, down(true)], [7, down(false)], [37, input("insertParagraph")], [40, input("insertParagraph")]])).toEqual([2]);
    expect(cancelled(g, [[5000, down(true)], [5007, down(false)], [5060, up(true)], [5100, input("insertParagraph")]])).toEqual([]);
    expect(cancelled(g, [[9000, down(true)], [9007, down(false)], [9000 + DoubledReturnGuard.PRESS_MS + 1, input("insertParagraph")]])).toEqual([]);
  });

  it("ignores a replayed Enter with no real key down, other keys, and other input", () => {
    const g = new DoubledReturnGuard();
    expect(cancelled(g, [[0, down(false)], [5, input("insertParagraph")]])).toEqual([]);
    expect(cancelled(g, [[100, { type: "keydown", key: "a", trusted: true }], [101, { type: "keydown", key: "a", trusted: false }], [105, input("insertText")], [110, input("insertParagraph")]])).toEqual([]);
    expect(cancelled(g, [[200, down(true)], [207, down(false)], [210, input("insertText")], [212, input("deleteContentBackward")]])).toEqual([]);
  });
});
