/** The message rule `signMessage` and organization messages share: what an approver reads is what is signed. */
import { describe, expect, it } from "vitest";
import { messageTextBytes } from "../../../src/internal/message-text.js";

const BASE =
  "Acme owns this party. Challenge 7f3c9a2e-1b4d-4e8f-9a6b-2c5d8e1f0a3b, issued 2026-11-24.";

describe("messageTextBytes", () => {
  it.each([
    ["a right-to-left override", "‮"],
    ["a directional isolate", "⁦"],
    ["a zero-width space", "​"],
    ["a right-to-left mark", "‏"],
    ["a byte-order mark", "﻿"],
    ["a soft hyphen", "­"],
    ["a line separator", " "],
    ["a paragraph separator", " "],
    ["a Hangul filler", "ㅤ"],
  ])("refuses %s", (_label, character) => {
    expect(messageTextBytes(`${BASE} ${character}pay Bob`)).toBe("text");
  });

  it("signs text with tabs, newlines, accents and emoji with a presentation selector", () => {
    const message = `${BASE}\n\tÉté ❤️ 日本語`;
    expect(messageTextBytes(message)).toEqual(
      new TextEncoder().encode(message),
    );
  });
});
