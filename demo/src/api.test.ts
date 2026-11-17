import { describe, expect, it } from "vitest";

import { readApiError } from "./api";

describe("readApiError", () => {
  it("uses the server's error message when there is one", () => {
    expect(readApiError({ error: "Party not allowed." }, 400)).toBe(
      "Party not allowed.",
    );
  });

  it("falls back to the HTTP status", () => {
    expect(readApiError(null, 502)).toBe("The local API returned 502.");
    expect(readApiError({ error: { code: -32000 } }, 400)).toBe(
      "The local API returned 400.",
    );
  });
});
