/** base64ToBytes: canonical base64 or base64url only, as @fairmint/canton-protocol reads it. */
import { describe, expect, it } from "vitest";

import { base64ToBytes } from "../../../src/core/encoding.js";

describe("base64ToBytes", () => {
  const bytes = Uint8Array.from([0xfb, 0xff, 0x01, 0x02]);
  const padded = Buffer.from(bytes).toString("base64"); // "+/8BAg=="

  it("reads padded and unpadded base64 and base64url, trimmed", () => {
    for (const value of [
      padded,
      padded.replace(/=+$/u, ""),
      Buffer.from(bytes).toString("base64url"),
      ` ${padded} `,
    ]) {
      expect(base64ToBytes(value)).toEqual(bytes);
    }
  });

  it("refuses trailing bits that do not round-trip, and padding that does not complete the last quantum", () => {
    for (const value of ["+/8BAh==", "+/8BAg=", "+/8BAg===", "", "a", "!!"]) {
      expect(() => base64ToBytes(value), value).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    }
  });
});
