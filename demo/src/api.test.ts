import { describe, expect, it } from "vitest";

import { assertReceiptMatchesPrepared } from "./api";

const prepared = {
  operationId: "operation-1",
  requestId: "request-1",
  partyId: "alice::1220fingerprint",
};

const receipt = {
  ...prepared,
  outcome: "submitted" as const,
  completedAt: "2026-07-13T12:00:00.000Z",
};

describe("assertReceiptMatchesPrepared", () => {
  it("accepts a receipt bound to the signed operation", () => {
    expect(assertReceiptMatchesPrepared(prepared, receipt)).toStrictEqual(
      receipt,
    );
  });

  for (const field of ["operationId", "requestId", "partyId"] as const) {
    it(`rejects a mismatched ${field}`, () => {
      expect(() =>
        assertReceiptMatchesPrepared(prepared, {
          ...receipt,
          [field]: `different-${field}`,
        }),
      ).toThrow("receipt does not match the signed request");
    });
  }
});
