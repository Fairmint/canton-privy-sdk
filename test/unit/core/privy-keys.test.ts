/** Privy user IDs in one form: only the exact, case-sensitive, leading `did:privy:` is removed, once. */
import { describe, expect, it } from "vitest";

import {
  canonicalPrivyUserId,
  normalizePrivySignatureBytes,
} from "../../../src/core/privy-keys.js";
import { sameUserIds } from "../../../src/server/managed/records.js";

describe("canonicalPrivyUserId", () => {
  it("removes the leading did:privy: and leaves a bare ID as it is", () => {
    expect(canonicalPrivyUserId("did:privy:alice")).toBe("alice");
    expect(canonicalPrivyUserId("alice")).toBe("alice");
  });

  it("removes only one leading, exact, case-sensitive prefix", () => {
    // Once: a doubled prefix keeps the second.
    expect(canonicalPrivyUserId("did:privy:did:privy:x")).toBe("did:privy:x");
    // Leading only: the prefix elsewhere in the ID is part of it.
    expect(canonicalPrivyUserId("xdid:privy:a")).toBe("xdid:privy:a");
    expect(canonicalPrivyUserId("a:did:privy:b")).toBe("a:did:privy:b");
    // Case-sensitive.
    expect(canonicalPrivyUserId("DID:PRIVY:a")).toBe("DID:PRIVY:a");
    expect(canonicalPrivyUserId("did:Privy:a")).toBe("did:Privy:a");
  });

  it("never makes two different users compare equal", () => {
    expect(sameUserIds(["did:privy:x"], ["x"])).toBe(true);
    expect(sameUserIds(["did:privy:did:privy:x"], ["did:privy:x"])).toBe(false);
    expect(sameUserIds(["did:privy:did:privy:x"], ["x"])).toBe(false);
    expect(sameUserIds(["xdid:privy:a"], ["a"])).toBe(false);
    expect(sameUserIds(["xdid:privy:a"], ["did:privy:a"])).toBe(false);
    expect(sameUserIds(["DID:PRIVY:a"], ["a"])).toBe(false);
    expect(sameUserIds(["DID:PRIVY:a"], ["did:privy:a"])).toBe(false);
  });
});

describe("normalizePrivySignatureBytes: the one reader of Privy's signing answers", () => {
  const signature = Uint8Array.from({ length: 64 }, (_, index) => index * 3);
  const hex = Buffer.from(signature).toString("hex");
  const base64 = Buffer.from(signature).toString("base64");

  it("reads the browser's 0x hex, plain hex, base64 and bytes, bare or under signature / data", () => {
    for (const answer of [
      `0x${hex}`,
      hex.toUpperCase(),
      base64,
      signature,
      signature.buffer.slice(0),
      Array.from(signature),
      { signature: `0x${hex}` },
      { data: { signature: base64 } },
    ]) {
      expect(normalizePrivySignatureBytes(answer)).toEqual(signature);
    }
  });

  it("refuses a string that is not a 64-byte signature, non-canonical base64, and anything else", () => {
    const nonCanonical = `${base64.slice(0, -3)}B==`;
    for (const answer of [
      "",
      `0x${hex.slice(2)}`,
      Buffer.from(signature.subarray(1)).toString("base64"),
      nonCanonical,
      42,
      null,
      { other: hex },
    ]) {
      expect(() => normalizePrivySignatureBytes(answer)).toThrow(
        expect.objectContaining({ code: "PRIVY_INVALID_RESPONSE" }) as Error,
      );
    }
    const cycle: Record<string, unknown> = {};
    cycle["data"] = cycle;
    expect(() => normalizePrivySignatureBytes(cycle)).toThrow(
      expect.objectContaining({ code: "PRIVY_INVALID_RESPONSE" }) as Error,
    );
  });
});
