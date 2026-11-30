/** Privy user IDs in one form: only the exact, case-sensitive, leading `did:privy:` is removed, once. */
import { describe, expect, it } from "vitest";

import { canonicalPrivyUserId } from "../../../src/core/privy-keys.js";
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
