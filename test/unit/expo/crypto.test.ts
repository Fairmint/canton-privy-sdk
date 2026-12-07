/**
 * The Expo smoke test in Node: with `crypto.subtle` removed (as in React Native), a Canton hash signature verifies
 * without anything installed (canton-protocol 0.8 falls back to `@noble/curves`), and `installCantonPrivyExpoCrypto()`
 * adds the SHA-256 `digest` a member's organization ticket check (`verifyCantonPrivyOrganizationTicket`, which hashes
 * the prepared transaction with DA's `core-tx-hashing`) needs. The ticket is a real one: a proposal of the
 * organization test environment, made while WebCrypto was still there.
 */
import { verifyCantonHashSignature } from "@fairmint/canton-protocol/signature";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import {
  verifyCantonPrivyOrganizationTicket,
  type CantonPrivyOrganizationIntent,
} from "../../../src/browser.js";
import { installCantonPrivyExpoCrypto } from "../../../src/expo/crypto.js";
import type { CantonPrivyOrganizationTicket } from "../../../src/server.js";
import { createEd25519Key } from "../../support/index.js";
import {
  ALICE,
  HOUR,
  proposeOrganizationTransaction,
  setup,
  type OrganizationEnv,
} from "../../support/privy-organization.js";

interface Golden {
  readonly env: OrganizationEnv;
  readonly ticket: CantonPrivyOrganizationTicket;
  readonly intent: CantonPrivyOrganizationIntent;
  readonly signed: {
    readonly hash: string;
    readonly signature: string;
    readonly publicKey: string;
  };
}

let golden: Golden;

beforeAll(async () => {
  const env = await setup({ appKeyMember: false });
  const status = await proposeOrganizationTransaction({
    ...env.base(ALICE),
    ttlMs: 4 * HOUR,
    // A mint offer accept, as the ticket tests propose; the test participant prepares its own transaction.
    commands: [
      {
        ExerciseCommand: {
          templateId:
            "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
          contractId: `00${"d1".repeat(33)}`,
          choice: "MintOffer_Accept",
          choiceArgument: {
            extraArgs: { context: { values: {} }, meta: { values: {} } },
          },
        },
      },
    ],
    commandId: "expo-smoke-1",
  });
  if (status.status !== "pending") throw new Error("not pending");
  // As the member's app receives it: JSON from the app's server.
  const ticket = JSON.parse(
    JSON.stringify(status.ticket),
  ) as CantonPrivyOrganizationTicket;
  const stored = env.privy.intents.get(ticket.intentId);
  if (!stored) throw new Error("no intent");
  const key = await createEd25519Key();
  const hash = "ab".repeat(32);
  golden = {
    env,
    ticket,
    intent: {
      intentId: stored.intentId,
      walletId: stored.walletId,
      hashHex: stored.hashHex,
    },
    signed: {
      hash,
      signature: await key.signHex(hash),
      publicKey: key.publicKeyDer,
    },
  };
});

/** React Native's crypto: `getRandomValues` (react-native-get-random-values), no `subtle`. */
function removeSubtle(): void {
  const getRandomValues = globalThis.crypto.getRandomValues.bind(
    globalThis.crypto,
  );
  vi.stubGlobal("crypto", { getRandomValues });
  expect(globalThis.crypto.subtle).toBeUndefined();
}

afterEach(() => {
  vi.unstubAllGlobals();
});

const checkTicket = () =>
  verifyCantonPrivyOrganizationTicket({
    ticket: golden.ticket,
    intent: golden.intent,
    walletId: "org-wallet",
    partyId: golden.env.partyId,
    now: golden.env.now,
  });

describe("installCantonPrivyExpoCrypto (crypto.subtle removed)", () => {
  it("without it, a signature verifies but the ticket check cannot hash", async () => {
    removeSubtle();
    await expect(verifyCantonHashSignature(golden.signed)).resolves.toBe(true);
    await expect(
      verifyCantonHashSignature({
        ...golden.signed,
        hash: `cd${golden.signed.hash.slice(2)}`,
      }),
    ).resolves.toBe(false);
    await expect(checkTicket()).rejects.toThrow();
  });

  it("with it, a signature verifies and the member's ticket check passes", async () => {
    removeSubtle();
    expect(installCantonPrivyExpoCrypto()).toEqual({
      digest: "installed",
      ed25519: "present",
    });
    // Ed25519 is canton-protocol's: nothing installs importKey or verify.
    expect("importKey" in globalThis.crypto.subtle).toBe(false);
    expect("verify" in globalThis.crypto.subtle).toBe(false);
    await expect(verifyCantonHashSignature(golden.signed)).resolves.toBe(true);
    const tampered = {
      ...golden.signed,
      hash: `cd${golden.signed.hash.slice(2)}`,
    };
    await expect(verifyCantonHashSignature(tampered)).resolves.toBe(false);

    const checked = await checkTicket();
    expect(checked).toMatchObject({
      kind: "transaction",
      walletId: "org-wallet",
      partyId: golden.env.partyId,
      commandId: "expo-smoke-1",
    });
  });

  it("is idempotent and fills SHA-256 only", async () => {
    removeSubtle();
    installCantonPrivyExpoCrypto();
    const { digest } = globalThis.crypto.subtle;
    expect(installCantonPrivyExpoCrypto()).toEqual({
      digest: "present",
      ed25519: "present",
    });
    expect(globalThis.crypto.subtle.digest).toBe(digest);
    expect(Object.keys(globalThis.crypto.subtle)).toEqual(["digest"]);
    const sha256 = new Uint8Array(
      await digest("SHA-256", new TextEncoder().encode("abc")),
    );
    expect(Buffer.from(sha256).toString("hex")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    await expect(
      digest({ name: "SHA-512" }, new Uint8Array()),
    ).rejects.toMatchObject({ name: "NotSupportedError" });
  });

  it("creates globalThis.crypto when there is none", () => {
    vi.stubGlobal("crypto", undefined);
    expect(installCantonPrivyExpoCrypto()).toEqual({
      digest: "installed",
      ed25519: "present",
    });
    expect(typeof globalThis.crypto.subtle.digest).toBe("function");
  });

  it("never replaces an existing implementation", () => {
    const subtle = globalThis.crypto.subtle;
    const { digest, importKey, verify } = subtle;
    expect(installCantonPrivyExpoCrypto()).toEqual({
      digest: "present",
      ed25519: "present",
    });
    expect(subtle.digest).toBe(digest);
    expect(subtle.importKey).toBe(importKey);
    expect(subtle.verify).toBe(verify);

    // A platform with importKey but no verify: neither is touched (Ed25519 is canton-protocol's).
    const partial = { importKey: () => undefined };
    vi.stubGlobal("crypto", { subtle: partial });
    expect(installCantonPrivyExpoCrypto()).toEqual({
      digest: "installed",
      ed25519: "present",
    });
    expect(partial.importKey).toBe(partial.importKey);
    expect("verify" in partial).toBe(false);
  });
});
