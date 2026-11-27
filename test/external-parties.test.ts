/**
 * The core's own external-party code (src/internal/external-parties.ts, ported from @fairmint/canton-node-sdk 0.0.297)
 * against node-sdk's (the devDependency), call for call: the same answers, and the same error codes, messages and party
 * IDs. The core no longer depends on node-sdk, so this test is what keeps the two identical.
 */
import { generateKeyPairSync, randomBytes } from "node:crypto";

import * as theirs from "@fairmint/canton-node-sdk/external-parties";
import { describe, expect, it } from "vitest";

import * as ours from "../src/internal/external-parties.js";

type Outcome =
  | { readonly ok: true; readonly value: unknown }
  | {
      readonly ok: false;
      readonly name: unknown;
      readonly code: unknown;
      readonly message: unknown;
      readonly partyId: unknown;
      readonly brandedForOurs: boolean;
      readonly brandedForTheirs: boolean;
      readonly cause: unknown;
    };

function settle(error: unknown): Outcome {
  const record = (error ?? {}) as Record<string, unknown>;
  return {
    ok: false,
    name: record["name"],
    code: record["code"],
    message: record["message"],
    partyId: record["partyId"],
    brandedForOurs: ours.isExternalPartyError(error),
    brandedForTheirs: theirs.isExternalPartyError(error),
    cause: describeCause(record["cause"]),
  };
}

function describeCause(cause: unknown): unknown {
  if (cause instanceof Error) {
    const record = cause as unknown as Record<string, unknown>;
    return { message: cause.message, code: record["code"] };
  }
  return cause;
}

function run(call: () => unknown): Outcome {
  try {
    return { ok: true, value: call() };
  } catch (error) {
    return settle(error);
  }
}

async function runAsync(call: () => Promise<unknown>): Promise<Outcome> {
  try {
    return { ok: true, value: await call() };
  } catch (error) {
    return settle(error);
  }
}

function expectSame(
  oursCall: () => unknown,
  theirsCall: () => unknown,
): Outcome {
  const a = run(oursCall);
  const b = run(theirsCall);
  expect(a).toEqual(b);
  return a;
}

const toBase64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");
const toBase64Url = (bytes: Uint8Array) =>
  Buffer.from(bytes).toString("base64url");
const fromHex = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));

function randomEd25519(): { raw: Uint8Array; der: Uint8Array } {
  const { publicKey } = generateKeyPairSync("ed25519");
  const der = Uint8Array.from(
    publicKey.export({ format: "der", type: "spki" }),
  );
  return { raw: der.slice(12), der };
}

const DER_PREFIX = fromHex("302a300506032b6570032100");
const withDer = (raw: Uint8Array) => {
  const der = new Uint8Array(44);
  der.set(DER_PREFIX);
  der.set(raw, 12);
  return der;
};

// The eight small-order points (five y coordinates), each with the sign bit clear and set.
const SMALL_ORDER_Y = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
];
const withSign = (hex: string, sign: 0 | 1) => {
  const bytes = fromHex(hex);
  bytes[31] = ((bytes[31] ?? 0) & 0x7f) | (sign << 7);
  return bytes;
};

/** p + k, little-endian, for p = 2^255 - 19 (so y >= p: not canonical). */
function primePlus(k: number): Uint8Array {
  const bytes = fromHex(
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  );
  bytes[0] = (bytes[0] ?? 0) + k;
  return bytes;
}

describe("external parties: keys", () => {
  it("decodes and fingerprints random keys, raw and DER, base64 and base64url, identically", () => {
    for (let index = 0; index < 64; index += 1) {
      const { raw, der } = randomEd25519();
      for (const encoded of [
        toBase64(raw),
        toBase64(der),
        toBase64Url(raw),
        toBase64Url(der),
        toBase64(raw).replace(/=+$/u, ""),
        ` ${toBase64(der)} `,
      ]) {
        const outcome = expectSame(
          () => ours.decodeEd25519PublicKey(encoded),
          () => theirs.decodeEd25519PublicKey(encoded),
        );
        expect(outcome.ok).toBe(true);
      }
      expectSame(
        () => ours.fingerprintRawEd25519PublicKey(raw),
        () => theirs.fingerprintRawEd25519PublicKey(raw),
      );
      expectSame(
        () => ours.deriveCantonEd25519PublicKeyFingerprint(toBase64(der)),
        () => theirs.deriveCantonEd25519PublicKeyFingerprint(toBase64(der)),
      );
      expectSame(
        () => ours.normalizeEd25519PublicKeyForCanton(toBase64(raw)),
        () => theirs.normalizeEd25519PublicKeyForCanton(toBase64(raw)),
      );
    }
  });

  it("refuses every small-order point, with either sign bit, identically", () => {
    for (const y of SMALL_ORDER_Y) {
      for (const sign of [0, 1] as const) {
        const raw = withSign(y, sign);
        for (const encoded of [toBase64(raw), toBase64(withDer(raw))]) {
          const outcome = expectSame(
            () => ours.decodeEd25519PublicKey(encoded),
            () => theirs.decodeEd25519PublicKey(encoded),
          );
          expect(outcome).toMatchObject({ ok: false, code: "INVALID_INPUT" });
        }
      }
    }
  });

  it("refuses a non-canonical y (y >= p) identically, and accepts p - 1", () => {
    for (let k = 0; k <= 18; k += 1) {
      for (const sign of [0, 1] as const) {
        const raw = primePlus(k);
        raw[31] = ((raw[31] ?? 0) & 0x7f) | (sign << 7);
        const outcome = expectSame(
          () => ours.decodeEd25519PublicKey(toBase64(raw)),
          () => theirs.decodeEd25519PublicKey(toBase64(raw)),
        );
        expect(outcome.ok).toBe(false);
      }
    }
    // Just below p (p - 1 is y = -1, a small-order point, so start at p - 2), with either sign bit: canonical.
    for (let k = 2; k <= 40; k += 1) {
      for (const sign of [0, 1] as const) {
        const raw = primePlus(0);
        raw[0] = (raw[0] ?? 0) - k;
        raw[31] = ((raw[31] ?? 0) & 0x7f) | (sign << 7);
        const outcome = expectSame(
          () => ours.decodeEd25519PublicKey(toBase64(raw)),
          () => theirs.decodeEd25519PublicKey(toBase64(raw)),
        );
        expect(outcome.ok).toBe(true);
      }
    }
  });

  it("refuses bad base64 and bad lengths identically", () => {
    const { raw } = randomEd25519();
    const good = toBase64(raw);
    for (const encoded of [
      "",
      "   ",
      "!!!!",
      "a",
      "abcde",
      `${good}=`,
      `${good}==`,
      good.replace(/=$/u, "=="),
      `${good.slice(0, -2)}B=`,
      good.slice(0, -4),
      toBase64(randomBytes(31)),
      toBase64(randomBytes(33)),
      toBase64(randomBytes(44)),
      toBase64(randomBytes(64)),
      "ab=c",
      "ab\ncd",
      undefined as unknown as string,
      42 as unknown as string,
    ]) {
      expectSame(
        () => ours.decodeEd25519PublicKey(encoded),
        () => theirs.decodeEd25519PublicKey(encoded),
      );
    }
    for (const bytes of [new Uint8Array(31), new Uint8Array(33)]) {
      expectSame(
        () => ours.fingerprintRawEd25519PublicKey(bytes),
        () => theirs.fingerprintRawEd25519PublicKey(bytes),
      );
    }
  });

  it("builds and parses party IDs identically, edge hints included", () => {
    const fingerprint = theirs.fingerprintRawEd25519PublicKey(
      randomEd25519().raw,
    );
    for (const hint of [
      "wallet",
      " wallet ",
      "",
      "   ",
      "a::b",
      "a:",
      "a:b",
      "é",
      "with space",
      "under_score-dash",
      "x".repeat(184),
      "x".repeat(185),
      "x".repeat(300),
      undefined as unknown as string,
    ]) {
      expectSame(
        () => ours.buildExternalPartyId(hint, fingerprint),
        () => theirs.buildExternalPartyId(hint, fingerprint),
      );
      expectSame(
        () => ours.isExternalPartyHint(hint),
        () => theirs.isExternalPartyHint(hint),
      );
    }
    for (const bad of [
      "",
      fingerprint.toUpperCase(),
      fingerprint.slice(0, -1),
      `1221${fingerprint.slice(4)}`,
    ]) {
      expectSame(
        () => ours.buildExternalPartyId("wallet", bad),
        () => theirs.buildExternalPartyId("wallet", bad),
      );
      expectSame(
        () => ours.isCantonPublicKeyFingerprint(bad),
        () => theirs.isCantonPublicKeyFingerprint(bad),
      );
    }
    for (const partyId of [
      `wallet::${fingerprint}`,
      "a::b",
      "::b",
      "a::",
      "a::b::c",
      "a:b",
      "",
      " a::b ",
      null,
      42,
    ]) {
      expectSame(
        () => ours.parseExternalPartyId(partyId),
        () => theirs.parseExternalPartyId(partyId),
      );
      expectSame(
        () => ours.readPartyNamespace(partyId),
        () => theirs.readPartyNamespace(partyId),
      );
    }
    expect(ours.MAX_EXTERNAL_PARTY_ID_LENGTH).toBe(
      theirs.MAX_EXTERNAL_PARTY_ID_LENGTH,
    );
  });

  it("checks a hint without the key exactly as node-sdk's buildExternalPartyId checks it with one", () => {
    const fingerprint = theirs.fingerprintRawEd25519PublicKey(
      randomEd25519().raw,
    );
    for (const hint of [
      "wallet",
      " wallet ",
      "",
      "   ",
      "a::b",
      "acme:",
      "a:b",
      "trésor",
      "with space",
      "x".repeat(184),
      "x".repeat(185),
      ` ${"x".repeat(185)} `,
      "x".repeat(186),
      "x".repeat(300),
      undefined as unknown as string,
    ]) {
      const withoutKey = run(() => ours.checkPartyIdHint(hint));
      const withKey = run(() => theirs.buildExternalPartyId(hint, fingerprint));
      if (withKey.ok) {
        expect(withoutKey, String(hint)).toEqual({
          ok: true,
          value: (withKey.value as string).split("::")[0],
        });
      } else {
        expect(withoutKey, String(hint)).toEqual(withKey);
      }
    }
    // buildExternalPartyId keeps node-sdk's order: a bad fingerprint is reported before a hint that is too long.
    expectSame(
      () => ours.buildExternalPartyId("x".repeat(300), "bad"),
      () => theirs.buildExternalPartyId("x".repeat(300), "bad"),
    );
  });
});

describe("external parties: hints", () => {
  it("validates new hints identically", () => {
    for (const [hint, taken] of [
      ["wallet", []],
      ["  wallet  ", ["wallet"]],
      ["", []],
      ["   ", []],
      ["x".repeat(40), []],
      ["x".repeat(41), []],
      ["-wallet", []],
      ["wal let", []],
      ["wal:let", []],
      ["é", []],
      ["Wallet_2", ["wallet_2"]],
      [undefined as unknown as string, []],
    ] as const) {
      expectSame(
        () => ours.validateExternalPartyHint(hint, taken),
        () => theirs.validateExternalPartyHint(hint, taken),
      );
    }
  });

  it("suggests hints identically: taken suffixes, NFKD accents, long and empty bases, fallbacks", () => {
    for (const options of [
      undefined,
      {},
      { base: "My App" },
      { base: "Crème Brûlée ﬁ" },
      { base: "---", fallback: "Fällback!" },
      { base: "", fallback: "" },
      { base: "x".repeat(2_000) },
      { base: `${"a".repeat(23)}-b` },
      { base: "wallet", taken: ["wallet", "wallet-2", "wallet-3"] },
      { taken: new Set(["wallet"]) },
      { base: 42 as unknown as string },
    ]) {
      expectSame(
        () => ours.suggestExternalPartyHint(options),
        () => theirs.suggestExternalPartyHint(options),
      );
    }
    expect([
      ours.DEFAULT_EXTERNAL_PARTY_HINT,
      ours.MAX_NEW_EXTERNAL_PARTY_HINT_LENGTH,
      ours.MAX_SUGGESTED_EXTERNAL_PARTY_HINT_BASE_LENGTH,
      ours.MAX_EXTERNAL_PARTY_LOOKUP_HINTS,
    ]).toEqual([
      theirs.DEFAULT_EXTERNAL_PARTY_HINT,
      theirs.MAX_NEW_EXTERNAL_PARTY_HINT_LENGTH,
      theirs.MAX_SUGGESTED_EXTERNAL_PARTY_HINT_BASE_LENGTH,
      theirs.MAX_EXTERNAL_PARTY_LOOKUP_HINTS,
    ]);
  });
});

describe("external parties: errors", () => {
  it("recognises each other's errors (the same brand), with and without codes", () => {
    const mine = new ours.ExternalPartyError("ABORTED", "a", {
      partyId: "p::1220",
    });
    const node = new theirs.ExternalPartyError("ABORTED", "a", {
      partyId: "p::1220",
    });
    for (const error of [mine, node]) {
      expect(ours.isExternalPartyError(error)).toBe(true);
      expect(theirs.isExternalPartyError(error)).toBe(true);
      expect(ours.isExternalPartyError(error, "ABORTED")).toBe(true);
      expect(theirs.isExternalPartyError(error, "LIST_FAILED")).toBe(false);
      expect(ours.isExternalPartyError(error, "LIST_FAILED")).toBe(false);
    }
    expect(run(() => mine)).toEqual(run(() => node));
    expect([mine.name, mine.code, mine.partyId, mine.message]).toEqual([
      node.name,
      node.code,
      node.partyId,
      node.message,
    ]);
    const withCause = new ours.ExternalPartyError("LIST_FAILED", "m", {
      cause: 1,
    });
    expect(Object.getOwnPropertyDescriptor(withCause, "cause")).toEqual(
      Object.getOwnPropertyDescriptor(
        new theirs.ExternalPartyError("LIST_FAILED", "m", { cause: 1 }),
        "cause",
      ),
    );
    expect(Object.keys(withCause).sort()).toEqual(
      Object.keys(
        new theirs.ExternalPartyError("LIST_FAILED", "m", { cause: 1 }),
      ).sort(),
    );
    for (const value of [null, undefined, {}, new Error("x"), "x"]) {
      expect(ours.isExternalPartyError(value)).toBe(false);
    }
  });
});

describe("external parties: discovery", () => {
  const fingerprint = theirs.fingerprintRawEd25519PublicKey(
    randomEd25519().raw,
  );
  const other = theirs.fingerprintRawEd25519PublicKey(randomEd25519().raw);

  type Input = Parameters<typeof ours.discoverExternalParties>[0];
  type Make = (module: typeof ours | typeof theirs) => Input;

  async function same(make: Make): Promise<Outcome> {
    const a = await runAsync(() => ours.discoverExternalParties(make(ours)));
    const b = await runAsync(() =>
      theirs.discoverExternalParties(make(theirs) as never),
    );
    expect(a).toEqual(b);
    return a;
  }

  const listed = (complete: boolean) => async () => ({
    complete,
    parties: [
      { partyId: `b::${fingerprint}`, hostedHere: true },
      { partyId: `a::${fingerprint}`, hostedHere: false },
      { partyId: `a::${other}`, hostedHere: true },
      { partyId: "junk", hostedHere: true },
    ],
  });
  const lookups =
    (
      found: Record<string, boolean | "omitted" | "fail" | "bad" | "throw-bad">,
    ) =>
    async ({ partyId }: { readonly partyId: string }) => {
      const hint = partyId.slice(0, partyId.indexOf("::"));
      const answer = found[hint];
      if (answer === "fail") throw new Error(`lookup of ${hint} failed`);
      if (answer === "bad") return { exists: "yes" } as never;
      if (answer === "throw-bad") {
        throw new theirs.ExternalPartyError("INVALID_RESPONSE", "bad body", {
          partyId,
        });
      }
      if (answer === undefined) return { exists: false };
      // `hostedHere` omitted counts as hosted.
      return answer === "omitted"
        ? { exists: true }
        : { exists: true, hostedHere: answer };
    };

  it("answers lists and lookups identically", async () => {
    for (const make of [
      () => ({ publicKeyFingerprint: fingerprint }),
      () => ({ publicKeyFingerprint: fingerprint, listParties: listed(true) }),
      () => ({ publicKeyFingerprint: fingerprint, listParties: listed(false) }),
      () => ({
        publicKeyFingerprint: fingerprint,
        hints: ["c", "a", "c", "d", "e"],
        listParties: listed(false),
        findParty: lookups({ c: true, d: false, e: "omitted" }),
      }),
      () => ({
        publicKeyFingerprint: fingerprint,
        hints: ["c"],
        listParties: listed(false),
      }),
      () => ({
        publicKeyFingerprint: fingerprint,
        hints: ["c", "x".repeat(200)],
        findParty: lookups({ c: true }),
      }),
    ] satisfies Make[]) {
      const outcome = await same(make);
      expect(outcome.ok).toBe(true);
    }
  });

  it("fails or skips a failing lookup identically, by list completeness", async () => {
    for (const complete of [true, false]) {
      await same(() => ({
        publicKeyFingerprint: fingerprint,
        hints: ["c", "d"],
        listParties: listed(complete),
        findParty: lookups({ c: "fail", d: true }),
      }));
    }
  });

  it("refuses bad input and invalid answers identically", async () => {
    for (const make of [
      () => ({ publicKeyFingerprint: "nope" }),
      () => ({ publicKeyFingerprint: fingerprint, hints: [" a"] }),
      () => ({ publicKeyFingerprint: fingerprint, hints: ["a::b"] }),
      () => ({ publicKeyFingerprint: fingerprint, hints: ["a:"] }),
      () => ({ publicKeyFingerprint: fingerprint, hints: "a" as never }),
      () => ({
        publicKeyFingerprint: fingerprint,
        hints: Array.from({ length: 17 }, (_, index) => `h${index}`),
      }),
      () => ({
        publicKeyFingerprint: fingerprint,
        listParties: async () => ({ complete: "yes" }) as never,
      }),
      () => ({
        publicKeyFingerprint: fingerprint,
        listParties: async () =>
          ({
            complete: true,
            parties: [{ partyId: " a::b", hostedHere: true }],
          }) as never,
      }),
      () => ({
        publicKeyFingerprint: fingerprint,
        listParties: async () => {
          throw new Error("down");
        },
      }),
      () => ({
        publicKeyFingerprint: fingerprint,
        hints: ["c"],
        findParty: lookups({ c: "bad" }),
      }),
      () => ({
        publicKeyFingerprint: fingerprint,
        hints: ["c"],
        listParties: listed(true),
        findParty: lookups({ c: "throw-bad" }),
      }),
    ] satisfies Make[]) {
      const outcome = await same(make);
      expect(outcome.ok).toBe(false);
    }
  });

  it("passes a callback's ExternalPartyError (either copy) through identically", async () => {
    for (const thrower of [ours, theirs]) {
      for (const code of [
        "ABORTED",
        "INVALID_RESPONSE",
        "LOOKUP_FAILED",
      ] as const) {
        const outcome = await same(() => ({
          publicKeyFingerprint: fingerprint,
          listParties: async () => {
            throw new thrower.ExternalPartyError(code, `thrown ${code}`);
          },
        }));
        expect(outcome).toMatchObject({
          ok: false,
          brandedForOurs: true,
          brandedForTheirs: true,
        });
      }
    }
  });

  it("aborts identically, before and during a call", async () => {
    const before = new AbortController();
    before.abort(new Error("stop"));
    await same(() => ({
      publicKeyFingerprint: fingerprint,
      signal: before.signal,
      listParties: listed(true),
    }));

    for (const during of ["list", "lookup"] as const) {
      await same(() => {
        const controller = new AbortController();
        const hang = () =>
          new Promise<never>(() => {
            setTimeout(() => controller.abort(new Error("late")), 1);
          });
        return {
          publicKeyFingerprint: fingerprint,
          hints: ["c"],
          signal: controller.signal,
          listParties: during === "list" ? hang : listed(true),
          findParty: during === "lookup" ? hang : lookups({}),
        };
      });
    }

    // A callback that aborts the signal itself, before the listener exists.
    await same(() => {
      const controller = new AbortController();
      return {
        publicKeyFingerprint: fingerprint,
        signal: controller.signal,
        listParties: async () => {
          controller.abort(new Error("self"));
          return new Promise<never>(() => undefined);
        },
      };
    });
  });
});
