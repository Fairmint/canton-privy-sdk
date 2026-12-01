/**
 * This package's reading of Ed25519 public keys (src/internal/keys.ts): `@fairmint/canton-protocol`'s decoding,
 * fingerprint and DER encoding, with every refusal as `INVALID_SIGNING_REQUEST`. canton-protocol's own suite checks the
 * curve arithmetic against RFC 8032; this one checks what this package answers, against `node:crypto`.
 */
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";

import {
  CantonProtocolError,
  isCantonProtocolError,
} from "@fairmint/canton-protocol/party";
import { describe, expect, it } from "vitest";

import { CantonPrivyError } from "../../../src/index.js";
import {
  asInputError,
  canonicalCantonPublicKey,
  cantonPublicKeyFingerprint,
  decodeCantonPublicKey,
} from "../../../src/internal/keys.js";

const toBase64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");
const toBase64Url = (bytes: Uint8Array) =>
  Buffer.from(bytes).toString("base64url");
const fromHex = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));

const DER_PREFIX = fromHex("302a300506032b6570032100");
const withDer = (raw: Uint8Array) => {
  const der = new Uint8Array(44);
  der.set(DER_PREFIX);
  der.set(raw, 12);
  return der;
};

function randomEd25519(): { raw: Uint8Array; der: Uint8Array } {
  const { publicKey } = generateKeyPairSync("ed25519");
  const der = Uint8Array.from(
    publicKey.export({ format: "der", type: "spki" }),
  );
  return { raw: der.slice(12), der };
}

/** `1220` + hex(sha256(int32be(12) || rawKey)), computed with node:crypto. */
function expectedFingerprint(raw: Uint8Array): string {
  const purpose = Buffer.alloc(4);
  purpose.writeInt32BE(12);
  return `1220${createHash("sha256").update(purpose).update(raw).digest("hex")}`;
}

/** y, little-endian, with the sign bit set or clear. */
function encodeY(y: bigint, sign: 0 | 1): Uint8Array {
  const bytes = new Uint8Array(32);
  let rest = y;
  for (let index = 0; index < 32; index += 1) {
    bytes[index] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  bytes[31] = ((bytes[31] ?? 0) & 0x7f) | (sign << 7);
  return bytes;
}

/** p + k, little-endian, for p = 2^255 - 19 (so y >= p: not canonical). */
function primePlus(k: number): Uint8Array {
  const bytes = fromHex(
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  );
  bytes[0] = (bytes[0] ?? 0) + k;
  return bytes;
}

// The eight small-order points (five y coordinates), each with the sign bit clear and set.
const SMALL_ORDER_Y = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
];

const KEY_FUNCTIONS = [
  decodeCantonPublicKey,
  cantonPublicKeyFingerprint,
  canonicalCantonPublicKey,
] as const;

/** Each key function refuses `encoded` as `INVALID_SIGNING_REQUEST` (message matching `message`), never a value. */
function expectRefused(encoded: string, message?: RegExp): void {
  for (const call of KEY_FUNCTIONS) {
    let thrown: unknown;
    try {
      call(encoded);
    } catch (error) {
      thrown = error;
    }
    expect(thrown, `${call.name}(${JSON.stringify(encoded)})`).toBeInstanceOf(
      CantonPrivyError,
    );
    expect(thrown).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      phase: "input",
    });
    if (message) expect((thrown as Error).message).toMatch(message);
  }
}

describe("keys: decoding and fingerprints", () => {
  it("decodes, fingerprints and DER-encodes random keys, raw and DER, base64 and base64url, as node:crypto does", () => {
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
        expect(decodeCantonPublicKey(encoded)).toEqual(raw);
        expect(cantonPublicKeyFingerprint(encoded)).toBe(
          expectedFingerprint(raw),
        );
        expect(canonicalCantonPublicKey(encoded)).toBe(toBase64(der));
      }
    }
  });

  it("refuses every small-order point, with either sign bit, raw and DER", () => {
    for (const y of SMALL_ORDER_Y) {
      for (const sign of [0, 1] as const) {
        const raw = fromHex(y);
        raw[31] = ((raw[31] ?? 0) & 0x7f) | (sign << 7);
        for (const encoded of [toBase64(raw), toBase64(withDer(raw))]) {
          expectRefused(encoded, /small-order point is not safe/u);
        }
      }
    }
  });

  it("refuses a non-canonical y (y >= p), with either sign bit", () => {
    for (let k = 0; k <= 18; k += 1) {
      for (const sign of [0, 1] as const) {
        const raw = primePlus(k);
        raw[31] = ((raw[31] ?? 0) & 0x7f) | (sign << 7);
        expectRefused(toBase64(raw), /not canonically encoded/u);
        expectRefused(toBase64(withDer(raw)), /not canonically encoded/u);
      }
    }
  });

  it("refuses a y that is not on the curve, and accepts one that is", () => {
    // y = 2, 7, 8 and 11 decode to no curve point (RFC 8032, section 5.1.3); y = 3 does, with either sign of x.
    for (const y of [2n, 7n, 8n, 11n]) {
      for (const sign of [0, 1] as const) {
        const raw = encodeY(y, sign);
        expectRefused(toBase64(raw), /not a point on the curve/u);
        expectRefused(toBase64Url(withDer(raw)), /not a point on the curve/u);
      }
    }
    for (const sign of [0, 1] as const) {
      const raw = encodeY(3n, sign);
      expect(decodeCantonPublicKey(toBase64(raw))).toEqual(raw);
      expect(cantonPublicKeyFingerprint(toBase64(raw))).toBe(
        expectedFingerprint(raw),
      );
    }
  });

  it("refuses bad base64 and bad lengths", () => {
    const { raw } = randomEd25519();
    const good = toBase64(raw);
    for (const encoded of [
      "",
      "   ",
      "!!!!",
      "a",
      "abcde",
      "ab=c",
      "ab\ncd",
      good.slice(0, -4),
      toBase64(randomBytes(31)),
      toBase64(randomBytes(33)),
      toBase64(randomBytes(44)),
      toBase64(randomBytes(64)),
      // 44 bytes that are not the Ed25519 SubjectPublicKeyInfo header.
      toBase64(Uint8Array.from([...randomBytes(12), ...raw])),
    ]) {
      expectRefused(encoded);
    }
  });

  it("refuses with canton-protocol's error as the cause, its message kept and no key in it", () => {
    const raw = encodeY(2n, 0);
    let thrown: unknown;
    try {
      cantonPublicKeyFingerprint(toBase64(raw));
    } catch (error) {
      thrown = error;
    }
    const cause = (thrown as { cause?: unknown }).cause;
    expect(isCantonProtocolError(cause, "INVALID_INPUT")).toBe(true);
    expect((thrown as Error).message).toBe((cause as Error).message);
    expect((thrown as Error).message).not.toContain(toBase64(raw));
  });
});

describe("keys: error mapping", () => {
  it("maps a CantonProtocolError INVALID_INPUT to INVALID_SIGNING_REQUEST, and nothing else", () => {
    const invalid = new CantonProtocolError("INVALID_INPUT", "bad key");
    const mapped = asInputError(invalid);
    expect(mapped).toBeInstanceOf(CantonPrivyError);
    expect(mapped).toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
      phase: "input",
      message: "bad key",
      cause: invalid,
    });
    // Any other code, any other error, and an object that only looks like one, pass through as they are.
    for (const other of [
      new CantonProtocolError("UNSUPPORTED", "no Ed25519"),
      new CantonProtocolError("HASH_MISMATCH", "down"),
      new Error("plain"),
      { name: "CantonProtocolError", code: "INVALID_INPUT", message: "x" },
      // canton-protocol's brand set to anything but true is not its error.
      Object.defineProperty(
        Object.assign(new Error("x"), { code: "INVALID_INPUT" }),
        Symbol.for("@fairmint/canton-protocol/CantonProtocolError"),
        { value: "true" },
      ),
      // Another package's brand is not canton-protocol's error either.
      Object.defineProperty(
        Object.assign(new Error("x"), { code: "INVALID_INPUT" }),
        Symbol.for("@fairmint/canton-protocol/OtherError"),
        { value: true },
      ),
      "x",
      undefined,
    ]) {
      expect(asInputError(other)).toBe(other);
    }
  });
});
