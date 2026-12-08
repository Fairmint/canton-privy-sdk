/**
 * The SDK's signature checks on a platform whose `crypto.subtle` has no Ed25519 (React Native after
 * `installCantonPrivyExpoCrypto()`, an older browser, a partial polyfill): `@fairmint/canton-protocol` 0.8 verifies
 * with `@noble/curves` there, so the hash check and the provider seam's check (a message and a Canton hash) accept the
 * wallet's real signature and refuse any other, without WebCrypto Ed25519 and without the SDK's own polyfill.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { bytesToBase64 } from "../../../src/core/encoding.js";
import type { CantonPrivySigningIntent } from "../../../src/core/intent.js";
import { verifyHashSignature } from "../../../src/internal/signature.js";
import type { Cip103SigningSeam } from "../../../src/provider/core.js";
import { signVerified } from "../../../src/provider/seam.js";
import {
  createEd25519Key,
  fromHex,
  type TestKey,
} from "../../support/index.js";

let key: TestKey;
let other: TestKey;

beforeAll(async () => {
  // The keys sign with Node's WebCrypto, before it is replaced.
  key = await createEd25519Key();
  other = await createEd25519Key("bob");
});

afterEach(() => {
  vi.unstubAllGlobals();
});

/** A `crypto.subtle` with SHA-256 but no Ed25519: `importKey` and `verify` refuse the algorithm, as such platforms do. */
function stubSubtleWithoutEd25519() {
  const real = globalThis.crypto;
  const notSupported = () =>
    Promise.reject(
      Object.assign(new Error("Ed25519 is not supported."), {
        name: "NotSupportedError",
      }),
    );
  const importKey = vi.fn(notSupported);
  const verify = vi.fn(notSupported);
  vi.stubGlobal("crypto", {
    getRandomValues: real.getRandomValues.bind(real),
    subtle: {
      digest: real.subtle.digest.bind(real.subtle),
      importKey,
      verify,
    },
  });
  return { importKey, verify };
}

const HASH = "ab".repeat(32);
const MESSAGE = "Sign in to the example dApp: nonce 0123456789abcdef";

/** A seam over the wallet's key that returns `signature`, signed beforehand (WebCrypto signs before the stub). */
function signWith(
  signature: Uint8Array,
  bytes: Uint8Array,
  intent: CantonPrivySigningIntent,
) {
  const seam: Cip103SigningSeam<null> = {
    kind: "user",
    publicKeyDer: key.publicKeyDer,
    providerType: "browser",
    authorize: async () => null,
    sign: async () => Uint8Array.from(signature),
  };
  return signVerified(seam, {
    bytes,
    intent,
    context: null,
    signal: new AbortController().signal,
    recheck: () => undefined,
    abortPhase: "browser-sign",
  });
}

const messageIntent: CantonPrivySigningIntent = {
  kind: "message",
  partyId: "alice::1220",
  message: MESSAGE,
};

describe("signature checks without WebCrypto Ed25519", () => {
  it("verifyHashSignature accepts the key's signature and refuses others", async () => {
    const good = bytesToBase64(fromHex(await key.signHex(HASH)));
    const wrongKey = bytesToBase64(fromHex(await other.signHex(HASH)));
    const { importKey } = stubSubtleWithoutEd25519();

    await expect(
      verifyHashSignature({
        publicKeyDer: key.publicKeyDer,
        payloadHex: HASH,
        signatureBase64: good,
      }),
    ).resolves.toBe(true);
    await expect(
      verifyHashSignature({
        publicKeyDer: key.publicKeyDer,
        payloadHex: `cd${HASH.slice(2)}`,
        signatureBase64: good,
      }),
    ).resolves.toBe(false);
    await expect(
      verifyHashSignature({
        publicKeyDer: key.publicKeyDer,
        payloadHex: HASH,
        signatureBase64: wrongKey,
      }),
    ).resolves.toBe(false);
    // WebCrypto was asked first and refused Ed25519.
    expect(importKey).toHaveBeenCalled();
  });

  it("the provider seam accepts a message signature and refuses another key's", async () => {
    const bytes = new TextEncoder().encode(MESSAGE);
    const good = await key.sign(bytes);
    const wrongKey = await other.sign(bytes);
    stubSubtleWithoutEd25519();

    await expect(signWith(good, bytes, messageIntent)).resolves.toBe(
      bytesToBase64(good),
    );
    await expect(
      signWith(wrongKey, bytes, messageIntent),
    ).rejects.toMatchObject({
      code: "PRIVY_SIGNATURE_INVALID",
    });
  });

  it("the provider seam accepts a Canton hash signature and refuses another key's", async () => {
    // A topology multi-hash: 34 bytes, `1220` and a SHA-256 digest.
    const hash = fromHex(`1220${HASH}`);
    const good = await key.sign(hash);
    const wrongKey = await other.sign(hash);
    stubSubtleWithoutEd25519();
    const intent = {
      kind: "party",
      partyId: "alice::1220",
    } as unknown as CantonPrivySigningIntent;

    await expect(signWith(good, hash, intent)).resolves.toBe(
      bytesToBase64(good),
    );
    await expect(signWith(wrongKey, hash, intent)).rejects.toMatchObject({
      code: "PRIVY_SIGNATURE_INVALID",
    });
  });
});
