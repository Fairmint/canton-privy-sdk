/**
 * `exportPrivyCantonKey` against a real `PrivyClient` over the fake Privy API: the request is signed by the owner's
 * authorization key over the URL the client sends to, Privy encrypts the key to the caller's HPKE recipient, the SDK
 * hands back only the ciphertext, and nothing it throws carries key material.
 */
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import { CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { generateP256KeyPair, PrivyClient } from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import { CantonPrivyError } from "../../../src/index.js";
import {
  createPrivyCantonPolicy,
  exportPrivyCantonKey,
  type ExportPrivyCantonKeyOptions,
  PRIVY_KEY_EXPORT_HPKE_SUITE,
} from "../../../src/privy-node.js";
import { createEd25519Key } from "../../support/index.js";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  createFakePrivyApi,
  FAKE_EXPORTED_KEY,
  json,
} from "../../support/privy-api.js";

const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Chacha20Poly1305(),
});

/** The caller's HPKE recipient: its public key as base64 DER SPKI, and a decrypt with its private key. */
async function recipientKey() {
  const pair = await suite.kem.generateKeyPair();
  const spki = new Uint8Array(
    await crypto.subtle.exportKey("spki", pair.publicKey),
  );
  return {
    publicKeyDer: Buffer.from(spki).toString("base64"),
    open: async (encapsulatedKey: string, ciphertext: string) => {
      const context = await suite.createRecipientContext({
        recipientKey: pair.privateKey,
        enc: Uint8Array.from(Buffer.from(encapsulatedKey, "base64")).buffer,
      });
      return new TextDecoder().decode(
        await context.open(
          Uint8Array.from(Buffer.from(ciphertext, "base64")).buffer,
        ),
      );
    },
  };
}

async function setup(policyIds: string[] = ["policy-allows-export"]) {
  const key = await createEd25519Key("treasury");
  const api = createFakePrivyApi(key);
  const client = new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: api.fetch,
    maxRetries: 0,
    logLevel: "off",
  });
  const app = await generateP256KeyPair();
  const wallet = await client.wallets().create({
    chain_type: "canton",
    external_id: "treasury",
    owner: { public_key: app.publicKey },
    policy_ids: policyIds,
    idempotency_key: "treasury-1",
  });
  const recipient = await recipientKey();
  const options: ExportPrivyCantonKeyOptions = {
    client,
    appId: APP_ID,
    apiUrl: API_URL,
    authorizationKey: app.privateKey,
    walletId: wallet.id,
    recipient: { publicKeyDer: recipient.publicKeyDer },
  };
  const exports = () => api.calls("POST", /^\/v1\/wallets\/[^/]+\/export$/u);
  return { api, client, app, wallet, recipient, options, exports };
}

async function refusal(promise: Promise<unknown>, code: string) {
  const error: unknown = await promise.then(
    () => undefined,
    (thrown: unknown) => thrown,
  );
  expect(error).toBeInstanceOf(CantonPrivyError);
  expect((error as CantonPrivyError).code).toBe(code);
  return error as CantonPrivyError;
}

/** Every string an error exposes, its cause chain and JSON included. */
function exposed(error: CantonPrivyError): string {
  const parts: string[] = [];
  let current: unknown = error;
  for (let depth = 0; current !== undefined && depth < 5; depth += 1) {
    if (current instanceof Error) {
      parts.push(current.message, current.stack ?? "");
      current = (current as { cause?: unknown }).cause;
    } else {
      parts.push(String(current));
      current = undefined;
    }
  }
  return [...parts, JSON.stringify(error), JSON.stringify(error.safeContext)]
    .filter(Boolean)
    .join("\n");
}

describe("exportPrivyCantonKey", () => {
  it("returns the key encrypted to the caller's recipient, which only the recipient decrypts", async () => {
    const s = await setup();
    const exported = await exportPrivyCantonKey(s.options);
    expect(exported).toEqual({
      walletId: s.wallet.id,
      address: s.wallet.address,
      suite: PRIVY_KEY_EXPORT_HPKE_SUITE,
      encapsulatedKey: expect.any(String) as string,
      ciphertext: expect.any(String) as string,
    });
    expect(Object.isFrozen(exported)).toBe(true);
    // The SDK never saw the key in the clear.
    expect(JSON.stringify(exported)).not.toContain(FAKE_EXPORTED_KEY);
    await expect(
      s.recipient.open(exported.encapsulatedKey, exported.ciphertext),
    ).resolves.toBe(FAKE_EXPORTED_KEY);
    // One signed request, to the caller's recipient, with a short expiry.
    const [request] = s.exports();
    expect(request?.body).toEqual({
      encryption_type: "HPKE",
      recipient_public_key: s.recipient.publicKeyDer,
      export_seed_phrase: false,
    });
    const expiry = Number(request?.headers.get("privy-request-expiry"));
    expect(expiry).toBeGreaterThan(Date.now());
    expect(expiry).toBeLessThanOrEqual(Date.now() + 5 * 60_000);
    // Privy now marks the wallet exported.
    expect(s.api.wallets[0]?.exported_at).toEqual(expect.any(Number));
  });

  it("signs with a KMS key's sign()", async () => {
    const s = await setup();
    const { createPrivateKey, sign } = await import("node:crypto");
    const privateKey = createPrivateKey({
      key: Buffer.from(s.app.privateKey, "base64"),
      format: "der",
      type: "pkcs8",
    });
    const exported = await exportPrivyCantonKey({
      ...s.options,
      authorizationKey: {
        sign: async (payload) =>
          sign("sha256", payload, privateKey).toString("base64"),
      },
    });
    await expect(
      s.recipient.open(exported.encapsulatedKey, exported.ciphertext),
    ).resolves.toBe(FAKE_EXPORTED_KEY);
  });

  it("is refused by the policy createPrivyCantonPolicy makes, before any key leaves Privy", async () => {
    const probe = await setup();
    const { policyId } = await createPrivyCantonPolicy({
      client: probe.client,
      name: "Server wallets",
      owner: { publicKeyDer: probe.app.publicKey },
    });
    // A wallet under that policy, in the same fake Privy.
    const wallet = await probe.client.wallets().create({
      chain_type: "canton",
      external_id: "guarded",
      owner: { public_key: probe.app.publicKey },
      policy_ids: [policyId],
      idempotency_key: "guarded-1",
    });
    const error = await refusal(
      exportPrivyCantonKey({ ...probe.options, walletId: wallet.id }),
      "PRIVY_POLICY_DENIED",
    );
    expect(error.safeContext).toMatchObject({ privyCode: "policy_violation" });
    // Privy's message (which here names the key) is never quoted.
    expect(exposed(error)).not.toContain(FAKE_EXPORTED_KEY);
    expect(
      probe.api.wallets.find(({ id }) => id === wallet.id)?.exported_at,
    ).toBeNull();
  });

  it("takes a bare 400 on the export (no policy_violation code, as Privy answers canton policies) as PRIVY_POLICY_DENIED", async () => {
    const s = await setup();
    s.api.state.override = (request) =>
      /\/export$/u.test(request.path)
        ? json(400, { error: `Bad request: ${FAKE_EXPORTED_KEY}` })
        : undefined;
    const error = await refusal(
      exportPrivyCantonKey(s.options),
      "PRIVY_POLICY_DENIED",
    );
    expect(error.safeContext).toEqual({ privyStatus: 400 });
    expect(error.retryable).toBe(false);
    expect(error.outcome).toBe("not-submitted");
    expect(exposed(error)).not.toContain(FAKE_EXPORTED_KEY);
    expect(s.api.wallets[0]?.exported_at).toBeNull();
  });

  it("refuses a key that does not own the wallet, and a signature over another URL", async () => {
    const s = await setup();
    const stranger = await generateP256KeyPair();
    const error = await refusal(
      exportPrivyCantonKey({
        ...s.options,
        authorizationKey: stranger.privateKey,
      }),
      "WALLET_OWNERSHIP_MISMATCH",
    );
    expect(exposed(error)).not.toContain(stranger.privateKey);
    // Signed for Privy's default URL while the client sends to another: Privy refuses the signature.
    const { apiUrl: _apiUrl, ...defaultUrl } = s.options;
    vi.stubEnv("PRIVY_API_BASE_URL", "");
    try {
      const wrongUrl = await refusal(
        exportPrivyCantonKey(defaultUrl),
        "WALLET_OWNERSHIP_MISMATCH",
      );
      // The refusal names the configuration as a possible cause, not only ownership.
      expect(wrongUrl.message).toMatch(/apiUrl/u);
      expect(wrongUrl.safeContext).toMatchObject({
        hint: "signed-url-or-app-id",
      });
    } finally {
      vi.unstubAllEnvs();
    }
    expect(s.api.wallets[0]?.exported_at).toBeNull();
  });

  it("defaults apiUrl to PRIVY_API_BASE_URL, as the PrivyClient does", async () => {
    const s = await setup();
    const { apiUrl: _apiUrl, ...defaultUrl } = s.options;
    vi.stubEnv("PRIVY_API_BASE_URL", API_URL);
    try {
      const exported = await exportPrivyCantonKey(defaultUrl);
      expect(
        await s.recipient.open(exported.encapsulatedKey, exported.ciphertext),
      ).toBe(FAKE_EXPORTED_KEY);
      vi.stubEnv("PRIVY_API_BASE_URL", "http://privy.test");
      await refusal(
        exportPrivyCantonKey(defaultUrl),
        "INVALID_SIGNING_REQUEST",
      );
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("refuses a missing, archived or non-canton wallet before exporting", async () => {
    const s = await setup();
    await refusal(
      exportPrivyCantonKey({ ...s.options, walletId: "wallet-none" }),
      "NO_CANTON_WALLET",
    );
    s.api.wallets[0]!.chain_type = "ethereum" as "canton";
    await refusal(exportPrivyCantonKey(s.options), "WALLET_KIND_UNSUPPORTED");
    s.api.wallets[0]!.chain_type = "canton";
    s.api.wallets[0]!.archived_at = Date.now();
    await refusal(exportPrivyCantonKey(s.options), "NO_CANTON_WALLET");
    expect(s.exports()).toHaveLength(0);
  });

  it("refuses malformed options before asking Privy, never echoing the key", async () => {
    const s = await setup();
    const before = s.api.requests.length;
    for (const [patch, code] of [
      [{ recipient: { publicKeyDer: "not a key" } }, "INVALID_SIGNING_REQUEST"],
      [
        // An Ed25519 key is not an HPKE P-256 recipient.
        {
          recipient: {
            publicKeyDer:
              "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
          },
        },
        "INVALID_SIGNING_REQUEST",
      ],
      [{ recipient: undefined }, "INVALID_SIGNING_REQUEST"],
      [{ appId: "bad app id" }, "INVALID_SIGNING_REQUEST"],
      [{ apiUrl: "http://privy.test" }, "INVALID_SIGNING_REQUEST"],
      [{ walletId: "../wallets" }, "INVALID_SIGNING_REQUEST"],
      [
        { authorizationKey: "wallet-auth:not-a-key-SECRET" },
        "AUTHORIZATION_KEY_UNAVAILABLE",
      ],
    ] as const) {
      const error = await refusal(
        exportPrivyCantonKey({
          ...s.options,
          ...(patch as Partial<ExportPrivyCantonKeyOptions>),
        }),
        code,
      );
      expect(exposed(error)).not.toContain("SECRET");
      expect(exposed(error)).not.toContain(s.app.privateKey);
    }
    expect(s.api.requests.length).toBe(before);
  });

  it("refuses a failing KMS signer without keeping its error, and an invalid answer from Privy", async () => {
    const s = await setup();
    const error = await refusal(
      exportPrivyCantonKey({
        ...s.options,
        authorizationKey: {
          sign: () => Promise.reject(new Error("kms leaked SECRET-MATERIAL")),
        },
      }),
      "AUTHORIZATION_KEY_UNAVAILABLE",
    );
    expect(exposed(error)).not.toContain("SECRET-MATERIAL");
    expect(s.exports()).toHaveLength(0);

    s.api.state.override = (request) =>
      /\/export$/u.test(request.path)
        ? json(200, { encryption_type: "HPKE", ciphertext: "%%%" })
        : undefined;
    await refusal(exportPrivyCantonKey(s.options), "PRIVY_INVALID_RESPONSE");
  });
});
