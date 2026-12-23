/** `privyServerWallets` and Privy's failures as error codes, with a real `PrivyClient` over the fake Privy API. */
import {
  type KeyObject,
  createPrivateKey,
  generateKeyPairSync,
  sign,
} from "node:crypto";

import {
  PrivyClient,
  generateP256KeyPair,
  type PrivyClientOptions,
} from "@privy-io/node";
import { describe, expect, it, vi } from "vitest";

import {
  CantonPrivyError,
  type Cip103Account,
  type Cip103Command,
} from "../../../src/index.js";
import {
  privyNodeAuthorizationKey,
  privyServerWallets,
  type CantonPrivyAuthorizationKey,
  type PrivyNodeClient,
} from "../../../src/privy-node.js";
import { boundedRetryAfterMs } from "../../../src/core/privy-limits.js";
import { createCantonPrivyProvider } from "../../../src/server/managed/provider.js";
import { onboardCantonPrivyParty } from "../../../src/server/managed/onboarding.js";
import {
  AUDIENCE,
  allowAllPolicy,
  createEd25519Key,
  createTestBackend,
  managedWallet,
  type TestAuth,
} from "../../support/index.js";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  createFakePrivyApi,
  json,
} from "../../support/privy-api.js";

const managedAuth = (account: Cip103Account): TestAuth => ({
  type: "managed",
  publicKeyDer: account.publicKeyDer,
});

const mintOfferAccept: Cip103Command = {
  ExerciseCommand: {
    templateId:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
    contractId:
      "00d100000000000000000000000000000000000000000000000000000000000000",
    choice: "MintOffer_Accept",
    choiceArgument: {
      extraArgs: { context: { values: {} }, meta: { values: {} } },
    },
  },
};

async function setup(
  keyOf: (privateKey: string) => CantonPrivyAuthorizationKey = (key) => key,
) {
  const key = await createEd25519Key("treasury");
  const api = createFakePrivyApi(key);
  const options: PrivyClientOptions = {
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: api.fetch,
    maxRetries: 0,
    logLevel: "off",
  };
  const client = new PrivyClient(options);
  const app = await generateP256KeyPair();
  const authorizationKey = await privyNodeAuthorizationKey({
    keyRef: "app",
    privateKey: app.privateKey,
  });
  const privy = privyServerWallets(client, {
    authorizationKey: keyOf(app.privateKey),
  });
  const { backend, ledger } = await createTestBackend();
  const wallet = managedWallet(authorizationKey, privy, {
    resourceKey: "devnet/treasury",
    displayName: "Treasury",
    policy: allowAllPolicy(),
  });
  const onboard = () =>
    onboardCantonPrivyParty({
      wallet,
      allowCreate: true,
      audience: AUDIENCE,
      backend,
      auth: managedAuth,
      partyHint: "treasury",
    });
  const submit = async () => {
    const provider = await createCantonPrivyProvider({
      wallet,
      audience: AUDIENCE,
      partyId: key.partyId,
      networkId: "canton:devnet",
      backend,
      auth: managedAuth,
    });
    return provider.request({
      method: "prepareExecuteAndWait",
      params: { commands: [mintOfferAccept], commandId: "cmd-1" },
    });
  };
  return { key, api, client, app, privy, ledger, onboard, submit };
}

/** A Privy error answer with a code in its JSON body (Privy's `{ error, code }`) and optional headers. */
function privyError(
  status: number,
  code: string | undefined,
  headers: Record<string, string> = {},
) {
  return new Response(
    JSON.stringify({
      error: "echo of the request: privy-app-secret",
      ...(code ? { code } : {}),
    }),
    { status, headers: { "content-type": "application/json", ...headers } },
  );
}

describe("privyServerWallets", () => {
  it("onboards and signs with the key given once (PKCS#8, whitespace and wallet-auth: ignored)", async () => {
    const s = await setup(
      (key) => `wallet-auth:${key.slice(0, 20)}\n${key.slice(20)}`,
    );
    await expect(s.onboard()).resolves.toMatchObject({
      partyId: s.key.partyId,
    });
    await s.submit();
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
    const [signed] = s.api.calls("POST", /\/raw_sign$/u);
    expect(signed?.headers.get("privy-authorization-signature")).toBeTruthy();
  });

  it("signs through a KMS signer, the private key never in the adapter", async () => {
    const signer = vi.fn<(payload: Uint8Array) => Promise<string>>();
    const s = await setup((privateKey) => {
      const key = createPrivateKey({
        key: Buffer.from(privateKey, "base64"),
        format: "der",
        type: "pkcs8",
      });
      signer.mockImplementation(async (payload) =>
        sign("sha256", payload, key).toString("base64"),
      );
      return { sign: signer };
    });
    await s.onboard();
    await s.submit();
    expect(signer).toHaveBeenCalled();
    expect(s.ledger.executeSubmissionAndWait).toHaveBeenCalledTimes(1);
  });

  it("accepts a P-256 PKCS#8 key as Privy and node:crypto give it", async () => {
    const client = new PrivyClient({ appId: APP_ID, appSecret: APP_SECRET });
    const fromPrivy = (await generateP256KeyPair()).privateKey;
    const fromNode = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
      .privateKey.export({ format: "der", type: "pkcs8" })
      .toString("base64");
    for (const authorizationKey of [
      fromPrivy,
      `wallet-auth:${fromPrivy}`,
      fromNode,
    ]) {
      expect(() =>
        privyServerWallets(client, { authorizationKey }),
      ).not.toThrow();
    }
  });

  it("refuses a malformed key when built, never quoting it", () => {
    const client = new PrivyClient({ appId: APP_ID, appSecret: APP_SECRET });
    const der = (key: KeyObject, type: "pkcs8" | "spki") =>
      key.export({ format: "der", type }).toString("base64");
    const p256 = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
    const ed25519 = generateKeyPairSync("ed25519");
    const p256Pkcs8 = Buffer.from(der(p256.privateKey, "pkcs8"), "base64");
    for (const authorizationKey of [
      "",
      "not base64 at all!",
      // Valid base64 that is not a P-256 PKCS#8 private key.
      "AAAA",
      der(p256.publicKey, "spki"),
      der(p384.privateKey, "pkcs8"),
      der(ed25519.privateKey, "pkcs8"),
      p256Pkcs8.subarray(0, p256Pkcs8.length - 1).toString("base64"),
      Buffer.concat([p256Pkcs8, Buffer.from([0])]).toString("base64"),
      { sign: "nope" },
      42,
      null,
    ]) {
      let error: unknown;
      try {
        privyServerWallets(client, {
          authorizationKey: authorizationKey as CantonPrivyAuthorizationKey,
        });
      } catch (caught) {
        error = caught;
      }
      expect(error).toBeInstanceOf(CantonPrivyError);
      expect(error).toMatchObject({ code: "AUTHORIZATION_KEY_UNAVAILABLE" });
      expect(String(error)).not.toContain("not base64 at all");
    }
    expect(() => privyServerWallets(client, undefined as never)).toThrow(
      expect.objectContaining({ code: "AUTHORIZATION_KEY_UNAVAILABLE" }),
    );
  });
});

describe("privyServerWallets: previousAuthorizationKeys", () => {
  const client = new PrivyClient({ appId: APP_ID, appSecret: APP_SECRET });
  const newKey = async () => (await generateP256KeyPair()).privateKey;
  const unavailable = { code: "AUTHORIZATION_KEY_UNAVAILABLE" };
  /** A KMS key over a private key, naming `publicKeyDer` (its own by default). */
  const kms = async (privateKey: string, publicKeyDer?: string) => {
    const key = createPrivateKey({
      key: Buffer.from(privateKey, "base64"),
      format: "der",
      type: "pkcs8",
    });
    const own = await privyNodeAuthorizationKey({ keyRef: "k", privateKey });
    return {
      sign: vi.fn(async (payload: Uint8Array) =>
        sign("sha256", payload, key).toString("base64"),
      ),
      publicKeyDer: publicKeyDer ?? own.publicKeyDer,
    };
  };

  it("names the current key app and the previous ones app-previous-1 to app-previous-3, in order", async () => {
    const [current, ...previous] = await Promise.all([1, 2, 3, 4].map(newKey));
    const privy = privyServerWallets(client, {
      authorizationKey: current as string,
      previousAuthorizationKeys: previous,
    });
    await expect(privy.appAuthorizationKey?.({})).resolves.toEqual(
      await privyNodeAuthorizationKey({
        keyRef: "app",
        privateKey: current as string,
      }),
    );
    await expect(privy.previousAuthorizationKeys?.({})).resolves.toEqual(
      await Promise.all(
        previous.map((privateKey, index) =>
          privyNodeAuthorizationKey({
            keyRef: `app-previous-${String(index + 1)}`,
            privateKey,
          }),
        ),
      ),
    );
  });

  it("refuses more than 3, a malformed key and a KMS key without its publicKeyDer when built", async () => {
    const keys = await Promise.all([1, 2, 3, 4].map(newKey));
    for (const previousAuthorizationKeys of [
      keys,
      ["AAAA"],
      [null],
      [{ sign: async () => "" }],
      keys[0],
      null,
    ]) {
      expect(() =>
        privyServerWallets(client, {
          authorizationKey: keys[0] as string,
          previousAuthorizationKeys: previousAuthorizationKeys as never,
        }),
      ).toThrow(expect.objectContaining(unavailable) as Error);
    }
  });

  it("names a corrupted previous key on first use", async () => {
    const [a, b] = await Promise.all([newKey(), newKey()]);
    const { sign: kmsSign, publicKeyDer } = await kms(b);
    const flipped = Buffer.from(publicKeyDer, "base64");
    flipped[60] = (flipped[60] as number) ^ 1;
    const offCurve = flipped.toString("base64");
    const privy = privyServerWallets(client, {
      authorizationKey: a,
      previousAuthorizationKeys: [b, { sign: kmsSign, publicKeyDer: offCurve }],
    });
    await expect(privy.appAuthorizationKey?.({})).rejects.toMatchObject({
      ...unavailable,
      message: expect.stringContaining("app-previous-2") as string,
    });
  });

  it("refuses a key given twice, in whichever form, before any Privy request", async () => {
    const [a, b] = await Promise.all([newKey(), newKey()]);
    for (const [authorizationKey, previousAuthorizationKeys] of [
      [a, [a]],
      [a, [`wallet-auth:${a}`]],
      [a, [await kms(a)]],
      [a, [b, await kms(b)]],
    ] as const) {
      await expect(
        privyServerWallets(client, {
          authorizationKey,
          previousAuthorizationKeys,
        }).appAuthorizationKey?.({}),
      ).rejects.toMatchObject(unavailable);
    }
  });

  it("lists the previous keys without asking a KMS to sign, so one that is down stops only its own wallets", async () => {
    const [a, b, c] = await Promise.all([newKey(), newKey(), newKey()]);
    const down = await kms(c);
    const privy = privyServerWallets(client, {
      authorizationKey: a,
      previousAuthorizationKeys: [b, down],
    });
    await privy.appAuthorizationKey?.({});
    await expect(privy.previousAuthorizationKeys?.({})).resolves.toEqual([
      {
        keyRef: "app-previous-1",
        publicKeyDer: (await kms(b)).publicKeyDer,
      },
      { keyRef: "app-previous-2", publicKeyDer: down.publicKeyDer },
    ]);
    expect(down.sign).not.toHaveBeenCalled();
  });

  it("lists a previous KMS key given line-wrapped in one line, as its wallets' owner is compared", async () => {
    const [a, b] = await Promise.all([newKey(), newKey()]);
    const { sign: kmsSign, publicKeyDer } = await kms(b);
    const privy = privyServerWallets(client, {
      authorizationKey: a,
      previousAuthorizationKeys: [
        {
          sign: kmsSign,
          publicKeyDer: `${publicKeyDer.slice(0, 64)}\n${publicKeyDer.slice(64)}\n`,
        },
      ],
    });
    await expect(privy.previousAuthorizationKeys?.({})).resolves.toEqual([
      { keyRef: "app-previous-1", publicKeyDer },
    ]);
  });

  it("refuses an unknown key reference, and any approval by a previous key, before any Privy request", async () => {
    const s = await setup();
    const privy = privyServerWallets(s.client, {
      authorizationKey: s.app.privateKey,
      previousAuthorizationKeys: [await newKey()],
    });
    const before = s.api.requests.length;
    const raw = {
      walletId: "wallet-1",
      payloadHex: "ab".repeat(32),
      idempotencyKey: "idem-1",
      expiresAtMs: Date.now() + 60_000,
    };
    for (const authorizationKeyRef of ["stage", "app-previous-2", ""]) {
      await expect(
        privy.rawSign({ ...raw, authorizationKeyRef }),
      ).rejects.toMatchObject(unavailable);
    }
    await expect(
      privy.authorizeIntent?.({
        intentId: "intent-1",
        authorizationKeyRef: "app-previous-1",
      }),
    ).rejects.toMatchObject(unavailable);
    expect(s.api.requests).toHaveLength(before);
  });
});

describe("Privy failures as error codes (only Privy's status, bounded code and Retry-After)", () => {
  const cases = [
    [400, "mfa_required", "PRIVY_MFA_REQUIRED", false],
    [403, "missing_mfa_enrollment", "PRIVY_MFA_REQUIRED", false],
    [401, "missing_or_invalid_mfa", "PRIVY_MFA_FAILED", false],
    [401, "expired_or_invalid_mfa_token", "PRIVY_MFA_FAILED", false],
    [400, "policy_violation", "PRIVY_POLICY_DENIED", false],
    [429, undefined, "PRIVY_RATE_LIMITED", true],
    [400, "too_many_requests", "PRIVY_RATE_LIMITED", true],
    // A raw sign's bare 400 is Privy's policy, a 415 a request-shape bug.
    [400, undefined, "PRIVY_POLICY_DENIED", false],
    [400, "some_future_code", "PRIVY_POLICY_DENIED", false],
    [415, "mfa_required", "INVALID_SIGNING_REQUEST", false],
    [503, undefined, "PRIVY_UNAVAILABLE", true],
  ] as const;
  for (const [status, code, expected, retryable] of cases) {
    it(`a raw sign answered ${String(status)} ${code ?? "(no code)"} is ${expected}`, async () => {
      const s = await setup();
      await s.onboard();
      s.api.state.override = (request) =>
        request.path.endsWith("/raw_sign")
          ? privyError(status, code)
          : undefined;
      const error = await s.submit().catch((caught: unknown) => caught);
      // The provider reports the backend refusal; the adapter's own error is checked directly below.
      expect(error).toBeInstanceOf(Error);
      expect(s.ledger.executeSubmissionAndWait).not.toHaveBeenCalled();
      const direct = await s.privy
        .rawSign({
          walletId: s.api.wallets[0]!.id,
          authorizationKeyRef: "app",
          payloadHex: "ab".repeat(32),
          idempotencyKey: "idem-1",
          expiresAtMs: Date.now() + 60_000,
        })
        .catch((caught: unknown) => caught);
      expect(direct).toBeInstanceOf(CantonPrivyError);
      expect(direct).toMatchObject({
        code: expected,
        retryable,
        outcome: expected === "PRIVY_UNAVAILABLE" ? "unknown" : "not-submitted",
        safeContext: { privyStatus: status },
      });
      expect(JSON.stringify(direct)).not.toContain("privy-app-secret");
      expect(String(direct)).not.toContain("privy-app-secret");
      // Only a code Privy's list names is reported; an unknown one is never read.
      expect((direct as CantonPrivyError).safeContext.privyCode).toBe(
        code === "some_future_code" ? undefined : code,
      );
    });
  }

  it("keeps a 400 on intent creation INVALID_SIGNING_REQUEST, unless Privy names a code", async () => {
    const s = await setup();
    await s.onboard();
    const walletId = s.api.wallets[0]!.id;
    const create = () =>
      s.privy.createRawSignIntent!({
        walletId,
        payloadHex: "ab".repeat(32),
        expiresAtMs: Date.now() + 60_000,
        idempotencyKey: "i",
      });
    s.api.state.override = (request) =>
      request.path.startsWith("/v1/intents/")
        ? privyError(400, undefined)
        : undefined;
    await expect(create()).rejects.toMatchObject({
      code: "INVALID_SIGNING_REQUEST",
    });
    s.api.state.override = (request) =>
      request.path.startsWith("/v1/intents/")
        ? privyError(400, "policy_violation")
        : undefined;
    await expect(create()).rejects.toMatchObject({
      code: "PRIVY_POLICY_DENIED",
    });
  });

  it("reads Retry-After as seconds or an HTTP date, bounded to an hour", async () => {
    const s = await setup();
    await s.onboard();
    const lookup = () =>
      s.privy.findWalletByExternalId({ externalId: "anything" });
    const at = (retryAfter: string) => {
      s.api.state.override = (request) =>
        request.path === "/v1/wallets"
          ? privyError(429, undefined, { "retry-after": retryAfter })
          : undefined;
      return lookup().then(
        () => {
          throw new Error("expected a refusal");
        },
        (caught: unknown) => caught as CantonPrivyError,
      );
    };
    expect((await at("12")).retryAfterMs).toBe(12_000);
    const date = new Date(Date.now() + 90_000).toUTCString();
    const fromDate = (await at(date)).retryAfterMs ?? 0;
    expect(fromDate).toBeGreaterThan(80_000);
    expect(fromDate).toBeLessThanOrEqual(90_000);
    expect((await at("999999")).retryAfterMs).toBe(60 * 60_000);
    expect((await at("soon")).retryAfterMs).toBeUndefined();
    expect(await at("12")).toMatchObject({
      code: "PRIVY_RATE_LIMITED",
      retryable: true,
      outcome: "not-submitted",
      category: "rate-limited",
    });
  });

  it("boundedRetryAfterMs", () => {
    const now = Date.parse("2026-12-01T00:00:00Z");
    expect(boundedRetryAfterMs("0", now)).toBe(0);
    expect(boundedRetryAfterMs(" 3 ", now)).toBe(3000);
    expect(boundedRetryAfterMs(1.5, now)).toBe(1500);
    expect(boundedRetryAfterMs("Tue, 01 Dec 2026 00:00:30 GMT", now)).toBe(
      30_000,
    );
    expect(boundedRetryAfterMs("Mon, 30 Nov 2026 00:00:00 GMT", now)).toBe(0);
    for (const value of [-1, Number.NaN, "", "-5", "1e3", undefined, {}]) {
      expect(boundedRetryAfterMs(value, now)).toBeUndefined();
    }
    expect(boundedRetryAfterMs(10 ** 9, now)).toBe(60 * 60_000);
  });
});

describe("PrivyNodeClient", () => {
  it("is satisfied by @privy-io/node's PrivyClient", () => {
    const client: PrivyNodeClient = new PrivyClient({
      appId: APP_ID,
      appSecret: APP_SECRET,
      apiUrl: API_URL,
      fetch: () => Promise.resolve(json(404, {})),
    });
    for (const service of [
      "wallets",
      "keyQuorums",
      "policies",
      "intents",
      "users",
      "utils",
      "webhooks",
    ] as const) {
      expect(typeof client[service]).toBe("function");
    }
    const wallets = client.wallets();
    for (const method of [
      "list",
      "get",
      "archive",
      "create",
      "rawSign",
    ] as const) {
      expect(typeof wallets[method]).toBe("function");
    }
    const users = client.users();
    for (const method of [
      "get",
      "_get",
      "create",
      "getByEmailAddress",
    ] as const) {
      expect(typeof users[method]).toBe("function");
    }
    expect(typeof client.intents()._authorize).toBe("function");
    expect(typeof client.utils().auth().verifyIdentityToken).toBe("function");
  });
});
