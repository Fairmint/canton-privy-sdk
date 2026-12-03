/**
 * Shared by the live Privy checks (test/live/*.test.ts). Every check there is skipped unless `live` is true, so the
 * default `npm test` never reaches the network.
 *
 * Configuration. The Privy app id is public and lives in `test/live/config.json` (`privy.appId`); the environment
 * variable PRIVY_APP_ID overrides it, to point a local run at another dev app. Secrets are environment-only:
 * PRIVY_APP_SECRET and PRIVY_AUTHORIZATION_KEY (the app's P-256 authorization key, base64 PKCS#8) enable the checks;
 * PRIVY_WEBHOOK_SECRET adds the configured-secret webhook check; PRIVY_API_URL points at another Privy API. Use a Privy
 * app made for these checks, never production: Privy cannot delete what they create. Policies (which Privy caps per
 * app) are therefore shared across runs, by fixed name and owned by the app's key (`sharedPolicy`, `allowOnlyPolicy`);
 * wallets, users and key quorums are per run.
 *
 * Nothing here prints a secret, a key, a token or a Privy error body. Assert on SDK error codes and statuses only, and
 * run any direct `PrivyClient` call through `privyCall`.
 */
import { createHash, createPublicKey, randomUUID, verify } from "node:crypto";
import { readFileSync } from "node:fs";

import { PrivyClient } from "@privy-io/node";
import type { PolicyCreateParams } from "@privy-io/node/resources";

import {
  createPrivyCantonPolicy,
  privyNodeAuthorizationKey,
  privyServerWallets,
} from "../../src/privy-node.js";
import {
  privyErrorCode,
  privyErrorStatus,
} from "../../src/privy-node/records.js";

/** The checked-in public configuration (`config.json`): never a secret. */
const config = JSON.parse(
  readFileSync(new URL("./config.json", import.meta.url), "utf8"),
) as { readonly privy: { readonly appId: string | null } };

export const APP_ID =
  process.env["PRIVY_APP_ID"]?.trim() || config.privy.appId || "";
export const APP_SECRET = process.env["PRIVY_APP_SECRET"] ?? "";
export const AUTHORIZATION_KEY = process.env["PRIVY_AUTHORIZATION_KEY"] ?? "";
export const WEBHOOK_SECRET = process.env["PRIVY_WEBHOOK_SECRET"] ?? "";
/** PRIVY_API_URL when set: the client's `apiUrl`, and the URL an export signs over (`exportPrivyCantonKey`'s `apiUrl`). */
export const API_URL: string | undefined =
  process.env["PRIVY_API_URL"]?.trim() || undefined;
export const live =
  APP_ID !== "" && APP_SECRET !== "" && AUTHORIZATION_KEY !== "";

export const TIMEOUT_MS = 120_000;
/** One run's name: every resource a run creates carries it, so a run's resources are its own. */
export const RUN = `sdk-live-${Date.now().toString(36)}`;
/** Privy's name for a check's resource: unique per run. Keep the check short (key quorum names stop at 50). */
export function resourceName(check: string): string {
  return `cpsdk-live-${check}-${RUN.slice("sdk-live-".length)}`;
}

export function idempotencyKey(): string {
  return randomUUID();
}

/** The app's `PrivyClient`. Privy's debug logs print the authorization-signature header, so logging is off. */
export function liveClient(): PrivyClient {
  return new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    ...(API_URL === undefined ? {} : { apiUrl: API_URL }),
    logLevel: "off",
  });
}

/** A P-256 authorization key made for one test and never stored: it owns only that test's throwaway resources. */
export interface ThrowawayKey {
  /** Base64 PKCS#8, as the SDK's `authorizationKey` takes it. Never logged. */
  readonly privateKey: string;
  /** Base64 DER SPKI. */
  readonly publicKeyDer: string;
}

export async function throwawayKey(): Promise<ThrowawayKey> {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = await globalThis.crypto.subtle.exportKey(
    "pkcs8",
    pair.privateKey,
  );
  const spki = await globalThis.crypto.subtle.exportKey("spki", pair.publicKey);
  return {
    privateKey: Buffer.from(pkcs8).toString("base64"),
    publicKeyDer: Buffer.from(spki).toString("base64"),
  };
}

/** The fixed 32-byte hash a check signs: SHA-256 of `cpsdk-live-<label>`, lowercase hex. */
export function fixedHashHex(label: string): string {
  return createHash("sha256").update(`cpsdk-live-${label}`).digest("hex");
}

/** Whether `signatureHex` is the Ed25519 signature of `hashHex` under the canton wallet key `publicKeyDer` (DER). */
export function verifiesEd25519(
  publicKeyDer: string,
  hashHex: string,
  signatureHex: string,
): boolean {
  try {
    return verify(
      null,
      Buffer.from(hashHex.replace(/^0x/u, ""), "hex"),
      createPublicKey({
        key: Buffer.from(publicKeyDer, "base64"),
        format: "der",
        type: "spki",
      }),
      Buffer.from(signatureHex.replace(/^0x/u, ""), "hex"),
    );
  } catch {
    return false;
  }
}

/** What a failure carries that is safe to assert on and print: the SDK's code and Privy's status and error code. */
export interface FailureSummary {
  readonly code: string;
  readonly privyStatus: number | null;
  readonly privyCode: string | null;
}

/** Runs `step`; the failure's code and Privy's status, or `null` when it did not fail. Never the message or body. */
export async function failureOf(
  step: () => Promise<unknown>,
): Promise<FailureSummary | null> {
  try {
    await step();
    return null;
  } catch (error) {
    const context: unknown =
      error !== null && typeof error === "object"
        ? (error as { safeContext?: unknown }).safeContext
        : undefined;
    const field = (name: string): unknown =>
      context !== null && typeof context === "object"
        ? (context as Record<string, unknown>)[name]
        : undefined;
    const code: unknown =
      error !== null && typeof error === "object"
        ? (error as { code?: unknown }).code
        : undefined;
    const privyStatus = field("privyStatus");
    const privyCode = field("privyCode");
    return {
      code: typeof code === "string" ? code : "NOT_A_CANTON_PRIVY_ERROR",
      privyStatus: typeof privyStatus === "number" ? privyStatus : null,
      privyCode: typeof privyCode === "string" ? privyCode : null,
    };
  }
}

/**
 * Runs a direct `PrivyClient` call (one the SDK does not wrap). A failure is rethrown with Privy's HTTP status and its
 * bounded error code only, and no cause: `@privy-io/node`'s error message quotes Privy's response body, which must not
 * reach the CI log.
 */
export async function privyCall<T>(
  label: string,
  call: () => Promise<T>,
): Promise<T> {
  try {
    return await call();
  } catch (error) {
    const status = privyErrorStatus(error);
    const code = privyErrorCode(error);
    throw new Error(
      `Privy ${label} failed: ${status === undefined ? "no HTTP status" : `HTTP ${String(status)}`}${code === undefined ? "" : ` (${code})`}`,
    );
  }
}

/**
 * The stable owner of the checks' shared policies: the app's own authorization key (PRIVY_AUTHORIZATION_KEY), so
 * every run finds the same policies again. A policy's owner only governs changes to the policy, never the wallets it
 * is attached to (docs/organizations.md, "Policies follow their owner, not the wallet").
 */
async function appKeyPublicDer(): Promise<string> {
  const appKey = await privyNodeAuthorizationKey({
    keyRef: "app",
    privateKey: AUTHORIZATION_KEY,
  });
  return appKey.publicKeyDer;
}

/**
 * A fixed-name SDK policy (allow signing, deny export) owned by the app's key. Privy cannot delete a policy and caps an
 * app's count, so the checks reuse these instead of making new ones each run: `createPrivyCantonPolicy` is
 * idempotent by name, owner and rules. Give a policy with other options (a window) its own `name`.
 */
export async function sharedPolicy(
  privy: PrivyClient,
  name: string,
  window: { readonly validFromMs?: number } = {},
): Promise<string> {
  const { policyId } = await createPrivyCantonPolicy({
    client: privy,
    name,
    owner: { publicKeyDer: await appKeyPublicDer() },
    ...window,
  });
  return policyId;
}

/** The SDK policy every check that needs "some SDK policy" shares (privy.test.ts used this name first). */
export const SHARED_POLICY_NAME = "canton-privy-sdk live checks";

/** The ALLOW-only control policy's name and its one rule (no DENY rule: it allows export). */
const ALLOW_ONLY_POLICY_NAME = "canton-privy-sdk live checks: allow only";
const ALLOW_ONLY_RULE = {
  name: "cpsdk-live allow every method",
  method: "*",
  action: "ALLOW",
  conditions: [
    {
      field_source: "system",
      field: "current_unix_timestamp",
      operator: "gt",
      value: "0",
    },
  ],
} satisfies PolicyCreateParams.Rule;

/**
 * The fixed-name control policy that allows every method, export included, owned by the app's key: found again by name,
 * created only the first time. The SDK always adds its DENY rule, so this one is made with the Privy client. A policy of
 * that name with any other rule is refused rather than used: the control must allow export.
 */
export async function allowOnlyPolicy(privy: PrivyClient): Promise<string> {
  const ids = await privyCall("policy listing", async () => {
    const found: string[] = [];
    for await (const listed of privy.policies().list()) {
      if (
        listed.name === ALLOW_ONLY_POLICY_NAME &&
        listed.chain_type === "canton"
      ) {
        found.push(listed.id);
      }
    }
    return found;
  });
  for (const id of ids) {
    const { rules } = await privyCall("policy lookup", () =>
      privy.policies().get(id),
    );
    if (
      rules.length !== 1 ||
      rules[0]?.action !== "ALLOW" ||
      rules[0].method !== "*"
    ) {
      throw new Error(
        `The control policy ${id} has other rules; rename ALLOW_ONLY_POLICY_NAME or fix it at Privy.`,
      );
    }
    return id;
  }
  const owner = await appKeyPublicDer();
  const created = await privyCall("policy creation", () =>
    privy.policies().create({
      version: "1.0",
      name: ALLOW_ONLY_POLICY_NAME,
      chain_type: "canton",
      owner: { public_key: owner },
      rules: [ALLOW_ONLY_RULE],
      // Two runs at once make one policy (Privy keeps an idempotency key for 24 hours).
      idempotency_key: `cpsdk-live-allow-only-${createHash("sha256").update(owner).digest("hex").slice(0, 32)}`,
    }),
  );
  return created.id;
}

/**
 * A server wallet owned by `key` alone, under the shared SDK policy (allow signing, deny export; owned by the app's key,
 * reused across runs): the wallet belongs to a key made for the test, so nothing can sign with or export it afterwards.
 */
export async function keyOwnedWallet(
  privy: PrivyClient,
  key: ThrowawayKey,
  check: string,
) {
  const policyId = await sharedPolicy(privy, SHARED_POLICY_NAME);
  const adapter = privyServerWallets(privy, {
    authorizationKey: key.privateKey,
    appId: APP_ID,
  });
  if (!adapter.appAuthorizationKey) {
    throw new Error("privyServerWallets lacks appAuthorizationKey");
  }
  const appKey = await adapter.appAuthorizationKey({});
  const wallet = await adapter.createWallet({
    externalId: resourceName(check),
    displayName: `cpsdk-live-${check}`,
    ownerAuthorizationPublicKeyDer: appKey.publicKeyDer,
    policyIds: [policyId],
    idempotencyKey: idempotencyKey(),
  });
  return { adapter, appKey, wallet, policyId };
}
