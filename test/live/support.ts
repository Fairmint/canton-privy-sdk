/**
 * Shared by the live Privy checks (test/live/*.test.ts). Every check there is skipped unless `live` is true, so the
 * default `npm test` never reaches the network.
 *
 * Configuration. The Privy app id is public and lives in `test/live/config.json` (`privy.appId`); the environment
 * variable PRIVY_APP_ID overrides it, to point a local run at another dev app. Secrets are environment-only:
 * PRIVY_APP_SECRET and PRIVY_AUTHORIZATION_KEY (the app's P-256 authorization key, base64 PKCS#8) enable the checks;
 * PRIVY_WEBHOOK_SECRET adds the configured-secret webhook check; PRIVY_API_URL points at another Privy API. Use a Privy
 * app made for these checks, never production: Privy cannot delete what they create.
 *
 * Nothing here prints a secret, a key, a token or a Privy error body. Assert on SDK error codes and statuses only.
 */
import { createHash, createPublicKey, randomUUID, verify } from "node:crypto";
import { readFileSync } from "node:fs";

import { PrivyClient } from "@privy-io/node";

import {
  createPrivyCantonPolicy,
  privyServerWallets,
} from "../../src/privy-node.js";

/** The checked-in public configuration (`config.json`): never a secret. */
const config = JSON.parse(
  readFileSync(new URL("./config.json", import.meta.url), "utf8"),
) as { readonly privy: { readonly appId: string | null } };

export const APP_ID =
  process.env["PRIVY_APP_ID"]?.trim() || config.privy.appId || "";
export const APP_SECRET = process.env["PRIVY_APP_SECRET"] ?? "";
export const AUTHORIZATION_KEY = process.env["PRIVY_AUTHORIZATION_KEY"] ?? "";
export const WEBHOOK_SECRET = process.env["PRIVY_WEBHOOK_SECRET"] ?? "";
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
    ...(process.env["PRIVY_API_URL"]
      ? { apiUrl: process.env["PRIVY_API_URL"] }
      : {}),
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
 * A server wallet owned by `key` alone, under the SDK's policy (allow signing, deny export): the policy and the wallet
 * both belong to a key made for the test, so nothing can sign with or change the wallet afterwards.
 */
export async function keyOwnedWallet(
  privy: PrivyClient,
  key: ThrowawayKey,
  check: string,
) {
  const { policyId } = await createPrivyCantonPolicy({
    client: privy,
    name: resourceName(check),
    owner: { publicKeyDer: key.publicKeyDer },
  });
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
