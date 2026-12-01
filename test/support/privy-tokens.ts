/**
 * Privy's access and identity tokens (ES256 JWTs, issuer `privy.io`, audience the app ID) and its svix-signed webhooks,
 * made locally so a real `PrivyClient` verifies them: give it `jwtVerificationKey: tokens.verificationKey` and
 * `webhookSigningSecret: WEBHOOK_SECRET`. The identity token carries `linked_accounts` as a JSON string, as Privy's does.
 */
import {
  createHmac,
  generateKeyPairSync,
  randomBytes,
  sign,
} from "node:crypto";

import { APP_ID } from "./privy-api.js";

/** A svix signing secret: `whsec_` and base64 key bytes. */
export const WEBHOOK_SECRET = `whsec_${randomBytes(24).toString("base64")}`;

const base64Url = (value: string | Buffer) =>
  Buffer.from(value).toString("base64url");

/** A linked account in an identity token's `linked_accounts` claim (Privy's short form). */
export interface IdentityTokenAccount {
  readonly type: string;
  readonly address?: string;
  readonly chain_type?: string;
  readonly wallet_client_type?: string;
  readonly id?: string;
}

/** An ES256 signer standing in for Privy's token keys. */
export function createPrivyTokens() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const jwt = (claims: Record<string, unknown>) => {
    const header = base64Url(JSON.stringify({ alg: "ES256", typ: "JWT" }));
    const payload = base64Url(JSON.stringify(claims));
    const signature = sign("sha256", Buffer.from(`${header}.${payload}`), {
      key: privateKey,
      dsaEncoding: "ieee-p1363",
    });
    return `${header}.${payload}.${base64Url(signature)}`;
  };
  const now = () => Math.floor(Date.now() / 1000);
  return {
    /** The SPKI PEM a `PrivyClient` takes as `jwtVerificationKey`. */
    verificationKey: publicKey
      .export({ format: "pem", type: "spki" })
      .toString(),
    /** An access token for `userId` (`sub`), valid for an hour unless `expiresIn` (seconds) says otherwise. */
    accessToken: (userId: string, options: { expiresIn?: number } = {}) =>
      jwt({
        iss: "privy.io",
        aud: APP_ID,
        sub: userId,
        sid: "session-1",
        iat: now() - 10,
        exp: now() + (options.expiresIn ?? 3600),
      }),
    /** An identity token for `userId` listing `accounts`. */
    identityToken: (
      userId: string,
      accounts: readonly IdentityTokenAccount[],
      options: { expiresIn?: number } = {},
    ) =>
      jwt({
        iss: "privy.io",
        aud: APP_ID,
        sub: userId,
        cr: String(now() - 1000),
        linked_accounts: JSON.stringify(accounts),
        iat: now() - 10,
        exp: now() + (options.expiresIn ?? 3600),
      }),
  };
}

/** The svix headers for `payload`, signed with `secret` (default {@link WEBHOOK_SECRET}) at `timestamp` (seconds). */
export function signWebhook(
  payload: string,
  options: { secret?: string; timestamp?: number; id?: string } = {},
): Record<"svix-id" | "svix-timestamp" | "svix-signature", string> {
  const secret = options.secret ?? WEBHOOK_SECRET;
  const id = options.id ?? `msg_${randomBytes(8).toString("hex")}`;
  const timestamp = String(options.timestamp ?? Math.floor(Date.now() / 1000));
  const key = Buffer.from(secret.replace(/^whsec_/u, ""), "base64");
  const signature = createHmac("sha256", key)
    .update(`${id}.${timestamp}.${payload}`)
    .digest("base64");
  return {
    "svix-id": id,
    "svix-timestamp": timestamp,
    "svix-signature": `v1,${signature}`,
  };
}

/**
 * One token signer the fake Privy API's users share: `addUser`'s `jwt` is a real access token from it, so a
 * `PrivyClient` built with `jwtVerificationKey: PRIVY_TOKENS.verificationKey` verifies it as Privy's own.
 */
export const PRIVY_TOKENS = createPrivyTokens();
