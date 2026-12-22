/**
 * The reference backend's configuration, read once from the environment. Every variable is listed in README.md. Values
 * are never logged: a missing or malformed variable names itself only.
 */
import { env as processEnv } from "node:process";

import type { TokenProviderConfig } from "@canton-network/wallet-sdk";

/** Which Ledger JSON API client the server's `ledgerApi` is: DA's wallet-sdk `LedgerProvider` or canton-node-sdk's. */
export type LedgerClientKind = "wallet-sdk" | "node-sdk";

export interface ReferenceEnv {
  readonly ledgerClient: LedgerClientKind;
  /** The participant's Ledger JSON API base URL. */
  readonly ledgerApiUrl: string;
  /** The participant user that prepares, executes and allocates (actAs, plus ParticipantAdmin or IDP admin). */
  readonly userId: string;
  readonly identityProviderId: string;
  /** How the participant user gets its access token (OIDC client credentials, or a static token on LocalNet). */
  readonly ledgerAuth: TokenProviderConfig;
  readonly synchronizerId: string | undefined;
  /** Scan (or the validator's scan proxy) and the token-standard registry for Amulet, for the command builder. */
  readonly scanApiUrl: string;
  readonly registryUrl: string;
  readonly validatorApiUrl: string | undefined;
  /** canton-node-sdk's network name for the node-sdk wiring. */
  readonly nodeSdkNetwork: NodeSdkNetwork;
  readonly networkId: string;
  readonly audience: string;
  readonly bindingSecret: string;
  readonly privyAppId: string;
  readonly privyAppSecret: string;
  /** The Privy app's verification key (PEM). Absent, PrivyClient fetches Privy's keys to verify a token. */
  readonly privyJwtVerificationKey: string | undefined;
  /** The largest DevNet tap the policy allows, in CC. */
  readonly maxTapAmount: number;
  readonly port: number;
}

const NODE_SDK_NETWORKS = ["devnet", "testnet", "mainnet", "localnet"] as const;
type NodeSdkNetwork = (typeof NODE_SDK_NETWORKS)[number];

class EnvError extends Error {
  constructor(name: string, problem: string) {
    super(`${name} ${problem} (see examples/devnet-reference/README.md).`);
    this.name = "EnvError";
  }
}

function required(source: NodeJS.ProcessEnv, name: string): string {
  const value = source[name]?.trim();
  if (!value) throw new EnvError(name, "is required");
  return value;
}

function optional(source: NodeJS.ProcessEnv, name: string): string | undefined {
  const value = source[name]?.trim();
  return value ? value : undefined;
}

function url(source: NodeJS.ProcessEnv, name: string): string {
  const value = required(source, name);
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new EnvError(name, "must be an http(s) URL");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new EnvError(name, "must be an http(s) URL");
  }
  return value.replace(/\/+$/u, "");
}

/**
 * The participant user's token: a static JWT (`LEDGER_TOKEN`), an HMAC self-signed token for a participant that accepts
 * them (`LEDGER_SHARED_SECRET`, LocalNet's shared-secret mode; its subject is `LEDGER_USER_ID`), or OIDC client
 * credentials (`LEDGER_OIDC_CONFIG_URL`, `LEDGER_CLIENT_ID`, `LEDGER_CLIENT_SECRET`), DevNet's way.
 */
function ledgerAuth(source: NodeJS.ProcessEnv): TokenProviderConfig {
  const token = optional(source, "LEDGER_TOKEN");
  if (token !== undefined) return { method: "static", token };
  const sharedSecret = optional(source, "LEDGER_SHARED_SECRET");
  if (sharedSecret !== undefined) {
    return {
      method: "self_signed",
      issuer: optional(source, "LEDGER_TOKEN_ISSUER") ?? "unsafe-auth",
      credentials: {
        clientId: required(source, "LEDGER_USER_ID"),
        clientSecret: sharedSecret,
        scope: optional(source, "LEDGER_SCOPE"),
        audience: optional(source, "LEDGER_AUDIENCE"),
      },
    };
  }
  return {
    method: "client_credentials",
    configUrl: url(source, "LEDGER_OIDC_CONFIG_URL"),
    credentials: {
      clientId: required(source, "LEDGER_CLIENT_ID"),
      clientSecret: required(source, "LEDGER_CLIENT_SECRET"),
      scope: optional(source, "LEDGER_SCOPE"),
      audience: optional(source, "LEDGER_AUDIENCE"),
    },
  };
}

/** What a one-off admin script needs: the participant's URL and the participant user's token. */
export interface LedgerAccessEnv {
  readonly ledgerApiUrl: string;
  readonly ledgerAuth: TokenProviderConfig;
}

/** Reads only `LEDGER_API_URL` and the `LEDGER_*` auth variables; throws an error naming the first bad one. */
export function readLedgerAccessEnv(
  source: NodeJS.ProcessEnv = processEnv,
): LedgerAccessEnv {
  return {
    ledgerApiUrl: url(source, "LEDGER_API_URL"),
    ledgerAuth: ledgerAuth(source),
  };
}

/** Reads and checks every variable; throws an error naming the first bad one. */
export function readReferenceEnv(
  source: NodeJS.ProcessEnv = processEnv,
): ReferenceEnv {
  const ledgerClient = optional(source, "LEDGER_CLIENT") ?? "wallet-sdk";
  if (ledgerClient !== "wallet-sdk" && ledgerClient !== "node-sdk") {
    throw new EnvError("LEDGER_CLIENT", "must be wallet-sdk or node-sdk");
  }
  const networkId = optional(source, "NETWORK_ID") ?? "canton:devnet";
  const nodeSdkNetwork = NODE_SDK_NETWORKS.find(
    (network) => networkId === `canton:${network}`,
  );
  if (nodeSdkNetwork === undefined) {
    throw new EnvError(
      "NETWORK_ID",
      `must be one of ${NODE_SDK_NETWORKS.map((n) => `canton:${n}`).join(", ")}`,
    );
  }
  const bindingSecret = required(source, "BINDING_SECRET");
  if (new TextEncoder().encode(bindingSecret).length < 32) {
    throw new EnvError("BINDING_SECRET", "must be at least 32 bytes");
  }
  const maxTapAmount = Number(optional(source, "MAX_TAP_AMOUNT") ?? "1000");
  if (!Number.isFinite(maxTapAmount) || maxTapAmount <= 0) {
    throw new EnvError("MAX_TAP_AMOUNT", "must be a positive number");
  }
  const port = Number(optional(source, "PORT") ?? "8787");
  if (!Number.isInteger(port) || port <= 0 || port > 65_535) {
    throw new EnvError("PORT", "must be a TCP port");
  }
  return {
    ledgerClient,
    ledgerApiUrl: url(source, "LEDGER_API_URL"),
    userId: required(source, "LEDGER_USER_ID"),
    identityProviderId: optional(source, "LEDGER_IDP_ID") ?? "",
    ledgerAuth: ledgerAuth(source),
    synchronizerId: optional(source, "SYNCHRONIZER_ID"),
    scanApiUrl: url(source, "SCAN_API_URL"),
    registryUrl: url(source, "REGISTRY_URL"),
    validatorApiUrl: optional(source, "VALIDATOR_API_URL"),
    nodeSdkNetwork,
    networkId,
    audience: optional(source, "AUDIENCE") ?? "canton-privy-devnet-reference",
    bindingSecret,
    privyAppId: required(source, "PRIVY_APP_ID"),
    privyAppSecret: required(source, "PRIVY_APP_SECRET"),
    privyJwtVerificationKey: optional(source, "PRIVY_JWT_VERIFICATION_KEY"),
    maxTapAmount,
    port,
  };
}
