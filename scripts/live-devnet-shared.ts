/**
 * What the live DevNet checks share (scripts/live-devnet-record-time.ts, scripts/live-devnet-raw-key.ts): the public
 * configuration in `test/live/config.json` with its environment overrides, the participant user's OAuth2 token, a
 * preflight that the participant answers this runner at all, plain Ledger API requests, and the JSON report.
 *
 * Nothing here prints or keeps a token, a secret or a response body: failures carry HTTP statuses, OAuth error codes
 * (RFC 6749, bounded identifiers) and Canton error ids only.
 *
 * Exit codes every live DevNet script uses: 0 passed, 1 failed, 2 missing configuration or bad arguments, 3 not run
 * (the record-time window), 4 blocked: a host refused this runner before any OAuth or Canton logic answered (a 403 that
 * is neither an OAuth error nor a Canton error, as a reverse proxy's IP allowlist answers). The workflow names the fix.
 */
import { appendFileSync, readFileSync } from "node:fs";

export const EXIT_PASSED = 0;
export const EXIT_FAILED = 1;
export const EXIT_CONFIG = 2;
export const EXIT_NOT_RUN = 3;
export const EXIT_BLOCKED = 4;

export type ObservedValue = string | number | boolean | null;
export type Observed = Record<string, ObservedValue>;

/** An error a script makes: its message is its own text, never a remote body. */
export class ScriptError extends Error {
  override readonly name = "ScriptError";
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

// ---------------------------------------------------------------------------------------------------------------------
// Configuration

/**
 * The public settings: each is the environment variable (it wins) or the key of `test/live/config.json` (`privy` for
 * the Privy app id, `devnet` for the rest). A null in the file means "not configured".
 */
export const CONFIG_SETTINGS = {
  CANTON_LEDGER_API_URL: ["devnet", "ledgerApiUrl"],
  CANTON_LEDGER_USER_ID: ["devnet", "ledgerUserId"],
  CANTON_OAUTH_TOKEN_URL: ["devnet", "oauthTokenUrl"],
  CANTON_OAUTH_CLIENT_ID: ["devnet", "oauthClientId"],
  CANTON_OAUTH_AUDIENCE: ["devnet", "oauthAudience"],
  CANTON_OAUTH_SCOPE: ["devnet", "oauthScope"],
  CANTON_SYNCHRONIZER_ID: ["devnet", "synchronizerId"],
  CANTON_CNTN_ISSUER_PARTY: ["devnet", "cntnIssuerParty"],
  CANTON_CNTN_REGISTRY_URL: ["devnet", "cntnRegistryUrl"],
  PRIVY_APP_ID: ["privy", "appId"],
} as const;
export type ConfigSetting = keyof typeof CONFIG_SETTINGS;

export type ConfigFile = Record<
  "privy" | "devnet",
  Readonly<Record<string, string | null | undefined>>
>;

/** The checked-in public configuration. Read with fs: the scripts run under type stripping, without import attributes. */
export function loadConfigFile(): ConfigFile {
  return JSON.parse(
    readFileSync(new URL("../test/live/config.json", import.meta.url), "utf8"),
  ) as ConfigFile;
}

/** A public setting: the environment variable, else the config file; undefined when neither is set. */
export function setting(
  name: ConfigSetting,
  config: ConfigFile,
  env: Readonly<Record<string, string | undefined>> = process.env,
): string | undefined {
  const fromEnv = env[name]?.trim();
  if (fromEnv) return fromEnv;
  const [section, key] = CONFIG_SETTINGS[name];
  return config[section][key]?.trim() || undefined;
}

/**
 * The required settings and secrets, or exit 2 naming every missing one (names only, never a value). Secrets come from
 * the environment only, never the file.
 */
export function readRequired<S extends ConfigSetting, K extends string>(
  config: ConfigFile,
  settings: readonly S[],
  secrets: readonly K[],
): Record<S | K, string> {
  const missing: string[] = [];
  const values: Record<string, string> = {};
  for (const name of settings) {
    const value = setting(name, config);
    if (value === undefined) {
      const [section, key] = CONFIG_SETTINGS[name];
      missing.push(`${name} (or test/live/config.json ${section}.${key})`);
    } else values[name] = value;
  }
  for (const name of secrets) {
    const value = process.env[name]?.trim();
    if (!value) missing.push(`${name} (secret: environment only)`);
    else values[name] = value;
  }
  if (missing.length > 0) {
    console.error(`Missing configuration: ${missing.join(", ")}.`);
    process.exit(EXIT_CONFIG);
  }
  return values as Record<S | K, string>;
}

// ---------------------------------------------------------------------------------------------------------------------
// Reading refusals without their bodies

/** RFC 6749's `error`, when the body is JSON with an identifier-like `error`; null otherwise (never the body). */
export function oauthErrorCode(bodyText: string): string | null {
  const body = parseJson(bodyText);
  const error = isObject(body) ? body["error"] : undefined;
  return typeof error === "string" && /^[A-Za-z0-9_.-]{1,64}$/u.test(error)
    ? error
    : null;
}

/** Canton's error id (`code` of the JSON API's error body, e.g. `INVALID_ARGUMENT`), or null (never the body). */
export function cantonErrorCode(bodyText: string): string | null {
  const body = parseJson(bodyText);
  const code = isObject(body) ? body["code"] : undefined;
  return typeof code === "string" && /^[A-Z][A-Z0-9_]{0,99}$/u.test(code)
    ? code
    : null;
}

/**
 * Whether a refusal came from in front of the service rather than from it: a 403 whose body is neither an OAuth error
 * (`error`) nor a Canton error (`code`). The DevNet validator's hosts sit behind a reverse proxy that answers a source
 * IP it does not allow with `403 Forbidden` as plain text, before Authentik or the participant sees the request; an
 * OAuth server refusing the client answers 400 or 401 with an `error`, and the participant answers 403 with a `code`.
 */
export function isBlockedRefusal(status: number, bodyText: string): boolean {
  return (
    status === 403 &&
    oauthErrorCode(bodyText) === null &&
    cantonErrorCode(bodyText) === null
  );
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function bodyText(response: Response): Promise<string> {
  return response.text().catch(() => "");
}

// ---------------------------------------------------------------------------------------------------------------------
// The participant user's token: OAuth2 client credentials, cached until a minute before it expires

export interface OAuthFailure {
  readonly status: number | null;
  readonly error: string | null;
  /** A 403 from in front of the token endpoint (see {@link isBlockedRefusal}). */
  readonly blocked: boolean;
}

export interface OAuthSettings {
  readonly tokenUrl: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly audience?: string | undefined;
  readonly scope?: string | undefined;
}

export interface OAuthToken {
  readonly token: () => Promise<string>;
  /**
   * The token step's last failure, until a token is obtained again. The SDK's ledger transport wraps whatever the token
   * function throws (only its `cause` keeps it), so a script reads the failure from here.
   */
  readonly failure: () => OAuthFailure | null;
}

/** The form of a client-credentials token request: audience and scope only when set. */
export function tokenRequestForm(settings: OAuthSettings): URLSearchParams {
  const form = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: settings.clientId,
    client_secret: settings.clientSecret,
  });
  if (settings.audience !== undefined) form.set("audience", settings.audience);
  if (settings.scope !== undefined) form.set("scope", settings.scope);
  return form;
}

export function createOAuthToken(
  settings: OAuthSettings,
  fetchImpl: typeof fetch = fetch,
): OAuthToken {
  let cached: { readonly token: string; readonly refreshAtMs: number } | null =
    null;
  let lastFailure: OAuthFailure | null = null;
  const fail = (failure: OAuthFailure, message: string): never => {
    lastFailure = failure;
    throw new ScriptError(message);
  };
  return {
    failure: () => lastFailure,
    token: async () => {
      if (cached !== null && Date.now() < cached.refreshAtMs)
        return cached.token;
      let response: Response;
      try {
        response = await fetchImpl(settings.tokenUrl, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: tokenRequestForm(settings),
          signal: AbortSignal.timeout(30_000),
        });
      } catch (error) {
        return fail(
          {
            status: null,
            error: error instanceof Error ? error.name : "fetch-failed",
            blocked: false,
          },
          "The OAuth token endpoint could not be reached.",
        );
      }
      // The status and OAuth's error code only: an OAuth error body can echo the request.
      if (!response.ok) {
        const text = await bodyText(response);
        return fail(
          {
            status: response.status,
            error: oauthErrorCode(text),
            blocked: isBlockedRefusal(response.status, text),
          },
          `The OAuth token endpoint answered ${String(response.status)}.`,
        );
      }
      const body = parseJson(await bodyText(response));
      const token = isObject(body) ? body["access_token"] : undefined;
      const expiresIn = isObject(body) ? body["expires_in"] : undefined;
      if (typeof token !== "string" || !token) {
        return fail(
          { status: response.status, error: "no-access-token", blocked: false },
          "The OAuth token endpoint answered no access_token.",
        );
      }
      lastFailure = null;
      const lifetimeMs =
        typeof expiresIn === "number" && expiresIn > 0
          ? expiresIn * 1000
          : 5 * 60_000;
      cached = {
        token,
        refreshAtMs: Date.now() + Math.max(lifetimeMs - 60_000, 10_000),
      };
      return token;
    },
  };
}

/** The OAuth failure as observations, under `prefix`. */
export function oauthObserved(
  failure: OAuthFailure | null,
  prefix: string,
): Observed {
  if (failure === null) return {};
  return {
    [`${prefix}OAuthStatus`]: failure.status,
    [`${prefix}OAuthError`]: failure.error,
    ...(failure.blocked ? { [`${prefix}OAuthBlocked`]: true } : {}),
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// Plain Ledger JSON API requests (the checks that go below the SDK)

/** A Ledger API refusal: its status and Canton error id only. */
export class LedgerHttpError extends ScriptError {
  // Declared fields, not parameter properties: Node's type stripping does not transform those.
  readonly path: string;
  readonly status: number;
  readonly cantonErrorId: string | null;
  readonly blocked: boolean;

  constructor(
    path: string,
    status: number,
    cantonErrorId: string | null,
    blocked: boolean,
  ) {
    super(`The participant answered ${String(status)} to ${path}.`);
    this.path = path;
    this.status = status;
    this.cantonErrorId = cantonErrorId;
    this.blocked = blocked;
  }
}

export interface LedgerClient {
  readonly request: (
    method: "GET" | "POST",
    path: string,
    body?: unknown,
  ) => Promise<unknown>;
}

export function createLedgerClient(
  baseUrl: string,
  oauth: OAuthToken,
  fetchImpl: typeof fetch = fetch,
): LedgerClient {
  const base = baseUrl.replace(/\/+$/u, "");
  return {
    async request(method, path, body) {
      const token = await oauth.token();
      const response = await fetchImpl(`${base}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: AbortSignal.timeout(60_000),
      });
      const text = await bodyText(response);
      if (!response.ok) {
        throw new LedgerHttpError(
          path.replace(/\?.*$/u, ""),
          response.status,
          cantonErrorCode(text),
          isBlockedRefusal(response.status, text),
        );
      }
      return parseJson(text);
    },
  };
}

/** A failure of a plain request as observations: OAuth's, the participant's status and error id, or the script's. */
export function requestObserved(
  error: unknown,
  oauth: OAuthToken,
  prefix: string,
): Observed {
  const oauthFailure = oauth.failure();
  if (oauthFailure !== null) return oauthObserved(oauthFailure, prefix);
  if (error instanceof LedgerHttpError) {
    return {
      [`${prefix}HttpStatus`]: error.status,
      [`${prefix}CantonErrorId`]: error.cantonErrorId,
      ...(error.blocked ? { [`${prefix}Blocked`]: true } : {}),
    };
  }
  if (error instanceof ScriptError)
    return { [`${prefix}Error`]: error.message };
  return {
    [`${prefix}Error`]: error instanceof Error ? error.name : typeof error,
  };
}

/** Whether a failure is the runner being refused in front of the token endpoint or the participant. */
export function isBlocked(error: unknown, oauth: OAuthToken): boolean {
  return (
    oauth.failure()?.blocked === true ||
    (error instanceof LedgerHttpError && error.blocked)
  );
}

/**
 * Before a check creates anything (Privy key quorums and wallets cannot be deleted), proves this runner gets a token and
 * the participant answers it: `GET /v2/parties/participant-id`. Returns the participant id, or the observations of what
 * refused and whether that was the runner being blocked.
 */
export async function preflight(
  ledger: LedgerClient,
  oauth: OAuthToken,
): Promise<
  | { readonly ok: true; readonly participantId: string }
  | {
      readonly ok: false;
      readonly blocked: boolean;
      readonly observed: Observed;
    }
> {
  try {
    const answer = await ledger.request("GET", "/v2/parties/participant-id");
    const participantId = isObject(answer) ? answer["participantId"] : null;
    if (typeof participantId !== "string" || participantId === "") {
      return {
        ok: false,
        blocked: false,
        observed: { preflightError: "no participantId in the answer" },
      };
    }
    return { ok: true, participantId };
  } catch (error) {
    return {
      ok: false,
      blocked: isBlocked(error, oauth),
      observed: requestObserved(error, oauth, "preflight"),
    };
  }
}

/** The note a blocked run prints: what refused it and who can fix it. */
export const BLOCKED_NOTE =
  "Blocked: a host refused this runner with a plain 403 before OAuth or Canton answered (the DevNet validator's reverse proxy allows listed source IPs only, and GitHub-hosted runners are not listed). Run the job from an allowlisted runner (the LIVE_DEVNET_RUNNER repository variable) or have the validator's operator allow the runner's egress IP.";

// ---------------------------------------------------------------------------------------------------------------------
// Report

/** Prints the result and adds it to the step summary: `passed` true, false (failed) or null (not run). */
export function report(
  check: string,
  step: string,
  passed: boolean | null,
  observed: Observed,
  notes: readonly string[] = [],
): void {
  const result = { check, step, passed, observed, notes };
  console.log(JSON.stringify(result, null, 2));
  const summary = process.env["GITHUB_STEP_SUMMARY"];
  if (summary) {
    const verdict =
      passed === null ? "not run" : passed ? "passed" : "not passed";
    appendFileSync(
      summary,
      `### ${check} ${step}: ${verdict}\n\n\`\`\`json\n${JSON.stringify(result, null, 2)}\n\`\`\`\n\n`,
    );
  }
}
