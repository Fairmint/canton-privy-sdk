#!/usr/bin/env node
/**
 * Live check 8, record-time tolerance, on Canton DevNet: does an organization transaction approved near the end of its
 * 24-hour window still execute? Canton accepts a prepared transaction until `preparationTime` plus the synchronizer's
 * `preparationTimeRecordTimeTolerance` (24 hours by default), and the SDK prepares an organization's transaction when it
 * is proposed, so a proposal approved ~23.5 hours later is the case to prove. This is apiv2's live check 8
 * (`record-time-tolerance`), run from the SDK's own CI (`.github/workflows/live-devnet.yml`) with no apiv2 preview.
 *
 * Two steps, about 23.5 hours apart:
 *
 *   propose  A throwaway organization: a Privy key quorum whose only member is the app's authorization key
 *            (PRIVY_AUTHORIZATION_KEY) at threshold 1, the `canton` policy it owns, its wallet, and its DevNet party
 *            (hint `cpsdk-ci-rtt-<run id>`), proposed and approved with the app's key (`{ authorizationKey: true }`),
 *            which allocates it. Then a CNTN transfer preapproval for the issuer CANTON_CNTN_ISSUER_PARTY
 *            (`buildCntnRegistryCommand`), proposed with a 24-hour `ttlMs` and left pending. Writes the state file.
 *   approve  Reads the state file, rebuilds the same server, approves the pending transaction with the app's key and
 *            reads whether it executed. Runs only when the proposal is 23h to 23h50m old (exit 3 otherwise).
 *
 * No human approves: the quorum's one member is the app's own P-256 key, so CI signs alone. What is under test is the
 * ledger's tolerance of a late execute, not who approves; the user-token approval path is covered elsewhere.
 *
 * Run it locally (Node 22.12+; on Node 22 add --experimental-strip-types, Node 24 strips types by default):
 *
 *   npm install --package-lock=false && npm run build
 *   export CANTON_OAUTH_CLIENT_SECRET=... PRIVY_APP_SECRET=... PRIVY_AUTHORIZATION_KEY=...
 *   node --experimental-strip-types scripts/live-devnet-record-time.ts propose --state rtt-state.json
 *   # 23 to 23h50m later (aim for 23h25m), with the same environment:
 *   node --experimental-strip-types scripts/live-devnet-record-time.ts approve --state rtt-state.json
 *
 * Configuration. The public settings live in `test/live/config.json` (checked in; null means not configured), and the
 * environment variable of the same setting overrides it, so a local run can point at another network or Privy app:
 *   CANTON_LEDGER_API_URL (devnet.ledgerApiUrl, the validator participant's Ledger JSON API base URL),
 *   CANTON_LEDGER_USER_ID (devnet.ledgerUserId, the participant user that prepares, executes and allocates),
 *   CANTON_OAUTH_TOKEN_URL (devnet.oauthTokenUrl), CANTON_OAUTH_CLIENT_ID (devnet.oauthClientId),
 *   CANTON_CNTN_ISSUER_PARTY (devnet.cntnIssuerParty, the CNTN issuer, the preapproval's instrument admin: Fairmint's
 *   public DevNet issuer, set in the file), PRIVY_APP_ID (privy.appId, the SDK's Privy dev app).
 *   Optional: CANTON_OAUTH_AUDIENCE (devnet.oauthAudience: sent in the token request only when set; a Keycloak client
 *   credentials client needs none), CANTON_OAUTH_SCOPE (devnet.oauthScope), CANTON_SYNCHRONIZER_ID
 *   (devnet.synchronizerId; default: the participant's one connected synchronizer), CANTON_CNTN_REGISTRY_URL
 *   (devnet.cntnRegistryUrl; DA's Utility Registry, which names the preapproval's operator; default DA's DevNet one).
 * A required setting that is null in the file and unset in the environment exits 2, naming both.
 * Secrets are environment only, never in the file: CANTON_OAUTH_CLIENT_SECRET (OAuth2 client credentials for the
 * participant user), PRIVY_APP_SECRET, PRIVY_AUTHORIZATION_KEY (base64 PKCS#8 P-256; the same key for both steps).
 *
 * The state file holds ids, public keys and the SDK's ticket (plain JSON, no secret), MACed with a key derived from
 * PRIVY_AUTHORIZATION_KEY, as is the server's binding secret, so both steps agree without another secret. It prints
 * statuses, SDK error codes, HTTP statuses and ids only: never a token, a key, a secret or a Privy or ledger error body.
 *
 * Exit codes: 0 passed, 1 failed, 2 missing environment or bad arguments, 3 not run (approve: the proposal is outside
 * the 23h to 23h50m window, so it cannot tell anything; the workflow reports it as a warning).
 */
import {
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";

import type {
  CantonPrivyOrganization,
  CantonPrivyOrganizationStatus,
  CantonPrivyOrganizationTicket,
  PrivyKeyQuorumOwner,
} from "../dist/server.js";

const CHECK = "record-time-tolerance";
const HOUR_MS = 60 * 60_000;
const DAY_MS = 24 * HOUR_MS;
/** The approve step exercises the tolerance only this late in the 24-hour window... */
const MIN_AGE_MS = 23 * HOUR_MS;
/** ...and runs only this early, so the SDK's own 24-hour expiry and clock skew never decide the result. */
const MAX_AGE_MS = 23 * HOUR_MS + 50 * 60_000;
const NETWORK_ID = "canton:devnet";
const AUDIENCE = "canton-privy-sdk:ci:live-devnet-record-time:v1";
const SUBJECT = "ci-live-devnet-record-time";
const CNTN_INSTRUMENT_ID = "CNTN";
const DEFAULT_REGISTRY_URL = "https://api.utilities.digitalasset-dev.com";

/**
 * The public settings: each is the environment variable (it wins) or the key of `test/live/config.json` (`privy` for
 * the Privy app id, `devnet` for the rest). A null in the file means "not configured".
 */
const CONFIG_SETTINGS = {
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
type ConfigSetting = keyof typeof CONFIG_SETTINGS;

/** Required settings: the audience is optional (a Keycloak client-credentials client needs none). */
const REQUIRED_SETTINGS = [
  "CANTON_LEDGER_API_URL",
  "CANTON_LEDGER_USER_ID",
  "CANTON_OAUTH_TOKEN_URL",
  "CANTON_OAUTH_CLIENT_ID",
  "CANTON_CNTN_ISSUER_PARTY",
  "PRIVY_APP_ID",
] as const satisfies readonly ConfigSetting[];
/** Secrets: environment only, never in the file. */
const REQUIRED_SECRETS = [
  "CANTON_OAUTH_CLIENT_SECRET",
  "PRIVY_APP_SECRET",
  "PRIVY_AUTHORIZATION_KEY",
] as const;
type RequiredEnv = Record<
  (typeof REQUIRED_SETTINGS)[number] | (typeof REQUIRED_SECRETS)[number],
  string
>;

type ObservedValue = string | number | boolean | null;
type Observed = Record<string, ObservedValue>;

/** Everything the approve step needs from the propose step: ids, public keys and the ticket. No secret. */
interface RunState {
  readonly v: 1;
  readonly check: typeof CHECK;
  readonly networkId: typeof NETWORK_ID;
  readonly runId: string;
  readonly keyQuorum: PrivyKeyQuorumOwner;
  readonly policyId: string;
  readonly walletId: string;
  readonly publicKeyDer: string;
  readonly partyHint: string;
  readonly partyId: string;
  readonly proposedAtMs: number;
  readonly expiresAtMs: number;
  readonly ticket: CantonPrivyOrganizationTicket;
}

/** The state file: base64url(JSON of the state) and its HMAC-SHA256. */
interface StateFile {
  readonly body: string;
  readonly mac: string;
}

interface Caller {
  readonly subject: string;
}

/** An error this script makes: its message is its own text, never a remote body. */
class ScriptError extends Error {
  override readonly name = "ScriptError";
}

// ---------------------------------------------------------------------------------------------------------------------
// Arguments and environment

function usage(problem: string): never {
  console.error(`${problem}
Usage: node --experimental-strip-types scripts/live-devnet-record-time.ts <propose|approve> --state <file>`);
  process.exit(2);
}

function readArgs(): {
  readonly step: "propose" | "approve";
  readonly statePath: string;
} {
  const [step, flag, statePath, ...rest] = process.argv.slice(2);
  if (step !== "propose" && step !== "approve")
    usage("Name the step: propose or approve.");
  if (flag !== "--state" || !statePath || rest.length > 0)
    usage("Pass --state <file>.");
  return { step, statePath };
}

type ConfigFile = Record<
  "privy" | "devnet",
  Readonly<Record<string, string | null | undefined>>
>;

/** The checked-in public configuration. Read with fs: this script runs under type stripping, without import attributes. */
const CONFIG = JSON.parse(
  readFileSync(new URL("../test/live/config.json", import.meta.url), "utf8"),
) as ConfigFile;

/** A public setting: the environment variable, else the config file; undefined when neither is set. */
function setting(name: ConfigSetting): string | undefined {
  const fromEnv = process.env[name]?.trim();
  if (fromEnv) return fromEnv;
  const [section, key] = CONFIG_SETTINGS[name];
  return CONFIG[section][key]?.trim() || undefined;
}

function optionalEnv(name: ConfigSetting): string | undefined {
  return setting(name);
}

function readEnv(): RequiredEnv {
  const missing: string[] = [];
  const values: Record<string, string> = {};
  for (const name of REQUIRED_SETTINGS) {
    const value = setting(name);
    if (value === undefined) {
      const [section, key] = CONFIG_SETTINGS[name];
      missing.push(`${name} (or test/live/config.json ${section}.${key})`);
    } else values[name] = value;
  }
  for (const name of REQUIRED_SECRETS) {
    const value = process.env[name]?.trim();
    if (!value) missing.push(`${name} (secret: environment only)`);
    else values[name] = value;
  }
  if (missing.length > 0) {
    // Names only, never a value.
    console.error(`Missing configuration: ${missing.join(", ")}.`);
    process.exit(2);
  }
  return values as RequiredEnv;
}

/** A 32-byte key for `purpose`, derived from the app's authorization key (both steps derive the same one). */
function derivedKey(env: RequiredEnv, purpose: string): Uint8Array {
  const ikm = env.PRIVY_AUTHORIZATION_KEY.replace(/\s/gu, "").replace(
    /^wallet-auth:/u,
    "",
  );
  return new Uint8Array(
    hkdfSync(
      "sha256",
      ikm,
      "canton-privy-sdk",
      `live-devnet-record-time/${purpose}/v1`,
      32,
    ),
  );
}

// ---------------------------------------------------------------------------------------------------------------------
// The participant user's token: OAuth2 client credentials, cached until a minute before it expires

function oauthToken(env: RequiredEnv): () => Promise<string> {
  let cached: { readonly token: string; readonly refreshAtMs: number } | null =
    null;
  return async () => {
    if (cached !== null && Date.now() < cached.refreshAtMs) return cached.token;
    const form = new URLSearchParams({
      grant_type: "client_credentials",
      client_id: env.CANTON_OAUTH_CLIENT_ID,
      client_secret: env.CANTON_OAUTH_CLIENT_SECRET,
    });
    const audience = optionalEnv("CANTON_OAUTH_AUDIENCE");
    if (audience !== undefined) form.set("audience", audience);
    const scope = optionalEnv("CANTON_OAUTH_SCOPE");
    if (scope !== undefined) form.set("scope", scope);
    const response = await fetch(env.CANTON_OAUTH_TOKEN_URL, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form,
      signal: AbortSignal.timeout(30_000),
    });
    // The status only: an OAuth error body can echo the request.
    if (!response.ok)
      throw new ScriptError(
        `The OAuth token endpoint answered ${String(response.status)}.`,
      );
    const body: unknown = await response.json().catch(() => null);
    const token = isObject(body) ? body["access_token"] : undefined;
    const expiresIn = isObject(body) ? body["expires_in"] : undefined;
    if (typeof token !== "string" || !token) {
      throw new ScriptError(
        "The OAuth token endpoint answered no access_token.",
      );
    }
    const lifetimeMs =
      typeof expiresIn === "number" && expiresIn > 0
        ? expiresIn * 1000
        : 5 * 60_000;
    cached = {
      token,
      refreshAtMs: Date.now() + Math.max(lifetimeMs - 60_000, 10_000),
    };
    return token;
  };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

/** DA's Utility Registry operator party: the preapproval's observer (public, read from DA's registry). */
async function registryOperator(): Promise<string> {
  const base = (
    optionalEnv("CANTON_CNTN_REGISTRY_URL") ?? DEFAULT_REGISTRY_URL
  ).replace(/\/+$/u, "");
  const response = await fetch(`${base}/api/utilities/v0/operator`, {
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok)
    throw new ScriptError(`DA's registry answered ${String(response.status)}.`);
  const body: unknown = await response.json().catch(() => null);
  const partyId = isObject(body) ? body["partyId"] : undefined;
  if (typeof partyId !== "string" || !partyId)
    throw new ScriptError("DA's registry named no operator.");
  return partyId;
}

// ---------------------------------------------------------------------------------------------------------------------
// The SDK, loaded after the environment check (so a missing variable exits 2 even before `npm run build`)

async function loadSdk() {
  const [root, server, privyNode, privy] = await Promise.all([
    import("../dist/index.js"),
    import("../dist/server.js"),
    import("../dist/privy-node.js"),
    import("@privy-io/node"),
  ]);
  return { root, server, privyNode, privy };
}
type Sdk = Awaited<ReturnType<typeof loadSdk>>;

/** A failure as observations: the SDK's code, category and outcome, Privy's status and code, Canton's error id. */
function failure(sdk: Sdk, error: unknown, prefix: string): Observed {
  if (sdk.root.isCantonPrivyError(error)) {
    const { privyStatus, privyCode, hint } = error.safeContext;
    return {
      [`${prefix}Code`]: error.code,
      [`${prefix}Category`]: error.category,
      [`${prefix}Outcome`]: error.outcome,
      [`${prefix}PrivyStatus`]:
        typeof privyStatus === "number" ? privyStatus : null,
      ...(typeof privyCode === "string"
        ? { [`${prefix}PrivyCode`]: privyCode }
        : {}),
      ...(typeof hint === "string" ? { [`${prefix}Hint`]: hint } : {}),
      ...(error.cantonErrorId
        ? { [`${prefix}CantonErrorId`]: error.cantonErrorId }
        : {}),
    };
  }
  if (error instanceof ScriptError)
    return { [`${prefix}Error`]: error.message };
  const status =
    isObject(error) && typeof error["status"] === "number"
      ? error["status"]
      : null;
  return {
    [`${prefix}Code`]: "NOT_A_CANTON_PRIVY_ERROR",
    [`${prefix}Name`]: error instanceof Error ? error.name : typeof error,
    [`${prefix}HttpStatus`]: status,
  };
}

async function attempt<T>(
  sdk: Sdk,
  observed: Observed,
  prefix: string,
  step: () => Promise<T>,
): Promise<T | undefined> {
  try {
    return await step();
  } catch (error) {
    Object.assign(observed, failure(sdk, error, prefix));
    return undefined;
  }
}

function statusFields(
  status: CantonPrivyOrganizationStatus,
  prefix: string,
  observed: Observed,
): void {
  observed[`${prefix}State`] = status.state;
  if (status.state === "pending") {
    observed[`${prefix}Approvals`] =
      `${String(status.approvals)}/${String(status.required)}`;
    observed[`${prefix}ExpiresAtMs`] = status.expiresAtMs;
  } else if (status.state === "executed" && status.kind === "transaction") {
    observed[`${prefix}UpdateId`] = status.updateId;
    observed[`${prefix}CommandId`] = status.commandId;
    observed[`${prefix}CompletionOffset`] = status.completionOffset;
  } else if (status.state === "executed" && status.kind === "party") {
    observed[`${prefix}PartyId`] = status.partyId;
    observed[`${prefix}PartyOutcome`] = status.outcome;
  } else if (
    status.state === "rejected" ||
    status.state === "expired" ||
    status.state === "failed"
  ) {
    observed[`${prefix}Code`] = status.code;
  }
}

/**
 * The organization, on a server built the same way by both steps: the participant through the SDK's own fetch
 * transport, Privy through the app's client and key, an in-memory replay store (one process per step; the ledger's
 * command deduplication guards the execute), and a policy that lets this script's one caller propose and approve, with
 * the app's key only, this organization's party and its CNTN preapproval for the issuer, nothing else.
 */
async function organization(
  sdk: Sdk,
  env: RequiredEnv,
  state: {
    readonly runId: string;
    readonly keyQuorum: PrivyKeyQuorumOwner;
    readonly policyId: string;
    readonly partyHint: string;
    readonly partyId: string | null;
    readonly publicKeyDer: string | null;
  },
): Promise<CantonPrivyOrganization<Caller>> {
  const issuer = env.CANTON_CNTN_ISSUER_PARTY;
  const actions = sdk.server.cantonPrivyOrganizationTokenActions({
    "preapproval.create": ({ partyId, command }) =>
      command.receiver === partyId && command.instrumentAdmin === issuer,
  });
  const client = new sdk.privy.PrivyClient({
    appId: env.PRIVY_APP_ID,
    appSecret: env.PRIVY_APP_SECRET,
  });
  const synchronizerId = optionalEnv("CANTON_SYNCHRONIZER_ID");
  const server = await sdk.server.createCantonPrivyServer<Caller>({
    ledgerApi: sdk.server.createLedgerApiFetch({
      url: env.CANTON_LEDGER_API_URL,
      token: oauthToken(env),
    }),
    userId: env.CANTON_LEDGER_USER_ID,
    ...(synchronizerId !== undefined ? { synchronizerId } : {}),
    audience: AUDIENCE,
    networkId: NETWORK_ID,
    secret: derivedKey(env, "binding"),
    privy: sdk.privyNode.privyServerWallets(client, {
      authorizationKey: env.PRIVY_AUTHORIZATION_KEY,
      appId: env.PRIVY_APP_ID,
    }),
    replayStore: sdk.server.createInMemoryCantonPrivyReplayStore(),
    organization: { keyQuorum: () => state.keyQuorum, maxTtlMs: DAY_MS },
    policy: {
      // No route is mounted: only the organization facade acts, in process.
      writes: () => false,
      // The organization's own party and key only, marked as an organization's so the actor hook is always asked.
      account: async (_caller, claimed) =>
        state.partyId !== null &&
        claimed.partyId === state.partyId &&
        claimed.publicKeyDer === state.publicKeyDer
          ? { ...claimed, organization: true }
          : null,
      commands: actions.commandPolicy(),
      organization: {
        // The app's key is the quorum: it proposes and approves the party and the transaction, nothing else.
        actor: (input) =>
          (input.kind === "transaction" || input.kind === "party") &&
          input.caller.subject === SUBJECT &&
          (input.approver === undefined ||
            input.approver.kind === "authorization-key"),
      },
    },
  });
  return server.organization({
    wallet: {
      resourceKey: `cpsdk-ci/${CHECK}/${state.runId}`,
      displayName: `cpsdk-ci-${CHECK}`,
      keyQuorum: state.keyQuorum,
      policy: actions.walletPolicy({
        id: `cpsdk-ci-${CHECK}`,
        privyPolicyIds: [state.policyId],
        partyHint: state.partyHint,
        partyId: state.partyId,
      }),
    },
    ...(state.partyId !== null ? { partyId: state.partyId } : {}),
    actions: actions.actions,
    auth: { subject: SUBJECT },
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// The state file

function writeState(env: RequiredEnv, path: string, state: RunState): void {
  const body = Buffer.from(JSON.stringify(state)).toString("base64url");
  const mac = createHmac("sha256", derivedKey(env, "state"))
    .update(body)
    .digest("base64url");
  const file: StateFile = { body, mac };
  writeFileSync(path, `${JSON.stringify(file)}\n`, { mode: 0o600 });
}

function readState(env: RequiredEnv, path: string): RunState {
  let file: unknown;
  try {
    file = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    throw new ScriptError("The state file is missing or not JSON.");
  }
  const body = isObject(file) ? file["body"] : undefined;
  const mac = isObject(file) ? file["mac"] : undefined;
  if (typeof body !== "string" || typeof mac !== "string")
    throw new ScriptError("The state file is malformed.");
  const expected = createHmac("sha256", derivedKey(env, "state"))
    .update(body)
    .digest();
  const given = Buffer.from(mac, "base64url");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
    throw new ScriptError(
      "The state file does not verify under this PRIVY_AUTHORIZATION_KEY.",
    );
  }
  const state = JSON.parse(
    Buffer.from(body, "base64url").toString("utf8"),
  ) as RunState;
  if (
    state.v !== 1 ||
    state.check !== CHECK ||
    state.networkId !== NETWORK_ID
  ) {
    throw new ScriptError("The state file is not this check's.");
  }
  return state;
}

// ---------------------------------------------------------------------------------------------------------------------
// Steps

async function propose(
  sdk: Sdk,
  env: RequiredEnv,
  statePath: string,
): Promise<boolean> {
  const runId = randomBytes(4).toString("hex");
  const observed: Observed = { runId };
  const appKey = await attempt(sdk, observed, "appKey", () =>
    sdk.privyNode.privyNodeAuthorizationKey({
      keyRef: "app",
      privateKey: env.PRIVY_AUTHORIZATION_KEY,
    }),
  );
  if (!appKey) return report("propose", false, observed);
  const client = new sdk.privy.PrivyClient({
    appId: env.PRIVY_APP_ID,
    appSecret: env.PRIVY_APP_SECRET,
  });
  const fixture = await attempt(sdk, observed, "quorum", () =>
    sdk.privyNode.createPrivyNodeOrganizationQuorum({
      client: client,
      userIds: [],
      includeAppKey: { publicKeyDer: appKey.publicKeyDer },
      threshold: 1,
      organizationId: `cpsdk-ci-rtt-${runId}`,
      displayName: `cpsdk-ci-${CHECK}`,
      policyName: `cpsdk-ci-${CHECK}-${runId}`,
    }),
  );
  if (!fixture) return report("propose", false, observed);
  observed.keyQuorumId = fixture.keyQuorum.keyQuorumId;
  observed.policyId = fixture.policyId;
  const partyHint = `cpsdk-ci-rtt-${runId}`;
  const base = {
    runId,
    keyQuorum: fixture.keyQuorum,
    policyId: fixture.policyId,
    partyHint,
  };

  const wallet = await attempt(sdk, observed, "wallet", async () => {
    const org = await organization(sdk, env, {
      ...base,
      partyId: null,
      publicKeyDer: null,
    });
    return org.createWallet();
  });
  if (!wallet) return report("propose", false, observed);
  const expectedPartyId = `${partyHint}::${wallet.publicKeyFingerprint}`;
  observed.walletId = wallet.walletId;
  observed.expectedPartyId = expectedPartyId;
  const partyState = {
    ...base,
    partyId: expectedPartyId,
    publicKeyDer: wallet.publicKeyDer,
  };

  const party = await attempt(sdk, observed, "party", async () => {
    const org = await organization(sdk, env, partyState);
    const ticket = await org.propose({ kind: "party", partyHint });
    observed.partyIntentId = ticket.intentId;
    const approved = await org.approve(ticket, { authorizationKey: true });
    statusFields(approved, "partyApprove", observed);
    const settled =
      approved.state === "pending" ? await org.status(ticket) : approved;
    statusFields(settled, "party", observed);
    return settled;
  });
  if (!party || party.state !== "executed" || party.kind !== "party")
    return report("propose", false, observed);
  // From here on, the party the ledger allocated.
  const partyId = party.partyId;
  observed.partyId = partyId;
  observed.partyIdAsExpected = partyId === expectedPartyId;
  const state = { ...partyState, partyId };

  const proposed = await attempt(sdk, observed, "transaction", async () => {
    const operator = await registryOperator();
    const instrumentAdmin = env.CANTON_CNTN_ISSUER_PARTY;
    const submission = sdk.root.buildCntnRegistryCommand({
      type: "preapproval.create",
      partyId,
      operator,
      instrumentAdmin,
      instrumentIds: [CNTN_INSTRUMENT_ID],
    });
    const org = await organization(sdk, env, state);
    const proposedAtMs = Date.now();
    const ticket = await org.propose({
      kind: "transaction",
      action: {
        type: "preapproval.create",
        instrumentAdmin,
        instrumentIds: [CNTN_INSTRUMENT_ID],
      },
      submission,
      ttlMs: DAY_MS,
    });
    observed.transactionIntentId = ticket.intentId;
    observed.proposedAtMs = proposedAtMs;
    const status = await org.status(ticket);
    statusFields(status, "transaction", observed);
    return { status, ticket, proposedAtMs };
  });
  if (!proposed || proposed.status.state !== "pending")
    return report("propose", false, observed);
  const { ticket, proposedAtMs } = proposed;
  const expiresAtMs = proposed.status.expiresAtMs;
  observed.approveFromMs = proposedAtMs + MIN_AGE_MS;
  observed.approveUntilMs = proposedAtMs + MAX_AGE_MS;
  writeState(env, statePath, {
    v: 1,
    check: CHECK,
    networkId: NETWORK_ID,
    runId,
    keyQuorum: fixture.keyQuorum,
    policyId: fixture.policyId,
    walletId: wallet.walletId,
    publicKeyDer: wallet.publicKeyDer,
    partyHint,
    partyId,
    proposedAtMs,
    expiresAtMs,
    ticket,
  });
  return report("propose", true, observed, [
    "Step 1 passes when the party is allocated and the 24-hour transaction is pending (0/1 approvals).",
    `Approve between approveFromMs and approveUntilMs (${new Date(proposedAtMs + MIN_AGE_MS).toISOString()} to ${new Date(proposedAtMs + MAX_AGE_MS).toISOString()}).`,
  ]);
}

/** true passed, false failed, null not run (outside the window). */
async function approve(
  sdk: Sdk,
  env: RequiredEnv,
  statePath: string,
): Promise<boolean | null> {
  const observed: Observed = {};
  let state: RunState;
  try {
    state = readState(env, statePath);
  } catch (error) {
    Object.assign(observed, failure(sdk, error, "state"));
    return report("approve", false, observed);
  }
  Object.assign(observed, {
    runId: state.runId,
    keyQuorumId: state.keyQuorum.keyQuorumId,
    walletId: state.walletId,
    partyId: state.partyId,
    transactionIntentId: state.ticket.intentId,
    proposedAtMs: state.proposedAtMs,
  });
  const ageMs = Date.now() - state.proposedAtMs;
  observed.ageHours = Math.round((ageMs / HOUR_MS) * 100) / 100;
  if (ageMs < MIN_AGE_MS || ageMs > MAX_AGE_MS) {
    report("approve", false, observed, [
      `Not run: the proposal is ${String(observed.ageHours)} h old, outside the 23h to 23h50m window. It is left to expire.`,
    ]);
    return null;
  }
  const result = await attempt(sdk, observed, "approve", async () => {
    const org = await organization(sdk, env, state);
    const before = await org.status(state.ticket);
    statusFields(before, "before", observed);
    // Only an approval this call makes has a known time; a decided ticket is reported, and does not pass.
    observed.approvedByThisCall = before.state === "pending";
    if (before.state !== "pending") return before;
    const approvedAtMs = Date.now();
    observed.approvedAtMs = approvedAtMs;
    observed.elapsedHours =
      Math.round(((approvedAtMs - state.proposedAtMs) / HOUR_MS) * 100) / 100;
    const approved = await org.approve(state.ticket, {
      authorizationKey: true,
    });
    statusFields(approved, "approve", observed);
    const settled =
      approved.state === "pending" ? await org.status(state.ticket) : approved;
    statusFields(settled, "after", observed);
    return settled;
  });
  const executed = result?.state === "executed";
  observed.executed = executed;
  return report(
    "approve",
    executed && observed.approvedByThisCall === true,
    observed,
    [
      "Passes when the transaction executed (afterState executed, with an updateId) on an approval 23h to 23h50m after it was proposed.",
      "afterState failed or expired: read afterCode and approveCode (a Canton refusal past the tolerance names its error id).",
    ],
  );
}

function report(
  step: string,
  passed: boolean,
  observed: Observed,
  notes: readonly string[] = [],
): boolean {
  const result = { check: CHECK, step, passed, observed, notes };
  console.log(JSON.stringify(result, null, 2));
  const summary = process.env["GITHUB_STEP_SUMMARY"];
  if (summary) {
    appendFileSync(
      summary,
      `### ${CHECK} ${step}: ${passed ? "passed" : "not passed"}\n\n\`\`\`json\n${JSON.stringify(result, null, 2)}\n\`\`\`\n\n`,
    );
  }
  return passed;
}

const { step, statePath } = readArgs();
const env = readEnv();
const sdk = await loadSdk();
if (step === "propose") {
  process.exit((await propose(sdk, env, statePath)) ? 0 : 1);
} else {
  const passed = await approve(sdk, env, statePath);
  process.exit(passed === null ? 3 : passed ? 0 : 1);
}
