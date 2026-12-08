/**
 * The pure part of the LocalNet record-time check (`localnet-record-time.ts`): its settings, its cases, how it reads an
 * outcome and the LocalNet ledger token. No I/O, so `recordTime.test.ts` covers it without a network.
 */
import { createHmac } from "node:crypto";

/** The ledger's own error ids for a late execute. */
export const PREPARATION_TIME_OUT_OF_BOUND =
  "LOCAL_VERDICT_PREPARATION_TIME_OUT_OF_BOUND";
export const MAX_RECORD_TIME_EXCEEDED =
  "LOCAL_VERDICT_MAX_RECORD_TIME_EXCEEDED";

/** How late a timer may fire before the case did not test what it says (seconds). */
export const TIMER_MARGIN_S = 15;

export interface RecordTimeSettings {
  readonly ledgerApiUrl: string;
  readonly ledgerUserId: string;
  readonly ledgerAudience: string;
  /** LocalNet's shared-secret mode signs the participant user's token with it. Public: LocalNet's default is `unsafe`. */
  readonly ledgerSharedSecret: string;
  /** The synchronizer's preparationTimeRecordTimeTolerance, as the LocalNet override sets it (seconds). */
  readonly toleranceS: number;
  /** When the second approval lands in the inside case (seconds after the proposal). */
  readonly insideS: number;
  /** When the second approval lands in the outside case (seconds after the proposal). */
  readonly outsideS: number;
}

export class SettingsError extends Error {
  override readonly name = "SettingsError";
}

function seconds(
  env: Readonly<Record<string, string | undefined>>,
  name: string,
  fallback: number,
): number {
  const raw = env[name]?.trim();
  if (raw === undefined || raw === "") return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) {
    throw new SettingsError(
      `${name} must be a positive whole number of seconds`,
    );
  }
  return value;
}

function text(
  env: Readonly<Record<string, string | undefined>>,
  name: string,
  fallback: string,
): string {
  const raw = env[name]?.trim();
  return raw === undefined || raw === "" ? fallback : raw;
}

/**
 * The V3/V4 cases: a 90-second lifetime approved at 60 s, and a 60-second one approved at 75 s through a server whose
 * clock lags 90 s, so the SDK still thinks the operation is open. Its expiry (and the signed maxRecordTime) is set
 * just before the prepare request, so the lagged server still sees it open while the prepare and the approval's ledger
 * reads take under 75 s together (a few seconds on LocalNet). Its binding token, issued when the prepare answers, is
 * then 15 s in that server's future: inside the 30 s the SDK allows, whatever the timings, so the lag cannot grow much.
 */
const LATE_SCHEME_BEFORE = { ttlS: 90, approveAfterS: 60 } as const;
const LATE_SCHEME_AFTER = { ttlS: 60, approveAfterS: 75, lagS: 90 } as const;

/**
 * Reads the settings, with LocalNet's defaults, and refuses a set whose cases would not test what they say: every
 * approval but the outside one lands inside the tolerance, and the outside one after it, each by more than the timer
 * margin.
 */
export function readRecordTimeSettings(
  env: Readonly<Record<string, string | undefined>>,
): RecordTimeSettings {
  const toleranceS = seconds(env, "TOLERANCE_S", 180);
  const insideS = seconds(env, "INSIDE_S", 120);
  const outsideS = seconds(env, "OUTSIDE_S", toleranceS + 45);
  const latestInside = Math.max(insideS, LATE_SCHEME_AFTER.approveAfterS);
  if (latestInside + TIMER_MARGIN_S >= toleranceS) {
    throw new SettingsError(
      `TOLERANCE_S must be more than ${String(latestInside + TIMER_MARGIN_S)} s (INSIDE_S and the V3 cases approve inside it)`,
    );
  }
  if (outsideS <= toleranceS + TIMER_MARGIN_S) {
    throw new SettingsError(
      `OUTSIDE_S must be more than TOLERANCE_S + ${String(TIMER_MARGIN_S)} s`,
    );
  }
  return {
    ledgerApiUrl: text(env, "LEDGER_API_URL", "http://localhost:3975").replace(
      /\/+$/u,
      "",
    ),
    ledgerUserId: text(env, "LEDGER_USER_ID", "ledger-api-user"),
    ledgerAudience: text(
      env,
      "LEDGER_AUDIENCE",
      "https://canton.network.global",
    ),
    ledgerSharedSecret: text(env, "LEDGER_SHARED_SECRET", "unsafe"),
    toleranceS,
    insideS,
    outsideS,
  };
}

export type CaseScheme =
  | "HASHING_SCHEME_VERSION_V2"
  | "HASHING_SCHEME_VERSION_V3"
  | "HASHING_SCHEME_VERSION_V4";

export type CaseExpectation =
  | { readonly kind: "executed" }
  | { readonly kind: "refused"; readonly cantonErrorId: string };

export interface RecordTimeCase {
  readonly name: string;
  readonly scheme: CaseScheme;
  /** The proposal's lifetime (the SDK's expiry, and under V3/V4 the signed maxRecordTime). */
  readonly ttlMs: number;
  /** When the second member approves, after the proposal. */
  readonly approveAfterS: number;
  /** How far the approving server's clock lags, so the SDK still thinks an expired proposal is open. */
  readonly approverLagMs: number;
  readonly expect: CaseExpectation;
}

/** Every case. V2 signs no maxRecordTime, so the tolerance alone bounds it; V3 and V4 sign one, which the ledger checks. */
export function recordTimeCases(
  settings: RecordTimeSettings,
): readonly RecordTimeCase[] {
  // V2's lifetime outlasts the outside approval, so only the ledger can refuse it.
  const v2TtlMs = Math.max(15 * 60, settings.outsideS + 120) * 1000;
  const late = (scheme: CaseScheme, tag: string): readonly RecordTimeCase[] => [
    {
      name: `${tag}-before`,
      scheme,
      ttlMs: LATE_SCHEME_BEFORE.ttlS * 1000,
      approveAfterS: LATE_SCHEME_BEFORE.approveAfterS,
      approverLagMs: 0,
      expect: { kind: "executed" },
    },
    {
      name: `${tag}-after`,
      scheme,
      ttlMs: LATE_SCHEME_AFTER.ttlS * 1000,
      approveAfterS: LATE_SCHEME_AFTER.approveAfterS,
      approverLagMs: LATE_SCHEME_AFTER.lagS * 1000,
      expect: { kind: "refused", cantonErrorId: MAX_RECORD_TIME_EXCEEDED },
    },
  ];
  return [
    {
      name: "v2-inside",
      scheme: "HASHING_SCHEME_VERSION_V2",
      ttlMs: v2TtlMs,
      approveAfterS: settings.insideS,
      approverLagMs: 0,
      expect: { kind: "executed" },
    },
    {
      name: "v2-outside",
      scheme: "HASHING_SCHEME_VERSION_V2",
      ttlMs: v2TtlMs,
      approveAfterS: settings.outsideS,
      approverLagMs: 0,
      expect: {
        kind: "refused",
        cantonErrorId: PREPARATION_TIME_OUT_OF_BOUND,
      },
    },
    ...late("HASHING_SCHEME_VERSION_V3", "v3"),
    ...late("HASHING_SCHEME_VERSION_V4", "v4"),
  ];
}

/** What the second approval did: executed (with its update id), or the Canton error ids the server reported. */
export interface CaseObservation {
  readonly elapsedS: number;
  readonly updateId: string | null;
  readonly cantonErrorIds: readonly string[];
}

export type CaseVerdict =
  | { readonly result: "pass"; readonly detail: string }
  | { readonly result: "fail"; readonly detail: string }
  | { readonly result: "not-run"; readonly detail: string };

/**
 * Reads one case's outcome. The SDK reports a late execute's refusal as `-32002` (outcome unknown: the participant
 * answers it as contention, not a definite answer), so a refusal is read from the server's `onError` Canton error id.
 */
export function judgeCase(
  testCase: RecordTimeCase,
  observed: CaseObservation,
): CaseVerdict {
  const late = observed.elapsedS - testCase.approveAfterS;
  if (late > TIMER_MARGIN_S) {
    return {
      result: "not-run",
      detail: `approved ${observed.elapsedS.toFixed(1)} s after the proposal, ${late.toFixed(1)} s after its time`,
    };
  }
  const seen =
    observed.updateId !== null
      ? `executed (update ${observed.updateId})`
      : `not executed, Canton error ids [${observed.cantonErrorIds.join(", ")}]`;
  const expect = testCase.expect;
  if (expect.kind === "executed") {
    return observed.updateId !== null
      ? { result: "pass", detail: seen }
      : { result: "fail", detail: `expected executed; ${seen}` };
  }
  if (observed.cantonErrorIds.includes(expect.cantonErrorId)) {
    return { result: "pass", detail: `refused: ${expect.cantonErrorId}` };
  }
  const hint =
    observed.updateId !== null &&
    expect.cantonErrorId === PREPARATION_TIME_OUT_OF_BOUND
      ? " (the LocalNet tolerance was not lowered: is the compose override applied?)"
      : "";
  return {
    result: "fail",
    detail: `expected ${expect.cantonErrorId}; ${seen}${hint}`,
  };
}

/** The run's exit code: 1 on any failure, else 3 when a case did not run as planned, else 0. */
export function exitCode(verdicts: readonly CaseVerdict[]): 0 | 1 | 3 {
  if (verdicts.some((v) => v.result === "fail")) return 1;
  if (verdicts.some((v) => v.result === "not-run")) return 3;
  return 0;
}

function base64url(input: string | Buffer): string {
  return Buffer.from(input).toString("base64url");
}

/** LocalNet's shared-secret mode: an HS256 token the participant accepts for the settings' user. */
export function localnetLedgerToken(
  settings: RecordTimeSettings,
  nowS: number,
): string {
  const header = base64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64url(
    JSON.stringify({
      sub: settings.ledgerUserId,
      aud: settings.ledgerAudience,
      iat: nowS,
      exp: nowS + 3600,
    }),
  );
  const signature = createHmac("sha256", settings.ledgerSharedSecret)
    .update(`${header}.${payload}`)
    .digest();
  return `${header}.${payload}.${base64url(signature)}`;
}
