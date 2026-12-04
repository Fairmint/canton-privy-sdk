#!/usr/bin/env node
/**
 * Live check: does a party-onboarding topology generated for a CRYPTO_KEY_FORMAT_RAW Ed25519 key survive on a real
 * participant? canton-protocol's `verifyPartyOnboardingTopology` accepts only a DER SubjectPublicKeyInfo key in the
 * transaction (format 4); this records what Canton DevNet's validator participant does with a raw key, so
 * canton-protocol knows whether to accept RAW (handoff 02, deliverable 3). Run from `.github/workflows/live-devnet.yml`
 * (weekly and on demand); one run answers the question, the weekly run notices a change. No Privy and no human login:
 * the participant user's OAuth2 client credentials only.
 *
 * For each key variant, RAW first, then DER as the control (the SDK's own path, so a refusal of both says the run, not
 * the key format, failed), with a fresh Ed25519 key made for the run and never kept:
 *
 *   1. generate-topology (`/v2/parties/external/generate-topology`) for the party `privy-live-<raw|der>key-<UTC stamp>`
 *      on this participant alone, the key in the variant's format. A refusal is recorded (HTTP status, Canton error
 *      id) and ends the variant.
 *   2. The answer, read with canton-protocol: whether the party is `hint::fingerprint` of the key, the key's format and
 *      bytes as the transaction stores them (`decodePartyToParticipantTransaction`: `storedKeyFormatName` RAW or
 *      DER_X509_SUBJECT_PUBLIC_KEY_INFO, `storedKeyBytes` raw or der-spki), whether `computeTopologyMultiHash` equals the
 *      participant's multi-hash, and what `verifyPartyOnboardingTopology` answers with the raw key as the expectation.
 *   3. When the multi-hash matches, the key signs it (raw Ed25519 of the multi-hash bytes) and the party is allocated
 *      (`/v2/parties/external/allocate`, no `userId`: no user gets rights over the party). A refusal is recorded; an
 *      answer that does not name the signed party is not an allocation.
 *   4. The party read back (`GET /v2/parties/{party}`, polled for up to a minute while topology settles): listed, and
 *      local. Only a 404 or `PARTY_NOT_FOUND` is "not listed yet"; another failure is recorded, and a blocked one makes
 *      the run blocked. A topology transaction is stored as signed, so what step 2 decoded is what the participant
 *      keeps.
 *
 * The check passes when the DER control allocated and was read back, and every variant got an answer (generated or refused, allocated or
 * refused): the RAW outcome is an observation, read from the report (`rawGenerated`, `rawStoredKeyFormatName`,
 * `rawProtocolVerify`, `rawAllocated`, `rawListed`), not a pass condition.
 *
 * Run it locally (Node 22.12+ with --experimental-strip-types):
 *
 *   npm install --package-lock=false
 *   export CANTON_OAUTH_CLIENT_SECRET=...
 *   node --experimental-strip-types scripts/live-devnet-raw-key.ts
 *
 * Configuration, as scripts/live-devnet-record-time.ts reads it (test/live/config.json, or the environment variable of
 * the same setting): CANTON_LEDGER_API_URL, CANTON_OAUTH_TOKEN_URL, CANTON_OAUTH_CLIENT_ID; optional
 * CANTON_OAUTH_AUDIENCE, CANTON_OAUTH_SCOPE, CANTON_SYNCHRONIZER_ID (default: the participant's one connected
 * synchronizer). Secret, environment only: CANTON_OAUTH_CLIENT_SECRET. The parties are DevNet test parties made for the
 * run; their ids are printed (public, made here) and never belong in the repository.
 *
 * Prints statuses, Canton error ids, canton-protocol codes, ids and booleans only: never a token, a key, a signature or a
 * response body. Exit codes as scripts/live-devnet-shared.ts: 0 passed, 1 failed, 2 missing configuration, 4 blocked.
 */
import { generateKeyPairSync, sign } from "node:crypto";

import {
  allocateBody,
  generateTopologyBody,
  partyHint,
  publicKeyForms,
  readGeneratedTopology,
  type KeyVariant,
} from "./live-devnet-raw-key-topology.ts";
import {
  allocatedPartyMatches,
  readPartyBack,
  resolveSynchronizer,
} from "./live-devnet-raw-key-ledger.ts";
import {
  BLOCKED_NOTE,
  EXIT_BLOCKED,
  EXIT_FAILED,
  EXIT_PASSED,
  createLedgerClient,
  createOAuthToken,
  isBlocked,
  loadConfigFile,
  preflight,
  readRequired,
  report,
  requestObserved,
  setting,
  type LedgerClient,
  type OAuthToken,
  type Observed,
} from "./live-devnet-shared.ts";

const CHECK = "raw-key-topology";
const VARIANTS: readonly KeyVariant[] = ["RAW", "DER"];
const READ_BACK_TIMEOUT_MS = 60_000;
const READ_BACK_INTERVAL_MS = 3_000;

/** One variant's outcome: whether it got an answer at each step, and whether the participant allocated the party. */
interface VariantOutcome {
  readonly answered: boolean;
  readonly allocated: boolean;
  /** The allocated party was read back, listed by the participant. */
  readonly listed: boolean;
  readonly blocked: boolean;
}

/** The raw 32-byte public key and a signer of a fresh Ed25519 key, never written anywhere. */
function freshKey(): {
  readonly rawPublicKey: Uint8Array;
  readonly sign: (message: Uint8Array) => string;
} {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  return {
    // The DER SubjectPublicKeyInfo of an Ed25519 key is a 12-byte header and the 32-byte key.
    rawPublicKey: new Uint8Array(spki.subarray(spki.length - 32)),
    sign: (message) => sign(null, message, privateKey).toString("base64"),
  };
}

function hexToBytes(hex: string): Uint8Array {
  return Uint8Array.from(hex.match(/../gu) ?? [], (pair) =>
    Number.parseInt(pair, 16),
  );
}

async function runVariant(
  ledger: LedgerClient,
  oauth: OAuthToken,
  input: {
    readonly variant: KeyVariant;
    readonly synchronizerId: string;
    readonly participantUid: string;
    readonly nowMs: number;
  },
  observed: Observed,
): Promise<VariantOutcome> {
  const prefix = input.variant.toLowerCase();
  const put = (fields: Observed) => {
    for (const [name, value] of Object.entries(fields)) {
      observed[`${prefix}${name.charAt(0).toUpperCase()}${name.slice(1)}`] =
        value;
    }
  };
  const key = freshKey();
  const forms = publicKeyForms(key.rawPublicKey);
  const hint = partyHint(input.variant, input.nowMs);
  put({ partyHint: hint, fingerprint: forms.fingerprint });

  let answer: unknown;
  try {
    answer = await ledger.request(
      "POST",
      "/v2/parties/external/generate-topology",
      generateTopologyBody({
        synchronizerId: input.synchronizerId,
        partyHint: hint,
        rawPublicKey: key.rawPublicKey,
        variant: input.variant,
      }),
    );
  } catch (error) {
    put({ generated: false, ...requestObserved(error, oauth, "generate") });
    const blocked = isBlocked(error, oauth);
    // A refusal with a status is an answer (the participant does not take this format); no status is not.
    return {
      answered: !blocked && observed[`${prefix}GenerateHttpStatus`] != null,
      allocated: false,
      listed: false,
      blocked,
    };
  }
  put({ generated: true });
  const reading = readGeneratedTopology(answer, {
    variant: input.variant,
    partyHint: hint,
    rawPublicKey: key.rawPublicKey,
    participantUid: input.participantUid,
  });
  put(reading.observed);
  if (reading.multiHashHex === null || reading.partyId === null) {
    // Nothing is signed that canton-protocol could not recompute: the mismatch is the finding.
    return { answered: true, allocated: false, listed: false, blocked: false };
  }
  put({ partyId: reading.partyId });

  let allocated: unknown;
  try {
    allocated = await ledger.request(
      "POST",
      "/v2/parties/external/allocate",
      allocateBody({
        synchronizerId: input.synchronizerId,
        topologyTransactions: reading.topologyTransactions,
        signatureBase64: key.sign(hexToBytes(reading.multiHashHex)),
        publicKeyFingerprint: forms.fingerprint,
      }),
    );
  } catch (error) {
    put({ allocated: false, ...requestObserved(error, oauth, "allocate") });
    const blocked = isBlocked(error, oauth);
    return {
      answered: !blocked && observed[`${prefix}AllocateHttpStatus`] != null,
      allocated: false,
      listed: false,
      blocked,
    };
  }
  // A 2xx counts only when it names the party that was signed (as the SDK's party port requires).
  if (!allocatedPartyMatches(allocated, reading.partyId)) {
    put({ allocated: false, allocatedPartyIdAsGenerated: false });
    return { answered: true, allocated: false, listed: false, blocked: false };
  }
  put({ allocated: true, allocatedPartyIdAsGenerated: true });

  const read = await readPartyBack(ledger, oauth, reading.partyId, {
    timeoutMs: READ_BACK_TIMEOUT_MS,
    intervalMs: READ_BACK_INTERVAL_MS,
  });
  put({
    listed: read.listed,
    isLocal: read.isLocal,
    ...(read.failure ?? {}),
  });
  return {
    answered: true,
    allocated: true,
    listed: read.listed,
    blocked: read.blocked,
  };
}

async function main(): Promise<number> {
  const config = loadConfigFile();
  const env = readRequired(
    config,
    [
      "CANTON_LEDGER_API_URL",
      "CANTON_OAUTH_TOKEN_URL",
      "CANTON_OAUTH_CLIENT_ID",
    ] as const,
    ["CANTON_OAUTH_CLIENT_SECRET"] as const,
  );
  const oauth = createOAuthToken({
    tokenUrl: env.CANTON_OAUTH_TOKEN_URL,
    clientId: env.CANTON_OAUTH_CLIENT_ID,
    clientSecret: env.CANTON_OAUTH_CLIENT_SECRET,
    audience: setting("CANTON_OAUTH_AUDIENCE", config),
    scope: setting("CANTON_OAUTH_SCOPE", config),
  });
  const ledger = createLedgerClient(env.CANTON_LEDGER_API_URL, oauth);
  const observed: Observed = {};

  const checked = await preflight(ledger, oauth);
  if (!checked.ok) {
    Object.assign(observed, checked.observed);
    report(
      CHECK,
      "run",
      false,
      observed,
      checked.blocked ? [BLOCKED_NOTE] : [],
    );
    return checked.blocked ? EXIT_BLOCKED : EXIT_FAILED;
  }
  observed["participantId"] = checked.participantId;

  const synchronizer = await resolveSynchronizer(
    ledger,
    oauth,
    setting("CANTON_SYNCHRONIZER_ID", config),
  );
  if (!synchronizer.ok) {
    Object.assign(observed, synchronizer.observed);
    report(
      CHECK,
      "run",
      false,
      observed,
      synchronizer.blocked ? [BLOCKED_NOTE] : [],
    );
    return synchronizer.blocked ? EXIT_BLOCKED : EXIT_FAILED;
  }
  const { synchronizerId } = synchronizer;
  observed["synchronizerId"] = synchronizerId;

  const nowMs = Date.now();
  const outcomes = new Map<KeyVariant, VariantOutcome>();
  for (const variant of VARIANTS) {
    outcomes.set(
      variant,
      await runVariant(
        ledger,
        oauth,
        {
          variant,
          synchronizerId,
          participantUid: checked.participantId,
          nowMs,
        },
        observed,
      ),
    );
  }
  const blocked = [...outcomes.values()].some((outcome) => outcome.blocked);
  const passed =
    !blocked &&
    outcomes.get("DER")?.allocated === true &&
    outcomes.get("DER")?.listed === true &&
    [...outcomes.values()].every((outcome) => outcome.answered);
  report(CHECK, "run", passed, observed, [
    "Passes when the DER control allocated (the answer naming its party) and was read back, and the RAW variant got an answer; the RAW result is an observation.",
    "RAW accepted by the participant: rawGenerated and rawAllocated true, rawListed true. Its stored key: rawStoredKeyFormatName (RAW, or DER_X509_SUBJECT_PUBLIC_KEY_INFO when the participant converted it) and rawStoredKeyBytes.",
    "canton-protocol: rawMultiHashMatches (computeTopologyMultiHash equals the participant's) and rawProtocolVerify (verifyPartyOnboardingTopology with the raw key: ok, or code:field).",
    "RAW refused: rawGenerateHttpStatus and rawGenerateCantonErrorId, or rawAllocateHttpStatus and rawAllocateCantonErrorId.",
    ...(blocked ? [BLOCKED_NOTE] : []),
  ]);
  return blocked ? EXIT_BLOCKED : passed ? EXIT_PASSED : EXIT_FAILED;
}

process.exit(await main());
