/**
 * The record-time check, on a Canton LocalNet: how late a prepared transaction may still execute, through the SDK's
 * organization flow (a proposal two members approve). Each case is timed from the prepare that fixed its preparation
 * time, and its approval from the execute it sent.
 *
 * The SDK caps a prepared transaction's lifetime at 24 hours (`MAX_PREPARED_TTL_MS`, `ORGANIZATION_MAX_TTL_MS`), on the
 * assumption that the synchronizer's preparationTimeRecordTimeTolerance (Splice's default: 24 hours) bounds it. This
 * check shows it at minute scale: LocalNet runs with the tolerance lowered to `TOLERANCE_S`
 * (`.github/localnet/record-time.compose.yaml`), and a 2-of-2 organization's second member approves at set times.
 *
 *   v2-inside    V2, Bob approves INSIDE_S after the proposal (inside the tolerance)   -> executed
 *   v2-outside   V2, Bob approves OUTSIDE_S after it; the SDK's own expiry is later     -> PREPARATION_TIME_OUT_OF_BOUND
 *   v3/v4-before V3 or V4, 90 s lifetime, Bob approves at 60 s                          -> executed
 *   v3/v4-after  V3 or V4, 60 s lifetime, Bob approves at 75 s through a server whose clock lags 60 s, so the SDK still
 *                thinks the proposal is open: the ledger checks the signed maxRecordTime -> MAX_RECORD_TIME_EXCEEDED
 *
 * No Privy and no secrets: the wallet is the playground's in-memory Privy (real Ed25519 keys, signed in process), and
 * the ledger token is LocalNet's shared-secret token. It reads LEDGER_API_URL, LEDGER_USER_ID, LEDGER_AUDIENCE,
 * LEDGER_SHARED_SECRET (LocalNet defaults), TOLERANCE_S (180), INSIDE_S (120) and OUTSIDE_S (TOLERANCE_S + 45). It
 * prints statuses, error ids, update ids and elapsed seconds only. Exit 0: every case passed; 1: a case failed; 2: bad
 * settings; 3: a timer fired too late for a case to test what it says (rerun).
 *
 * Run: `npm --prefix demo run localnet:record-time` (CONTRIBUTING.md, Live checks).
 */
import { randomUUID } from "node:crypto";
import { env, exit } from "node:process";

import {
  CantonPrivyError,
  type Cip103Command,
} from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  createLedgerApiFetch,
  type CantonPrivyOrganization,
  type CantonPrivyOrganizationStatus,
  type CantonPrivyOrganizationTicket,
  type PrivyKeyQuorumOwner,
  type PrivyServerWalletPolicy,
} from "@fairmint/canton-privy-sdk/server";

import { InMemoryPrivyOrganizations } from "../server/organization/inMemoryPrivyOrganizations.js";
import {
  SettingsError,
  exitCode,
  judgeCase,
  localnetLedgerToken,
  readRecordTimeSettings,
  recordTimeCases,
  type CaseScheme,
  type CaseVerdict,
  type RecordTimeSettings,
} from "./recordTime.js";

/** A contract the organization's party alone signs, with no deadline of its own; Splice's utility package on LocalNet. */
const TEMPLATE =
  "#splice-util-token-standard-wallet:Splice.Util.Token.Wallet.MergeDelegation:BatchMergeUtility";

interface Auth {
  readonly userId: string;
}
const ALICE: Auth = { userId: "did:privy:record-time-alice" };
const BOB: Auth = { userId: "did:privy:record-time-bob" };

const log = (line: string): void => {
  console.log(`${new Date().toISOString()} ${line}`);
};
const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

interface OrganizationState {
  readonly partyHint: string;
  readonly keyQuorum: PrivyKeyQuorumOwner;
  readonly policyId: string;
  partyId: string | null;
  publicKeyDer: string | null;
}

function isCheckCommand(command: Cip103Command, partyId: string): boolean {
  const create = command.CreateCommand;
  if (create === undefined || create["templateId"] !== TEMPLATE) return false;
  const args = create["createArguments"];
  return (
    typeof args === "object" &&
    args !== null &&
    Object.keys(args).length === 1 &&
    (args as Readonly<Record<string, unknown>>)["operator"] === partyId
  );
}

function walletPolicy(state: OrganizationState): PrivyServerWalletPolicy {
  const allow = () => ({ allow: true as const, decisionId: randomUUID() });
  const deny = (reason: string) => ({ allow: false as const, reason });
  return {
    id: "record-time-organization",
    privyPolicyIds: [state.policyId],
    authorize: async (intent) => {
      if (intent.kind === "party") {
        return intent.partyHint === state.partyHint ? allow() : deny("party");
      }
      if (intent.kind !== "transaction") return deny("transactions only");
      const partyId = state.partyId;
      if (partyId === null || intent.partyId !== partyId) return deny("party");
      return intent.commands.every((c) => isCheckCommand(c, partyId))
        ? allow()
        : deny("not the check's command");
    },
  };
}

/** A refusal's SDK error code and message, or its error name when it is not the SDK's. */
function describeRefusal(error: unknown): string {
  if (error instanceof CantonPrivyError)
    return `${error.code}: ${error.message}`;
  return error instanceof Error ? error.name : "unknown error";
}

async function main(settings: RecordTimeSettings): Promise<number> {
  // The in-memory Privy's clock lags 10 minutes, so its intents never expire during the run: Privy's expiry is not
  // under test, the ledger's is.
  const privy = new InMemoryPrivyOrganizations({
    now: () => Date.now() - 10 * 60_000,
  });
  const quorum = privy.createKeyQuorum({
    userIds: [ALICE.userId, BOB.userId],
    threshold: 2,
  });
  const state: OrganizationState = {
    partyHint: `record-time-${Date.now().toString(36)}`,
    keyQuorum: quorum.keyQuorum,
    policyId: quorum.policyId,
    partyId: null,
    publicKeyDer: null,
  };
  const tokens = {
    [ALICE.userId]: privy.signIn(ALICE.userId),
    [BOB.userId]: privy.signIn(BOB.userId),
  };
  const ledgerApi = createLedgerApiFetch({
    url: settings.ledgerApiUrl,
    token: async () =>
      localnetLedgerToken(settings, Math.floor(Date.now() / 1000)),
  });
  const secret = globalThis.crypto.getRandomValues(new Uint8Array(32));

  /**
   * One server, with its own record of the Canton error ids it reported and of when it last sent a prepare (and had
   * the answer) and an execute: the participant fixes the preparation time between the first two, and the ledger
   * judges lateness from the execute, not from the approval's ledger reads before it.
   */
  async function server(scheme: CaseScheme, lagMs: number) {
    const cantonErrorIds: string[] = [];
    const sent: {
      prepareSentMs: number | null;
      prepareAnsweredMs: number | null;
      executeAtMs: number | null;
    } = { prepareSentMs: null, prepareAnsweredMs: null, executeAtMs: null };
    const instance = await createCantonPrivyServer<Auth>({
      ledgerApi: {
        request: async (args, options) => {
          const resource = args.params.resource;
          if (resource.startsWith("/v2/interactive-submission/execute")) {
            sent.executeAtMs = Date.now();
          }
          if (resource === "/v2/interactive-submission/prepare") {
            sent.prepareSentMs = Date.now();
            const answer = await ledgerApi.request(args, options);
            sent.prepareAnsweredMs = Date.now();
            return answer;
          }
          return ledgerApi.request(args, options);
        },
      },
      userId: settings.ledgerUserId,
      audience: "canton-privy-sdk:localnet-record-time",
      networkId: "canton:localnet",
      secret,
      replayStore: createInMemoryCantonPrivyReplayStore(),
      hashingSchemeVersion: scheme,
      ...(lagMs !== 0 ? { now: () => Date.now() - lagMs } : {}),
      privy,
      onError: (event) => {
        if (event.cantonErrorId !== undefined) {
          cantonErrorIds.push(event.cantonErrorId);
        }
      },
      organization: { keyQuorum: () => state.keyQuorum },
      policy: {
        writes: () => false,
        account: async (auth, claimed) =>
          state.partyId !== null &&
          claimed.partyId === state.partyId &&
          claimed.publicKeyDer === state.publicKeyDer &&
          (auth.userId === ALICE.userId || auth.userId === BOB.userId)
            ? { ...claimed, organization: true }
            : null,
        commands: {
          check: async ({ commands, account }) =>
            commands.every((c) => isCheckCommand(c, account.partyId))
              ? { allow: true }
              : { allow: false, reason: "Not the check's command." },
        },
        party: { allow: ({ partyHint }) => partyHint === state.partyHint },
        organization: {
          actor: (input) =>
            (input.kind === "transaction" || input.kind === "party") &&
            (input.caller.userId === ALICE.userId ||
              input.caller.userId === BOB.userId),
        },
      },
    });
    return { instance, cantonErrorIds, sent };
  }
  type Server = Awaited<ReturnType<typeof server>>;

  function organization(s: Server, auth: Auth): CantonPrivyOrganization<Auth> {
    return s.instance.organization({
      wallet: {
        resourceKey: `record-time/${state.partyHint}`,
        displayName: "record-time",
        keyQuorum: state.keyQuorum,
        policy: walletPolicy(state),
      },
      ...(state.partyId !== null ? { partyId: state.partyId } : {}),
      auth,
    });
  }
  function approve(
    s: Server,
    auth: Auth,
    ticket: CantonPrivyOrganizationTicket,
  ): Promise<CantonPrivyOrganizationStatus> {
    return organization(s, auth).approve(ticket, {
      userId: auth.userId,
      jwt: tokens[auth.userId] ?? "",
    });
  }

  // The organization: its wallet and party, allocated once both members approve.
  const setup = await server("HASHING_SCHEME_VERSION_V2", 0);
  const wallet = await organization(setup, ALICE).createWallet();
  state.publicKeyDer = wallet.publicKeyDer;
  state.partyId = `${state.partyHint}::${wallet.publicKeyFingerprint}`;
  const partyTicket = await organization(setup, ALICE).propose({
    kind: "party",
    partyHint: state.partyHint,
  });
  await approve(setup, ALICE, partyTicket);
  const party = await approve(setup, BOB, partyTicket);
  if (party.state !== "executed") {
    log(
      `FAIL party allocation: ${party.state}, Canton error ids [${setup.cantonErrorIds.join(", ")}]`,
    );
    return 1;
  }
  log("party allocated after the second approval");
  const partyId = state.partyId;
  const command: Cip103Command = {
    CreateCommand: {
      templateId: TEMPLATE,
      createArguments: { operator: partyId },
    },
  };

  // Each case runs on its own, in parallel: Alice proposes and approves, then Bob approves at the case's time. Its
  // clock starts at the prepare that fixed the preparation time (and under V3/V4 maxRecordTime): from when it was sent
  // for a case that must execute, from its answer for one that must be refused, so a slow prepare never moves an
  // approval to the wrong side of the deadline.
  const verdicts: CaseVerdict[] = await Promise.all(
    recordTimeCases(settings).map(async (testCase): Promise<CaseVerdict> => {
      const proposer = await server(testCase.scheme, 0);
      const approver =
        testCase.approverLagMs === 0
          ? proposer
          : await server(testCase.scheme, testCase.approverLagMs);
      const ticket = await organization(proposer, ALICE).propose({
        kind: "transaction",
        submission: { commands: [command] },
        ttlMs: testCase.ttlMs,
      });
      const first = await approve(proposer, ALICE, ticket);
      const anchorMs =
        testCase.expect.kind === "executed"
          ? proposer.sent.prepareSentMs
          : proposer.sent.prepareAnsweredMs;
      if (anchorMs === null) {
        const verdict: CaseVerdict = {
          result: "fail",
          detail: "the proposal sent no prepare",
        };
        log(`${testCase.name}: FAIL ${verdict.detail}`);
        return verdict;
      }
      log(
        `${testCase.name}: proposed (${testCase.scheme}, lifetime ${String(testCase.ttlMs / 1000)} s), first approval ${first.state}`,
      );
      await sleep(
        Math.max(0, anchorMs + testCase.approveAfterS * 1000 - Date.now()),
      );
      const approvedAtMs = Date.now();
      approver.sent.executeAtMs = null;
      let updateId: string | null = null;
      let refusal: string | null = null;
      try {
        const status = await approve(approver, BOB, ticket);
        if (status.state === "executed" && status.kind === "transaction") {
          updateId = status.updateId;
        }
      } catch (error) {
        // A refusal throws; the Canton error id the server reported says which. The SDK's error says where it stopped
        // (its messages hold no token or secret).
        refusal = describeRefusal(error);
      }
      // Timed from the execute request; a refusal before one is timed from the approval.
      const elapsedS =
        ((approver.sent.executeAtMs ?? approvedAtMs) - anchorMs) / 1000;
      const verdict = judgeCase(testCase, {
        elapsedS,
        updateId,
        cantonErrorIds: approver.cantonErrorIds,
      });
      log(
        `${testCase.name}: second approval reached the ledger ${elapsedS.toFixed(1)} s after the prepare: ${verdict.result.toUpperCase()} ${verdict.detail}${verdict.result === "fail" && refusal !== null ? ` (SDK: ${refusal})` : ""}`,
      );
      return verdict;
    }),
  );
  const code = exitCode(verdicts);
  log(
    code === 0
      ? "ALL PASS"
      : code === 3
        ? "NOT RUN: a timer fired too late; rerun"
        : "FAILED",
  );
  return code;
}

let settings: RecordTimeSettings;
try {
  settings = readRecordTimeSettings(env);
} catch (error) {
  if (!(error instanceof SettingsError)) throw error;
  console.error(error.message);
  exit(2);
}
log(
  `record-time check against ${settings.ledgerApiUrl}: tolerance ${String(settings.toleranceS)} s, inside ${String(settings.insideS)} s, outside ${String(settings.outsideS)} s`,
);
exit(await main(settings));
