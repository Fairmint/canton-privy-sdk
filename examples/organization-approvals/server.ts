/**
 * The server half of the organization approvals example: one organization (a Privy `canton` wallet owned by a key
 * quorum of its members) whose members propose CNTN token actions, approve them by signature in their own browser,
 * and see them execute without refreshing (a Privy webhook route and a sweep cron). Members can also sign an ownership
 * proof as the organization's party (a message proposal). The browser page lives next to it.
 *
 * Routes, under `/api/organization` (every one but the webhook needs the member's Privy access token and identity
 * token):
 *
 *   POST /proposals                         { action, submission }  propose a token action (client-built command)
 *   POST /proposals                         { message }             propose signing an ownership proof's text
 *   GET  /proposals/:id                                             its status (and executes it once approved)
 *   GET  /proposals/:id/approval-request                            the exact request the member's browser signs
 *   GET  /proposals/:id/review                                      { ticket, walletId, partyId, approvalRequest }
 *   POST /proposals/:id/approve             { signature, timestamp } the caller's own approval, by signature (a
 *                                                                   message: no body, the caller's access token)
 *   POST /proposals/:id/reject                                      reject it at Privy; it never executes
 *   GET  /intents/mine                                              the proposals waiting for this member
 *   POST /privy/webhook                                             Privy's intent.* and wallet.* deliveries (no base)
 *
 * and `sweep()`, which a cron runs every few minutes (here a timer).
 *
 * Environment: PRIVY_APP_ID, PRIVY_APP_SECRET, PRIVY_AUTHORIZATION_KEY (the app's P-256 key, PKCS#8 base64),
 * PRIVY_WEBHOOK_SECRET, PRIVY_POLICY_ID (the wallet's Privy policy: createPrivyCantonPolicy), CANTON_BINDING_SECRET
 * (32 bytes or more), LEDGER_API_URL and LEDGER_API_TOKEN (the participant's Ledger JSON API), LEDGER_USER_ID,
 * ORGANIZATION (JSON: { partyHint, partyId, keyQuorum }), PORT (default 8787), PAGE_ORIGIN (the member page's origin,
 * the only one CORS allows: default http://localhost:5173). See README.md.
 *
 * Every store here is in memory for brevity. A real app keeps tickets and the replay store in its database, shared by
 * every instance.
 */
import { createServer } from "node:http";

import {
  canonicalPrivyUserId,
  isCantonPrivyError,
  toSafeCantonPrivyError,
} from "@fairmint/canton-privy-sdk";
import {
  privyServerWallets,
  verifyPrivyRequest,
  verifyPrivyWebhook,
} from "@fairmint/canton-privy-sdk/privy-node";
import {
  cantonPrivyOrganizationTokenActions,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
  createLedgerApiFetch,
  type CantonPrivyOrganizationProposeOptions,
  type CantonPrivyOrganizationResumedStatus,
  type CantonPrivyOrganizationStatus,
  type CantonPrivyOrganizationTicket,
  type CantonTokenActionRequest,
  type PrivyKeyQuorumOwner,
} from "@fairmint/canton-privy-sdk/server";
import { PrivyClient } from "@privy-io/node";

/** Where the member routes are served (the page's `VITE_ORG_API` is this server's origin plus this path). */
const BASE = "/api/organization";
/** The member page's origin: the only one CORS lets call the routes from a browser. */
const PAGE_ORIGIN = process.env["PAGE_ORIGIN"] ?? "http://localhost:5173";

function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Set ${name}.`);
  return value;
}

/**
 * Who calls: a signed-in member (canonical Privy user ID, and their verified access token, which approves a message),
 * or the app's own job (webhook route and sweep).
 */
interface Caller {
  readonly userId: string;
  readonly accessToken?: string;
}
const JOB: Caller = { userId: "app:job" };

/** The app's record of its one organization. A real app reads it from its database. */
const organization = JSON.parse(env("ORGANIZATION")) as {
  readonly partyHint: string;
  readonly partyId: string;
  readonly keyQuorum: PrivyKeyQuorumOwner;
};
const isMember = (userId: string) =>
  organization.keyQuorum.userIds.some(
    (id) => canonicalPrivyUserId(id) === canonicalPrivyUserId(userId),
  );

/** The CNTN actions this organization takes: one declaration builds the wallet policy and the command policy. */
const actions = cantonPrivyOrganizationTokenActions({
  "mintOffer.accept": true,
  "mintOffer.reject": true,
  "transfer.accept": true,
  "transfer.reject": true,
  transfer: true,
});

const privy = new PrivyClient({
  appId: env("PRIVY_APP_ID"),
  appSecret: env("PRIVY_APP_SECRET"),
});
const server = await createCantonPrivyServer<Caller>({
  // The participant's Ledger JSON API; DA's LedgerProvider or canton-node-sdk's client work here as well.
  ledgerApi: createLedgerApiFetch({
    url: env("LEDGER_API_URL"),
    token: async () => env("LEDGER_API_TOKEN"), // a real app refreshes its OAuth token here
  }),
  userId: env("LEDGER_USER_ID"),
  audience: "organization-approvals-example",
  networkId: "canton:devnet",
  secret: env("CANTON_BINDING_SECRET"),
  privy: privyServerWallets(privy, {
    authorizationKey: env("PRIVY_AUTHORIZATION_KEY"),
    appId: env("PRIVY_APP_ID"), // approvals by signature name the app
  }),
  replayStore: createInMemoryCantonPrivyReplayStore(), // a shared, durable store in production
  policy: {
    writes: () => false, // no CIP-0103 route is mounted: only the facade below acts, in process
    account: async (_caller, claimed) =>
      claimed.partyId === organization.partyId
        ? { ...claimed, organization: true }
        : null,
    commands: actions.commandPolicy(),
    organization: {
      // Deny by default. Members propose, approve and reject every kind named below; the job only resumes (execute,
      // close and resume). What the organization does is its members' decision.
      actor: (input) => {
        if (input.caller.userId === JOB.userId) {
          return ["execute", "close", "resume"].includes(input.action);
        }
        if (!isMember(input.caller.userId)) return false;
        // A member approves only as themselves (the SDK binds a signature to its userId once Privy counted it).
        if (
          input.approver?.kind === "user" &&
          input.approver.userId !== canonicalPrivyUserId(input.caller.userId)
        ) {
          return false;
        }
        // A later SDK version may ask about a new kind: refused until this app names it.
        return [
          "transaction",
          "party",
          "signers",
          "change",
          "message",
        ].includes(input.kind);
      },
    },
  },
  organization: { keyQuorum: () => organization.keyQuorum },
});

const org = (caller: Caller) =>
  server.organization({
    wallet: {
      resourceKey: `org/${organization.partyHint}`,
      keyQuorum: organization.keyQuorum,
      policy: actions.walletPolicy({
        id: "organization-approvals-v1",
        privyPolicyIds: [env("PRIVY_POLICY_ID")],
        partyHint: organization.partyHint,
        partyId: organization.partyId,
      }),
    },
    partyId: organization.partyId,
    actions: actions.actions,
    auth: caller,
  });

/** Tickets by proposal ID, and proposal IDs by Privy intent ID (a database table in a real app). */
const tickets = new Map<string, CantonPrivyOrganizationTicket>();
const byIntent = new Map<string, string>();
const loadTicket = (intentId: string) =>
  tickets.get(byIntent.get(intentId) ?? "") ?? null;

/**
 * Final statuses by Privy intent ID. Only the call that executes a transaction gets its `updateId`, and asking again is
 * LEDGER_OUTCOME_UNKNOWN, so every call's final answer is kept and a finished proposal is answered from here.
 */
const finished = new Map<string, CantonPrivyOrganizationStatus>();
function record<T extends CantonPrivyOrganizationResumedStatus>(
  ticket: CantonPrivyOrganizationTicket,
  status: T,
): T {
  if (status.state !== "pending" && status.state !== "claimed") {
    finished.set(ticket.intentId, status);
  }
  return status;
}

/** The route's body: the app's action (its `executeBefore` as an ISO string) and the client-built command. */
type ProposeBody = ProposeActionBody | { readonly message: string };

interface ProposeActionBody {
  readonly action: Omit<CantonTokenActionRequest, "executeBefore"> & {
    readonly executeBefore?: string;
  };
  readonly submission: Extract<
    CantonPrivyOrganizationProposeOptions,
    { kind: "transaction"; action: CantonTokenActionRequest }
  >["submission"];
}

async function route(request: Request, caller: Caller): Promise<Response> {
  const url = new URL(request.url);
  if (!url.pathname.startsWith(`${BASE}/`)) {
    return new Response(null, { status: 404 });
  }
  const [, head, id, verb] = url.pathname.slice(BASE.length).split("/");
  const members = org(caller);
  if (request.method === "POST" && head === "proposals" && id === undefined) {
    const body = (await request.json()) as ProposeBody;
    let ticket: CantonPrivyOrganizationTicket;
    if ("message" in body) {
      // The members read this text in the app (Privy's dashboard shows only hex); `status` returns the signature.
      ticket = await members.propose({
        kind: "message",
        message: body.message,
      });
    } else {
      const { executeBefore, ...rest } = body.action;
      ticket = await members.propose({
        kind: "transaction",
        action: {
          ...rest,
          ...(executeBefore ? { executeBefore: new Date(executeBefore) } : {}),
        } as CantonTokenActionRequest,
        submission: body.submission,
      });
    }
    const proposalId = crypto.randomUUID();
    tickets.set(proposalId, ticket);
    byIntent.set(ticket.intentId, proposalId);
    return Response.json({ proposalId }, { status: 201 });
  }
  if (head === "intents" && id === "mine") {
    return Response.json(
      await members.listIntents({ pendingMemberId: caller.userId }),
    );
  }
  const ticket = head === "proposals" ? tickets.get(id ?? "") : undefined;
  if (ticket === undefined) return new Response(null, { status: 404 });
  // A proposal (its commands, amounts, final answer or signature) is for members only: policy.account admits anyone who
  // names the organization's party, and approvalRequest and the kept answers ask no actor hook.
  if (!isMember(caller.userId)) return new Response(null, { status: 403 });
  if (request.method === "GET" && verb === undefined) {
    return Response.json(
      finished.get(ticket.intentId) ??
        record(ticket, await members.status(ticket)),
    );
  }
  // A message is read from its ticket and approved with the member's token: there is no approval request to sign.
  if (ticket.kind === "message") {
    if (request.method === "GET" && verb === "review") {
      return Response.json({
        ticket,
        walletId: ticket.walletId,
        partyId: organization.partyId,
      });
    }
    if (request.method === "POST" && verb === "approve") {
      // Optional `{ "mfaToken": "..." }`: a member whose Privy account requires MFA sends the token from completing it.
      const { mfaToken } = (await request.json().catch(() => ({}))) as {
        readonly mfaToken?: string;
      };
      return Response.json(
        record(
          ticket,
          await members.approve(ticket, {
            userId: caller.userId,
            jwt: caller.accessToken ?? "",
            ...(mfaToken ? { mfaToken } : {}),
          }),
        ),
      );
    }
  }
  if (request.method === "GET" && verb === "approval-request") {
    return Response.json(await members.approvalRequest(ticket));
  }
  if (request.method === "GET" && verb === "review") {
    // What the member's page (browser/) checks: it trusts none of it, reads the intent from Privy itself and refuses a
    // ticket or request that is not that intent's.
    return Response.json({
      ticket,
      walletId: ticket.walletId,
      partyId: organization.partyId,
      approvalRequest: await members.approvalRequest(ticket),
    });
  }
  if (request.method === "POST" && verb === "approve") {
    const { signature, timestamp } = (await request.json()) as {
      readonly signature: string;
      readonly timestamp: number;
    };
    // The approval names the authenticated caller, never a member from the body. Whose a signature is cannot be told
    // before Privy counts it: the backend holds the operation while the SDK checks, and if Privy counts anyone else
    // the SDK rejects the intent and closes the proposal (APPROVAL_ATTRIBUTION_MISMATCH), so it never executes.
    return Response.json(
      record(
        ticket,
        await members.approve(ticket, {
          userId: caller.userId,
          signature,
          timestamp,
        }),
      ),
    );
  }
  if (request.method === "POST" && verb === "reject") {
    return Response.json(record(ticket, await members.reject(ticket)));
  }
  return new Response(null, { status: 404 });
}

/** Resumes one proposal as the app's job, and keeps its final answer. */
async function resume(intentId: string): Promise<void> {
  const resumed = await org(JOB).resumeByIntent({ intentId, loadTicket });
  if (resumed.found) record(resumed.ticket, resumed.status);
}

/** Privy's deliveries: verified first, never trusted (resumeByIntent reads the intent from Privy again). */
async function webhook(request: Request): Promise<Response> {
  const event = verifyPrivyWebhook({
    client: privy,
    signingSecret: env("PRIVY_WEBHOOK_SECRET"),
    payload: await request.text(),
    headers: request.headers,
  });
  if (event.type === "other") return new Response(null, { status: 204 });
  if ("intentId" in event) {
    await resume(event.intentId);
  } else if (
    event.type === "wallet.private_key_export" ||
    event.type === "wallet.archived"
  ) {
    // A server or organization wallet's key left Privy's custody, or the wallet was archived: page whoever is on call.
    console.error(`SECURITY ALERT: ${event.type} on wallet ${event.walletId}`);
  }
  return new Response(null, { status: 204 });
}

/**
 * The cron: Privy sends no webhook when an intent expires, and deliveries can be lost. Each proposal is resumed on its
 * own: one that throws (its action was removed from `actions`, so only a reject closes it) never stops the ones behind
 * it, which members may have approved. These routes propose no signers, owner or additional-signers change: an app that
 * does adopts the executed ones before it lists (docs/organizations.md, "A sweep (cron)").
 */
export async function sweep(): Promise<void> {
  const job = org(JOB);
  let cursor: string | undefined;
  do {
    const page = await job.listIntents({
      includeSuperseded: true,
      ...(cursor ? { cursor } : {}),
    });
    for (const intent of page.intents) {
      try {
        await resume(intent.intentId);
      } catch (error) {
        const { code } = toSafeCantonPrivyError(error);
        console.error(`sweep: ${intent.intentId}: ${code}`);
      }
    }
    cursor = page.next;
  } while (cursor);
}

const authenticate = verifyPrivyRequest({ client: privy });

/** CORS for the member page: its origin only, with the two Privy token headers it sends. */
function cors(request: Request, response: Response): Response {
  if (request.headers.get("origin") !== PAGE_ORIGIN) return response;
  const headers = new Headers(response.headers);
  headers.set("access-control-allow-origin", PAGE_ORIGIN);
  headers.set("vary", "origin");
  return new Response(response.body, { status: response.status, headers });
}

/** One request: the webhook route, or a member's route. Errors carry their safe fields only. */
export async function handle(request: Request): Promise<Response> {
  if (new URL(request.url).pathname === "/privy/webhook") {
    return answer(() => webhook(request));
  }
  // The browser's preflight carries no token: it is answered before authentication, for the page's origin only.
  if (request.method === "OPTIONS") {
    if (request.headers.get("origin") !== PAGE_ORIGIN) {
      return new Response(null, { status: 403 });
    }
    return new Response(null, {
      status: 204,
      headers: {
        "access-control-allow-origin": PAGE_ORIGIN,
        "access-control-allow-methods": "GET, POST",
        "access-control-allow-headers":
          "authorization, privy-id-token, content-type",
        "access-control-max-age": "600",
        vary: "origin",
      },
    });
  }
  return cors(
    request,
    await answer(async () => {
      const verified = await authenticate(request);
      if (verified === null) return new Response(null, { status: 401 });
      const accessToken = bearerToken(request);
      return route(request, {
        userId: verified.subject,
        ...(accessToken ? { accessToken } : {}),
      });
    }),
  );
}

/** `Authorization: Bearer <token>` as `verifyPrivyRequest` reads it: case-insensitive, spaces tolerated. */
function bearerToken(request: Request): string | undefined {
  const header = request.headers.get("authorization");
  return header ? /^Bearer +(\S+)$/iu.exec(header.trim())?.[1] : undefined;
}

/** Runs one route; a failure is answered with its safe fields only. */
async function answer(run: () => Promise<Response>): Promise<Response> {
  try {
    return await run();
  } catch (error) {
    const safe = toSafeCantonPrivyError(error);
    const status = !isCantonPrivyError(error)
      ? 500
      : safe.category === "invalid-input"
        ? 400
        : safe.category === "not-allowed"
          ? 403
          : 409;
    return Response.json(
      { code: safe.code, message: safe.message },
      { status },
    );
  }
}

// node:http around `handle` (any fetch-style framework mounts `handle` directly).
createServer(async (incoming, outgoing) => {
  const chunks: Buffer[] = [];
  for await (const chunk of incoming) chunks.push(chunk as Buffer);
  const headers = new Headers();
  for (const [name, value] of Object.entries(incoming.headers)) {
    if (typeof value === "string") headers.set(name, value);
  }
  const response = await handle(
    new Request(`http://localhost${incoming.url ?? "/"}`, {
      method: incoming.method ?? "GET",
      headers,
      ...(chunks.length > 0 ? { body: Buffer.concat(chunks) } : {}),
    }),
  );
  outgoing.writeHead(response.status, Object.fromEntries(response.headers));
  outgoing.end(Buffer.from(await response.arrayBuffer()));
}).listen(Number(process.env["PORT"] ?? 8787));

setInterval(() => {
  sweep().catch((error: unknown) =>
    console.error(`sweep: ${toSafeCantonPrivyError(error).code}`),
  );
}, 5 * 60_000);
