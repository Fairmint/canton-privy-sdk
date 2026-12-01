# Organizations

An organization is a Privy `canton` wallet owned by a key quorum (its members and threshold), bound to the server with
`server.organization(spec)`. This page covers how proposals complete without a page refresh (webhooks and a sweep) and
how members approve. The rest of the lifecycle (creating the wallet, proposing, token actions, signer changes) is
documented in the README until the docs pass moves it here.

## Webhooks and the sweep

A proposal executes when the call that sees its intent signed runs it: `status`, `approve`, or `resumeByIntent`. Members
may approve anywhere (Privy's dashboard, another device), so wire both of these, or a proposal only completes when
someone opens the page.

### A webhook route

Subscribe to Privy's `intent.authorized`, `intent.executed`, `intent.failed` and `intent.rejected` events, and verify
every delivery before reading it:

```ts
import { verifyPrivyWebhook } from "@fairmint/canton-privy-sdk/privy-node";

export async function POST(request: Request) {
  const payload = await request.text();
  const event = verifyPrivyWebhook({
    client: privy, // PrivyClient
    signingSecret: process.env.PRIVY_WEBHOOK_SECRET,
    payload,
    headers: request.headers,
  }); // WEBHOOK_INVALID (no payload or header in the error) for a forged or stale delivery
  if (event.type.startsWith("intent.") && "intentId" in event) {
    await org.resumeByIntent({
      intentId: event.intentId,
      loadTicket: (intentId) => db.proposals.ticketByIntent(intentId), // null when it is not yours
    });
  }
  if (
    event.type === "wallet.private_key_export" ||
    event.type === "wallet.archived"
  ) {
    // A server or organization wallet's key exported, or the wallet archived: raise a security alert.
  }
  return new Response(null, { status: 204 });
}
```

`resumeByIntent` never trusts the delivery: it reads the intent from Privy, counts the current signers' approvals
before it executes, and reports Privy's policy refusal (`intent.failed` with 400) as `failed` / `PRIVY_POLICY_DENIED`.
It is idempotent: concurrent deliveries, `status` and `approve` execute a proposal once (the backend's replay claim),
and the others answer `{ state: "claimed" }`. Store the first terminal answer you get.

### A sweep (cron)

Privy sends no webhook when an intent expires, and deliveries can be lost. Run a sweep every few minutes:

```ts
let cursor: string | undefined;
do {
  const page = await org.listIntents({
    includeSuperseded: true,
    ...(cursor ? { cursor } : {}),
  });
  for (const intent of page.intents) {
    await org.resumeByIntent({ intentId: intent.intentId, loadTicket });
  }
  cursor = page.next;
} while (cursor);
```

It closes expired proposals (72-hour horizon: older ones were closed already) and proposals opened under the
organization's old signers. Privy keeps such an intent pending after a signers change; it can never execute through
the SDK (the backend refuses an operation prepared under other signers, and the sweep closes it in the replay store),
and the sweep then rejects it at Privy as cleanup. `listIntents` omits those intents by default and never lists them
for `pendingMemberId`, which is counted against the current signers (a member's to-do list).

## Approvals

`approve(ticket, approval)` takes one member's approval:

| Approval                                         | Who signs                                              | What crosses the network     |
| ------------------------------------------------ | ------------------------------------------------------ | ---------------------------- |
| `{ userId, signature, timestamp }` (recommended) | the member, in their browser                           | a signature over one request |
| `{ userId, jwt, mfaToken? }`                     | Privy, with the member's key exchanged for their token | the member's access token    |
| `{ authorizationKey: true }`                     | the app's key, when it is a quorum member              | nothing                      |

By signature: the server hands the browser `org.approvalRequest(ticket)`; the browser checks the ticket against the
intent it reads from Privy, shows what it does, signs, and relays only the signature:

```ts
import {
  signCantonPrivyOrganizationApproval,
  verifyCantonPrivyOrganizationTicket,
} from "@fairmint/canton-privy-sdk/browser";
import { useAuthorizationSignature } from "@privy-io/react-auth";

const verified = await verifyCantonPrivyOrganizationTicket({
  ticket,
  intent,
  walletId,
  partyId,
});
// show verified.description; the member chooses to approve
const { signature, timestamp } = await signCantonPrivyOrganizationApproval({
  request, // from the server's org.approvalRequest(ticket)
  verified,
  generateAuthorizationSignature,
});
// POST { signature, timestamp } to the server, which calls org.approve(ticket, { userId, signature, timestamp })
```

Privy refuses a signature more than 5 minutes from its clock: sign and relay before `request.signBeforeMs`.
`policy.organization.actor` receives `approver` (`{ kind: "user", userId }` or `{ kind: "authorization-key" }`) on
`approve`: check the member is the caller, and decide who may use the app's key. `userId` is the caller's claim: Privy
only checks the token or signature is some member's and is never told `userId`, so after Privy counts the approval the
SDK requires Privy's answer to show that member signed, and fails with `SIGNER_PARTY_MISMATCH` (outcome `unknown`:
Privy counted another member's approval; resume to read the intent) otherwise.

A signers change has no browser helper yet: `signCantonPrivyOrganizationApproval` takes a transaction or party
proposal's `verifyCantonPrivyOrganizationTicket` result and refuses a signers change's `PATCH` request. Approve a
signers change with `{ userId, jwt, mfaToken? }` or `{ authorizationKey: true }` on the server.

Over HTTP (an organization backend mounted behind the app's server): the signature approval is the one that crosses a
trust boundary safely, since it binds one intent and cannot be replayed for another; a relayed access token can sign
anything the member can until it expires, so keep it in process.
