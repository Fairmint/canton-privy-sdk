# Organization approvals: the backend

A backend for one organization: a Privy `canton` wallet owned by a key quorum of its members. Members propose CNTN token
actions, approve them by signature in their own browser, and see them execute. They can also sign an ownership proof
as the organization's party. `server.ts` is the backend; the member's page is in [`browser/`](browser/README.md).
Concepts (proposals, approvals, the sweep): [`docs/organizations.md`](../../docs/organizations.md).

Every store here is in memory for brevity. A real app keeps tickets and the
[replay store](../../docs/replay-stores.md) in its database, shared by every instance.

## Routes

The member routes are served under `/api/organization`. They need the member's Privy access token
(`authorization: Bearer <token>`) and identity token (`privy-id-token`), which `verifyPrivyRequest` reads. The approver
is always that verified member, never a user ID from the request body. A proposal's own routes (`:id`) answer 403 to
anyone else.

| Route                                                  | What it does                                                                                                |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| `POST /api/organization/proposals`                     | `{ action, submission }`: proposes a token action, `201 { proposalId }`                                     |
| `POST /api/organization/proposals`                     | `{ message }`: proposes signing an ownership proof, `201 { proposalId }`                                    |
| `GET /api/organization/proposals/:id`                  | its status (and executes it once approved), or its stored final answer                                      |
| `GET /api/organization/proposals/:id/approval-request` | the exact request the member's browser signs                                                                |
| `GET /api/organization/proposals/:id/review`           | `{ ticket, walletId, partyId, approvalRequest }` for the page                                               |
| `POST /api/organization/proposals/:id/approve`         | `{ signature, timestamp }`; for a message, no body or `{ mfaToken? }` (the member's MFA token, if required) |
| `POST /api/organization/proposals/:id/reject`          | rejects it at Privy; it never executes                                                                      |
| `GET /api/organization/intents/mine`                   | the proposals waiting for this member                                                                       |
| `POST /privy/webhook`                                  | Privy's `intent.*` and `wallet.*` deliveries (no token)                                                     |

- A timer runs `sweep()` every five minutes, as a cron would. The routes propose no signers, owner or additional-signers
  change. If yours do, adopt the executed ones first, as in the
  [sweep recipe](../../docs/organizations.md#a-sweep-cron).
- The member's page runs on another origin, so the server answers the browser's CORS preflight for `PAGE_ORIGIN` only,
  before authentication.

## Run it

1. Set the environment:

   ```sh
   export PRIVY_APP_ID=<your dev app id> PRIVY_APP_SECRET=<its secret>
   export PRIVY_AUTHORIZATION_KEY=<the app's P-256 key, PKCS#8 base64>
   export PRIVY_WEBHOOK_SECRET=<the webhook's signing secret>
   export PRIVY_POLICY_ID=<the wallet's Privy policy: createPrivyCantonPolicy>
   export CANTON_BINDING_SECRET=<the output of: openssl rand -hex 32>
   export LEDGER_API_URL=<the participant's Ledger JSON API> LEDGER_API_TOKEN=<its token> LEDGER_USER_ID=<its user>
   export ORGANIZATION='{"partyHint":"acme","partyId":"acme::1220…","keyQuorum":{"keyQuorumId":"…","threshold":2,"userIds":["did:privy:…"],"authorizationPublicKeysDer":[]}}'
   export PORT=8787                           # the default
   export PAGE_ORIGIN=http://localhost:5173   # the member page's origin (the default)
   ```

2. Start it from this folder: `npm install --package-lock=false && npm start` (it builds the SDK first).

3. Propose a token action as a member, with the command your client built (here a mint offer accept; see
   [organizations](../../docs/organizations.md#token-actions-over-client-built-submissions) for
   `buildCntnRegistryCommand` and the registry's choice context):

   ```sh
   curl -sS -X POST http://localhost:8787/api/organization/proposals \
     -H "authorization: Bearer $ACCESS_TOKEN" -H "privy-id-token: $IDENTITY_TOKEN" \
     -H 'content-type: application/json' \
     -d '{"action":{"type":"mintOffer.accept","contractId":"<offer cid>"},"submission":<buildCntnRegistryCommand output>}'
   # {"proposalId":"…"}
   ```

4. Open the member page with that id: see [`browser/README.md`](browser/README.md).

5. Sign an ownership proof as the organization. Build the text with node-sdk's `buildWalletOwnershipMessage` (domain:
   `PAGE_ORIGIN`'s host; this organization's party; a nonce; a window as long as the approval takes), propose it, and
   have members approve it with their own access token. Once the threshold is met, `GET` on the proposal returns
   `{ state: "executed", kind: "message", signature }`. Verify it with node-sdk's `verifyWalletOwnership`
   ([organizations](../../docs/organizations.md#messages)):

   ```sh
   curl -sS -X POST http://localhost:8787/api/organization/proposals \
     -H "authorization: Bearer $ACCESS_TOKEN" -H "privy-id-token: $IDENTITY_TOKEN" \
     -H 'content-type: application/json' -d "$(jq -n --arg message "$PROOF_TEXT" '{ message: $message }')"
   curl -sS -X POST http://localhost:8787/api/organization/proposals/$PROPOSAL_ID/approve \
     -H "authorization: Bearer $ACCESS_TOKEN" -H "privy-id-token: $IDENTITY_TOKEN"
   ```
