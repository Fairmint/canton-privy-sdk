# Organization approvals: the member's page

One member's side of an organization approval: the page that checks a proposal and signs the approval in the member's
own browser. The backend half (`../server.ts`) proposes and executes; concepts are in
[`docs/organizations.md`](../../../docs/organizations.md).

What the page does:

1. The member signs in with Privy.
2. It loads the proposal from the app's server: the ticket and the approval request (`verify.ts`). Both are untrusted.
3. It reads the ticket's Privy intent from Privy itself, `GET https://api.privy.io/v1/intents/<id>` with the member's
   own access token (the SDK's `readCantonPrivyOrganizationIntent`), so the server that built the proposal never supplies the intent. An intent
   that is not a pending raw signature is refused. Privy answers a user outside the quorum 404
   ([checked live](../../../docs/wire-spec.md#verified-against-privy)).
4. It calls `verifyCantonPrivyOrganizationTicket` with that intent. The hash is recomputed in the browser from the
   ticket's bytes and compared with the intent's hash. A ticket that is not what the intent signs is refused and
   nothing is shown.
5. It accepts the approval request only if it is exactly that intent's:
   - the same intent ID, Privy's own method, URL and body (so it signs the verified hash), this app's ID and the
     intent's own expiry header, nothing else;
   - a `payloadBase64` that is exactly the canonical bytes of that input (recomputed as Privy's
     `formatRequestForAuthorizationSignature` does);
   - a `timestamp` within Privy's 5-minute window, and a `signBeforeMs` still ahead.

   A server that pairs a harmless ticket with a request for another intent, or with other bytes to sign, is refused
   before anything is shown.

6. It shows the command the approval signs, every line in full. For your own templates, pass your
   [describers](../../../docs/token-standard.md#describing-app-choices) to the ticket check in `verify.ts`.
7. On approve, `signCantonPrivyOrganizationApproval` signs that request, and only that request, with the member's own
   key (`useAuthorizationSignature`), checking it against the verified ticket again. Only `{ signature, timestamp }`
   goes to the server.

The server never holds a member's session or key, and a hash or intent the member did not see cannot be signed.

A message proposal (an ownership proof) is not approved on this page, because it has no approval request to sign. The
member reads its text from `GET /api/organization/proposals/:id/review` (the ticket's `message`) and approves with
`POST /api/organization/proposals/:id/approve` and no body. The server relays the member's verified access token.

## Run it

1. Start the backend of this example (`../server.ts`, see [its README](../README.md)) and propose a token action with
   its `POST /api/organization/proposals`: note the `proposalId` it answers.
2. Create a Privy dev app and allow `http://localhost:5173`. Put its id in `.env.local` next to this file:

   ```sh
   VITE_PRIVY_APP_ID=<your dev app id>
   VITE_ORG_API=http://localhost:8787/api/organization   # the backend's PORT and base path (the default)
   VITE_ORG_WALLET_ID=<the organization's Privy wallet id>   # pinned here, never taken from the server
   VITE_ORG_PARTY_ID=<the organization's party id>
   VITE_PARTICIPANT_UID=<participant::1220…>        # hosts a party being created: party proposals only
   ```

3. Install and start. This folder has no `package.json` (the example's is the backend's), so use the
   `react-user-wallet` example's install:

   ```sh
   npm run build                                   # at the repository root
   npm --prefix examples/react-user-wallet install --package-lock=false
   examples/react-user-wallet/node_modules/.bin/vite examples/organization-approvals/browser
   ```

4. Open `http://localhost:5173/?proposal=<id>` as a member of the organization.

## Typecheck

`npm run examples:typecheck` at the repository root checks this folder with `../tsconfig.browser.json`. The page
calls the backend's `review` and `approve` routes with the member's access and identity tokens
([routes](../README.md#routes)). It runs on another origin, so the backend answers the CORS preflight for
`PAGE_ORIGIN` only.

## Live check

`live-check/` is this page's code path without the backend or buttons: `scripts/live-privy-browser-checks.mjs` serves
it on `http://127.0.0.1:5173` and drives it in Chromium against the SDK's Privy dev app (`npm run live:privy-browser`,
CI job `live-privy-browser`; see [CONTRIBUTING.md](../../../CONTRIBUTING.md#live-checks)).
