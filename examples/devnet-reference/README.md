# DevNet reference backend

One backend for `@fairmint/canton-privy-sdk`, runnable against DevNet or LocalNet, and the page that drives it. The
server's `/api/canton` route is `server.handle(request)` from `createCantonPrivyServer`, talking to the participant's
Ledger JSON API through either of two clients. The two wirings differ in one line, the `ledgerApi` option
(`scripts/check-wirings.mjs` fails CI otherwise):

```ts
// LEDGER_CLIENT=wallet-sdk (default): DA's @canton-network/wallet-sdk 1.7.0, passed as it is
ledgerApi: new LedgerProvider({ baseUrl, accessTokenProvider }),

// LEDGER_CLIENT=node-sdk: @fairmint/canton-node-sdk 0.0.301's LedgerJsonApiClient
ledgerApi: nodeSdkLedgerApi(client),
```

Everything else in `server.ts` is the same for both: user ID, audience, network, binding secret, Privy authentication
and the policy. `nodeSdkLedgerApi` (`node-sdk-transport.ts`) is a 20-line adapter over node-sdk's published client,
kept in this example and never in the SDK; it goes away once canton-node-sdk publishes `LedgerJsonApiClient.request`
(then `ledgerApi: client`).

What the page does, each step signed in the browser by the user's own Privy `canton` wallet after the user approved
it in the page's dialog:

1. **Connect with Privy**: log in, create the Privy `canton` wallet once.
2. **Onboarding**: allocate the user's external party (`onboardCantonPrivyParty`), and a second party of the same key
   to receive CC.
3. **Receive CC**: a DevNet tap (`AmuletRules_DevNet_Tap`, built by wallet-sdk's `sdk.amulet.tap`) to the user's party.
   The default policy refuses the tap, so `policy.ts` adds an explicit rule for it: only to the caller's own party, at
   most `MAX_TAP_AMOUNT`.
4. **Send CC**: token standard `TransferFactory_Transfer` (wallet-sdk's `sdk.token.v1.transfer.create`) to the second
   party, then `TransferInstruction_Accept` signed as the second party.
5. **Non-CC choice**: TODO(H2), the choice from H2's `examples/daml` (not landed yet). Until then the server allows
   exactly the template and choice that `NOTE_TEMPLATE_ID` and `NOTE_CHOICE` name, and the page submits a command you
   paste.

The CC commands are built on the server by wallet-sdk (`/api/build/*`, reads and registry calls only, for the caller's
own parties) in both wirings, and submitted by the page through its CIP-0103 provider: the `LEDGER_CLIENT` flag changes
only the transport the Privy server prepares and executes through.

## Environment

The server reads these variables (`env.ts`); none is ever logged.

| Variable                                                             | Required | What                                                                                                                             |
| -------------------------------------------------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `LEDGER_CLIENT`                                                      | no       | `wallet-sdk` (default) or `node-sdk`.                                                                                            |
| `LEDGER_API_URL`                                                     | yes      | The participant's Ledger JSON API base URL, no trailing slash.                                                                   |
| `LEDGER_USER_ID`                                                     | yes      | The participant user that prepares, executes and allocates (see the access list).                                                |
| `LEDGER_IDP_ID`                                                      | no       | The identity provider parties are allocated under; default the participant's (`""`).                                             |
| `LEDGER_OIDC_CONFIG_URL`, `LEDGER_CLIENT_ID`, `LEDGER_CLIENT_SECRET` | DevNet   | OIDC client credentials for that user (`.well-known/openid-configuration` URL). `LEDGER_AUDIENCE` and `LEDGER_SCOPE` optional.   |
| `LEDGER_SHARED_SECRET`                                               | LocalNet | Instead of OIDC: an HMAC self-signed token for `LEDGER_USER_ID` (LocalNet's shared-secret mode); `LEDGER_TOKEN_ISSUER` optional. |
| `LEDGER_TOKEN`                                                       | no       | Instead of both: a static JWT (it must not be expired).                                                                          |
| `SYNCHRONIZER_ID`                                                    | no       | The global synchronizer ID; default the one connected synchronizer.                                                              |
| `SCAN_API_URL`                                                       | yes      | Scan, or the validator's scan proxy (`.../api/scan`): AmuletRules and open rounds for the tap, and the evidence lookups.         |
| `REGISTRY_URL`                                                       | yes      | The token-standard registry for Amulet (on DevNet, Scan's `.../api/scan`).                                                       |
| `VALIDATOR_API_URL`                                                  | no       | The validator API, for wallet-sdk's amulet namespace.                                                                            |
| `NETWORK_ID`                                                         | no       | `canton:devnet` (default) or `canton:localnet`; also picks node-sdk's network.                                                   |
| `AUDIENCE`                                                           | no       | The binding audience; default `canton-privy-devnet-reference`.                                                                   |
| `BINDING_SECRET`                                                     | yes      | At least 32 bytes, shared by every instance.                                                                                     |
| `PRIVY_APP_ID`, `PRIVY_APP_SECRET`                                   | yes      | The Privy app; the server verifies each request's Privy identity token (`privy-id-token` header).                                |
| `MAX_TAP_AMOUNT`                                                     | no       | The largest tap the policy allows, in CC; default 1000.                                                                          |
| `NOTE_TEMPLATE_ID`, `NOTE_CHOICE`                                    | no       | TODO(H2): the non-CC choice (`#pkg:Module:Entity` and the choice name) until H2's example lands.                                 |
| `PORT`                                                               | no       | Default 8787.                                                                                                                    |

canton-node-sdk loads a `.env` file from the working directory when it is imported; keep secrets out of a committed
one.

## DevNet access list

- **Participant Ledger JSON API URL** of a DevNet validator you operate.
- **OIDC client-credentials user** on that participant with `actAs` for the parties it hosts, plus `ParticipantAdmin`
  or identity-provider admin (for `generate-topology`, `allocate` and granting `CanActAs` on each new party).
- **Synchronizer ID** of the DevNet global synchronizer (optional when the participant is connected to one).
- **Scan proxy / registry URLs**: the validator's scan proxy or a public DevNet Scan, and the Amulet registry.
- **Traffic** on the validator for externally signed submissions (every step above is one).
- **Privy app** with embedded `canton` wallets enabled, this page's origin allowed, the app secret, and, for a
  server-wallet run (extra evidence only), a P-256 authorization key and a `raw_sign` policy.

## Run it

```bash
# From the repository root: the SDK's own dependencies (the example compiles the SDK from ../../src).
npm install --package-lock=false
cd examples/devnet-reference
npm install --package-lock=false

# Terminal 1: the backend (DA's wiring; LEDGER_CLIENT=node-sdk for the other)
npm start
# Terminal 2: the page on http://localhost:5173 (Vite proxies /api to the backend)
npm run dev:page
```

`npm run build:page` builds the page into `dist/`, which the backend then serves itself on `PORT`.

### LocalNet

LocalNet is Canton Network Quickstart in Docker, owned by `@fairmint/canton-dev-tools`:

```bash
npx --yes @fairmint/canton-dev-tools@0.2.1 start       # first run ~10-15 min
npx --yes @fairmint/canton-dev-tools@0.2.1 readiness
export NETWORK_ID=canton:localnet LEDGER_API_URL=http://localhost:3975
export SCAN_API_URL=http://localhost:4000/api/scan REGISTRY_URL=http://localhost:4000/api/scan
# Shared-secret mode (CANTON_LOCALNET_AUTH_MODE=shared-secret): LEDGER_SHARED_SECRET and LEDGER_USER_ID.
# OAuth2 mode (the default): LEDGER_OIDC_CONFIG_URL=http://localhost:8082/realms/AppProvider/.well-known/openid-configuration,
# LEDGER_CLIENT_ID=app-provider-validator, LEDGER_CLIENT_SECRET (cn-quickstart's LocalNet default), LEDGER_USER_ID.
npm run smoke:localnet                                  # both wirings, headless
npx --yes @fairmint/canton-dev-tools@0.2.1 teardown
```

`npm run smoke:localnet` is the headless part, for both wirings: it reads the participant through each wiring's
transport, builds the server as `server.ts` does, and checks that the route refuses calls without a Privy identity.
The signed steps need a Privy user and run in the page. CI runs it in the opt-in `devnet-reference-localnet` job
(manual dispatch, or a push to a pull request labelled `localnet`).

### DevNet

Set the DevNet variables above, start the backend and the page, and run the five steps in the page, by hand or with
browser automation (`agent-browser` and the dev Privy test accounts; the buttons carry `data-testid`s: `login`,
`create-wallet`, `onboard`, `onboard-receiver`, `receive`, `send`, `accept`, `note-choice`, and `approve` /
`decline` in the approval dialog). Then do it again with `LEDGER_CLIENT=node-sdk`.

## Evidence

Each step that reaches the ledger appends an `EVIDENCE {...}` line to the page's log: the step, `walletKind: "user"`,
the wiring, the party and the update ID (a party allocation has no update ID; its party is confirmed instead). Save the
log ("Download the log"), once per wiring, then:

```bash
npm run evidence -- --log page-log-wallet-sdk.txt --log page-log-node-sdk.txt --out evidence.json
# or row by row:
npm run evidence -- --row step=cc-send,walletKind=user,wiring=wallet-sdk,partyId=<party>,updateId=<update id>
```

`scripts/record-evidence.ts` never signs or submits: it looks each update up on the ledger through the row's own wiring
(`/v2/updates/update-by-id`, as the row's party), each party on the participant (`/v2/parties/{party}`), and the CC
updates on Scan (`/v2/updates/{id}`), and writes `evidence.json` with one row per step:
`{ step, walletKind, updateId, wiring, partyId, ledger, scan }`. It reports, per wiring, which of the user-approved
steps grant M1 needs (party allocation, CC receive, CC send, non-CC choice) are confirmed, and exits non-zero until
all are. A server-wallet run may be recorded as extra rows (`walletKind: "server"`) but never fills a user-approved
step.
