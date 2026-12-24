# DevNet reference backend

A complete backend for `@fairmint/canton-privy-sdk`, runnable against DevNet or LocalNet, and the page that drives it.
Read it as the worked example for [`docs/integration-guide.md`](../../docs/integration-guide.md).

The server's `/api/canton` route is `server.handle(request)` from `createCantonPrivyServer`, talking to the
participant's Ledger JSON API through one of two clients. The wirings differ in one line, the `ledgerApi` option
(`scripts/check-wirings.mjs` fails CI otherwise):

```ts
// LEDGER_CLIENT=wallet-sdk (default): @canton-network/wallet-sdk 1.9.0, passed as it is
ledgerApi: new LedgerProvider({ baseUrl, accessTokenProvider }),

// LEDGER_CLIENT=node-sdk: @fairmint/canton-node-sdk 0.0.329's LedgerJsonApiClient
ledgerApi: nodeSdkLedgerApi(client),
```

Everything else in `server.ts` is the same for both: user ID, audience, network, binding secret, Privy authentication
and the policy. `nodeSdkLedgerApi` (`node-sdk-transport.ts`) is a 20-line adapter kept in this example, never in the
SDK. canton-node-sdk 0.0.329 has a `LedgerJsonApiClient.request` of the same shape. The adapter stays until that is
tested here.

**On this page:** [what the page does](#what-the-page-does) · [environment](#environment) · [run it](#run-it) ·
[LocalNet](#localnet) · [DevNet](#devnet) · [record evidence of a run](#evidence)

## What the page does

Each step is signed in the browser by the user's own Privy `canton` wallet, after the user approves it in the page's
dialog.

1. **Connect with Privy:** log in, create the Privy `canton` wallet once.
2. **Onboarding:** allocate the user's external party (`onboardCantonPrivyParty`), and a second party of the same key
   to receive CC.
3. **Receive CC:** a DevNet tap (`AmuletRules_DevNet_Tap`, built by wallet-sdk's `sdk.amulet.tap`) to the user's
   party. The default policy refuses the tap, so `policy.ts` adds an explicit rule: only to the caller's own party, at
   most `MAX_TAP_AMOUNT`.
4. **Send CC:** token standard `TransferFactory_Transfer` (wallet-sdk's `sdk.token.v1.transfer.create`) to the second
   party, then `TransferInstruction_Accept` signed as the second party.
5. **Non-CC choice:** the [`examples/daml`](../daml) `Note` package. The page creates a `Note` owned by the user's
   party, then exercises `Note_Edit` on it. `policy.ts` allows exactly these with that package's `NOTE_RULES` (the
   owner must be the caller's own party, the text 1 to 280 code points, no disclosed contract), and the approval
   dialog shows their prompts ("Create note", "Edit note"). The package's DAR must be on the participant first
   ([Non-CC example](#non-cc-example)).

In both wirings the server builds the CC commands with wallet-sdk (`/api/build/*`: reads and registry calls only, for
the caller's own parties) and the page submits them with a dapp-sdk `DappClient`
over its CIP-0103 provider. `LEDGER_CLIENT` changes only the
transport the Privy server prepares and executes through. The page builds the Note commands itself
(`src/note-commands.ts`); `/api/build/notes` reads the party's active notes, so the edit names a live contract.

## Environment

The server reads these variables (`env.ts`) and never logs them. Which ledger credential you set depends on the
network: the OIDC trio for DevNet, the shared secret for LocalNet, or a static token.

| Variable                                                             | Required | What                                                                                                                                                                                                     |
| -------------------------------------------------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `LEDGER_CLIENT`                                                      | no       | `wallet-sdk` (default) or `node-sdk`.                                                                                                                                                                    |
| `LEDGER_API_URL`                                                     | yes      | The participant's Ledger JSON API base URL, no trailing slash.                                                                                                                                           |
| `LEDGER_USER_ID`                                                     | yes      | The participant user that prepares, executes and allocates (see the access list).                                                                                                                        |
| `LEDGER_IDP_ID`                                                      | no       | The identity provider parties are allocated under; default the participant's (`""`).                                                                                                                     |
| `LEDGER_OIDC_CONFIG_URL`, `LEDGER_CLIENT_ID`, `LEDGER_CLIENT_SECRET` | DevNet   | OIDC client credentials for that user (`.well-known/openid-configuration` URL). `LEDGER_AUDIENCE` and `LEDGER_SCOPE` optional.                                                                           |
| `LEDGER_SHARED_SECRET`                                               | LocalNet | Instead of OIDC: an HMAC self-signed token for `LEDGER_USER_ID` (LocalNet's shared-secret mode); `LEDGER_TOKEN_ISSUER` optional.                                                                         |
| `LEDGER_TOKEN`                                                       | no       | Instead of both: a static JWT (it must not be expired).                                                                                                                                                  |
| `SYNCHRONIZER_ID`                                                    | no       | The global synchronizer ID; default the one connected synchronizer.                                                                                                                                      |
| `SCAN_API_URL`                                                       | yes      | Scan, or the validator's scan proxy (`.../api/scan`): AmuletRules and open rounds for the tap, and the evidence lookups.                                                                                 |
| `REGISTRY_URL`                                                       | yes      | The token-standard registry for Amulet (on DevNet, Scan's `.../api/scan`).                                                                                                                               |
| `VALIDATOR_API_URL`                                                  | no       | The validator API, for wallet-sdk's amulet namespace.                                                                                                                                                    |
| `NETWORK_ID`                                                         | no       | `canton:devnet` (default), `canton:testnet`, `canton:mainnet` or `canton:localnet`; also picks node-sdk's network. Every step but the tap works on each; Splice has the tap only on DevNet and LocalNet. |
| `AUDIENCE`                                                           | no       | The binding audience; default `canton-privy-devnet-reference`.                                                                                                                                           |
| `BINDING_SECRET`                                                     | yes      | At least 32 bytes, shared by every instance: `openssl rand -hex 32`. The integration guide calls it `CANTON_BINDING_SECRET`.                                                                             |
| `PRIVY_APP_ID`, `PRIVY_APP_SECRET`                                   | yes      | The Privy app. The server verifies each request's Privy identity token (`privy-id-token` header), so turn on "Return user data in an identity token" in its dashboard.                                   |
| `PRIVY_JWT_VERIFICATION_KEY`                                         | no       | The app's verification key (PEM). Without it the server fetches Privy's keys, and a failed fetch is a 401.                                                                                               |
| `MAX_TAP_AMOUNT`                                                     | no       | The largest tap the policy allows, in CC; default 1000.                                                                                                                                                  |
| `PORT`                                                               | no       | Default 8787.                                                                                                                                                                                            |

Copy `.env.example` to `.env` in this directory and fill it in. The backend and `note:upload` read it. An exported
variable wins over it. Never commit it.

## Non-CC example

The page and the smoke name the `Note` template by package name (`#canton-privy-note:Note:Note`), so the participant
needs the `canton-privy-note` package. Upload its DAR once per participant, as the participant user the server uses.
That user needs `ParticipantAdmin`: an identity-provider admin cannot upload or vet packages.

```bash
examples/daml/build.sh   # or take canton-privy-note-0.1.0.dar from a GitHub release
cd examples/devnet-reference
npm run note:upload -- ../daml/.daml/dist/canton-privy-note-0.1.0.dar
```

- `note:upload` runs [`examples/daml/upload.mjs`](../daml/upload.mjs) with that user's token. It reads only
  `LEDGER_API_URL` and the user's auth variables, from the environment or `.env` (the OIDC trio, `LEDGER_SHARED_SECRET`
  with `LEDGER_USER_ID`, or `LEDGER_TOKEN`).
- The script checks the DAR's package ID against `examples/daml/package-id`, uploads and vets it, and checks that the
  participant lists it.
- Without the package, the Note steps fail on the ledger. The smoke's package check proves presence only: the commands
  name the package by name, so the participant runs its highest vetted `canton-privy-note` version.

`/api/build/notes` reads one page of at most 100 of the party's active notes (`POST /v2/state/active-contracts-page`)
and answers `truncated: true` when there are more, which the page shows. Canton 3.5 does not serve the paged endpoint,
so there it reads the unpaged list: no cap, and a party with more notes than the participant's
`http-list-max-elements-limit` (200 by default) gets a clear error, because the participant refuses (413) rather than
cuts. `/api/build/pending` reads the party's pending transfers the same way. Sending is still bounded: wallet-sdk reads
the sender's holdings from the unpaged list to pick the ones to spend.

## DevNet access list

- **Participant Ledger JSON API URL** of a DevNet validator you operate. If a gateway in front of it allows paths one by
  one, allow [every path the server calls](../../docs/ledger-clients.md#ledger-api-paths), the ones this example reads
  itself (`/v2/packages`, `/v2/updates/update-by-id`, `/v2/state/latest-pruned-offsets`), and `/v2/authenticated-user`,
  which wallet-sdk reads before it builds the first CC command.
- **OIDC client-credentials user** on that participant with `actAs` for the parties it hosts, plus `ParticipantAdmin` or
  identity-provider admin (for `generate-topology`, `allocate` and granting `CanActAs` on each new party). If an
  identity-provider admin is refused `GET /v2/parties/participant-id`, it needs `ParticipantAdmin`. The one-time Note
  DAR upload needs `ParticipantAdmin`; with an identity-provider admin, run `note:upload` with a participant admin's
  token (`LEDGER_TOKEN`) instead.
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

# Terminal 1: the backend (wallet-sdk; LEDGER_CLIENT=node-sdk for the other)
npm start
# Terminal 2: the page on http://localhost:5173 (Vite proxies /api to the backend)
npm run dev:page
```

`npm run build:page` builds the page into `dist/`, which the backend then serves itself on `PORT`.

### LocalNet

LocalNet is Canton Network Quickstart in Docker, owned by `@fairmint/canton-dev-tools`:

```bash
export CANTON_LOCALNET_AUTH_MODE=shared-secret
npx --yes @fairmint/canton-dev-tools@0.2.1 start       # the first run takes 10 to 15 minutes
npx --yes @fairmint/canton-dev-tools@0.2.1 readiness

# LocalNet's own public defaults
export NETWORK_ID=canton:localnet LEDGER_API_URL=http://localhost:3975
export LEDGER_USER_ID=ledger-api-user LEDGER_SHARED_SECRET=unsafe LEDGER_AUDIENCE=https://canton.network.global
# By host name: canton-dev-tools adds scan.localhost to /etc/hosts. Plain localhost:4000 is another UI.
export SCAN_API_URL=http://scan.localhost:4000/api/scan REGISTRY_URL=http://scan.localhost:4000
export BINDING_SECRET=$(openssl rand -hex 32)
# The smoke test needs no Privy app. For the page, set your real app's ID and secret.
export PRIVY_APP_ID=localnet-smoke PRIVY_APP_SECRET=localnet-smoke

npm run note:upload -- ../daml/.daml/dist/canton-privy-note-0.1.0.dar   # once (Non-CC example)
npm run smoke:localnet                                  # both wirings, against the participant
npx --yes @fairmint/canton-dev-tools@0.2.1 teardown
```

This is the environment CI uses. For LocalNet's OAuth2 mode, set the `LEDGER_OIDC_CONFIG_URL` trio instead of the shared
secret: `http://localhost:8082/realms/AppProvider/.well-known/openid-configuration` and client `app-provider-validator`.

<details>
<summary><b>What the smoke test checks, step by step</b></summary>

`npm run smoke:localnet` builds the server as `server.ts` builds it and drives it in process (`server.call`, so the
policy applies) on both wirings. A fresh
local Ed25519 key per wiring stands in for the user's Privy wallet, and the caller's verified identity links that key.
Per wiring it:

0. Checks that the route refuses a GET and a write without a Privy identity (401).
1. Onboards an external party of a fresh hint (`prepareParty`, the topology multi-hash signed RAW, `allocateParty`:
   `created`), then sends the same signed allocation again and expects
   `already-existed`. Canton answers a repeated external allocation with a 400 `INVALID_ARGUMENT`
   (`EXTERNAL_PARTY_ALREADY_EXISTS` rewritten); the party port confirms it by the party lookup.
2. Finds the topology update that hosted the party (`scripts/topology-update.ts`, from the ledger end read before the
   allocation) and reads it back by ID.
3. Reads the party's connected synchronizers.
4. Taps CC to the party (the page's "Receive CC" command, built by wallet-sdk): `prepare`, sign the transaction hash
   RAW, `execute`, read the update back as the party.
5. Sends the same signed execute to a second server instance (its own replay store): the ledger's command
   deduplication refuses it. Then taps again through a transport that loses the execute's answer and retries: the
   participant answers `DUPLICATE_COMMAND` and the server answers the first copy's update from
   `/v2/commands/completions`.
6. Runs the non-CC example: the policy refuses a `Note` owned by another party before the ledger, then the party
   creates a `Note` and exercises `Note_Edit`, and its active notes show the edited text only. It also reads the note by
   its ID (`POST /v2/events/events-by-contract-id`) while it is active, after the edit archived it, and under an ID the
   ledger does not know: the SDK reads the offer an organization accepts or rejects this way. It needs the DAR uploaded
   first ([Non-CC example](#non-cc-example)); CI builds and uploads it. The shared-secret `ledger-api-user`
   may upload packages on LocalNet.
7. Runs the [outcome-lookup example](../outcome-lookup/README.md) with a `Note` as the payment. An execute whose answer
   was lost is found on the ledger, and the next payment under its command ID is refused. Two signed transactions of one
   command ID execute once. One that was never sent is `unknown` until a checkpoint passes its expiry, then
   `not-executed`, and is then paid once.
8. With `TYPED_COMMANDS=1`, creates and edits a `Note` with commands from Canton's generated TypeScript bindings, then
   from its Java ones. Run [`examples/daml/bindings/generate.sh`](../daml/bindings/README.md) first. CI does both.

It prints each step's party, update IDs and offsets (never a token or a key) and exits non-zero on any failure. CI runs
it in the opt-in `devnet-reference-localnet` job (manual dispatch, or a push to a pull request labelled `localnet`) and
keeps its output as the `devnet-reference-localnet-smoke` artifact. The page's own signing (Privy login, approval
dialog, the wallet's signature) needs a Privy user and runs in the page.

</details>

### DevNet

1. Set the DevNet variables above and upload the Note DAR ([Non-CC example](#non-cc-example)).
2. Start the backend and the page.
3. Run the five steps in the page, by hand or with browser automation (`agent-browser` and your Privy app's test
   accounts).
4. Do it again with `LEDGER_CLIENT=node-sdk`.

The buttons carry `data-testid`s: `login`, `create-wallet`, `onboard`, `onboard-receiver`, `receive`, `send`,
`accept`, `note-create`, `note-refresh`, `note-select`, `note-edit`, and `approve` / `decline` in the approval dialog.

## Evidence

Record a run against your own participant (DevNet or LocalNet). Each step that reaches the ledger appends an `EVIDENCE
{...}` line to the page's log: the step, `walletKind: "user"`, the wiring, the party, the update ID, the wallet's raw
Ed25519 `publicKey` (hex) and `signatures`: each signature the wallet made during the step, as `{ hash, signature }`
(the bytes the SDK gave Privy's `signRawHash`, and Privy's answer, read as the SDK reads it; a shape it can't read is
logged as `unreadable` and records a failed signature). A party step logs no update ID (the participant answers an
allocation with the party, not an update); the recorder finds it. Download the log once per wiring, then:

```bash
npm run evidence -- --log page-log-wallet-sdk.txt --log page-log-node-sdk.txt --out evidence.json
# or row by row:
npm run evidence -- --row step=cc-send,walletKind=user,wiring=wallet-sdk,partyId=<party>,updateId=<update id>
```

<details>
<summary><b>What the recorder checks and writes</b></summary>

`scripts/record-evidence.ts` never signs or submits. It looks each update up on the ledger through the row's own wiring
(`/v2/updates/update-by-id`, as the row's party), each party on the participant (`/v2/parties/{party}`) with the
topology update that hosted it, and the CC updates on Scan (`/v2/updates/{id}`). It writes `evidence.json` with one row
per step: `{ step, walletKind, updateId, wiring, partyId, publicKey, signatures, ledger, scan, signer, scanHosting,
synchronizerId }`.

- `signer` needs no network: the key's Canton fingerprint, `partyNamespace` (`matches` when the fingerprint is the
  party ID's namespace, else `mismatch`, `invalid-key`, or `absent` with no key logged) and `signature` (`verified`
  when every logged signature verifies over its bytes with the key, using `node:crypto`; `failed` when one does not;
  `absent` with no key or no signature). Logs from before the page logged them still parse and record `absent`.
- `scanHosting` (party steps): the participant Scan's public `/v0/domains/{synchronizer}/parties/{party}/participant-id`
  names, as `hosted-by:<participant>`; `not-listed` when Scan answers 404 (whether Scan lists external parties is not
  established, so this is a recorded state, not a failure), `unreachable` (no answer within 15 s, an error, or a 200
  without a participant ID), or `skipped` with no synchronizer ID (`SYNCHRONIZER_ID`, else the party's topology update).
  The row's `synchronizerId` is the one the lookup asked about.

- Per wiring, it reports which of the required user-approved steps are confirmed (party allocation, CC receive,
  CC send, non-CC choice: the `Note_Edit`), and exits non-zero until all are. The Note's create (`non-cc-create`) is
  recorded too, but not required.
- A server-wallet run may be recorded as extra rows (`walletKind: "server"`) but never fills a user-approved step.
- A logged key whose fingerprint is not the party's namespace, or a logged signature that does not verify, also exits
  non-zero.

A party's update ID is the topology transaction in which the participant began hosting the party
(`ParticipantAuthorizationAdded`, or `Changed`). `scripts/topology-update.ts` reads `POST /v2/updates` with only that
party's participant-authorization topology events (the participant filters them; no transaction is read), page by page
up to the ledger end (at most 50 pages of 100). It starts at the row's `allocatedAfter` (the ledger end before the
allocation, when known; for example `--row step=party-allocation,...,allocatedAfter=<offset>`), else at the
participant's pruning offset. A party row is confirmed only with that update, and a party-allocation row counts only
with outcome `created`.

</details>

### Check a run as an outside reviewer

`evidence.json` and the page logs are enough for steps 1 to 4. Steps 1 and 4 need a Scan on the same network that you can
reach (a Super Validator's Scan may admit only allowlisted IPs). Step 5 needs admin access to a participant of your own
on the same synchronizer. No step needs access to the participant that hosts the party.

1. **CC steps on Scan.** For each `cc-receive`, `cc-send` and `cc-send-accept` row, fetch `<scan>/v2/updates/<updateId>`
   from that Scan. The answer's `update_id` is the row's, and its events show the Amulet move and its parties.
2. **The key is the party's.** An external party's ID is `<hint>::<namespace>`, and its namespace is the Canton
   fingerprint of its key: `1220` followed by the hex SHA-256 of the 4-byte big-endian `12` and the raw 32-byte key.
   Recompute it from the row's `publicKey` and compare it with the part of `partyId` after `::` (`signer.fingerprint`
   and `signer.partyNamespace` record the same check). Rows of one wallet share one key across both parties.
3. **The signatures are the key's.** Each `signatures[]` entry verifies as Ed25519 over the bytes of `hash` with the
   row's `publicKey` (`signer.signature`). For a transaction step the bytes are the prepared transaction's hash; for a
   party step, the topology transactions' multi-hash.
4. **The party is hosted.** For a party step with `scanHosting: hosted-by:<participant>`, Scan named the hosting
   participant; repeat the lookup above with the row's `synchronizerId`. For a `not-listed` row, use step 5.
5. **The party allocation.** Every participant on a synchronizer
   [must know its topology state](https://docs.canton.network/overview/reference/topology), so the signed
   `PartyToParticipant` mapping is not private to the hosting participant. Two ways to read it from your own:
   - the Canton admin console:
     [`topology.party_to_participant_mappings.list`](https://docs.canton.network/global-synchronizer/reference/canton-console-commands#topology-party_to_participant_mappings-list)
     with the `synchronizerId` and `filterParty` set to the party ID;
   - the gRPC Admin API: `TopologyManagerReadService/ListPartyToParticipant` with `filter_party`.

   Check that the mapping's signing key is the row's `publicKey`, that `signedBy` holds the key's fingerprint (the part
   of `partyId` after `::`), and, when `scanHosting` names a participant, that the mapping names the same one. The
   mapping is the party's only topology transaction: the SDK accepts no namespace delegation. It does not hold the
   row's `updateId`, which comes from the hosting participant's own update stream.

   This step follows Canton's documentation. It was not run on DevNet or LocalNet.

What still needs an export from the participant (its operator runs it and shares the output):

- Non-CC steps (`non-cc-create`, `non-cc-choice`: the `Note_Edit`). A Note is private to its party, so Scan does not
  show it; the update is read on the participant as the party (`/v2/updates/update-by-id`).
- That a logged `hash` is that update's prepared transaction hash. The signatures prove the key signed those bytes;
  tying the bytes to the update needs the prepared transaction (recomputing its hash) from the participant.
