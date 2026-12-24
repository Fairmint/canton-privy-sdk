# Organizations

An organization is a Privy `canton` wallet owned by a key quorum: a set of members (Privy users, optionally P-256 keys)
and a threshold. The party's key is the wallet's key, so every transaction needs the threshold of members to approve
at Privy. Read this page to run one. For the dashboard side (key quorums, policies, webhooks), see
[Privy setup](privy-setup.md).

`server.organization(spec)` binds an organization to your server. Every method throws only `CantonPrivyError`.
Terminal states (`rejected`, `expired`, `failed`) are returned, not thrown. A complete backend and member page:
[`examples/organization-approvals`](../examples/organization-approvals/README.md).

**On this page:** [limits](#limits) · [lifecycle](#lifecycle) · [approvals](#approvals) ·
[token actions](#token-actions-over-client-built-submissions) · [your own templates](#raw-transactions) ·
[webhooks and the sweep](#webhooks-and-the-sweep) · [signers changes](#signers-changes) ·
[wallet and policy changes](#wallet-and-policy-changes) · [messages](#messages) ·
[policies you decide](#policies-the-app-decides) · [over HTTP](#an-organization-backend-over-http)

```mermaid
sequenceDiagram
    actor A as Member A
    actor B as Member B
    participant S as Your server
    participant P as Privy
    participant C as Canton participant
    A->>S: propose a transaction
    S->>C: prepare
    S->>P: open an intent over its hash
    A->>P: read the intent
    A->>S: signed approval
    S->>P: relay it (1 of 2)
    B->>P: read the intent
    B->>S: signed approval
    S->>P: relay it (2 of 2)
    P-->>S: the wallet's signature
    S->>S: check who approved, and the signature
    S->>C: execute
```

Above, a 2-of-3 organization. Nobody's approval alone reaches the ledger, and each member checks what they sign against
Privy rather than your server.

## Limits

- Token actions are CIP-56 V1 and V2 transfers and transfer answers, the CNTN actions and Canton Coin lock releases.
  Allocations (delivery versus payment) are refused until you [declare them](#allocations).
- A V2 command may name only the organization's party as an actor. One that also names an account's provider is refused:
  the organization's wallet cannot sign for the provider.
- Members see an offer's amount only for a DA Utility Registry offer, which the SDK reads from the transaction. For an
  offer from any other registry they see its contract ID. If your app shows an amount there, say that it comes from
  your app: the SDK did not check it.
- Nested key quorums are refused (`WALLET_OWNERSHIP_MISMATCH`). List every member in the organization's own quorum. A
  rule across two groups ("2 of 3 directors and 1 of 2 compliance officers") cannot be enforced at Privy with this SDK.
- `approve` signs with one key only, the app's own. The holder of another key in the quorum
  [approves at Privy](#approving-with-another-quorum-key).
- An organization's party is hosted on your server's participant alone, unless the server sets
  [`partyHosting`](production.md#parties-on-several-participants).
- Privy caps a proposal's window at 72 hours, and Canton caps a transaction's at 24.

## Keep the wallet out of personal flows

Privy lists an organization's wallet among each member's linked `canton` wallets, next to their own. With a threshold
of 1, a member's browser could sign with it alone, past your actor hook. Exclude it on both sides:

- **Browser.** Your backend answers the addresses of the organization wallets the user is a member of, from your own
  records. Pass them to the hook as `excludedWalletAddresses: addresses ?? null`. `null` means "not known yet": the
  hook selects, restores, creates and signs with nothing until the list arrives. If the list cannot be loaded, keep
  `null` and show your own error. Never fall back to `undefined` or `[]`: both mean there is nothing to exclude.
- **Server.** Pass `personalWalletsOnly: true` to `verifyPrivyRequest`, or classify the wallet with
  `classifyPrivyCantonWallet` in `policy.account`.

Why Privy lists it there: [privy-setup.md](privy-setup.md#linked-wallets-are-not-always-the-users-own). The wiring for
both: [Members' own wallets](integration-guide.md#members-own-wallets).

## Lifecycle

1. **Members and policy.** Create the key quorum with `createPrivyKeyQuorum`, or with
   `createPrivyNodeOrganizationQuorum`, which also creates a `canton` policy the quorum owns.
2. **Wallet.** `server.organization({ wallet }).createWallet()` finds or creates the wallet the quorum owns. Store its
   `walletId` and `publicKeyDer`. The party ID is `${partyHint}::${publicKeyFingerprint}`, known before the party
   exists.
3. **Party.** `propose({ kind: "party", partyHint })`. The members approve, and `status` allocates the party once the
   threshold is met.
4. **Transactions.** `propose({ kind: "transaction", action, submission })`
   ([token actions](#token-actions-over-client-built-submissions)). The members approve.
5. **Signers changes.** `propose({ kind: "signers", to })`. The current members approve
   ([signers changes](#signers-changes)).
6. **Other changes.** `propose({ kind: "change", change })` for the wallet's owner, additional signers, or policies
   ([wallet and policy changes](#wallet-and-policy-changes)). The current members approve.
7. **Messages.** `propose({ kind: "message", message })` to sign text as the party ([messages](#messages)).

The server needs these. [`examples/organization-approvals/server.ts`](../examples/organization-approvals/server.ts)
wires all of them.

- The `organization` option, with `keyQuorum`: your record of the current signers.
- `policy.organization.actor`: who may propose, approve, reject, close, execute or resume, for every kind of proposal.
  It denies by default ([policies the app decides](#policies-the-app-decides)).
- `policy.commands` and the wallet's `policy`: which commands may be prepared, and what the wallet signs. Build both
  with [`cantonPrivyOrganizationTokenActions`](#token-actions-over-client-built-submissions).
- A durable `replayStore` shared by every instance ([replay stores](replay-stores.md)).

`privyServerWallets` requires an `authorizationKey` even when every member approves with their own Privy login. Such a
quorum never uses it to sign: generate any P-256 key and do not make it a member.

<!-- docs-typecheck: prelude
import type { CantonPrivyServer, CantonPrivyOrganizationWalletSpec } from "@fairmint/canton-privy-sdk/server";
declare const server: CantonPrivyServer<{ readonly userId: string }>;
declare const id: string, userId: string, partyId: string;
declare const keyQuorum: CantonPrivyOrganizationWalletSpec["keyQuorum"], policy: CantonPrivyOrganizationWalletSpec["policy"];
declare const db: { proposals: { insert(row: { id: string; ticket: string }): Promise<void> } }; -->

```ts
const org = server.organization({
  wallet: { resourceKey: `org/${id}`, keyQuorum, policy }, // policy: actions.walletPolicy({ ... })
  partyId,
  actions: ["mintOffer.accept", "transfer"], // default: every CNTN action
  auth: { userId }, // the caller acting now, from your verified session, never from the request body
});
const ticket = await org.propose({ kind: "party", partyHint: "acme" });
await db.proposals.insert({ id, ticket: JSON.stringify(ticket) }); // plain JSON, no secret
```

A ticket has one `kind` and `version: 1`. It is plain JSON with no secret. Store it next to the proposal, and pass it
back from any instance to `status`, `approve`, `reject`, `approvalRequest` and `resumeByIntent`'s `loadTicket`.

## Approvals

`approve(ticket, approval)` takes one member's approval. Each form binds the approval to the member the actor hook
judges, but at a different moment:

| Approval                                         | Who signs                                              | What crosses the network     | Bound to the named member                                                                                                                                                                         |
| ------------------------------------------------ | ------------------------------------------------------ | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `{ userId, signature, timestamp }` (recommended) | a member, in their browser                             | a signature over one request | after relay: Privy's intent must show exactly that member newly signed, else the proposal is refused. Not taken as the final approval of a signers or wallet/policy change (refused before relay) |
| `{ userId, jwt, mfaToken? }`                     | Privy, with the member's key exchanged for their token | the member's access token    | before relay: the token is verified locally to name `userId`, and is never relayed otherwise                                                                                                      |
| `{ authorizationKey: true }`                     | the app's key, when it is a quorum member              | nothing                      | the app's own key                                                                                                                                                                                 |

**Prefer signatures.** A member's access token alone lets whoever holds it raw-sign with every Canton wallet that member
owns (Privy's only other gate on that exchange is an `Origin` header, which a server can set). Relaying tokens hands
the app's server the members' signing power. A signature signs one request for one intent, within 5 minutes.

**The server sets `userId`, not the browser.** Take it from the member's verified session (`verifyPrivyRequest`'s
`subject`), never from the request body. The browser sends only `{ signature, timestamp }`. The actor hook judges that
user ID before Privy counts the signature.

### Approving by signature

The server hands the browser `org.approvalRequest(ticket)`. The browser checks the ticket against the intent it reads
from Privy, shows what it does, signs, and relays only the member's user ID, the signature and its timestamp:

<!-- docs-typecheck: prelude
import type { CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
import type { CantonPrivyOrganizationIntent, CantonPrivyOrganizationIntentRequest, PrivyAuthorizationRequest } from "@fairmint/canton-privy-sdk/browser";
declare const ticket: CantonPrivyOrganizationTicket, intent: CantonPrivyOrganizationIntent, walletId: string, partyId: string;
declare const intentRequest: CantonPrivyOrganizationIntentRequest, appId: string;
declare const request: PrivyAuthorizationRequest;
declare const user: { readonly id: string };
declare const describers: readonly import("@fairmint/canton-privy-sdk").CantonChoiceDescriber[];
declare const generateAuthorizationSignature: ReturnType<typeof useAuthorizationSignature>["generateAuthorizationSignature"]; -->

```ts
import {
  signCantonPrivyOrganizationApproval,
  verifyCantonPrivyOrganizationTicket,
} from "@fairmint/canton-privy-sdk/browser";
import { useAuthorizationSignature, usePrivy } from "@privy-io/react-auth";

const verified = await verifyCantonPrivyOrganizationTicket({
  ticket,
  intent,
  walletId,
  partyId,
  describers, // optional: your own words for your own commands
});
// show verified.description; the member chooses to approve
const approval = await signCantonPrivyOrganizationApproval({
  request, // from the server's org.approvalRequest(ticket)
  verified,
  intentRequest, // the intent's method, URL, body and expiry, read from Privy with the intent
  appId, // your Privy app ID
  userId: user.id, // usePrivy().user, the signed-in member
  generateAuthorizationSignature,
});
// POST approval ({ userId, signature, timestamp }) to the server, which calls org.approve(ticket, approval)
```

- `describers` is the list your personal wallets' dialog uses
  ([describing app choices](token-standard.md#describing-app-choices)). Without it, a member reads a command the SDK
  does not know as raw JSON, and a command whose JSON is over 16,384 characters fails the check. Describers see the
  commands read from the hashed transaction, never the ticket's copy, and the SDK still writes the template, choice,
  contract, party and expiry lines. That transaction names templates by package name (`#name:Module:Entity`). It names
  your own interfaces by package ID, so describe an interface choice with a
  `{ packageId, module, entity }` template ID. Other ticket kinds ignore the list.
- Privy refuses a signature more than 5 minutes from its clock. Sign and relay before `request.signBeforeMs`.
- The ticket check of a transaction ticket needs WebCrypto's `crypto.subtle.digest` (a secure context). It loads
  canton-protocol's `/transaction` entry and the protobuf messages, about 46 kB gzipped on `/browser`
  ([bundle sizes](supported-versions.md#bundle-size)).
- `signCantonPrivyOrganizationApproval` has no helper for signers or wallet/policy changes: it refuses their request.
  Approve those with `{ userId, jwt, mfaToken? }`, `{ authorizationKey: true }`, or a signature made with Privy's own
  `generateAuthorizationSignature` over `approvalRequest(ticket)` on the server. The final approval must still be a
  token or the app's key ([attribution](#how-approvals-are-attributed)).

### Approving with another quorum key

`{ authorizationKey: true }` uses the app's own key. For any other P-256 key in the quorum, your server asks its holder to
sign the request, so the key never leaves them and your app secret never leaves the server. The app then runs the
proposal with `org.status(ticket)`:

<!-- docs-typecheck: prelude
import type { PrivyClient } from "@privy-io/node";
import type { CantonPrivyOrganization, CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
declare const privy: PrivyClient;
declare const org: CantonPrivyOrganization;
declare const ticket: CantonPrivyOrganizationTicket;
/** Asks the key's holder: a base64 ECDSA P-256 signature over exactly these bytes. */
declare function askKeyHolder(payload: Uint8Array): Promise<string>; -->

```ts
await privy.intents().authorize(ticket.intentId, {
  // The holder checks the ticket, then signs these bytes (ECDSA P-256 over SHA-256, base64) with their own key.
  authorization_context: { sign_fns: [askKeyHolder] },
});
const status = await org.status(ticket); // executes once the threshold is met
```

The holder checks a transaction or party ticket with `verifyCantonPrivyOrganizationTicket` before signing. The actor hook is not
asked about this approval, only about the calls your app makes, such as the `status` that executes.

### What the actor hook sees

On `approve`, `policy.organization.actor` receives `approver`, for every kind of proposal:

- `{ kind: "user", userId, credential: "token" }` for an access token.
- `{ kind: "user", userId, credential: "signature" }` for a signature.
- `{ kind: "authorization-key" }`: decide who may use the app's key.

For a user approval, check that the member is the caller. A member approves once: naming a member who already signed
is `STATE_CONFLICT` before Privy is asked.

### How approvals are attributed

The actor hook judges the named member, so the SDK checks that Privy counted that member and nobody else. The check
differs by credential.

**Token.** Privy counts whoever the token belongs to and is never told `userId`. So before the hook or Privy is asked,
the SDK verifies the token locally (the adapter's `verifyUserJwt`; `utils().auth().verifyAccessToken` in
`privyServerWallets`) and requires it to name `userId`, with or without `did:privy:`.

- A token that does not verify, or names another user, is `INVALID_SIGNING_REQUEST` (outcome `not-submitted`) and is
  never relayed.
- Privy's answer must still show that the member signed (`SIGNER_PARTY_MISMATCH`, outcome `unknown`).

**Signature.** The signature comes from a short-lived session key Privy holds for the member and never exposes, so
nothing can tell whose it is before Privy counts it. After Privy counts it, the SDK compares the intent read just before
with Privy's answer. The users whose `signed_at` appeared must be exactly `userId` (with or without `did:privy:`).
Otherwise the approval is refused with `APPROVAL_ATTRIBUTION_MISMATCH` (category `not-allowed`). Its `safeContext` holds
the intent, the operation, the intent's status, and whether it was `rejected` and `closed`. It never holds a credential
or a user ID.

<details>
<summary>Signature approvals in detail</summary>

**A transaction or party proposal.**

- Before relaying, the SDK holds the operation in the backend's replay store (`organizationAction` `hold`, a one-shot
  claim per member and attempt). `execute` and `allocateParty` refuse an operation while any hold is undecided
  (`STATE_CONFLICT`, retryable, outcome `not-submitted`, from `status`, `resumeByIntent` and the sweep), on every
  instance. After a recorded mismatch they refuse for good.
- Once Privy answers (or, when its answer was lost or the caller aborted, once the request settled and the intent was
  read again; see below), the SDK releases the hold (exactly the named member, or nobody, was newly counted). On a
  mismatch it rejects a still-pending intent at Privy (a failing reject is tolerated), and the backend records the
  mismatch and closes the operation (`close` with `reason: "attribution-mismatch"`; it needs the hold, asks no actor
  hook and does not depend on the caller's signal).
- So a misattributed approval never executes or allocates through the SDK, even when it met the threshold: Privy's
  signature comes back to the SDK, which never submits it. The outcome is `not-submitted`, also when the close failed
  (`closed: false`: the undecided hold keeps the operation from executing until it expires). It is `unknown` only when
  the operation was already closed or submitted before the hold.
- A hold the SDK could not decide (Privy's answer lost and the intent unreadable) blocks execution until it expires.
  Propose the operation again.
- Signature approvals of a transaction or party need the replay store's `isClaimed` (the in-memory store has it).
  Without it they are refused before relay (`not-submitted`), and token approvals still work.
- A member may relay 4 signature approvals per operation.

**A signers change or a wallet/policy change.** Privy applies these itself when the threshold is met, with nothing
coming back to the SDK first. An attribution after relay could only report a misattributed final approval, never stop
it. So:

- Before relaying a signature, the SDK counts the current members' approvals in the intent it just read (canonically,
  every quorum Privy lists, nested ones included, each member once, never a non-member) against the current
  threshold. It refuses the approval before Privy is asked (`INVALID_SIGNING_REQUEST`, outcome `not-submitted`) when
  this approval would reach the threshold, when one more approval would meet any threshold Privy itself reports, or
  when the count cannot be determined.
- The final approval must therefore be a token or `{ authorizationKey: true }`, which the SDK binds to its member
  before relay. The same member may approve again with a token.
- Earlier signatures are still relayed and attributed after relay. A misattributed one is caught while the change is
  pending, so the intent is rejected and the change is never applied. A still-pending intent is rejected detached from
  the caller's signal. While that reject has not succeeded, the server process refuses every later approval of the
  intent (trying the reject again first), so no correct approval is counted on top of the misattributed one. Another
  process does not know, so reject the intent yourself when the error says it is still pending.
- Counting and relaying run inside the per-process [serialization](#serialization), so the count sees every approval
  through this process. An approval counted meanwhile through another instance or at Privy directly can still make a
  relayed signature the final one. The SDK then reports it (`intentStatus: "executed"`, outcome `unknown`). Route one
  organization's approvals to a single instance to close that race.

**When Privy's answer is lost** (a failure or an unparsable answer), the SDK reads the intent again, detached from the
caller's signal, and attributes the approval the same way. Nobody, or exactly the named member, newly counted: the lost
answer is thrown (outcome `unknown`). Anyone else: a still-pending intent is rejected (`APPROVAL_ATTRIBUTION_MISMATCH`).

**When the caller aborts** while the request is still at Privy, the abort is thrown at once (outcome `unknown`). The
signature approval's request is not given the caller's signal. The read and attribution run in the background once the
request settled, never before: a read showing nobody new while Privy may still count the signature proves nothing.
Until then the approval is remembered as unattributed, and no other approval of the intent through this process starts.

**When that read fails too**, a transaction or party keeps its undecided hold (above). For a signers or wallet/policy
change, the approval is refused (outcome `unknown`) and the process remembers the intent as read before it. The next
approval through the process compares against that. If any other member newly signed, it rejects
the intent and refuses. This includes a member who approved through another instance or at Privy meanwhile, which
cannot be told apart: fail safe.

The SDK keeps no durable record of who approved a signers or change intent, and members may approve at Privy directly.
So after an `unknown` outcome the SDK could not attribute, reject the change when in doubt and propose it again.

</details>

### Serialization

Approvals of one intent are serialized in each server process, so the before-and-after comparison sees only this
approval. If a caller aborted while the request was still at Privy, the serialization stays held until the request
settled and the approval was attributed. Another member's approval is never counted in between, so a correct late
signature is not closed as misattributed and a misattributed one is never applied unreported. The wait is bounded:
Privy refuses a signature more than 5 minutes from its `timestamp`, so a request that never settles holds the intent's
approvals until `timestamp` plus 6 minutes (a minute for clock skew), and the attribution for at most one more minute.
Then it is attributed from a fresh read and the next approval runs.

Serialization is **not** shared across processes or instances. Two approvals of one intent racing on different
instances (by mistake, or by members approving at the same moment on purpose) can show two new members. A signature
approval that sees two is refused as a mismatch (fail safe), and the proposal is rejected at Privy or, once the
threshold was met, closed for good. A transaction both members approved correctly then never executes and must be
proposed again. Route one organization's approvals to a single instance, or queue them, when that matters.

## Token actions over client-built submissions

`cantonPrivyOrganizationTokenActions({ transfer: true, ... })` declares what the organization may do once and builds the
three places that must agree: the wallet's `policy` (`walletPolicy`), the server's `policy.commands` (`commandPolicy`)
and the spec's `actions`.

The app says what it means (a `CantonTokenActionRequest`, no template ID) and passes the one command its own builder
made. The SDK reads the command with `parseCantonTokenCommand` and refuses it before anything reaches Privy:

- `SUBMISSION_MISMATCH` unless the command is exactly that action, for the organization's party (receiver, amount,
  instrument, contract, memo).
- `POLICY_DENIED` when the action is not in the organization's `actions`. The list is checked again at execute, so
  removing an action fails the proposals still pending.

The member's browser check (`verifyCantonPrivyOrganizationTicket`) returns every command the transaction performs, in
order, as `commands`.

**V1 and V2.** A transfer and a transfer answer may be CIP-56 V1 or V2: the command your builder made decides.

- A V2 command's `actors` must be exactly the organization's party.
- A V2 transfer must use the default account (`{ provider: null, id: "" }`) on both sides. To use another, name it in
  the action as `senderAccount` or `receiverAccount`. The command must carry exactly that account. On a V1 command,
  naming either is refused.
- An accept or reject reads the offer's deadline through the interface the command uses. If the participant does not
  serve the offer's V2 view, a V2 answer is refused before anything is proposed. A V2 offer that expires before its
  `executeBefore` (`expiresAt`) ends the window at that earlier time.
- An empty memo counts as no memo.
- To allow V1 only, declare the actions yourself and give the rule `({ command }) => command.standard === "v1"` to each of
  `transfer`, `transfer.accept`, `transfer.reject` and `transfer.withdraw`.

### Raw transactions

A raw `{ kind: "transaction", submission }` (no `action`) is for the app's own templates.

- It has 1 to 32 commands in one transaction: all execute or none. More is `INVALID_SIGNING_REQUEST`.
- The server's command policy judges every command, at prepare and again at execute. The wallet's `policy` judges them
  before the intent is opened.
- A CNTN command among them is refused. Propose it as its action, on its own (an action proposal is always exactly one
  command).
- So is any command that names a token template, interface or choice the reader knows, in a form it does not read (its
  template by package ID, or an argument of another shape): `SUBMISSION_MISMATCH`. A ticket carrying one is refused at
  `status` and `approve` too. This covers CIP-56 V1 and V2 transfers and instructions, V1 and V2 allocations, the DA
  Utility Registry templates and Splice's `LockedAmulet`.
- A token action the organization did not declare is `POLICY_DENIED`. A declared [allocation](#allocations) is the one
  token command proposed this way, as the submission's only command.

`cantonPrivyOrganizationTokenActions` declares token actions only, so both of its policies deny your own templates.
Wrap them:

<!-- docs-typecheck: prelude type Session = { readonly userId: string }; -->

```ts
import type { Cip103Command } from "@fairmint/canton-privy-sdk";
import {
  allowChoices,
  cantonPrivyOrganizationTokenActions,
  tokenStandardPolicy,
  type CantonPrivyCommandPolicy,
  type CantonRule,
  type PrivyServerWalletPolicy,
} from "@fairmint/canton-privy-sdk/server";

const ORG_ACTIONS = cantonPrivyOrganizationTokenActions({ transfer: true });

// The app's own commands the organization may sign, each with its argument check.
const APP_RULES: readonly CantonRule[] = [
  {
    templateId: "#acme:Acme.Bond:Bond",
    choice: "Bond_Redeem",
    allows: ({ account, argument }) =>
      (argument as { holder?: unknown }).holder === account.partyId,
  },
];
const appPolicy = allowChoices(APP_RULES);
const appTemplates = new Set<unknown>(APP_RULES.map((rule) => rule.templateId));

/** Whether every command is one of the app's own templates. A submission that mixes in a token command is not. */
function onlyAppCommands(commands: readonly Cip103Command[]): boolean {
  return commands.every((command) => {
    const [body, ...more] = Object.values(command);
    return more.length === 0 && appTemplates.has(body?.["templateId"]);
  });
}

const tokenPolicy = ORG_ACTIONS.commandPolicy<Session>({
  personal: tokenStandardPolicy(), // the app's personal accounts, when it has any
});

/** `policy.commands`: the rules above judge the organization's app commands, the helper judges the rest. */
export const commands: CantonPrivyCommandPolicy<Session> = {
  check: (input) =>
    input.account.organization === true && onlyAppCommands(input.commands)
      ? appPolicy.check(input)
      : tokenPolicy.check(input),
};

/** The organization wallet's `policy`: the helper's, plus the app's templates for the organization's own party. */
export function walletPolicy(
  input: Parameters<typeof ORG_ACTIONS.walletPolicy>[0],
): PrivyServerWalletPolicy {
  const tokens = ORG_ACTIONS.walletPolicy(input);
  return {
    ...tokens,
    authorize: async (intent, options) =>
      intent.kind === "transaction" &&
      input.partyId !== null &&
      intent.partyId === input.partyId &&
      (intent.packageIdSelectionPreference ?? []).length === 0 &&
      onlyAppCommands(intent.commands)
        ? { allow: true, decisionId: crypto.randomUUID() }
        : tokens.authorize(intent, options),
  };
}
```

Use both together. The wallet policy checks only the party and the templates. The command policy checks each choice and
its argument, at prepare and again at execute: without it, the wallet would sign any choice on your templates.
The backend judges every `server.organization(...)` proposal as an organization operation. When you also mount `handle`,
have `policy.account` mark the organization's party, so it refuses that party's plain writes
([an organization backend over HTTP](#an-organization-backend-over-http)).

### Building the command

**A transfer or a transfer answer.** `@canton-network/wallet-sdk` builds it: pass what
`sdk.token.v1.transfer.create(...)`, `.accept(...)` or `.reject(...)` returns, `[command, disclosedContracts]`, as
`{ commands: [command], disclosedContracts }` ([code](ledger-clients.md#building-an-organization-action)).

**A mint offer, burn or preapproval of the DA Utility Registry.** wallet-sdk has no builder for these. Use `buildCntnRegistryCommand` (root entry, browser-safe; every CNTN
action, [tested against node-sdk's builders](token-standard.md#fetching-a-registrys-choice-context)). It does no I/O:
the app passes the registry's choice-context answer, which carries the disclosed contracts.

<!-- docs-typecheck: prelude
import { buildCntnRegistryCommand } from "@fairmint/canton-privy-sdk";
import type { CantonPrivyOrganization } from "@fairmint/canton-privy-sdk/server";
declare const org: CantonPrivyOrganization;
declare const registryUrl: string, mintOfferCid: string; -->

```ts
const url = `${registryUrl}/api/utilities/v0/registry/mint/v0/offer/${encodeURIComponent(mintOfferCid)}/choice-contexts/accept`;
const headers = { "content-type": "application/json" };
const response = await fetch(url, { method: "POST", headers, body: "{}" });
if (!response.ok) throw new Error(`registry answered ${response.status}`);
const choiceContext = await response.json();
const ticket = await org.propose({
  kind: "transaction",
  action: { type: "mintOffer.accept", contractId: mintOfferCid },
  submission: buildCntnRegistryCommand({
    type: "mintOffer.accept",
    contractId: mintOfferCid,
    choiceContext, // { choiceContextData: { values }, disclosedContracts }
  }),
});
```

- Burns, preapprovals and rejects take their own options (`partyId`, the organization's party, where the command names
  it).
- A transfer and a burn request also take `requestedAt`, the app's own time. It is required: the builder reads no
  clock. Splice refuses a transfer whose `requestedAt` is over 24 hours old, so stamp it when you build, just before
  you propose.
- A command the SDK's reader would refuse is `INVALID_SIGNING_REQUEST` at build time.

<details>
<summary><b>With canton-node-sdk</b></summary>

`wallet.prepare` (0.0.329) builds any of these actions, and never signs or submits. The playground runs this and every
other organization token action, the read-only provider included
([`demo/integrations/node-sdk/organizationWallet.ts`](../demo/integrations/node-sdk/organizationWallet.ts)):

<!-- docs-typecheck: skip canton-node-sdk is not a dependency of this package -->

```ts
// @fairmint/canton-node-sdk: `provider` reads as the organization's party; prepare never signs or submits.
const wallet = createWallet({ provider, partyId, network: "devnet" });
const submission = await wallet.prepare({
  type: "acceptMintOffer",
  mintOfferCid,
});
const ticket = await org.propose({
  kind: "transaction",
  action: { type: "mintOffer.accept", contractId: mintOfferCid },
  submission, // { commands: [command], disclosedContracts }
});
```

</details>

### Deadlines

A transfer or burn request carries an `executeBefore` that must outlast the approval window:

<!-- docs-typecheck: prelude
import type { CantonPrivyOrganization, CantonTokenActionRequest } from "@fairmint/canton-privy-sdk/server";
import type { Cip103Command } from "@fairmint/canton-privy-sdk";
declare const org: CantonPrivyOrganization;
declare const receiver: string, amount: string, instrumentId: Extract<CantonTokenActionRequest, { type: "transfer" }>["instrumentId"];
declare const submission: { readonly commands: readonly [Cip103Command] }; -->

```ts
const { executeBefore, ttlMs } = org.deadline({ type: "transfer" }); // default: window end + 24 hours
// build the command with executeBefore, then:
await org.propose({
  kind: "transaction",
  action: { type: "transfer", receiver, amount, instrumentId, executeBefore },
  submission,
  ttlMs,
});
```

- Transfers and burn requests keep 60 minutes after the approval window, else `INVALID_SIGNING_REQUEST`.
- Accepts and rejects of an offer end 1 minute before the offer's own deadline, which the SDK reads from the ledger.
  `STATE_CONFLICT` when the offer is gone, `SIGNING_REQUEST_EXPIRED` when too little time is left.
- That read asks for the one offer by its ID (`POST /v2/events/events-by-contract-id`), so it works however many offers
  the party has. If your ledger client or gateway refuses that endpoint, the SDK looks in the party's active contracts
  instead. The participant refuses to list more than its limit (200 by default), and the proposal then fails with
  `TRANSPORT_FAILED`, not retryable: allow the endpoint.
- A transaction proposal lives at most 24 hours (Canton's preparation tolerance). Party and signers proposals live at
  most 72 hours (Privy's intent expiry cap).

### Releasing an expired Canton Coin lock

`lock.release` (Splice's `LockedAmulet_OwnerExpireLockV2`, what node-sdk's `reclaimLockedTokens` submits for a lock no
offer names) is an organization action like the others. It is in the default `ORGANIZATION_TOKEN_ACTIONS`. An app that
declares its own list names it there and in `cantonPrivyOrganizationTokenActions`.

Propose it as `{ type: "lock.release", contractId }`, the locked holding. The command must be exactly that release. The
ledger lets only the owner run it, and only once the lock expired, so it returns the organization's own coin and moves
nothing to anyone else. It has no deadline of its own: the window is `ttlMs` (default the longest).

### Allocations

An allocation locks the organization's tokens for a settlement that someone else runs, so none is allowed by default.
Declare the ones you need:

<!-- docs-typecheck: prelude
import type { CantonPrivyServer, CantonPrivyOrganizationWalletSpec } from "@fairmint/canton-privy-sdk/server";
import type { Cip103Command, Cip103DisclosedContract } from "@fairmint/canton-privy-sdk";
declare const server: CantonPrivyServer<{ readonly userId: string }>;
declare const userId: string, partyId: string, VENUE: string, PAYEES: ReadonlySet<string>;
declare const wallet: CantonPrivyOrganizationWalletSpec;
declare const command: Cip103Command, disclosedContracts: readonly Cip103DisclosedContract[]; -->

```ts
import { cantonPrivyOrganizationTokenActions } from "@fairmint/canton-privy-sdk/server";

const pays = (to: { owner: string; provider: string | null; id: string }) =>
  PAYEES.has(to.owner) && to.provider === null && to.id === "";

const ORG_ACTIONS = cantonPrivyOrganizationTokenActions({
  transfer: true,
  // Must be a function: the legs decide who is paid. Check the executors, every leg and its account.
  "allocation.allocate": ({ command }) =>
    command.standard === "v1"
      ? command.settlement.executor === VENUE &&
        // A V1 settlement can name more executors in its metadata.
        command.settlement.meta["cip-112/extra-executors"] === undefined &&
        PAYEES.has(command.transferLeg.receiver)
      : command.settlement.executors.every((party) => party === VENUE) &&
        // With iterated settlement on, the executors may add legs later.
        command.allocation.nextIterationFunding === null &&
        command.allocation.transferLegSides.every(
          (leg) => leg.side === "ReceiverSide" || pays(leg.otherside),
        ),
  "allocation.withdraw": true,
});
// Use its walletPolicy and commandPolicy as for any other action, and pass the list to the spec:
const org = server.organization({
  wallet,
  partyId,
  actions: ORG_ACTIONS.actions,
  auth: { userId },
});
const ticket = await org.propose({
  kind: "transaction", // no action: the command is the submission
  submission: { commands: [command], disclosedContracts },
});
```

- `allocation.allocate` and `allocation.withdraw` are V1 and V2. `true` for `allocation.allocate` throws when the
  organization's actions are built.
- `allocation.execute` cannot be declared: the ledger needs the executor, the sender and the receiver to sign together,
  and the organization signs alone.
- The app sends no `action`, so the SDK does not compare the command with what the app meant, V2 accounts included. Your
  rule is that check. It is asked at the proposal and again before execution.
- The spec's `actions` alone holds no rule. Take the list and both policies from the same helper.
- The allocation must be the submission's only command, and lock the organization's own tokens
  (`SUBMISSION_MISMATCH` otherwise).
- Members see every leg, the executors, the deadline, and a warning when the allocation has no deadline or cannot be
  withdrawn. The proposal expires by the allocation's own deadline.
- A V2 allocation that only receives, with no input holdings, is refused for now: canton-protocol's reader does not
  accept an empty list.

## Webhooks and the sweep

A proposal executes when the call that sees its intent signed runs it: `status`, `approve` or `resumeByIntent`. Members
may approve anywhere (Privy's dashboard, another device). Wire both a webhook route and a sweep, or a proposal only
completes when someone opens the page.

An executed signers, owner or additional-signers change must also be **adopted**: store what the executed status
returns, and build the organization from it from then on. Until you do, Privy and your declaration differ, and `propose`
and `listIntents` refuse the wallet with `WALLET_OWNERSHIP_MISMATCH`.

### A webhook route

Subscribe to Privy's `intent.authorized`, `intent.executed`, `intent.failed` and `intent.rejected` events, and verify
every delivery before reading it:

<!-- docs-typecheck: prelude
import type { PrivyClient } from "@privy-io/node";
import type { CantonPrivyOrganization, CantonPrivyOrganizationResumedStatus, CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
declare const privy: PrivyClient;
declare const org: CantonPrivyOrganization;
declare const db: {
  proposals: { ticketByIntent(intentId: string): Promise<CantonPrivyOrganizationTicket | null> };
  record(ticket: CantonPrivyOrganizationTicket, status: CantonPrivyOrganizationResumedStatus): Promise<void>;
}; -->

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
    const resumed = await org.resumeByIntent({
      intentId: event.intentId,
      loadTicket: (intentId) => db.proposals.ticketByIntent(intentId), // null when it is not yours
    });
    if (resumed.found) await db.record(resumed.ticket, resumed.status); // see the sweep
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

`resumeByIntent` never trusts the delivery. It reads the intent from Privy, counts the current signers' approvals before
it executes, and reports Privy's policy refusal (`intent.failed` with 400) as `failed` / `PRIVY_POLICY_DENIED`.

It is idempotent: concurrent deliveries, `status` and `approve` execute a proposal once (the backend's replay claim),
and the others answer `{ state: "claimed" }`. Only the call that executes a transaction gets its `updateId`. A later
`status` or `approve` of it throws `LEDGER_OUTCOME_UNKNOWN`. So store every final answer, from every one of these calls,
and serve a finished proposal from your database.

### A sweep (cron)

Privy sends no webhook when an intent expires, and deliveries can be lost. Run a sweep every few minutes. It adopts
executed changes first, because `listIntents` cannot run before that, and one proposal that throws never stops the ones
behind it:

<!-- docs-typecheck: prelude
import type { CantonPrivyOrganization, CantonPrivyOrganizationResumedStatus, CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
declare const db: {
  openTickets(kinds: readonly ("signers" | "change")[]): Promise<readonly CantonPrivyOrganizationTicket[]>;
  record(ticket: CantonPrivyOrganizationTicket, status: CantonPrivyOrganizationResumedStatus): Promise<void>;
};
declare function organization(): Promise<CantonPrivyOrganization>;
declare function loadTicket(intentId: string): Promise<CantonPrivyOrganizationTicket | null>; -->

```ts
import { toSafeCantonPrivyError } from "@fairmint/canton-privy-sdk";

// organization() calls server.organization(spec) with the signers your database holds at that moment.
for (const ticket of await db.openTickets(["signers", "change"])) {
  try {
    await db.record(ticket, await (await organization()).status(ticket));
  } catch (error) {
    console.error(ticket.intentId, toSafeCantonPrivyError(error).code);
  }
}
const org = await organization(); // built from what db.record stored
let cursor: string | undefined;
do {
  const page = await org.listIntents({
    includeSuperseded: true,
    ...(cursor ? { cursor } : {}),
  });
  for (const { intentId } of page.intents) {
    try {
      const resumed = await org.resumeByIntent({ intentId, loadTicket }); // open tickets only
      if (resumed.found) await db.record(resumed.ticket, resumed.status);
    } catch (error) {
      console.error(intentId, toSafeCantonPrivyError(error).code);
    }
  }
  cursor = page.next;
} while (cursor);
```

`db.record` (yours) does nothing for `pending` and `claimed`. For any other state it stores the status and closes the
ticket. When a change is `executed`, it also stores, in the same database transaction:

- for a signers or owner change, the status's `keyQuorum`;
- for an additional-signers change, each signer's `keyQuorumId` as `additionalSignerIds`.

Four cases to expect:

- A party hosted on [several participants](production.md#parties-on-several-participants) rejects with
  `safeContext.partyPending` `true` in the run that submits it, then answers `claimed` until the other hosts accept.
  Keep its ticket and call `status()` yourself if they may take more than 72 hours after the intent expires:
  `listIntents` no longer returns it then.
- A transaction that keeps answering `claimed` was executed or closed by another call, which may still be running or may
  have stopped before it stored the answer. Read the row you recorded when you proposed it
  ([how](outcomes.md)). Propose it again only when that row is gone: "not found"
  before the expiry is not final, and a new proposal has a new command ID, so the ledger cannot refuse it as a duplicate.
- When two changes executed before either was adopted, one ticket may answer `WALLET_OWNERSHIP_MISMATCH` until the
  other is adopted. Keep it open: the next run adopts it.
- A ticket whose action you removed from `actions` answers `POLICY_DENIED` on every run until you call
  `org.reject(ticket)`.

The sweep closes:

- expired proposals (72-hour horizon: older ones were closed already);
- proposals opened under the organization's old signers. Privy keeps such an intent pending after a signers change. It
  can never execute through the SDK: the backend refuses an operation prepared under other signers, and the sweep
  closes it in the replay store and then rejects it at Privy as cleanup.

`listIntents` omits those superseded intents by default. It never lists them for `pendingMemberId`, which is counted
against the current signers (a member's to-do list). It also leaves out intents the SDK cannot have made, such as a raw
sign of `bytes` or a key quorum delete opened by another tool with your app secret.

### Duplicate proposals

Privy has no idempotency key for intents, and its client sends a failed POST again, up to twice. When Privy's answer to
a `propose` is lost, a twin intent without a ticket can stay pending. It never executes through the SDK, but members
could spend their approvals on it.

- Show members only intents whose ID you stored.
- Reject an unknown one with Privy's client: `privy.intents().reject(intentId, { body: {} })`.
- To avoid twins, give `privyServerWallets` a `PrivyClient` created with `maxRetries: 0`.

## Signers changes

`propose({ kind: "signers", to })` opens a Privy key-quorum update approved by the **current** signers. `to` is the
whole end state: `{ userIds, publicKeysDer?, threshold }`. Once it executes, and not before:

- Store the returned `keyQuorum` as the wallet's `keyQuorum` and as the backend's `organization.keyQuorum`.
- Every transaction or party proposal prepared under the old signers can never execute. The backend refuses it
  (`STATE_CONFLICT`), the sweep closes it, and the SDK rejects its Privy intent as cleanup (Privy keeps it pending until
  it expires). `supersededIntentIds` lists them: propose them again.

`recoverSigners()` finds signers changes the app holds no ticket for: an intent created but never stored, or a change
that executed and was never recorded. It then returns that one executed ticket: pass it to `status` and adopt the
answer.

## Wallet and policy changes

`propose({ kind: "change", change })` changes the rest of what Privy holds for the organization. Each change is one
Privy intent, approved by the **current** signers (the wallet's owning key quorum). The lifecycle is the same as every
other proposal:

- a `version: 1` ticket of kind `change`;
- `status`, `approve` (a member's token or signature, or the app's key), `reject` (sent through the adapter with a JSON
  body), `approvalRequest` and `resumeByIntent`;
- a window of at most 72 hours (default 72).

Every call but `approvalRequest` asks the server's `policy.organization.actor` first (deny by default) with
`{ kind: "change", caller, account?, action, walletId, from, change, intentId?, approver?, recovered? }`. The `kind`
keeps a signers or transaction answer from allowing a change by accident.

| `change`                                                    | Privy intent                                       | Once `executed`, store                               |
| ----------------------------------------------------------- | -------------------------------------------------- | ---------------------------------------------------- |
| `{ type: "owner", to, confirmOwnerChange: true }`           | `updateWallet(walletId, { owner_id })`             | `keyQuorum` (the new owner) as `keyQuorum`           |
| `{ type: "policyOwner", policyId, to, confirmOwnerChange }` | `updatePolicy(policyId, { owner_id })`             | nothing (`to` owns the policy now)                   |
| `{ type: "additionalSigners", signers }`                    | `updateWallet(walletId, { additional_signers })`   | each signer's `keyQuorumId` as `additionalSignerIds` |
| `{ type: "policy", policyId, name?, rules? }`               | `updatePolicy(policyId, { name?, rules? })`        | nothing                                              |
| `{ type: "rule.create", policyId, rule }`                   | `createPolicyRule(policyId, rule)`                 | nothing (read the policy for the rule ID)            |
| `{ type: "rule.update", policyId, ruleId, rule }`           | `updatePolicyRule(ruleId, { policy_id, ...rule })` | nothing                                              |
| `{ type: "rule.delete", policyId, ruleId }`                 | `deletePolicyRule(ruleId, { policy_id })`          | nothing                                              |

<!-- docs-typecheck: prelude
import type { CantonPrivyServer, CantonPrivyOrganizationWalletSpec, PrivyKeyQuorumOwner } from "@fairmint/canton-privy-sdk/server";
declare const server: CantonPrivyServer<{ readonly userId: string }>;
declare const spec: CantonPrivyOrganizationWalletSpec, userId: string, partyId: string;
declare const backupQuorum: PrivyKeyQuorumOwner; -->

```ts
const org = server.organization({
  wallet: spec,
  partyId,
  auth: { userId },
});
// The server's policy.organization.actor, for kind "change":
//   input.kind === "change" && isAdmin(input.caller.userId) &&
//   (input.action !== "propose" ||
//     (input.change.type !== "owner" && input.change.type !== "policyOwner"))
const ticket = await org.propose({
  kind: "change",
  change: { type: "additionalSigners", signers: [backupQuorum] }, // { keyQuorumId, threshold, userIds, authorizationPublicKeysDer }
});
```

### What the SDK checks

- **It refuses, before Privy is asked, a change after which the organization could no longer sign**
  (`INVALID_SIGNING_REQUEST`):
  - an owner change without `confirmOwnerChange: true` (the current signers lose the wallet, its party and everything
    it holds);
  - an owner change to the owning quorum itself (use `kind: "signers"`), or to a quorum of one key at threshold 1;
  - a `policyOwner` change without `confirmOwnerChange: true`, or to the owning quorum;
  - a policy update with an empty rule set (Privy denies every request);
  - a key quorum delete in any form (deleting the owning quorum leaves nobody who can sign; any other quorum is not the
    organization's to approve).
- **The target is Privy's, not only your declaration.** For `owner` and `policyOwner`, `to` is read from Privy (adapter
  `getKeyQuorum`). So is every one of `signers` for `additionalSigners` (an additional signer signs for the wallet
  without the owner's threshold). Each must be exactly that key quorum (same threshold and members, user IDs compared
  canonically, no nested quorum). This is checked before the actor hook is asked or the intent opened, and again before
  each approval is counted (`STATE_CONFLICT` then). Members approving at Privy see only `{ owner_id }`, so neither your
  hook nor your approvers ever judge a membership Privy does not hold.
- **Policies follow their owner, not the wallet.** Privy asks a policy's owner to approve every change of that policy.
  - Every `policy`, `policyOwner` and `rule.*` change is refused unless Privy reports the policy owned by the
    organization's key quorum (adapter `getPolicy`). Otherwise its intent could never execute with these signers.
  - An `owner` change moves only the wallet. It is refused while any of the wallet's policies is not already owned by
    `to`. Move each policy first with `policyOwner` (approved by the current signers), then the wallet. Otherwise the
    old signers would keep every policy that governs the new owner's wallet (they could deny everything or loosen the
    rules) and the new owner could never change them.
  - Between the two steps, `to` governs the policies of a wallet the current signers still own.
- **Rules.** `policyId` must be one of the wallet's policies (`policy.privyPolicyIds`). Each rule is
  `{ name, method, action, conditions }`: a name of at most 50 characters, `ALLOW` or `DENY`, and 1 to 32 conditions
  sent to Privy as plain JSON (16 KiB at most). Privy decides what a condition means.
- **The intent is read back.** The intent Privy opened must ask for exactly the ticket's change (method, path and
  body). Otherwise `SIGNER_PARTY_MISMATCH`, and an intent opened wrong is rejected at once. Approvals are counted
  against `from`, the signers the change was proposed under, canonically.
- **Superseded changes close.** A pending change whose `from` is no longer your declared `keyQuorum` (a signers change
  was adopted since) is closed: its intent is rejected at Privy and `status` answers `failed` with `STATE_CONFLICT`.
  Propose it again. Adopting an owner change rejects every pending intent opened before it on the wallet, the old
  quorum and the policies (`supersededIntentIds`), as a signers change does.
- **Executed changes are read back.** After an owner change, the wallet must be owned by exactly `to`. Still the old
  owner is a retryable `PRIVY_INVALID_RESPONSE`, anything else `WALLET_OWNERSHIP_MISMATCH`. Additional signers are read
  back the same way.
- **No replay claim.** Privy itself runs the request once its threshold is met, exactly once. `status` and
  `resumeByIntent` only read (and adopt) it, so a change is never `claimed` and needs no replay store entry.

### Listing, sweep and recovery

`listIntents` lists pending changes as `kind: "change"` (the wallet's intents, then each policy's), counted against the
current signers like every other proposal. So `pendingMemberId` finds them, and the sweep resumes them, closing the
superseded and expired ones through `resumeByIntent`.

`recoverChanges()` returns tickets for the pending changes opened under the current signers that the app may hold no
ticket for (a propose call that failed after Privy created the intent). Store, resume, approve or reject them.

- Each is marked `recovered: true`, and the actor hook sees `recovered: true` for it.
- Nothing shows the app proposed a recovered intent (anyone holding the app secret can open one). So a recovered
  `owner` or `policyOwner` change carries no confirmation of yours: `approve` and `approvalRequest` refuse it
  (`INVALID_SIGNING_REQUEST`) until you confirm the move through your own process and pass the ticket without
  `recovered`. Rejecting it needs no confirmation.

### How Privy reports rule intents

Privy answers a rule intent with a `policy` object and a request URL `/v1/policies/{policy}/rules[/{rule}]`. It names
the rule as a rule update's or delete's `resource_id` and nothing as a rule create's. It lists a policy's rule intents
among the policy's own (seen live on Privy's dev app, 10 December 2026, `scripts/live-privy-checks.ts change-intents`).

The SDK reads a rule intent as its policy's. The `policy` object and the URL must name the same policy. A rule update's
or delete's `resource_id` must be the URL's rule, and only a rule create may have none. An executed rule create has none
either (seen live, 10 and 15 December 2026, `scripts/live-privy-checks.ts rule-create-executed`). If one names the rule
it made, the SDK accepts it only when the intent's `policy` object lists that rule. Anything else is
`PRIVY_INVALID_RESPONSE`. So `listIntents` and `recoverChanges` find pending rule changes under their policy, and a
listing that names another policy is still refused.

A rule's new ID is not returned: read the policy.

## Messages

`propose({ kind: "message", message, ttlMs? })` asks the signers to sign text as the organization's party, for an
ownership proof for example. Once they approve, `status` (and `approve`, `resumeByIntent`) returns
`{ state: "executed", kind: "message", partyId, message, signature }`. The signature is Ed25519 over the text's UTF-8
bytes, base64: the same signature a personal wallet's `signMessage` returns, so node-sdk's ownership verification
accepts it unchanged. Nothing reaches the ledger.

<!-- docs-typecheck: prelude
import type { CantonPrivyOrganization } from "@fairmint/canton-privy-sdk/server";
declare const org: CantonPrivyOrganization;
declare const challengeText: string, userId: string, jwt: string; -->

```ts
const ticket = await org.propose({ kind: "message", message: challengeText });
const status = await org.approve(ticket, { userId, jwt }); // the approval that meets the threshold signs
if (status.state === "executed" && status.kind === "message") {
  console.log(status.signature); // verify with node-sdk's ownership verification
}
```

- **Text only, 64 to 8,192 bytes**, well-formed, no control characters but tab and newline (the provider's
  `signMessage` rule). The same key signs 32-byte transaction hashes and 34-byte topology hashes, and the minimum keeps
  a "message" from being one of them. Anything else is `INVALID_SIGNING_REQUEST`, before anyone is asked.
- **You decide who acts; what is signed is the organization's.** `policy.organization.actor` is asked with
  `kind: "message"` and the text for `propose`, `approve`, `reject` and `resume` (and for every `status`, before the
  signature is returned). Check that the caller is a member. The wallet's policy sees `intent.kind === "message"`, and
  `cantonPrivyOrganizationTokenActions(...).walletPolicy` allows any message for the organization's party.
- **Members approve with their access token or your key**, never a relayed signature (`approvalRequest` refuses a
  message ticket). A message has no backend operation to hold while a signature approval is attributed.
- **The signature is returned only once it verifies** against the wallet's key and the **current** signers approved it
  (otherwise `failed` with `STATE_CONFLICT`).
- **The ticket holds the text** (`version: 1`, kind `message`). Every call checks it against Privy's intent, which must
  be over exactly its bytes. Privy's dashboard shows only hex, so show members the text from the ticket.
- `ttlMs` defaults to and is at most 72 hours. Rejecting a message that is already signed is `STATE_CONFLICT`.
- **`expired` is final.** Once the window passes, `status` rejects the still pending intent at Privy before it answers
  `expired` (so `status` and `approve` need the adapter's `rejectIntent`). If Privy signed first, the signature is
  returned. While Privy is `processing` (signing), the message is still `pending`.

## Policies the app decides

The SDK enforces none of these. Put them in the server's `policy.organization.actor`, deny by default.

**One hook judges every kind of proposal**, so branch on `kind`. A hook that does not branch (for example
`({ caller }) => isMember(caller)`) also lets every member propose and approve signers changes and wallet owner or
policy changes, a single-signer `to` included. Return false for `signers` and `change` unless you mean it, and for any
`kind` you do not name: a later version may ask about a new one.

The hook is asked about:

| `kind`                 | Input                                                                      |
| ---------------------- | -------------------------------------------------------------------------- |
| `transaction`, `party` | the account and the operation                                              |
| `signers`              | `from` and `to`, each `{ userIds, publicKeysDer, threshold }`              |
| `change`               | `from` and the change                                                      |
| `message`              | the text                                                                   |
| any, on `approve`      | also `approver`: whose approval it is ([above](#what-the-actor-hook-sees)) |

Every user ID the hook receives (in `from`, `to` and `approver.userId`) is a Privy user ID without `did:privy:`,
whichever form you declare. Compare the caller's user ID in the same form with `canonicalPrivyUserId` (root entry),
which removes only the exact, case-sensitive `did:privy:` prefix.

Decisions that belong here:

- who may propose, approve, reject or change the signers, and whether a member may veto their own removal;
- a minimum threshold, a required backup signer, a cap on pending proposals;
- who may `reject`. One member's `reject` ends a proposal for everyone, so allow it only to those who should have that
  power.

**A single signer is discouraged: it is a disaster-recovery risk.** The party's key is the wallet's and can never be
rotated. If the only member loses their Privy login, the organization loses its wallet, its party and everything the
party holds. Keep at least two members, or a backup member that is a key in your custody. Refuse in your actor hook a
`signers` `to` that leaves fewer (the SDK allows it). See [Recovery](recovery.md).

<!-- docs-typecheck: prelude
import { canonicalPrivyUserId } from "@fairmint/canton-privy-sdk";
import type { CantonPrivyPolicy } from "@fairmint/canton-privy-sdk/server";
type Caller = { readonly userId: string };
declare function isAdmin(userId: string): boolean;
declare function isMember(partyId: string, userId: string): boolean; -->

```ts
const organization: CantonPrivyPolicy<Caller>["organization"] = {
  actor: (input) => {
    if (input.kind === "signers") {
      return (
        input.from.userIds.includes(
          canonicalPrivyUserId(input.caller.userId),
        ) &&
        input.to.userIds.length + input.to.publicKeysDer.length >
          input.to.threshold // keeps a backup
      );
    }
    if (input.kind === "change") return isAdmin(input.caller.userId);
    if (
      input.kind === "transaction" ||
      input.kind === "party" ||
      input.kind === "message"
    ) {
      return isMember(input.account.partyId, input.caller.userId);
    }
    return false; // a kind this app does not know yet
  },
}; // policy: { ..., organization }
```

## Security alerts

`wallet.private_key_export` or `wallet.archived` on a server or organization wallet means its key left Privy's custody
or the SDK can no longer sign with it. Treat both as security incidents: page someone, stop proposing, and follow
[Recovery](recovery.md). `createPrivyCantonPolicy` denies `exportPrivateKey`, so an export happens only after someone
attached a policy that allows it (`exportPrivyCantonKey`, [Exporting a key](recovery.md#exporting-a-key)).

## An organization backend over HTTP

`server.organization(spec)` calls the backend in process. A backend mounted on a route (the server's `handle`) is
supported too. These are the places where HTTP is a real concern:

- **Mark the organization's account.** Have `policy.account` return the organization's party with
  `organization: true`. The backend then refuses its writes sent without the organization flag, so a client cannot skip
  `policy.organization.actor`. Without the marker a client could prepare the party's transaction as a plain one (it
  still could not sign it: that takes the quorum at Privy).
- **The caller comes from the route's authentication** (`verifyPrivyRequest`), never from the body.
- **`close` takes the caller's word** that Privy's intent ended unsigned. Allow it only to callers who may `reject`. An
  expired operation closes without asking.
- **Relay signatures, not tokens.** An approval by signature binds one intent and cannot be replayed for another. A
  relayed access token can sign anything the member can until it expires: keep token approvals in process.
- **The signers digest still holds.** The backend asks `organization.keyQuorum` again at execute, so a signature the
  current signers did not approve never executes, whoever posts it.
