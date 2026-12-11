# Organizations

An organization is a Privy `canton` wallet owned by a key quorum: its members (Privy users, optionally P-256 keys)
and a threshold. Its Canton party's key is the wallet's key, so every transaction needs the threshold of members'
approvals at Privy. `server.organization(spec)` binds one to the server; every method throws only `CantonPrivyError`
and returns terminal states (`rejected`, `expired`, `failed`) instead of throwing them.

Privy lists an organization's wallet among each member's linked `canton` wallets, like the member's own embedded
wallet: keep it out of the member's personal flows (`excludedWalletAddresses`, `classifyPrivyCantonWallet`; see the
README's warning under "Browser quick start").

## Lifecycle

1. **Members and policy.** Create the key quorum (`createPrivyKeyQuorum`, or `createPrivyNodeOrganizationQuorum`,
   which also creates a `canton` policy the quorum owns). See [Privy setup](privy-setup.md).
2. **Wallet.** `server.organization({ wallet }).createWallet()` finds or creates the wallet owned by the quorum. Store
   its `walletId` and `publicKeyDer`. The party ID is `${partyHint}::${publicKeyFingerprint}`, known before it exists.
3. **Party.** `propose({ kind: "party", partyHint })`; the members approve; `status` allocates the party once the
   threshold is met.
4. **Transactions.** `propose({ kind: "transaction", action, submission })` (below); the members approve.
5. **Signers changes.** `propose({ kind: "signers", to: { userIds, publicKeysDer?, threshold } })`; the current
   members approve. Store `status(...).keyQuorum` as the wallet's `keyQuorum` only once it is `executed`.
6. **Other changes.** `propose({ kind: "change", change })` for the wallet's owner, its additional signers, or its
   policies and their rules ([below](#wallet-and-policy-changes)); the current members approve.

The server needs the `organization` option (`keyQuorum`: your current record of the signers), `policy.organization.actor`
(deny by default: who may propose, approve, reject, close, execute or resume, for every kind of proposal, signers and
changes included) and a durable `replayStore` shared by every instance. `examples/organization-approvals/server.ts` wires all of it.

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

A ticket has one `kind` and `version: 1`. Store it next to the proposal and pass it back to `status`, `approve`,
`reject`, `approvalRequest` and `resumeByIntent`'s `loadTicket`, from any instance.

## Token actions over client-built submissions

The app says what it means (a `CantonTokenActionRequest`, no template ID) and passes the one command its own builder
made. The SDK reads the command with `parseCantonTokenCommand` and refuses it before anything reaches Privy:

- `SUBMISSION_MISMATCH` unless it is exactly that action, for the organization's party (receiver, amount, instrument,
  contract);
- `POLICY_DENIED` when the action is not in the organization's `actions`. The list is checked again at execute, so
  removing an action fails the proposals still pending.

A raw `{ kind: "transaction", submission }` (no `action`, 1 to 8 commands, one transaction: all of them execute or
none) is for the app's own templates. It is judged by the server's command policy only, about every command, at prepare
and again at execute; nine or more are `INVALID_SIGNING_REQUEST`. A CNTN command among them is refused: propose it as
its action, on its own (an action proposal is always exactly one command). So is any command that names a token
template, interface or choice the reader knows, in a form it does not read (its template by package ID, or an argument
of another shape): `SUBMISSION_MISMATCH`, and a ticket carrying one is refused at `status` and `approve` too. That
covers CIP-56 V1 and V2 transfers and instructions, V1 and V2 allocations, the DA Utility Registry templates and
Splice's `LockedAmulet` (an allocation the reader reads is `POLICY_DENIED`, being no organization action, and so is
any action the organization did not declare; a V2 transfer or transfer-instruction answer is never bound to an
action, which is V1). The member's browser check
(`verifyCantonPrivyOrganizationTicket`) returns every command the transaction performs, in order, as `commands`.

Accepting a CNTN mint offer with node-sdk (`wallet.prepare`, node-sdk 0.0.308 and later). The playground runs this and
every other organization token action, the read-only provider included
([`demo/integrations/node-sdk/organizationWallet.ts`](../demo/integrations/node-sdk/organizationWallet.ts)):

<!-- docs-typecheck: skip canton-node-sdk is not a dependency of this package -->

```ts
// @fairmint/canton-node-sdk: `provider` reads as the organization's party; prepare never signs or submits.
const wallet = createWallet({ provider, partyId, network: "devnet" });
const submission = await wallet.prepare("acceptMintOffer", { mintOfferCid });
const ticket = await org.propose({
  kind: "transaction",
  action: { type: "mintOffer.accept", contractId: mintOfferCid },
  submission, // { commands: [command], disclosedContracts }
});
```

With DA's wallet SDK, which has no Utility Registry builder, use `buildCntnRegistryCommand` (root entry,
browser-safe; every CNTN action, the same JSON as node-sdk 0.0.301). It does no I/O: the app passes the registry's
choice-context answer, which carries the disclosed contracts:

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

Burns, preapprovals and rejects take their own options (`partyId`, the organization's party, where the command names
it); a transfer and a burn request also take `requestedAt`, the app's own time (required: the builder reads no clock;
Splice refuses a transfer whose `requestedAt` is over 24 hours old, so stamp it when you build, just before you
propose). A command the SDK's reader would refuse is `INVALID_SIGNING_REQUEST` at build time.

Transfers from DA's wallet SDK pass `sdk.token.transfer.create(...)`'s `[command, disclosedContracts]` as
`{ commands: [command], disclosedContracts }`.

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
- Accepts and rejects of an offer end 1 minute before the offer's own deadline, which the SDK reads from the ledger:
  `STATE_CONFLICT` when the offer is gone, `SIGNING_REQUEST_EXPIRED` when too little time is left.
- A transaction proposal lives at most 24 hours (Canton's preparation tolerance); party and signers proposals at most
  72 hours (Privy's intent expiry cap).

### Releasing an expired Canton Coin lock

`lock.release` (Splice's `LockedAmulet_OwnerExpireLockV2`, what node-sdk's `reclaimLockedTokens` submits for a lock no
offer names) is an organization action like the others: it is in the default `ORGANIZATION_TOKEN_ACTIONS`, and an app
that declares its own list names it there and in `cantonPrivyOrganizationTokenActions`.
Propose it as `{ type: "lock.release", contractId }`, the locked holding: the command must be exactly that release.
The ledger lets only the owner run it, and only once the lock expired, so it returns the organization's own coin and
moves nothing to anyone else. It has no deadline of its own: the window is `ttlMs` (default the longest).

## Webhooks and the sweep

A proposal executes when the call that sees its intent signed runs it: `status`, `approve`, or `resumeByIntent`. Members
may approve anywhere (Privy's dashboard, another device), so wire both of these, or a proposal only completes when
someone opens the page.

### A webhook route

Subscribe to Privy's `intent.authorized`, `intent.executed`, `intent.failed` and `intent.rejected` events, and verify
every delivery before reading it:

<!-- docs-typecheck: prelude
import type { PrivyClient } from "@privy-io/node";
import type { CantonPrivyOrganization, CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
declare const privy: PrivyClient;
declare const org: CantonPrivyOrganization;
declare const db: { proposals: { ticketByIntent(intentId: string): Promise<CantonPrivyOrganizationTicket | null> } }; -->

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

<!-- docs-typecheck: prelude
import type { CantonPrivyOrganization, CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
declare const org: CantonPrivyOrganization;
declare function loadTicket(intentId: string): Promise<CantonPrivyOrganizationTicket | null>; -->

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

## Signers changes

`propose({ kind: "signers", to })` opens a Privy key-quorum update approved by the **current** signers. `to` is the
whole end state: users, keys and threshold. Once it executes:

- store the returned `keyQuorum` as the wallet's `keyQuorum` and as the backend's `organization.keyQuorum`;
- every transaction or party proposal prepared under the old signers can never execute: the backend refuses it
  (`STATE_CONFLICT`), the sweep closes it, and the SDK rejects its Privy intent as cleanup (Privy keeps it pending
  until it expires). `supersededIntentIds` lists them: propose them again.

`recoverSigners()` finds signers changes the app holds no ticket for (an intent created but never stored).

## Wallet and policy changes

`propose({ kind: "change", change })` changes the rest of what Privy holds for the organization, through the one Privy
intent each change is, approved by the **current** signers (the wallet's owning key quorum), with the same lifecycle as
every other proposal: a `version: 1` ticket of kind `change`, `status`, `approve` (a member's token or signature, or
the app's key), `reject` (sent through the adapter with a JSON body), `approvalRequest`, `resumeByIntent`, and a
window of at most 72 hours (default 72). Every call but `approvalRequest` asks the server's `policy.organization.actor`
first (deny by default) with `{ kind: "change", caller, account?, action, walletId, from, change, intentId?, approver?,
recovered? }`: `kind` keeps a signers or transaction answer from allowing a change by accident.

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

What the SDK checks:

- **Refused before Privy is asked, when the organization could no longer sign** (`INVALID_SIGNING_REQUEST`): an owner
  change without `confirmOwnerChange: true` (the current signers lose the wallet, its party and everything it holds),
  an owner change to the owning quorum itself (use `kind: "signers"`) or to a quorum of one key at threshold 1, a
  `policyOwner` change without `confirmOwnerChange: true` or to the owning quorum, a
  policy update with an empty rule set (Privy denies every request), and a key quorum delete in any form (deleting the
  owning quorum leaves nobody who can sign; any other quorum is not the organization's to approve).
- **The target is Privy's, not only your declaration.** For `owner` and `policyOwner`, `to` is read from Privy
  (adapter `getKeyQuorum`), and for `additionalSigners` so is every one of `signers` (an additional signer signs for the
  wallet without the owner's threshold). Each must be exactly that key quorum (same threshold and members, user IDs compared
  canonically, no nested quorum) before the actor hook is asked or the intent opened, and again before each
  approval is counted (`STATE_CONFLICT` then). Members approving at Privy see only `{ owner_id }`, so neither your hook
  nor your approvers ever judge a membership Privy does not hold.
- **Policies follow their owner, not the wallet.** Privy asks a policy's owner to approve every change of that policy.
  Every `policy`, `policyOwner` and `rule.*` change is refused unless Privy reports the policy owned by the
  organization's key quorum (adapter `getPolicy`); otherwise its intent could never execute with these signers. An
  `owner` change moves only the wallet, so it is refused while any of the wallet's policies is not already owned by
  `to`: move each first with `policyOwner` (approved by the current signers), then the wallet. Otherwise the old
  signers would keep every policy that governs the new owner's wallet (they could deny everything or loosen the rules)
  and the new owner could never change them. Between the two steps `to` governs the policies of a wallet the current
  signers still own.
- `policyId` must be one of the wallet's policies (`policy.privyPolicyIds`). Each rule is `{ name, method, action,
conditions }`: a name of at most 50 characters, `ALLOW` or `DENY`, and 1 to 32 conditions sent to Privy as plain
  JSON (16 KiB at most). Privy decides what a condition means.
- The intent Privy opened is read back and must ask for exactly the ticket's change (method, path and body;
  `SIGNER_PARTY_MISMATCH` otherwise, and one opened wrong is rejected at once). Approvals are counted against `from`,
  the signers the change was proposed under, canonically.
- **Supersede rules.** A pending change whose `from` is no longer your declared `keyQuorum` (a signers change was
  adopted since) is closed: its intent is rejected at Privy and `status` answers `failed` with `STATE_CONFLICT`;
  propose it again. Adopting an owner change rejects every pending intent on the wallet, the old quorum and the
  policies opened before it (`supersededIntentIds`), as a signers change does. Once executed, an owner change is read
  back (the wallet must be owned by exactly `to`; still the old owner is a retryable `PRIVY_INVALID_RESPONSE`, anything
  else `WALLET_OWNERSHIP_MISMATCH`), and so are additional signers.
- **No replay claim.** Privy itself runs the request once its threshold is met, exactly once; `status` and
  `resumeByIntent` only read (and adopt) it, so a change is never `claimed` and needs no replay store entry.

- **Listing, sweep and recovery.** `listIntents` lists pending changes as `kind: "change"` (the wallet's wallet intents,
  then each policy's intents), counted against the current signers like every other proposal, so `pendingMemberId`
  finds them and the sweep resumes them (closing the superseded and expired ones through `resumeByIntent`).
  `recoverChanges()` returns tickets for the pending changes opened under the current signers that the app may hold
  no ticket for (a propose call that failed after Privy created the intent): store, resume, approve or reject them.
  Each is marked `recovered: true`, and the actor hook sees `recovered: true` for it. Nothing shows the app proposed
  a recovered intent (anyone holding the app secret can open one), so a recovered `owner` or `policyOwner` change
  carries no confirmation of yours: `approve` and `approvalRequest` refuse it (`INVALID_SIGNING_REQUEST`) until you
  confirm the move through your own process and pass the ticket without `recovered`. Rejecting it needs no
  confirmation.

Rule intents belong to their policy. Privy answers a rule intent with a `policy` object and a request URL
`/v1/policies/{policy}/rules[/{rule}]`, names the rule as a rule update's or delete's `resource_id` and nothing as a
rule create's, and lists a policy's rule intents among its own (seen live on DevNet, 10 December 2026,
`scripts/live-privy-checks.ts change-intents`). The SDK reads a rule intent as its policy's: the `policy` object and the
URL must name the same policy, a rule update's or delete's `resource_id` must be the URL's rule, and only a rule create
may have none (an executed rule create may also name the rule it made, if the intent's `policy` object lists it; not
yet seen live, `rule-create-executed` reports it); anything else is `PRIVY_INVALID_RESPONSE`. So `listIntents` and `recoverChanges` find pending rule
changes under their policy, and a listing that names another policy is still refused.

Limits: a rule's new ID is not returned; read the policy. Like signers changes, there is no browser
helper: `signCantonPrivyOrganizationApproval` refuses a change's request; approve with `{ userId, jwt }`,
`{ authorizationKey: true }`, or a signature over `approvalRequest(ticket)` made with Privy's own
`generateAuthorizationSignature`.

## Messages

`propose({ kind: "message", message, ttlMs? })` asks the signers to sign text as the organization's party: an
ownership proof, for example. Once they approve, `status` (and `approve`, `resumeByIntent`) returns
`{ state: "executed", kind: "message", partyId, message, signature }`: Ed25519 over the text's UTF-8 bytes, base64,
the same signature a personal wallet's `signMessage` returns, so node-sdk's ownership verification accepts it unchanged.
Nothing reaches the ledger.

- **Text only, 64 to 8,192 bytes**, well-formed, no control characters but tab and newline, the provider's
  `signMessage` rule. The same key signs 32-byte transaction hashes and 34-byte topology hashes; the minimum is what
  keeps a "message" from being one of them. Anything else is `INVALID_SIGNING_REQUEST`, before anyone is asked.
- **Who acts is yours; what is signed is the organization's.** `policy.organization.actor` is asked with
  `kind: "message"` and the text for `propose`, `approve`, `reject` and `resume` (every `status`, before the signature
  is returned): check the caller is a member. The wallet's policy sees `intent.kind === "message"`;
  `cantonPrivyOrganizationTokenActions(...).walletPolicy` allows any message for the organization's party.
- **Members approve with their access token or your key**, never a relayed signature (`approvalRequest` refuses a
  message ticket): a message has no backend operation to hold while a signature approval is attributed.
- The signature is returned only once it verifies against the wallet's key and the **current** signers approved it
  (otherwise `failed` with `STATE_CONFLICT`). The ticket (`version: 1`, kind `message`) holds the text; every call
  checks it against Privy's intent, which must be over exactly its bytes. Privy's dashboard shows only hex, so show
  members the text from the ticket.
- `ttlMs` defaults to and is at most 72 hours. Rejecting a message that is already signed is `STATE_CONFLICT`.
- **`expired` is final.** Once the window passes, `status` rejects the still pending intent at Privy before it answers
  `expired` (so `status` and `approve` need the adapter's `rejectIntent`); if Privy signed first, the signature is
  returned. While Privy is `processing` (signing), the message is still `pending`.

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

## Policies the app decides

The SDK enforces none of these; put them in the server's `policy.organization.actor`, deny by default. It is asked for
every kind of proposal: `transaction` and `party` (with the account and operation), `signers` (with `from` and `to`, each
`{ userIds, publicKeysDer, threshold }`), `change` (with `from` and the change) and `message` (with the text), and on `approve` with `approver`
(whose approval it is). Every user ID the hook receives, in `from`, `to` and `approver.userId`, is a Privy user ID
without `did:privy:`, whichever form you declare. Compare the caller's user ID in the same form with
`canonicalPrivyUserId` (root entry), which removes only the exact, case-sensitive `did:privy:` prefix.

**Upgrading:** signers and change proposals no longer have their own opt-in (`authorizeSigners`, `authorizeChange`).
The same hook now judges them, so a hook that does not branch on `kind` (for example `({ caller }) => isMember(caller)`)
now also lets every member propose and approve signer changes and wallet owner or policy changes, a single-signer `to`
included. Return false for `signers` and `change` unless you mean it.

- who may propose, approve, reject or change the signers, and whether a member may veto their own removal;
- a minimum threshold, a required backup signer, a cap on pending proposals;
- reject semantics: one member's `reject` ends a proposal for everyone. Allow `reject` only to those who should have
  that power.

**A single signer is discouraged: it is a disaster-recovery risk.** The party's key is the wallet's and can never be
rotated. If the only member loses their Privy login, the organization loses its wallet, its party and everything the
party holds. Keep at least two members, or a backup member that is a key in your custody, and refuse a `signers` `to`
that leaves fewer in your actor hook (the SDK allows it). See [Recovery](recovery.md).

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
    return isMember(input.account.partyId, input.caller.userId);
  },
}; // policy: { ..., organization }
```

## Security alerts

`wallet.private_key_export` or `wallet.archived` on a server or organization wallet means its key left Privy's custody
or the SDK can no longer sign with it. Treat both as security incidents: page someone, stop proposing, and follow
[Recovery](recovery.md). `createPrivyCantonPolicy` denies `exportPrivateKey`, so an export happens only after someone
attached a policy that allows it (`exportPrivyCantonKey`, [Exporting a key](recovery.md#exporting-a-key)).

## Approvals

`approve(ticket, approval)` takes one member's approval. Each binds the approval to the member the actor hook judges,
but not at the same moment:

| Approval                                         | Who signs                                              | What crosses the network     | Bound to the named member                                                                                                                                                                         |
| ------------------------------------------------ | ------------------------------------------------------ | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `{ userId, signature, timestamp }` (recommended) | a member, in their browser                             | a signature over one request | after relay: Privy's intent must show exactly that member newly signed, else the proposal is refused. Not taken as the final approval of a signers or wallet/policy change (refused before relay) |
| `{ userId, jwt, mfaToken? }`                     | Privy, with the member's key exchanged for their token | the member's access token    | before relay: the token is verified locally to name `userId`, and is never relayed otherwise                                                                                                      |
| `{ authorizationKey: true }`                     | the app's key, when it is a quorum member              | nothing                      | the app's own key                                                                                                                                                                                 |

Prefer signatures. A member's Privy access token alone lets whoever holds it raw-sign with every Canton wallet that
member owns (Privy's only other gate on that exchange is an `Origin` header, which a server can set), so relaying
tokens hands the app's server the members' signing power. A signature signs one request for one intent, within 5
minutes. The browser sends only `{ signature, timestamp }`; the server sets `userId` from the member's verified session
(`verifyPrivyRequest`'s `subject`), never from the request body, since the actor hook judges that user ID before Privy
counts the signature.

By signature: the server hands the browser `org.approvalRequest(ticket)`; the browser checks the ticket against the
intent it reads from Privy, shows what it does, signs, and relays only the member's user ID, the signature and its
timestamp:

<!-- docs-typecheck: prelude
import type { CantonPrivyOrganizationTicket } from "@fairmint/canton-privy-sdk/server";
import type { CantonPrivyOrganizationIntent, CantonPrivyOrganizationIntentRequest, PrivyAuthorizationRequest } from "@fairmint/canton-privy-sdk/browser";
declare const ticket: CantonPrivyOrganizationTicket, intent: CantonPrivyOrganizationIntent, walletId: string, partyId: string;
declare const intentRequest: CantonPrivyOrganizationIntentRequest, appId: string;
declare const request: PrivyAuthorizationRequest;
declare const user: { readonly id: string };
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

Privy refuses a signature more than 5 minutes from its clock: sign and relay before `request.signBeforeMs`.

The ticket check needs WebCrypto's `crypto.subtle.digest` (a secure context) for a transaction ticket. It loads
canton-protocol's `/transaction` entry and the protobuf messages, about 46 kB gzipped on `/browser`
([differences from the grant](differences-from-grant.md) has every entry's figure).

`policy.organization.actor` receives `approver` on `approve`, for every kind of proposal:

- `{ kind: "user", userId, credential: "token" }` for an access token. Privy counts whoever the token belongs to and is
  never told `userId`, so before the hook or Privy is asked the SDK verifies the token locally (the adapter's
  `verifyUserJwt`, `utils().auth().verifyAccessToken` in `privyServerWallets`) and requires it to name `userId`, with
  or without `did:privy:`. A token that does not verify, or names another user, is `INVALID_SIGNING_REQUEST` (outcome
  `not-submitted`) and is never relayed; an adapter without `verifyUserJwt` refuses every token approval. Privy's
  answer must still show the member signed (`SIGNER_PARTY_MISMATCH`, outcome `unknown`).
- `{ kind: "user", userId, credential: "signature" }` for a signature. The signature is made with a key Privy holds for
  the member and never exposes (a short-lived session key), so nothing can tell whose it is before Privy counts it.
  After Privy counted it, the SDK compares the intent read just before the approval with Privy's answer: the users
  whose `signed_at` appeared must be exactly `userId` (with or without `did:privy:`). Otherwise the approval is
  refused with `APPROVAL_ATTRIBUTION_MISMATCH` (category `not-allowed`; `safeContext` holds the intent, the
  operation, the intent's status and whether it was `rejected` and `closed`, never a credential or a user ID):
  - a transaction or party: before relaying the signature, the SDK holds the operation in the backend's replay store
    (`organizationAction` `hold`, a one-shot claim per member and attempt). `execute` and `allocateParty` refuse an
    operation while any of its holds is undecided (`STATE_CONFLICT`, retryable, outcome `not-submitted`, from
    `status`, `resumeByIntent` and the sweep), on every instance, and for good once a mismatch was recorded. After
    Privy answered (or, when its answer was lost or the caller aborted, after reading the intent again, detached from
    the caller's signal, once the request itself settled: the held approval's request is not given the caller's
    signal, and an abort while it is still at Privy is thrown at once and decided in the background afterwards), the
    SDK releases the hold (exactly the named member, or nobody, was newly counted) or, on a
    mismatch, rejects a still-pending intent at Privy (a failing reject is tolerated) and has the backend record the
    mismatch and close the operation (`close` with `reason: "attribution-mismatch"`; it needs the hold, asks no actor
    hook and does not depend on the caller's signal). So it never executes or allocates through the SDK, even when
    that approval met the threshold: Privy's signature comes back to the SDK, which never submits it. Outcome
    `not-submitted`, also when the close failed (`closed: false`: the undecided hold keeps the operation from
    executing until it expires); `unknown` only when the operation had already been closed or submitted before the
    hold. Until an aborted approval's request settled and its hold was decided, no other approval of the intent
    through that server process starts (see the serialization below). A hold the SDK could not decide (Privy's
    answer lost and the intent unreadable) keeps the operation from
    executing until it expires: propose it again. Signature approvals of a transaction or party need the replay
    store's `isClaimed` (the in-memory store has it); without it they are refused before relay, outcome
    `not-submitted`, and token approvals still work. A member may relay 4 signature approvals per operation;
  - a signers change or a wallet or policy change: a still-pending intent is rejected at Privy, detached from the
    caller's signal. While that reject has not succeeded, the server process remembers the intent and refuses every
    later approval of it (trying the reject again first), so no correct approval is counted on top of the
    misattributed one; another process does not know, so reject the intent yourself when the error says it is still
    pending. Privy applies these changes itself when the threshold is met, with nothing coming back to the SDK first,
    so an attribution after relay could only report a misattributed final approval, never stop it. The SDK therefore
    never relays a signature that could be the final approval: before relaying one, it counts the current members'
    approvals in the intent it just read (canonically, every quorum Privy lists, nested ones included, each member
    once, never a non-member) against the current quorum's threshold. When this approval would reach it, when one
    more approval would meet any threshold Privy itself reports, or when the count cannot be determined, the approval
    is refused before Privy is asked (`INVALID_SIGNING_REQUEST`, outcome `not-submitted`): the final approval of a
    signers or wallet/policy change must be a token or `{ authorizationKey: true }`, which the SDK binds to its member
    before relay. The same member may approve again with a token. Earlier signatures are still relayed and attributed
    after relay as above, and a misattributed one is caught while the change is pending, so it is rejected and never
    applied. Transactions and parties are unaffected: Privy's signature comes back to the SDK, which holds the
    operation. Counting and relaying run inside the per-process serialization below, so the count sees every approval
    through this process; an approval counted meanwhile through another instance or at Privy directly can still make a
    relayed signature the final one, which the SDK then reports (`intentStatus: "executed"`, outcome `unknown`).
    Route the approvals of one organization to a single instance, as below, to close that race too.
    When Privy's answer is lost (a failure or an unparsable answer), the SDK reads the intent again, detached from
    the caller's signal, and attributes the approval the same way: nobody or exactly the named member newly counted
    throws the lost answer (outcome `unknown`), anyone else rejects a still-pending intent
    (`APPROVAL_ATTRIBUTION_MISMATCH`). A signature approval's request is not given the caller's signal: when the
    caller aborts while it is still at Privy, the abort is thrown at once (outcome `unknown`), and the read and
    attribution run in the background only once the request settled, never before (a read showing nobody new while
    Privy may still count the signature proves nothing). Until then the approval is remembered as unattributed, and
    no other approval of the intent through that server process starts. When that read fails too, the approval is
    refused with outcome `unknown`, and the server process remembers the intent as read before it: the next approval
    of the intent through that process first compares it with the intent as read then, and on any other member newly
    signed (including one who approved through another instance or at Privy meanwhile, which cannot be told apart:
    fail safe) rejects the intent and refuses. The SDK keeps no durable record of who approved a signers or change
    intent, and members may approve at Privy directly, so it cannot require every signed member to be one it relayed;
    another process does not know of an unattributed approval, so after an `unknown` outcome that the SDK could not
    attribute, reject the change when in doubt and propose it again.
- `{ kind: "authorization-key" }`: decide who may use the app's key.

For a user approval, check the member is the caller. A member approves once: naming a member who already signed is
`STATE_CONFLICT` before Privy is asked. Approvals of one intent are serialized in each server process, so the
before-and-after comparison sees only this approval. A signature approval whose caller aborted while its request was
still at Privy keeps that serialization held (the caller still gets its abort at once) until the request settled and
the approval was attributed (the hold decided, or the mismatch handled), so another member's approval is never counted
in between: a correct late signature is not closed as misattributed, and a misattributed one is never applied
unreported. The wait is bounded by the signature's validity: Privy refuses a signature more than 5 minutes from its
`timestamp`, so a request that never settles holds the intent's approvals only until `timestamp` plus 6 minutes (a
minute for clock skew), and the attribution after it for at most one more minute; then it is attributed from a fresh
read and the next approval runs. They are not serialized across processes or instances: two
approvals of one intent racing on different instances (whether by mistake or by a member approving at the same moment
on purpose) can show two new members, and a signature approval that sees two is refused as a mismatch (fail safe). The
proposal is then rejected at Privy, or, once the threshold was met, closed for good: a transaction both members
correctly approved never executes, and must be proposed again. Route the approvals of one organization to a single
instance, or queue them, when that matters.

A signers change has no browser helper yet: `signCantonPrivyOrganizationApproval` takes a transaction or party
proposal's `verifyCantonPrivyOrganizationTicket` result and refuses a signers change's `PATCH` request. Approve a
signers change with `{ userId, jwt, mfaToken? }`, `{ authorizationKey: true }` or a signature made with Privy's own
`generateAuthorizationSignature` over `approvalRequest(ticket)` on the server (not for its final approval, above).

## An organization backend over HTTP

`server.organization(spec)` calls the backend in process. A backend mounted on a route (the server's `handle`) is
supported too; these are the places where HTTP is a real concern:

- **Mark the organization's account.** Have `policy.account` return the organization's party with
  `organization: true`. The backend then refuses its writes sent without the organization flag, so a client cannot
  skip `policy.organization.actor`. Without the marker it could prepare the party's transaction as a plain one (it
  still could not sign it: that takes the quorum at Privy).
- **The caller comes from the route's authentication** (`verifyPrivyRequest`), never from the body.
- **`close` takes the caller's word** that Privy's intent ended unsigned. Allow it only to callers who may `reject`;
  an expired operation closes without asking.
- **Relay signatures, not tokens.** An approval by signature binds one intent and cannot be replayed for another. A
  relayed access token can sign anything the member can until it expires: keep token approvals in process.
- **The signers digest still holds.** The backend asks `organization.keyQuorum` again at execute, so a signature the
  current signers did not approve never executes, whoever posts it.
