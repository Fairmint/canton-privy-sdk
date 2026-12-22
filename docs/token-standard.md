# Token standard

Which token actions the backend's default command policy allows, how they are grouped into packs, and how an app adds
its own templates, choices and prompt wording. Read it when you change what users may sign or how it is described:

- tokens on Canton Coin or the DA Utility Registry work by default ([actions](#actions));
- [another registry](#other-registries) needs its template names;
- [your own Daml templates](#app-rules) need a rule and a [describer](#describing-app-choices) each;
- [test the policy](#testing-your-policy) with plain values.

It covers `src/core/token-actions.ts`, `src/internal/rules.ts` and `src/internal/disclosed-contracts.ts`, over the token
reader and CNTN builders of `@fairmint/canton-protocol/token-standard`. Where this page and the code disagree, the code
wins. For what the backend checks around the policy, see [Signing boundary](signing-boundary.md).

## Actions

Each action (`CantonTokenAction`, frozen) is one choice, read back from a CIP-0103 command by
`parseCantonTokenCommand` (canton-protocol's reader, re-exported from the root entry). Its V1 rule is
`TOKEN_WALLET_ACTIONS[action]` (`./server`): the template or interface, the choice, and an argument check that accepts
the shape `@fairmint/canton-node-sdk`'s wallet builds, acting for the caller's own party. The four CIP-56 transfer
actions also match the shape DA's wallet SDK builds, and have a V2 rule (the V2 interface, the same checks adapted to
V2's accounts and `actors`) in `tokenStandardPack.rules` next to the V1 one. The other actions are DA Utility Registry
and Amulet choices, which DA's wallet SDK does not build.

| Action               | Template or interface (choice)                                | The rule also checks                                                                                                  | Disclosed |
| -------------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- | --------- |
| `transfer`           | CIP-56 `TransferFactory` (`TransferFactory_Transfer`)         | The sender is the caller; `expectedAdmin` is the instrument's admin; `requestedAt` fresh, `executeBefore` sane        | Registry  |
| `transfer` (V2)      | CIP-56 V2 `TransferFactory` (`TransferFactory_Transfer`)      | The sender account's owner is the caller, and the caller is the only actor; `requestedAt` fresh, `executeBefore` sane | Registry  |
| `transfer.accept`    | CIP-56 `TransferInstruction` (`TransferInstruction_Accept`)   | The argument's shape; V2: the caller is the only actor                                                                | Registry  |
| `transfer.reject`    | CIP-56 `TransferInstruction` (`TransferInstruction_Reject`)   | The argument's shape; V2: the caller is the only actor                                                                | Registry  |
| `transfer.withdraw`  | CIP-56 `TransferInstruction` (`TransferInstruction_Withdraw`) | The argument's shape; V2: the caller is the only actor                                                                | Registry  |
| `mintOffer.accept`   | DA `MintOffer` (`MintOffer_Accept`)                           | The argument's shape                                                                                                  | Registry  |
| `mintOffer.reject`   | DA `MintOffer` (`MintOffer_Reject`)                           | A bounded reason (at most 280 characters)                                                                             | None      |
| `burn.request`       | DA `AllocationFactory` (`AllocationFactory_RequestBurn`)      | The holder is the caller; `expectedAdmin` is the instrument's admin; times sane; the app's `burn` policy              | Registry  |
| `burn.cancel`        | DA `BurnRequest` (`BurnRequest_Cancel`)                       | The argument's shape                                                                                                  | None      |
| `preapproval.create` | DA `TransferPreapproval` (create)                             | The receiver is the caller; no active preapproval already covers it (a ledger read; a failed read refuses)            | None      |
| `preapproval.remove` | DA `TransferPreapproval` (`TransferPreapproval_Withdraw`)     | The actor is the caller                                                                                               | None      |
| `lock.release`       | Splice `LockedAmulet` (`LockedAmulet_OwnerExpireLockV2`)      | The empty argument; the ledger checks the owner and the lock's expiry                                                 | None      |
| `allocation.*`       | CIP-56 allocations: only with `allocationPack` (below)        | Refused by default; `tokenStandardPolicy({ actions })` throws for them                                                | -         |

The CIP-56 interfaces are the package-name references
`#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory` and
`...:TransferInstruction`, and in V2
`#splice-api-token-transfer-instruction-v2:Splice.Api.Token.TransferInstructionV2:TransferFactory` and
`...:TransferInstruction`. The DA templates are in `#utility-registry-app-v0:Utility.Registry.App.V0.*`.

**V1 and V2.** The reader handles V1 and V2 commands (`standard: "v1" | "v2"`; V2 has `actors` and account-shaped
sender and receiver) and V1 and V2 allocations. The default policy (`tokenStandardPolicy()`) allows V1 and V2 transfers
and transfer-instruction answers.

- A V2 command acts through its `actors`, so the rule requires `actors` to be exactly the caller. A V2 transfer whose
  sender account names another provider that must act too is refused.
- V2 names no `expectedAdmin`.
- Organizations are V1 only: an organization cannot send a V2 transfer or answer a V2 transfer instruction
  ([limits](organizations.md#limits)).
- The built-in descriptions show V2 accounts and actors, and allocations.

**Disclosed: Registry** means the rule expects the choice-context templates of Canton Coin's registry and of the DA
Utility Registry (`AMULET_REGISTRY_DISCLOSURES`, `DA_UTILITY_REGISTRY_DISCLOSURES`, `./server`). **None** means a
submission of only those actions may disclose nothing. Any other disclosed contract, or one with no `templateId`, is
refused with `DISCLOSED_CONTRACT_REFUSED` before the ledger ([other registries](#other-registries)). A contract in
package-id form (exactly 64 lowercase hex characters, as canton-protocol's `parseTemplateId` reads it) matches on
`Module:Entity` only. A shorter or uppercase id is refused.

**Reference templates by package name.** In your own code, rules, describers and disclosure lists, write
`#package-name:Module:Entity`, never a package id. A package id changes with every version of the package, even a
trivial one, so an id written into an app breaks on the next upgrade, and it brings nothing the package name lacks.
Every template this SDK names, its constants and examples included, is in package-name form. The package-id form is
still accepted where a registry or the ledger answers with it (a disclosed contract), but it matches on `Module:Entity`
alone, so it does not pin the package.

## Packs and defaults

A `CantonRulePack` (`./server`) is a named, frozen list of actions with their published rules
(`{ name, actions, rules }`): each action's V1 rule (`TOKEN_WALLET_ACTIONS[action]`), then its V2 rule when it has
one. `allowChoices(tokenStandardPack.rules)` allows V1 and V2 transfers.
`allowChoices(Object.values(TOKEN_WALLET_ACTIONS))` stays V1 only.

| Pack                | Actions                                                                                                           |
| ------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `tokenStandardPack` | `transfer`, `transfer.accept`, `transfer.reject`, `transfer.withdraw`                                             |
| `cntnRegistryPack`  | `mintOffer.accept`, `mintOffer.reject`, `burn.request`, `burn.cancel`, `preapproval.create`, `preapproval.remove` |
| `amuletPack`        | `lock.release`                                                                                                    |
| `allocationPack`    | `allocation.allocate`, `allocation.withdraw`, `allocation.execute` (opt-in)                                       |

- **Backend default.** `tokenStandardPolicy()`, used when `policy.commands` is left out, is `DEFAULT_TOKEN_ACTIONS`:
  `tokenStandardPack` + `cntnRegistryPack` + `amuletPack`, in that order (a test asserts it).
- **Organization default.** `ORGANIZATION_TOKEN_ACTIONS` is the same list. Allocations are never organization actions.
- **Choosing actions.** `tokenStandardPolicy({ actions, packs })` takes `actions` alone or `packs` alone as the whole
  list (`packs: [tokenStandardPack]` means transfers only). Both together are their union. Neither is
  `DEFAULT_TOKEN_ACTIONS`.
- **Only the SDK's own pack objects are accepted.** `CantonRulePack` is a branded type, so a copy, a hand-made pack or
  a name throws `INVALID_SIGNING_REQUEST` when the policy is built. So does an action outside the default list (an
  allocation among them). For the app's own commands, use `rules`.

<!-- docs-typecheck: prelude
import { tokenStandardPolicy, tokenStandardPack, cntnRegistryPack } from "@fairmint/canton-privy-sdk/server"; -->

```ts
// Transfers only, plus the CNTN registry actions.
tokenStandardPolicy({
  packs: [tokenStandardPack, cntnRegistryPack],
});
```

No pack allows the DevNet tap (`AmuletRules_DevNet_Tap`), and none is planned. An app that taps on DevNet adds its own
explicit rule, as the DevNet reference does ([devnet-funding.md](devnet-funding.md)).

## Allocations

An allocation locks the sender's holdings for a settlement (delivery versus payment) until its executor settles it, it
is withdrawn, or its deadline passes. No default allows one: add `allocationPack`.

- A V2 allocation may have no deadline (the standard allows none, and DA's own have none). Its holdings then stay
  allocated until it is withdrawn or settled, and the prompt says so.
- A V2 allocation may have no transfer leg sides when iterated settlement is on (`nextIterationFunding` not null, `{}`
  included, as Splice's `isValidAllocationSpecificationV2` requires). Its executors add the legs when they settle it
  (`extraTransferLegSides`), funded by the amounts it reserves for the next iteration (each zero or more). DA's Utility
  Registry receives such allocations on DevNet from an automated market maker (committed, no deadline, the
  allocation's own metadata). They pass the same rule as any V2
  allocation, and the prompt says there are no transfer legs yet.

<!-- docs-typecheck: prelude
import { tokenStandardPolicy, tokenStandardPack, cntnRegistryPack, amuletPack, allocationPack } from "@fairmint/canton-privy-sdk/server"; -->

```ts
// The backend default plus allocations.
tokenStandardPolicy({
  packs: [tokenStandardPack, cntnRegistryPack, amuletPack, allocationPack],
});
```

| Action                     | Interface (choice)                                           | The rule also checks                                                                                                                                                      | Disclosed |
| -------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| `allocation.allocate` (V1) | CIP-56 `AllocationFactory` (`AllocationFactory_Allocate`)    | The transfer leg's sender is the caller; `expectedAdmin` is the instrument's admin; `requestedAt` fresh; `allocateBefore` and `settleBefore` ahead, within a year         | Registry  |
| `allocation.allocate` (V2) | CIP-56 V2 `AllocationFactory` (`AllocationFactory_Allocate`) | The authorizer account's owner is the caller, and the caller is the only actor; `requestedAt` fresh; the `settlementDeadline`, when there is one, ahead and within a year | Registry  |
| `allocation.withdraw`      | CIP-56 `Allocation` (`Allocation_Withdraw`), V1 and V2       | The argument's shape (the ledger's controller is the sender); V2: the caller is the only actor                                                                            | Registry  |
| `allocation.execute`       | CIP-56 `Allocation` (`Allocation_ExecuteTransfer`), V1       | The argument's shape (the ledger's controller is the executor). V2 settles through a settlement factory, which no rule allows                                             | Registry  |

Allocation cancels, allocation-instruction withdrawals and allocation requests' accept, reject and withdraw are no
token action and stay refused, with or without the pack.

- The rules are no stricter than the standard. They check what it requires and what guards the signer: deadlines not
  already past and within a year, `requestedAt` fresh. They do not check its SHOULDs (V1's `settleBefore` after
  `allocateBefore`, the settlement's display-only `requestedAt` in the past).
- A V2 allocation's leg sides are bounded only by the token reader (100, canton-protocol's `MAX_TOKEN_LIST_LENGTH`).
- The backend ends an allocation's prepared operation by its deadline (`allocateBefore` for V1, `settlementDeadline`
  for V2 when it has one) and before its `requestedAt` turns 24 hours old, as for a transfer.

## Burn policy

`tokenStandardPolicy({ burn })` narrows `burn.request` beyond the default rule (any ISO-8601 times, `executeBefore`
within a year). It can only narrow; an unknown key or a bad value throws when the policy is built.

<!-- docs-typecheck: prelude
import { tokenStandardPolicy } from "@fairmint/canton-privy-sdk/server"; -->

```ts
tokenStandardPolicy({
  burn: {
    maxExecuteBeforeMs: 8 * 24 * 60 * 60_000, // node-sdk's 7 days plus a day of slack
    requireUtcInstant: true, // only `YYYY-MM-DDTHH:mm:ss[.ffffff]Z`, as node-sdk writes
  },
});
```

## Other registries

A CIP-56 registry other than Canton Coin's and the DA Utility Registry uses the same interfaces, so the same rules check
its commands. Only its disclosed contracts are refused, because the default does not know their templates. Name them:

<!-- docs-typecheck: prelude
import { tokenStandardPolicy } from "@fairmint/canton-privy-sdk/server"; -->

```ts
tokenStandardPolicy({
  disclosed: ["#acme-registry:Acme.Registry:TransferRule"],
});
```

- List every template the registry's choice context discloses, and the factory or instruction contract the choice runs
  on. Read their names from the `disclosedContracts` of the registry's answer
  ([fetching a choice context](#fetching-a-registrys-choice-context)).
- Only `#pkg:Module:Entity` is accepted. Anything else throws `INVALID_SIGNING_REQUEST` when the policy is built. A
  contract the registry answers in package-id form matches on `Module:Entity`.
- The names are added to the published rules that already expect a registry's contracts, V1 and V2. They are never added
  to a rule that discloses nothing (such as `mintOffer.reject`) or to your own `rules`, which have their own
  `disclosed`.
- Every command check stays as it is.
- For an organization, pass the list to the helper: `ORG_ACTIONS.commandPolicy({ disclosed: [...] })`.

## The disclosedContracts hook

To accept more templates, use `disclosed` (above). Use this hook to drop a contract from the caller's list or to replace
the list with one your server fetched from the registry.

`tokenStandardPolicy({ disclosedContracts })` replaces the rule-level template check with the app's own. It is called at
`prepare` once every command is allowed, as `(contracts, commands, defaults)`. `defaults.expected` is the rules'
templates (those of `disclosed` included) and `defaults.accepts(list)` the default check. The list it returns is what
the ledger gets (`replaceDisclosedContracts`). A throw, anything but an array, or an invalid list refuses with
`DISCLOSED_CONTRACT_REFUSED`. Returning `contracts` unchanged forwards the caller's list unchecked, so keep the default
check (call `defaults.accepts`) unless you mean that:

<!-- docs-typecheck: prelude
import { tokenStandardPolicy } from "@fairmint/canton-privy-sdk/server"; -->

```ts
tokenStandardPolicy({
  disclosedContracts: (contracts, _commands, defaults) => {
    if (!defaults.accepts(contracts)) throw new Error("unexpected disclosure");
    return contracts;
  },
});
```

The hook replaces the default check rather than running after it, by design. Only a replacing hook can drop a contract
from the caller's list or swap it for one fetched on the server. A default that always ran first would refuse those
lists before the hook saw them. The hook gets the defaults so it can keep the default check in one call
(`defaults.accepts`) or extend `defaults.expected` instead of rebuilding the lists. Replacing costs no safety:
disclosure grants no authority (a disclosed contract is only read, or acted on through its own signatories' choices),
and the participant authenticates each `createdEventBlob` against its contract ID (see
[Signing boundary](signing-boundary.md#disclosed-contracts)).

### What DevNet's choice contexts name

Read from DevNet ledger updates on 1 Dec 2026. The ledger does not record a submission's disclosed-contract list, but
each token-standard choice records the choice context it was given, and the registry discloses the contracts that
context names.

- **DA Utility Registry** (mint-offer accept, burn request, transfers through the allocation factory or the receiver's
  preapproval, transfer-offer accept): only `InstrumentConfiguration`, `Credential` and `TransferRule`, all in
  `DA_UTILITY_REGISTRY_DISCLOSURES`. No blocklist-shard template (CNTN does not set `checkBlockList`) and no Splice
  template such as `FeaturedAppRight`.
- **Canton Coin** (external-party transfers and transfer-instruction accepts): `AmuletRules` and
  `TransferPreapproval`, plus context entries named `open-round`, `external-party-config-state` and
  `featured-app-right`, whose templates were not resolved. Their names match `OpenMiningRound`,
  `ExternalPartyConfigState` and `FeaturedAppRight`, all in `AMULET_REGISTRY_DISCLOSURES`.
- **Outside the choice context.** The factory or offer contract a choice runs on (`AllocationFactory`,
  `TransferPreapproval`, `ExternalPartyAmuletRules`) and holdings the party cannot see are disclosed outside it, so
  this check cannot confirm them. The lists keep them.

## App rules

Your own Daml templates are refused until a rule allows them. `allowChoices(rules)` is a deny-by-default policy over
your rules alone. `tokenStandardPolicy({ rules })` adds them to the token actions. Write one rule per create and per
choice your users sign. A rule (`CantonRule`) has:

- `templateId`: the package-name reference `#pkg:Module:Entity`. The package-id form is refused: a rule names the
  package, which stays the same across its versions.
- `choice` (an `ExerciseCommand`), or `create: true` (a `CreateCommand`). `kind` allows `CreateAndExerciseCommand` or
  `ExerciseByKeyCommand` instead.
- `allows(input)`: only exactly `true` allows. Check the arguments here, including who acts: there is no `controller`
  field, so compare the argument's party with `input.account.partyId`. A throw refuses. A rule without `allows` allows
  every argument, and one next to a published rule for the same choice throws.
- `disclosed`: the `#pkg:Module:Entity` templates a submission of this command may disclose (default none).
- `describe(argument)`: the approval prompt for the command (not used to allow or deny). It makes the rule a
  [describer](#describing-app-choices) too.

Any non-empty `packageIdSelectionPreference` is refused.

Import only types in the file that holds the rules, so the server and the browser load the same list:

```ts
import type { CantonChoiceDescriber } from "@fairmint/canton-privy-sdk";
import type { CantonRule } from "@fairmint/canton-privy-sdk/server";

const NOTE = "#notes:Notes.Note:Note";

/** A note's create arguments, or a throw: a rule that throws refuses, and a describer that throws is not used. */
function noteOf(argument: unknown): { owner: string; text: string } {
  const { owner, text } = argument as { owner?: unknown; text?: unknown };
  if (typeof owner !== "string" || typeof text !== "string" || text === "") {
    throw new TypeError("Not a note.");
  }
  return { owner, text };
}

export const noteRules: readonly (CantonRule & CantonChoiceDescriber)[] = [
  {
    templateId: NOTE,
    create: true,
    allows: ({ account, argument }) =>
      noteOf(argument).owner === account.partyId,
    describe: (argument) => {
      const { owner, text } = noteOf(argument);
      return {
        title: "Create note",
        description: `Create a note with the text: ${text}`,
        buttonText: "Create note",
        details: [{ label: "Owner", value: owner }],
      };
    },
  },
  {
    templateId: NOTE,
    choice: "Note_Archive",
    allows: ({ argument }) => JSON.stringify(argument) === "{}",
    describe: () => ({
      title: "Archive note",
      description: "Archive this note.",
      buttonText: "Archive",
    }),
  },
];
```

Give the list to the server's command policy and to the dialog:

<!-- docs-typecheck: prelude
import { createCantonPrivyServer, tokenStandardPolicy, type CantonRule } from "@fairmint/canton-privy-sdk/server";
import type { CantonChoiceDescriber } from "@fairmint/canton-privy-sdk";
declare const noteRules: readonly (CantonRule & CantonChoiceDescriber)[];
declare const options: Parameters<typeof createCantonPrivyServer>[0]; -->

```ts
// `options`: the rest of your server options.
createCantonPrivyServer({
  ...options,
  policy: {
    ...options.policy,
    commands: tokenStandardPolicy({ rules: noteRules }),
  },
});
```

In the browser, pass `describers: noteRules` (next section). [`examples/daml`](../examples/daml/README.md) does the same
for a real Daml package.

## Describing app choices

A describer (`CantonChoiceDescriber`) gives a command your own words in the approval dialog. It is one of:

- `{ templateId, choice, describe }` for an `ExerciseCommand`. `describe` gets the `choiceArgument`.
- `{ templateId, create: true, describe }` for a `CreateCommand`. `describe` gets the `createArguments`.

A `CreateAndExerciseCommand` and an `ExerciseByKeyCommand` always show raw JSON. `describe` gets a copy of the argument.
`templateId` is a `#pkg:Module:Entity` reference (use this form) or `{ packageId, module, entity }` (a package id of 64
lowercase hex characters), matched exactly against the command's. The first matching describer that has a `describe` is
used.

Pass one list everywhere a person approves:

| Where                                                                        | Option                                                     |
| ---------------------------------------------------------------------------- | ---------------------------------------------------------- |
| The React hook, with `useConfirmQueue`                                       | `useCantonPrivy({ url, describers })`                      |
| Your own confirm queue                                                       | `createCantonPrivyConfirmQueue({ describers })`            |
| Your own dialog                                                              | `describeCantonPrivySigningIntent(intent, { describers })` |
| [An organization member's approval](organizations.md#approving-by-signature) | `verifyCantonPrivyOrganizationTicket({ ..., describers })` |

A command that nobody describes and whose raw JSON is over 16,384 characters cannot be approved: the provider refuses it
with `-32602` and `submitted: false`, never as the user's decline. For an `ExerciseCommand` or a `CreateCommand`, a
describer fixes it. The other two command kinds have no describer: make the argument smaller.

`describe` must show amounts and parties in full: on the user path the app's dialog is the only consent (see
[What the user sees](signing-boundary.md#what-the-user-sees)).

**Which prompt wins.** A describer applies to any `ExerciseCommand` whose template and choice match exactly, or any
`CreateCommand` whose template does (a package-name reference is not resolved to a package id, nor the reverse). That
includes Splice, Amulet, token-standard and DA Utility Registry choices: the SDK reserves none, and an app may describe
a token transfer in its own words.

1. A matching app describer that returns a valid prompt is used.
2. Otherwise (no match, or it throws or returns anything but a valid prompt), the SDK's own description applies: the
   token standard, the CNTN registry, Amulet, allocations.
3. Otherwise, the raw JSON.

**A valid prompt has:**

- a `title` (at most 80 characters) and a `buttonText` (at most 40);
- a `description` (at most 1,024 characters);
- at most 32 `details` (`{ label, value }`), each label at most 64 characters and each value at most 8,192.

The title, button text, labels and values may be any text in any language and with any punctuation (`Montant`, `金额`,
`To: (receiver)`), including the labels the SDK writes itself. The only refusals are an empty or whitespace-only text
and a hidden or control character (C0 and C1 controls, line and paragraph separators, zero-width and bidi controls and
other invisible characters, as canton-protocol's `hasInvisibleCharacters` matches them), which cannot be shown
faithfully. The length limits keep a prompt bounded and renderable. A prompt that breaks any of
these rules is not used, not partly: the SDK's own description applies, else the raw JSON.

**What the SDK adds and guarantees.** After the app's lines it adds the `Template` line itself, for an exercise also the
`Choice` and `Contract` lines, and every line it adds to any prompt (external calls, disclosed contracts, the
synchronizer, the package preference, the party and the expiry). Whatever describes the command, it shows every value
losslessly. Hidden characters, look-alike and right-to-left characters, leading or trailing spaces, runs of spaces,
unusual whitespace and invisible line breaks are marked `\u{XXXX}` with a `Warning` line, and nothing is trimmed or cut.
`details` opens with an `Action` line.

**The SDK's own descriptions** show:

- **Token actions:** the amount, instrument and admin, the full counterparty, and the memo or burn reference. A V2
  command also shows each account's provider and ID (`Default account` for the owner's default, any other ID quoted)
  and its `Actors`.
- **Allocations:** the settlement (executor or executors, settlement ID and contract, deadlines) and every transfer
  leg (sender, receiver, amount, instrument). A V2 allocation's summary says when it has no settlement deadline (and,
  when committed, that it cannot be withdrawn). Its prompt shows whether iterated settlement is enabled
  (`nextIterationFunding` null: disabled; any map, an empty one too: enabled) and each amount reserved for the next
  iteration (a zero amount as signed). With no leg sides, it says the executors add the legs at settlement, funded by
  those amounts.
- **Allocation metadata:** every entry an allocation signs is its own line, key and value quoted
  (`Settlement metadata "<key>": "<value>"`; `Transfer leg metadata ...` for V1, `Leg 1 metadata ...` for V2,
  `Allocation metadata ...`). An allocation whose metadata adds up to more than 65,536 characters is refused rather
  than cut.
- **V1 extra executors:** a V1 settlement's `cip-112/extra-executors` entry (Splice's `extraExecutorsMetaKey`: party IDs
  joined by `,`) also gets an `Extra executors` line, shown as written, and the summary mentions them next to the
  executor. A registry that implements token standard V2 reads a V1 allocation's executors as its executor followed by
  these, and by default then needs the instrument admin and every executor to settle it, and every executor to cancel
  it. V2 has no such key (its settlement names its `executors`, and Splice's `isValidSettlementInfoV2` refuses the key
  in a V2 settlement's metadata), so there it is shown as any other entry.

## Testing your policy

A command policy is an object with one method, `check(input)`. Call it with plain values: no Canton, Privy, server or
network. Test one allowed case and every refusal you count on. This file runs as it is with `vitest`. Replace `rules`
with your own list:

```ts
import type { Cip103Command } from "@fairmint/canton-privy-sdk";
import {
  tokenStandardPolicy,
  type CantonPrivyCommandCheckInput,
  type CantonRule,
} from "@fairmint/canton-privy-sdk/server";
import { expect, it } from "vitest";

const NOTE = "#notes:Notes.Note:Note";
const rules: readonly CantonRule[] = [
  {
    templateId: NOTE,
    create: true,
    allows: ({ account, argument }) =>
      (argument as { owner?: unknown }).owner === account.partyId,
  },
];

const NOW = Date.parse("2026-01-01T00:00:00Z");
const policy = tokenStandardPolicy({ rules, now: () => NOW });

// Any well-formed party ID will do: a hint, "::", "1220" and 64 hex characters.
const alice = `alice::1220${"aa".repeat(32)}`;
const bob = `bob::1220${"bb".repeat(32)}`;
const admin = `registry::1220${"cc".repeat(32)}`;
const contractId = `00${"d0".repeat(32)}`;

/** Asks the policy as the server does at prepare, for commands that act as Alice. */
const check = (
  commands: readonly Cip103Command[],
  more: Partial<CantonPrivyCommandCheckInput> = {},
) =>
  policy.check({
    operation: "prepare",
    caller: { userId: "user-1" }, // what your `authenticate` returns
    account: { partyId: alice, publicKeyDer: "not read by these rules" },
    commands,
    disclosedContracts: [],
    // Only preapproval.create reads the ledger. A read that fails refuses the command.
    ledger: { read: () => Promise.reject(new Error("no ledger here")) },
    ...more,
  });

const createNote = (owner: string, templateId = NOTE): Cip103Command => ({
  CreateCommand: { templateId, createArguments: { owner, text: "Hello" } },
});

const transfer = (sender: string): Cip103Command => ({
  ExerciseCommand: {
    templateId:
      "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
    contractId,
    choice: "TransferFactory_Transfer",
    choiceArgument: {
      expectedAdmin: admin,
      transfer: {
        sender,
        receiver: bob,
        amount: "10.0",
        instrumentId: { admin, id: "Token" },
        requestedAt: "2025-12-31T23:59:00Z",
        executeBefore: "2026-01-02T00:00:00Z",
        inputHoldingCids: [contractId],
        meta: { values: {} },
      },
      extraArgs: { context: { values: {} }, meta: { values: {} } },
    },
  },
});

it("allows the caller's own note and nobody else's", async () => {
  expect(await check([createNote(alice)])).toEqual({ allow: true });
  expect(await check([createNote(bob)])).toMatchObject({ allow: false });
});

it("allows a transfer from the caller only", async () => {
  expect(await check([transfer(alice)])).toEqual({ allow: true });
  expect(await check([transfer(bob)])).toMatchObject({ allow: false });
});

it("refuses a submission when one of its commands is not allowed", async () => {
  const other = createNote(alice, "#notes:Notes.Note:Other");
  expect(await check([createNote(alice), other])).toMatchObject({
    allow: false,
  });
});

it("refuses a contract no rule expects disclosed", async () => {
  const disclosed = {
    templateId: "#acme-registry:Acme.Registry:TransferRule",
    contractId,
    createdEventBlob: "AA==",
    synchronizerId: `global::1220${"ee".repeat(32)}`,
  };
  expect(
    await check([transfer(alice)], { disclosedContracts: [disclosed] }),
  ).toMatchObject({ allow: false, code: "DISCLOSED_CONTRACT_REFUSED" });
});
```

- Copy real commands into the tests: log what your app passes to `prepareExecuteAndWait` once, on LocalNet or DevNet.
- `operation: "execute"` asks the same question again when the signed operation comes back
  ([signing boundary](signing-boundary.md)). For an organization, set `account.organization: true`.
- Check the prompt the same way: call `describeCantonPrivySigningIntent` with your describers and compare the answer.
- [`note.test.ts`](../test/unit/examples/note.test.ts) tests the rules and prompts of
  [`examples/daml`](../examples/daml/README.md) this way.

## Fetching a registry's choice context

Registry actions need the registry's choice context and disclosed contracts. The app fetches them from the registry's
token-standard API (Splice's `transfer-instruction` v1 OpenAPI). For a transfer instruction's accept, reject or
withdraw:

```ts
// Canton Coin: Scan's token-standard base URL. CNTN: `${daApi}/api/token-standard/v0/registrars/${registrar}`.
async function instructionChoice(
  registry: string,
  cid: string,
  action: "accept" | "reject" | "withdraw",
) {
  const url = `${registry}/registry/transfer-instruction/v1/${encodeURIComponent(cid)}/choice-contexts/${action}`;
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ excludeDebugFields: true }),
  });
  if (!response.ok) throw new Error(`Registry answered ${response.status}.`);
  const { choiceContextData, disclosedContracts } = (await response.json()) as {
    choiceContextData: { values?: Record<string, unknown> };
    disclosedContracts: {
      templateId: string;
      contractId: string;
      createdEventBlob: string;
      synchronizerId: string;
    }[];
  };
  const choice = `TransferInstruction_${action[0].toUpperCase()}${action.slice(1)}`;
  const command = {
    ExerciseCommand: {
      templateId:
        "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction",
      contractId: cid,
      choice,
      choiceArgument: {
        extraArgs: {
          context: { values: choiceContextData.values ?? {} },
          meta: { values: {} },
        },
      },
    },
  };
  // Keep only the fields the backend accepts (registries add debug fields).
  const disclosed = disclosedContracts.map(
    ({ templateId, contractId, createdEventBlob, synchronizerId }) => ({
      templateId,
      contractId,
      createdEventBlob,
      synchronizerId,
    }),
  );
  return { command, disclosedContracts: disclosed };
}
```

A transfer is the same against `POST .../registry/transfer-instruction/v1/transfer-factory` with
`{ choiceArguments: { expectedAdmin, transfer, extraArgs }, excludeDebugFields: true }`, which answers `factoryId` and
`choiceContext: { choiceContextData, disclosedContracts }`.

The DA Utility Registry's own actions use DA's endpoints, for example
`POST /api/utilities/v0/registry/mint/v0/offer/{cid}/choice-contexts/accept` and
`POST /api/utilities/v0/registry/burn/v0/request`. Pass their answer to `buildCntnRegistryCommand` (root entry,
browser-safe; canton-protocol's builder, with its refusals as `INVALID_SIGNING_REQUEST`). It builds every CNTN action's
one command, tested against the output of node-sdk 0.0.301's own builders: see
[organizations](organizations.md#token-actions-over-client-built-submissions). A transfer and a burn request take
`requestedAt` (a `Date`, required): the builder reads no clock, so the app passes its own time.
