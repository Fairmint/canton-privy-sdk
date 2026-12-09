# Token standard

The token actions the backend's default command policy allows, the packs they come in, and how an app adds its own
choices. It describes `src/core/token-actions.ts`, `src/internal/rules.ts` and `src/internal/disclosed-contracts.ts`,
over the token reader and CNTN builders of `@fairmint/canton-protocol/token-standard` (0.8.0); where this page and the
code disagree, the code wins and this page is wrong.
For what the backend checks around the policy, see [Signing boundary](signing-boundary.md).

## Actions

Each action (`CantonTokenAction`, frozen) is one choice, read back from a CIP-0103 command by
`parseCantonTokenCommand` (canton-protocol's reader, re-exported from the root entry). Its V1 rule is
`TOKEN_WALLET_ACTIONS[action]` (`./server`): the template or interface, the choice, and an argument check that accepts
the shape `@fairmint/canton-node-sdk`'s wallet builds, acting for the caller's own party. For the four CIP-56 transfer
actions that is also the shape DA's wallet SDK builds; the other actions are DA Utility Registry and Amulet choices,
which DA's wallet SDK does not build. The four CIP-56 transfer actions also have
a V2 rule (the V2 interface, the same checks adapted to V2's accounts and `actors`), in
`tokenStandardPack.rules` next to the V1 one.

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

**V1 and V2.** The reader is canton-protocol's (owner decision D8): it reads the token standard's V1 and V2 commands
(`standard: "v1" | "v2"`; V2 with `actors` and account-shaped sender and receiver) and the allocations, V1 and V2. The
backend default (`tokenStandardPolicy()`) allows V1 and V2 transfers and transfer-instruction answers (owner decision
D11). A V2 command acts through its `actors`, so the rule requires `actors` to be exactly the caller: a submission the
caller signs alone acts for no one else (a V2 transfer whose sender account names another provider that must act
too is refused). V2 names no `expectedAdmin`. The organization actions stay V1: the CNTN builders build V1, and a V2
command is never bound to an organization action. The built-in descriptions show V2 (accounts and actors) and the
allocations.

**Disclosed: Registry** means the rule expects the choice-context templates of Canton Coin's registry and of the DA
Utility Registry (`AMULET_REGISTRY_DISCLOSURES`, `DA_UTILITY_REGISTRY_DISCLOSURES`, `./server`). **None** means a
submission of only those actions may disclose nothing. Any other disclosed contract, or one with no `templateId`, is
refused with `DISCLOSED_CONTRACT_REFUSED` before the ledger (owner decision D6). A contract in package-id form (a
package id of exactly 64 lowercase hex characters, as canton-protocol's `parseTemplateId` reads it) matches on
`Module:Entity` only; a shorter or uppercase id is refused.

**Reference templates by package name.** In your own code, rules, describers and disclosure lists, name a template
`#package-name:Module:Entity`, never by package id: the package id changes with every version of the package, even a
trivial one, so an id written into an app breaks on the next upgrade, and it brings no benefit the package name lacks.
Every template this SDK names, its constants and examples included, is in package-name form. The package-id form is
still accepted where a registry or the ledger answers with it (a disclosed contract), but only as a real package id,
and it is matched on `Module:Entity` alone, so it does not pin the package.

## Packs and defaults

A `CantonRulePack` (`./server`) is a named, frozen list of actions with their published rules (`{ name, actions,
rules }`): each action's V1 rule (`TOKEN_WALLET_ACTIONS[action]`), then its V2 rule when it has one.
`allowChoices(tokenStandardPack.rules)` allows V1 and V2 transfers; `allowChoices(Object.values(TOKEN_WALLET_ACTIONS))`
stays V1 only.

| Pack                | Actions                                                                                                           |
| ------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `tokenStandardPack` | `transfer`, `transfer.accept`, `transfer.reject`, `transfer.withdraw`                                             |
| `cntnRegistryPack`  | `mintOffer.accept`, `mintOffer.reject`, `burn.request`, `burn.cancel`, `preapproval.create`, `preapproval.remove` |
| `amuletPack`        | `lock.release`                                                                                                    |
| `allocationPack`    | `allocation.allocate`, `allocation.withdraw`, `allocation.execute` (opt-in)                                       |

- The backend default (`tokenStandardPolicy()`, used when `policy.commands` is left out) is `DEFAULT_TOKEN_ACTIONS`:
  `tokenStandardPack` + `cntnRegistryPack` + `amuletPack`, in that order (a test asserts it).
- The organization default is `ORGANIZATION_TOKEN_ACTIONS`: `tokenStandardPack` + `cntnRegistryPack` + `amuletPack`,
  the backend's default list; allocations are never organization actions.
- `tokenStandardPolicy({ actions, packs })` chooses the allowed actions: `actions` alone or `packs` alone is the
  whole list (`packs: [tokenStandardPack]` means transfers only), both together are their union, and neither is
  `DEFAULT_TOKEN_ACTIONS`. Only the SDK's own pack
  objects are accepted: `CantonRulePack` is a branded type, and anything else (a copy, a hand-made pack, a name)
  throws `INVALID_SIGNING_REQUEST` when the policy is built. An action outside the default list (an allocation among
  them) throws the same way. For the app's own commands, use `rules`.

<!-- docs-typecheck: prelude
import { tokenStandardPolicy, tokenStandardPack, cntnRegistryPack } from "@fairmint/canton-privy-sdk/server"; -->

```ts
// Transfers only, plus the CNTN registry actions.
tokenStandardPolicy({
  packs: [tokenStandardPack, cntnRegistryPack],
});
```

No pack allows the DevNet tap (`AmuletRules_DevNet_Tap`), and none is planned: an app that taps on DevNet adds its own
explicit rule, as the DevNet reference does ([devnet-funding.md](devnet-funding.md)).

## Allocations

An allocation locks the sender's holdings for a settlement (delivery versus payment) until its executor settles it, it
is withdrawn, or its deadline passes. A V2 allocation may have no deadline (the standard allows none, and DA's own
have none): its holdings then stay allocated until it is withdrawn or settled, and the prompt says so. No default allows one (owner decision D10): add `allocationPack`.

A V2 allocation may also have no transfer leg sides, when iterated settlement is on (`nextIterationFunding` not null,
`{}` included, as Splice's `isValidAllocationSpecificationV2` requires): its executors add the legs when they settle it
(`extraTransferLegSides`), funded by the amounts it reserves for the next iteration (each zero or more). DA's Utility
Registry receives such allocations on DevNet from an automated market maker (committed, no deadline, the
allocation's own metadata). They pass the same rule as any V2 allocation, and the prompt says there are no transfer
legs yet.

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
token action and stay refused, with or without the pack. The rules are no stricter than the standard: they check
what it requires and what guards the signer (deadlines not already past and within a year, `requestedAt` fresh), not
its SHOULDs (V1's `settleBefore` after `allocateBefore`, the settlement's display-only `requestedAt` in the past). A V2
allocation's leg sides are bounded only by the token reader (100, canton-protocol's `MAX_TOKEN_LIST_LENGTH`), and may
be none with iterated settlement on. The
backend ends an allocation's prepared operation by its deadline (`allocateBefore` for V1, `settlementDeadline` for V2
when it has one) and before its `requestedAt` turns 24 hours old, as for a transfer. The organization actions never include allocations.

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

## The disclosedContracts hook

`tokenStandardPolicy({ disclosedContracts })` replaces the rule-level template check with the app's own. It is called
once every command is allowed, as `(contracts, commands, defaults)`, where `defaults.expected` is the rules' templates
and `defaults.accepts(list)` the default check. The list it returns is what the ledger gets
(`replaceDisclosedContracts`). A throw, anything but an array, or an invalid list refuses with
`DISCLOSED_CONTRACT_REFUSED`. Returning `contracts` unchanged forwards the caller's list unchecked, so keep the default
check unless you mean that (call `defaults.accepts`):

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

To accept another registry, check its templates yourself next to `defaults.accepts`, or return a list fetched from
the registry on the server.

The hook replaces the default check rather than running after it, and that is the settled design (owner decision,
02b question 3). Only a hook that replaces the check can drop a contract from the caller's list or swap it for one
fetched on the server; a default that always ran first would refuse those lists before the hook saw them. The hook
gets the defaults so it can keep the default check in one call (`defaults.accepts`) or extend `defaults.expected`
instead of rebuilding the lists. Replacing the check costs no safety: disclosure grants no authority (a disclosed
contract is only read, or acted on through its own signatories' choices), and the participant authenticates each
`createdEventBlob` against its contract id.

### Checked on DevNet (1 Dec 2026)

The ledger does not record a submission's disclosed-contract list, but each token-standard choice records the choice
context it was given, and the registry discloses the contracts that context names. The templates behind every choice
context on DevNet, read from DevNet ledger updates:

- **DA Utility Registry** (mint-offer accept, burn request, transfers through the allocation factory or the receiver's
  preapproval, transfer-offer accept): only `InstrumentConfiguration`, `Credential` and `TransferRule`, all in
  `DA_UTILITY_REGISTRY_DISCLOSURES`. No blocklist-shard template (CNTN does not set `checkBlockList`) and no Splice
  template such as `FeaturedAppRight`.
- **Canton Coin** (external-party transfers and transfer-instruction accepts): `AmuletRules` and `TransferPreapproval`,
  plus context entries named `open-round`, `external-party-config-state` and `featured-app-right`, whose templates
  were not resolved. Their names match `OpenMiningRound`,
  `ExternalPartyConfigState` and `FeaturedAppRight`, all in `AMULET_REGISTRY_DISCLOSURES`.
- The factory or offer contract a choice runs on (`AllocationFactory`, `TransferPreapproval`, `ExternalPartyAmuletRules`)
  and holdings the party cannot see are disclosed outside the choice context, so this check cannot confirm them; the
  lists keep them.
- Any other CIP-56 registry is refused by default: an app that uses one accepts its templates with this hook.

## App rules

`allowChoices(rules)` is a deny-by-default policy over the app's rules; `tokenStandardPolicy({ rules })` adds them to
the token actions. A rule (`CantonRule`) has:

- `templateId`: the package-name reference `#pkg:Module:Entity` (the package-id form is refused: a rule names the
  package, which stays the same across its versions);
- `choice` (an `ExerciseCommand`), or `create: true` (a `CreateCommand`); `kind` allows
  `CreateAndExerciseCommand` or `ExerciseByKeyCommand` instead;
- `allows(input)`: only exactly `true` allows. Check the arguments here, including who acts: there is no `controller`
  field, so compare the argument's party with `input.account.partyId`. A rule without `allows` allows every argument,
  and one next to a published rule for the same choice throws;
- `disclosed`: the `#pkg:Module:Entity` templates a submission of this command may disclose (default none);
- `describe(argument)`: the approval prompt for the command (not used to allow or deny).

Any non-empty `packageIdSelectionPreference` is refused.

<!-- docs-typecheck: prelude
import { createCantonPrivyServer, tokenStandardPolicy, type CantonRule } from "@fairmint/canton-privy-sdk/server";
declare const options: Parameters<typeof createCantonPrivyServer>[0]; -->

```ts
const NOTE = "#notes:Notes.Note:Note";
const noteRules = [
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
] satisfies CantonRule[];

// `options`: the rest of your server options.
createCantonPrivyServer({
  ...options,
  policy: {
    ...options.policy,
    commands: tokenStandardPolicy({ rules: noteRules }),
  },
});
```

## Describing app choices

`describeCantonPrivySigningIntent(intent, { describers })` (root entry) describes exercise commands in the app's
words. A `CantonChoiceDescriber` is `{ templateId, choice, describe(argument) }`; `templateId` is a
`#pkg:Module:Entity` reference (use this form) or `{ packageId, module, entity }` (a package id of 64 lowercase hex
characters), matched exactly against the command's. The rule list above can be passed as it is
(`{ describers: noteRules }`). `describe` must show amounts and parties in full: the app's dialog is the only consent.

A describer applies to any `ExerciseCommand` whose template and choice match exactly (a package-name reference is not
resolved to a package id, nor the reverse), Splice, Amulet, token-standard and DA Utility Registry choices included:
the SDK does not reserve any template or choice, and an app may describe a token transfer in its own words (owner
decision, 02b question 6). An app describer takes precedence: when it returns a valid prompt, that prompt is used.
Otherwise (no matching describer, or one that throws or returns anything but a valid prompt) the SDK's own description
applies (the token standard, the CNTN registry, Amulet, allocations), else the raw JSON. The first matching describer
that has a `describe` is used, so a rule list with entries that only `allows` still works as describers. Its prompt
must have:

- a `title` (at most 80 characters) and a `buttonText` (at most 40);
- a `description` (at most 1,024 characters);
- at most 32 `details` (`{ label, value }`), each label at most 64 characters and each value at most 8,192.

The title, button text, labels and values may be any text, in any language and with any punctuation (`Montant`,
`金额`, `To: (receiver)`), and any words, the labels the SDK writes itself included. The only refusals are an empty
or whitespace-only text and a hidden or control character (C0 and C1 controls, line and paragraph separators,
zero-width and bidi controls and other invisible characters, as canton-protocol's `hasInvisibleCharacters` matches
them), which cannot be shown faithfully. The length limits keep a prompt bounded and renderable. Everything is shown
losslessly like any other value: a look-alike or right-to-left character, a leading or trailing space or a run of
spaces is written as an escape, with a `Warning` line.

The SDK adds the `Template`, `Choice` and `Contract` lines itself, after the app's, and every line it adds to any
prompt (external calls, disclosed contracts, the synchronizer, the package preference, the party and the expiry). A
prompt that breaks any of these rules is not used, not partly: the SDK's own description applies, else the raw JSON.

Whatever describes it, `describeCantonPrivySigningIntent` shows every value losslessly: hidden characters,
right-to-left characters, unusual whitespace and invisible line breaks are marked `\u{XXXX}` with a `Warning` line, and
nothing is trimmed or cut. `details` opens with an `Action` line. In the SDK's own description, every token-wallet action shows its amount,
instrument and admin, the full counterparty, and the memo or burn reference. A V2 command also shows each account's
provider and ID (`Default account` for the owner's default, any other ID quoted) and its `Actors`. An allocation shows
its settlement (executor or executors, settlement ID and contract, deadlines) and each transfer leg (sender, receiver,
amount, instrument), every leg listed. A V2 allocation's summary says when it has no settlement deadline (and, when
committed, that it cannot be withdrawn), and its prompt shows whether iterated settlement is enabled (`nextIterationFunding`
null: disabled; any map, an empty one too: enabled) and each amount reserved for the next iteration (a zero amount as
signed); with no leg sides, it says the executors add the legs at settlement, funded by those amounts. Every metadata
entry an allocation signs (the settlement's, each leg's, and a V2 allocation's own) is shown as its own line, key and
value quoted (`Settlement metadata "<key>": "<value>"`, `Transfer leg metadata ...` for V1, `Leg 1 metadata ...` for
V2, `Allocation metadata ...`); an allocation whose metadata adds up to more than 65,536 characters is refused rather
than cut. A V1 settlement's `cip-112/extra-executors` entry (Splice's `extraExecutorsMetaKey`: party IDs joined by
`,`) also gets an `Extra executors` line, shown as written, and the summary mentions them next to the executor: a
registry that implements token standard V2 reads a V1 allocation's executors as its executor followed by these, and
by default then needs the instrument admin and every executor to settle it, and every executor to cancel it. V2 has
no such key (its settlement names its `executors`; Splice's `isValidSettlementInfoV2` refuses the key in a V2
settlement's metadata), so there it is shown as any other entry.

## Fetching a registry's choice context

Registry actions need the registry's choice context and disclosed contracts, which the app fetches from the
registry's token-standard API (Splice's `transfer-instruction` v1 OpenAPI). For a transfer instruction's accept,
reject or withdraw:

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
`choiceContext: { choiceContextData, disclosedContracts }`. The DA Utility Registry's own actions use DA's endpoints
(for example `POST /api/utilities/v0/registry/mint/v0/offer/{cid}/choice-contexts/accept` and
`POST /api/utilities/v0/registry/burn/v0/request`). Pass their answer to `buildCntnRegistryCommand` (root entry,
browser-safe; canton-protocol's builder, with its refusals as `INVALID_SIGNING_REQUEST`), which builds every CNTN
action's one command exactly as node-sdk 0.0.301 does: see
[organizations](organizations.md#token-actions-over-client-built-submissions). A transfer and a burn request take
`requestedAt` (a `Date`, required): the builder reads no clock, so the app passes its own time.
