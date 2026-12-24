# Signing boundary

What the browser can get prepared and executed for a Canton party, and what the backend checks before anything
reaches the ledger. Read it to judge the trust model or to see what a refusal means. It describes `src/server/**` and
`src/internal/**`; where this page and the code disagree, the code wins.

The model is a hostile browser: the page, its scripts and the transport can send anything. The backend
(`createCantonPrivyServer`) and the app's participant are trusted. Privy holds the key and signs the bytes it is given.

```mermaid
flowchart LR
    subgraph U["Not trusted"]
        B["The page, its scripts<br/>and the network"]
    end
    subgraph T["Trusted"]
        S["Your backend<br/><i>authenticates, applies your policy,<br/>recomputes the hash, checks the signature</i>"]
        P["Your participant<br/><i>prepares and executes</i>"]
    end
    V["Privy<br/><i>holds the key, signs the bytes it is given</i>"]
    B -->|"command, then signature"| S
    S -->|"operation, hash, binding token"| B
    S <--> P
    B <-->|"sign this hash"| V
```

- **User path.** The browser signs through Privy's `signRawHash` (`src/browser/user-seam.ts`), so a hostile page can
  get the party's signature over any bytes, including a hash or multi-hash it chose. The backend does not bound what
  is signed. It bounds what is prepared and executed through it: the binding token, the recomputed hash and the
  replay claim.
- **Managed path** (server wallets and organizations). Signing happens on the server, behind the server seam and the
  wallet's Privy authorization key, so the browser cannot ask for a raw signature. These wallets call the same
  backend in process and pass the same checks.

Every refusal before the ledger carries `data.submitted: false`, except `-32002`: its outcome is unknown because an
earlier request may have submitted the operation. `execute` answers `-32002` without asking the ledger when the
operation expired or was already claimed, when the replay store cannot answer, and when the command policy refuses it
and the store does not declare [`shared: true`](replay-stores.md#when-to-set-shared-true). A prepared transaction that
is not the request's also carries `category: "integrity"`.

## What the browser may hold and propose

| Item                                | The browser                                                                                                             | The backend                                                                                                                                                                                                                                                                                    |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Session                             | Sends its credentials in headers                                                                                        | `authenticate` reads the headers, never the body. A refusal or throw is 401 / 4100.                                                                                                                                                                                                            |
| Account (`partyId`, `publicKeyDer`) | Names it on every call                                                                                                  | The party's namespace must be the key's fingerprint, then `policy.account` must admit the pair (for a user, `assertPrivyIdentityLinkedCantonKey`). Every call is pinned to that account.                                                                                                       |
| `commandId`                         | Proposes it (1-255 characters, no surrounding space)                                                                    | Uses it as the operation's `requestId`. The transaction must carry it. The ledger deduplicates on it, for a [limited time](wire-spec.md#times-expiry-clock-skew-and-deduplication).                                                                                                            |
| `commands`                          | Proposes 1 to 32 Ledger API commands, one transaction                                                                   | The command policy (`policy.commands`, else `tokenStandardPolicy()`) must answer `allow: true` for all of them together, at `prepare` and again at `execute`. Deny wins, and a throw denies.                                                                                                   |
| `disclosedContracts`                | Proposes up to 100 (each blob at most 1,048,576 base64 characters, 2,097,152 in all; about 768 KiB and 1.5 MiB decoded) | The command policy judges them, and may refuse or replace them. See [Disclosed contracts](#disclosed-contracts).                                                                                                                                                                               |
| `synchronizerId`                    | May propose one                                                                                                         | Else the disclosed contracts' one synchronizer, else the configured or the one connected synchronizer. The transaction must name it, or its physical form.                                                                                                                                     |
| `packageIdSelectionPreference`      | May propose one                                                                                                         | `allowChoices` and `tokenStandardPolicy` refuse any non-empty list.                                                                                                                                                                                                                            |
| `organization.ttlMs`                | May propose a lifetime                                                                                                  | From 1 second to `organization.maxTtlMs` (24 hours at most), after `policy.organization.actor` allowed the proposal.                                                                                                                                                                           |
| `actAs`, `readAs`                   | Cannot send them: the wire `prepare` has neither. The provider refuses any party but its own, then drops both.          | Passes only `partyId` to the ledger port. The built-in ledger port (`src/server/ledger/ports.ts`) sends `actAs: [partyId]` and `readAs: []`, and a custom `CantonLedgerPort` must do the same (`src/server/backend/ports.ts`). `actAs` is checked in the transaction; `readAs` is not checked. |
| Hashing scheme, times               | Cannot propose them                                                                                                     | Chooses the scheme (`hashingSchemeVersion`) and the operation's lifetime.                                                                                                                                                                                                                      |
| Binding token                       | Holds it between `prepare` and `execute`                                                                                | HMAC-SHA256 under the server's `secret`, bound to the audience, the operation and request IDs, the party, the key, the hash and the expiry. A token the browser altered does not verify. `previousSecrets` (3 at most) still verify, never issue.                                              |
| Signature                           | Submits Privy's signature                                                                                               | Verifies it against the operation's key at `execute`, before the replay claim and the ledger.                                                                                                                                                                                                  |

## What the backend recomputes and checks

Everything in the `prepare` column is checked before an operation is issued, so before any approval or signature
(`src/server/backend/prepare.ts`). At `execute` (`src/server/backend/execute.ts`) the binding token, the signature and
the transaction are checked again before the replay claim, so a submission refused there does not use the operation up.
A command policy that refuses at `execute` does: the operation is claimed first, which closes it in that replay store
for good. Unless the answer carries `submitted: false`, an earlier send may have executed it, so [look the outcome
up](outcomes.md) before you prepare it again. An organization's operation stays
unclaimed when its policy refuses.

| Check                 | At `prepare`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | At `execute`                                                                                                                                                                             |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hash                  | The participant must answer under the requested scheme. The backend recomputes the hash from the transaction bytes with `@fairmint/canton-protocol/transaction` (`src/internal/prepared-transaction.ts`), refuses a different or malformed participant hash, and issues its own. A transaction longer than a binding token is refused unread.                                                                                                                                                                                                                                                    | The hash is recomputed from the bytes the token carries and must be the hash the party signed. A token prepared under another scheme is refused (`HASHING_SCHEME_CHANGED`).              |
| `actAs`               | Exactly `[partyId]`: no other party, and no more than one.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | The same, against the operation's party.                                                                                                                                                 |
| Command ID            | The transaction's must be the request's.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | The same, against the token's.                                                                                                                                                           |
| Synchronizer          | The transaction's must be the resolved one, or its physical form (`<id>::<pv>-<serial>`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | The same, against the operation's.                                                                                                                                                       |
| Times                 | `preparationTime` within the prepare call, widened by 5 minutes of clock skew (`CLOCK_SKEW_MS`). Under V3 or V4, a `maxRecordTime` is required, no later than requested and after `preparationTime`; the expiry is clamped to it and must leave a second to sign (`src/server/prepared-hash.ts`). The expiry is also clamped to a transfer's or burn request's `executeBefore` and to 5 minutes before a transfer's `requestedAt` is 24 hours old, and never exceeds 24 hours (`MAX_PREPARED_TTL_MS`, `src/internal/lifetime.ts`).                                                               | `preparationTime` within `[expiresAt - 24 h - skew, issuedAt + skew]`; under V3 or V4 a `maxRecordTime` no later than the expiry. The token's expiry is checked again after every await. |
| External calls        | Under V4, every external call the transaction makes (any exercise node, in node order) is read from the hashed bytes and returned with the operation as `externalCalls`, signed in the binding token, so the approval shows each one. More than 32 calls, or a value over 8 KiB, is refused (`src/internal/prepared-transaction.ts`).                                                                                                                                                                                                                                                            | Read again from the token's transaction and compared with the operation's; a difference is refused.                                                                                      |
| Disclosed contracts   | The command policy's decision (see below). The ledger receives the policy's replacement list when it gave one.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | The command policy in force at `execute` decides again, on the commands and list the token kept.                                                                                         |
| Topology multi-hash   | For onboarding (`src/internal/party-topology.ts`): one canonical `PartyToParticipant` (v30 or v31) adding `hint::fingerprint` of the caller's key, hosted by this participant alone with `CONFIRMATION` at threshold 1, or by exactly the participants, permissions and threshold of the server's `partyHosting`, whose only key is the caller's with `NAMESPACE`, `PROTOCOL` and `PROOF_OF_OWNERSHIP`. Anything else is refused, including a second mapping or a namespace delegation. The backend recomputes the multi-hash of those bytes and issues its own. At most 4096 base64 characters. | `allocateParty` checks the same topology and multi-hash again before it allocates, against the `partyHosting` in force then.                                                             |
| Party and key binding | The account's namespace is its key's fingerprint, and `policy.account` admits it. The operation is issued for that party and key.                                                                                                                                                                                                                                                                                                                                                                                                                                                                | The submitted key and the operation's party and key must be the caller's account, and the signature must verify against the operation's key over its payload. Either refusal is 4100.    |
| Replay                | None.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | One claim per operation in the replay store, after every check. The execute asks the ledger to deduplicate for at least the operation's lifetime plus 5 minutes.                         |

In the browser, the user's session checks the prepared operation the backend returns (audience, party, key, purpose,
request ID, and a lifetime within `maxPreparedTtlMs`) before `appConfirm`. It verifies Privy's signature against the
party's key before `execute`. It does not recompute the hash: the user approves the command the app sent (and, under
V4, the external calls the backend read from the transaction) and trusts the backend that the hash is that
transaction's. An organization member can recompute it with `verifyCantonPrivyOrganizationTicket`, which reads the
ticket's bytes back as a command.

## What a signature authorizes

This section is about what the backend will execute with a signature. It does not limit what a hostile page on the
user path can get signed.

Through the backend, a signature over a prepared transaction's hash executes that one transaction, as the party, at
most once, until the operation expires. The hash covers the transaction's nodes and its metadata: the submitting
party, the command ID, the synchronizer, the preparation time, the input contracts, under V3 and V4 the
`maxRecordTime`, and under V4 the results of its external calls.

A signature over a topology multi-hash authorizes the one `PartyToParticipant` mapping above, and nothing else.

The browser provider's `signMessage` signs only 64-8192 bytes of text without control characters, so through an honest
provider it is never a 32-byte transaction hash or a 34-byte multi-hash. That is the provider's domain separation for
honest apps (`src/provider/requests.ts`), not a backend check: a hostile page can call `signRawHash` directly.

Through the backend, a signature does not authorize:

- another transaction or command: any change to the bytes changes the hash, and the backend executes only the bytes
  the token carries;
- acting as another party: `actAs` is exactly the party, and the party's namespace is its key's fingerprint;
- a second execution: the replay store and the ledger's deduplication accept it once. This covers one prepared
  operation. Preparing the same `commandId` again gives another transaction and another operation, which needs its own
  signature and can execute too ([when the outcome is unknown](outcomes.md));
- anything after the expiry: the binding token bounds it, and under V3 or V4 the synchronizer refuses it after
  `maxRecordTime`;
- authority over a disclosed contract (see below);
- what the approval prompt says: the prompt is the app's rendering of the command, and the signature covers the
  transaction's bytes.

## Disclosed contracts

The browser may pass disclosed contracts so the participant can use contracts the party cannot see. Each needs a
`contractId` and a `createdEventBlob`, and may carry `templateId` and `synchronizerId`. Any other key is refused
(`parseCip103DisclosedContracts`, `src/internal/cip103.ts`). Both optional fields are the browser's claims. When the
browser names no synchronizer, the backend uses the disclosed contracts' one.

- **The blob is authenticated.** The participant checks each `createdEventBlob` against its contract ID, and the ledger
  refuses a blob that is not the contract's. Disclosed contracts appear in the transaction's input contracts, which both
  hashing schemes cover (each contract's `createdAt` and the hash of its create node). The blob itself is not hashed,
  and the backend does not compare it.
- **Disclosure grants no authority.** It lets the participant read a contract. Who may act is still decided by the
  Daml model's signatories and controllers, and the transaction acts as the party alone.
- **Templates are checked per rule.** Each command rule lists the templates it expects among the disclosed contracts
  (`disclosed`). `allowChoices` and `tokenStandardPolicy` refuse a disclosed contract of any other template, or one with
  no `templateId`, before the ledger. To accept another registry's, name them in
  [`tokenStandardPolicy({ disclosed })`](token-standard.md#other-registries). `prepare` answers `-32000`,
  `category: "not-allowed"`, `data.backendCode: "DISCLOSED_CONTRACT_REFUSED"`, `data.submitted: false`. At an
  organization's `execute` the refusal answers `4100` ("no longer allowed") with the same `backendCode` and
  `submitted: false`.
- **The template check is not a security boundary.** It narrows what a submission carries. The `templateId` is the
  browser's claim, and a package-id template matches on `Module:Entity`, so it does not pin the package. Name
  templates by package name (`#name:Module:Entity`) in your own code. What makes disclosure safe is the participant's
  authentication of the blob and disclosure granting no authority.
- **A policy may replace the list.** It answers `{ allow: true, replaceDisclosedContracts }`, and the ledger then
  receives that list, parsed with the same bounds. An invalid one refuses the prepare (`-32603`, `submitted: false`).
  An organization's binding token keeps the caller's list, which the policy judges again at `execute`.

Which templates each token action expects (the default token rules expect the choice-context templates of Canton Coin's
registry and the DA Utility Registry; actions that disclose nothing expect none), and the `disclosedContracts` hook that
replaces the check at `prepare`, are in [Token standard](token-standard.md#the-disclosedcontracts-hook).

## What the user sees

On the user path the app's dialog is the only consent: Privy's `signRawHash` shows nothing. The text comes from
`describeCantonPrivySigningIntent`, which `createCantonPrivyConfirmQueue` and `useConfirmQueue` call for every
transaction.

Below is the whole prompt for a Canton Coin transfer as `@canton-network/wallet-sdk` 1.7.0 builds it (`token.v1.transfer.create` with
the instrument `Amulet`, Scan as its registry): `alice` sends 25.0 to `bob` with the memo `dinner`, and the backend gave
the operation five minutes. It is the fixture `v1.transfer.amulet` in
`test/fixtures/token-standard/da-wallet-sdk-1.7.0.json`, built by wallet-sdk's own code with a canned Scan answer; every
party, contract ID and amount is fake. `test/unit/core/what-the-user-sees.test.ts` checks this text against the
describer, so it changes only with the code.

The describer returns the title `Send tokens`, the button text `Send` (`buttonText`) and the description below
(`description`). The confirm queue passes the dialog only `title` and `lines`: the labelled lines, without the first
sentence. The app's dialog chooses its own button (the integration guide's shows `Approve`). An app that calls
`describeCantonPrivySigningIntent` itself can show the sentence and `buttonText` as well. The description:

```text
Send 25.0 of instrument "Amulet" to bob::12203333333333333333333333333333333333333333333333333333333333333333.

Action: Send tokens
Amount: 25.0
Instrument: Amulet
Instrument admin: dso::12205555555555555555555555555555555555555555555555555555555555555555
From: you
To: bob::12203333333333333333333333333333333333333333333333333333333333333333
Memo: dinner
Requested at: 2026-11-20T11:59:00.000Z
Offer expires: 2026-11-21T12:00:00.000Z
Factory: 00eaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaea
Input holdings: 00c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1
Choice context: {"amulet-rules":{"tag":"AV_ContractId","value":"00aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae"},"open-round":{"tag":"AV_ContractId","value":"00afafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafaf"},"external-party-config-state":{"tag":"AV_ContractId","value":"00ecececececececececececececececececececececececececececececececec"}}
Disclosed contract 1: {"contractId":"00aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae","templateId":"#splice-amulet:Splice.AmuletRules:AmuletRules","synchronizerId":"fixture-synchronizer::12207777777777777777777777777777777777777777777777777777777777777777"}
Disclosed contract 2: {"contractId":"00afafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafaf","templateId":"#splice-amulet:Splice.Round:OpenMiningRound","synchronizerId":"fixture-synchronizer::12207777777777777777777777777777777777777777777777777777777777777777"}
Disclosed contract 3: {"contractId":"00ecececececececececececececececececececececececececececececececec","templateId":"#splice-amulet:Splice.ExternalPartyConfigState:ExternalPartyConfigState","synchronizerId":"fixture-synchronizer::12207777777777777777777777777777777777777777777777777777777777777777"}
Disclosed contract 4: {"contractId":"00eaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaeaea","templateId":"#splice-amulet:Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules","synchronizerId":"fixture-synchronizer::12207777777777777777777777777777777777777777777777777777777777777777"}
Party: alice::12204444444444444444444444444444444444444444444444444444444444444444
Expires: 2026-11-20T12:05:00.000Z
```

Where each line comes from:

- **The command** (the `TransferFactory_Transfer` argument the command policy read and allowed): the summary, `Amount`,
  `Instrument`, `Instrument admin`, `From`, `To`, `Memo` (the `splice.lfdecentralizedtrust.org/reason` metadata),
  `Requested at`, `Offer expires` (`executeBefore`), `Factory` (the contract exercised) and `Input holdings`. The
  signing party is written `you`. The transfer is described only when `expectedAdmin` is the instrument's admin;
  otherwise the command is shown as raw JSON.
- **The registry's choice context** (`extraArgs.context`, part of the signed command): `Choice context`, in full and
  uninterpreted. Here Scan names the DSO's `AmuletRules`, the open mining round and the external-party config state.
- **The submission**: one `Disclosed contract` line per disclosed contract (its contract ID, and the `templateId` and
  `synchronizerId` the caller claimed), then `Party` and `Expires`, the prepared operation's expiry.
- **External calls** (hashing scheme V4 only): none here. See [External calls](#external-calls).
- **Known contracts**: not used by a transfer, whose command carries every fact. An accept, reject or withdraw
  needs them: see [Accepting a transfer](#accepting-a-transfer).

What the user does not see:

- **That `Amulet` is Canton Coin.** The prompt names the instrument and its admin party. The SDK names no registry and
  does not check that the admin is the network's DSO party. The default policy does not restrict the instrument or its
  admin; an app that should send only some checks the admin in its own command policy.
- **The ledger effects.** The prompt describes the command, not the transaction the participant prepared: the holdings
  consumed, the change, the fees, and whether the transfer completes now or waits as an offer for the receiver (Scan
  chose an offer here; that choice is not in the command). The backend does not compare the transaction's nodes with
  the approved command (see [Known limits](#known-limits)).
- **The hash.** The browser does not recompute it. The user approves the command and trusts the backend that the hash
  is that command's transaction.
- **`readAs`, the command ID and the disclosed contracts' blobs.** `readAs` is set by the ledger port and is not in the
  prepared transaction. The command ID only deduplicates. The participant authenticates each blob against the contract
  ID shown.

### Accepting a transfer

Always pass `knownContracts`, with the offers your app read from the ledger. The command that accepts an offer names
only the offer's contract ID, so without them the user is asked to accept something the prompt cannot describe.

The title is `Accept transfer offer` and the button text `Accept`. Both prompts below are for the fixture
`v1.transfer-instruction.accept` of the same file, which `bob` signs. Without `knownContracts`:

```text
Accept a transfer offer.

Action: Accept transfer offer
Offer: 00f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1
Choice context: {"fixture/transfer-instruction-v1-accept":{"tag":"AV_ContractId","value":"000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"}}
Disclosed contract 1: {"contractId":"000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c","templateId":"#fixture-registry:Fixture.Registry:Rules","synchronizerId":"fixture-synchronizer::12207777777777777777777777777777777777777777777777777777777777777777"}
Party: bob::12203333333333333333333333333333333333333333333333333333333333333333
Expires: 2026-11-20T12:05:00.000Z
```

With `knownContracts` holding that offer in `transferOffers.incoming`:

```text
Accept 25.0 of instrument "Amulet" from alice::12204444444444444444444444444444444444444444444444444444444444444444.

Action: Accept transfer offer
Amount: 25.0
Instrument: Amulet
Instrument admin: dso::12205555555555555555555555555555555555555555555555555555555555555555
From: alice::12204444444444444444444444444444444444444444444444444444444444444444
To: you
Memo: dinner
Offer: 00f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1
Choice context: {"fixture/transfer-instruction-v1-accept":{"tag":"AV_ContractId","value":"000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"}}
Disclosed contract 1: {"contractId":"000c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c","templateId":"#fixture-registry:Fixture.Registry:Rules","synchronizerId":"fixture-synchronizer::12207777777777777777777777777777777777777777777777777777777777777777"}
Party: bob::12203333333333333333333333333333333333333333333333333333333333333333
Expires: 2026-11-20T12:05:00.000Z
```

- **When the details appear.** Only when an offer has the command's contract ID and the signing party is its receiver.
  Any other list gives the first prompt. A reject works the same way, with the title `Reject transfer offer` and the
  button `Reject`. A withdraw (`Withdraw transfer offer`, `Withdraw`) looks in `transferOffers.outgoing` for an
  offer whose sender is the signing party.
- **Where they come from.** `Amount`, `Instrument`, `From`, `To` and `Memo` are the app's own read of the
  ledger. They are not in the signed command, and the SDK does not check them.

### Creating a party

The title is `Create Canton party` and the button text `Create party`. By default the party is on the server's own
participant alone, and the prompt has two lines after the action:

```text
Create a Canton party controlled by this wallet's key.

Action: Create Canton party
Party: alice::12204444444444444444444444444444444444444444444444444444444444444444
Party hint: alice
```

The party ID and its hint are public and permanent on the ledger. The prompt names no host. When the server creates
parties on several participants, it does: see [A new party's hosts](#a-new-partys-hosts).

### External calls

Under hashing scheme V4 (protocol version 36 or later) an exercise can call an extension service of the participant,
and the transaction carries the call's result. External calls currently need a dev-protocol synchronizer (see
[supported-versions.md](supported-versions.md#v4-and-external-calls)); the SDK shows them whenever a transaction makes
them.

The command does not say so, so the backend reads every call from the transaction it hashed. The prompt shows each one
after the command's lines and before the submission's, in full and uninterpreted. The summary ends with "The
transaction also makes 1 external call to the participant's extensions, shown below; the wallet does not interpret
them." For the call Canton 3.6.4 recorded in Digital Asset's `v4-external-call` vector the lines are:

```text
External call 1 of 1: Function "echo" of extension "test-extension"
External call 1 config: 00ff
External call 1 input: deadbeef
External call 1 output: 594614b441f946abf428c0a0d1c2dbb5b648f65af9a5b9bdad3a38d22a3fc2d7
```

The bytes are lowercase hex, `(empty)` when there are none. More than 32 calls, or a `config`, `input` or `output` over
16,384 hex characters (an ID over 256 characters), refuses the approval rather than shortening it, as for every other
value. An app's describer may word its own lines as it likes (even `External call`), but the SDK still adds these lines
itself after the app's, for every call. What a call does, and whether its output is right, is the extension's: the
wallet shows what the transaction states.

The server's `externalCalls` option limits which calls get as far as the prompt:

- `"refuse"` refuses a transaction that makes any.
- `{ allowExtensions: [...] }` refuses one that calls an extension not listed (matched exactly by `extensionId`).

A command policy cannot do this, since it runs before the participant prepares the transaction. `prepare` refuses
before anything is signed (`-32000`, `category: "not-allowed"`, `data.backendCode: "EXTERNAL_CALL_REFUSED"`,
`data.submitted: false`). `execute` checks again, under the option in force then, before the replay claim. Neither
answer quotes the call.

### A new party's hosts

A party's topology names every participant that hosts it, and how many of them must confirm each of its transactions.
Signing the topology accepts all of them, so the prompt shows one `Host` line for each, with its full UID, then
`Confirmations needed`. For a party on three participants, two of which must confirm:

```text
Create a Canton party controlled by this wallet's key.

Action: Create Canton party
Party: alice::12204444444444444444444444444444444444444444444444444444444444444444
Party hint: alice
Host: operator-one::1220a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1 confirms
Host: operator-two::1220b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2 confirms
Host: operator-three::1220c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3 confirms
Confirmations needed: 2 of 3
```

| Permission     | The line says                          | Counts as confirming |
| -------------- | -------------------------------------- | -------------------- |
| `CONFIRMATION` | confirms                               | Yes                  |
| `OBSERVATION`  | observes only                          | No                   |
| `SUBMISSION`   | can act for this party without its key | Yes                  |

When one confirmation is enough and several hosts confirm, `Confirmations needed` adds that any one of them can confirm
for the party alone.

The lines come from `intent.hosting`. A standalone signer's `signTopology` reads it from the bytes it signs, never from
the caller's `expected`, and refuses an `expected.threshold` above the number of hosts that confirm. An app with its own
prompt or policy must show or check `intent.hosting` itself.

With the server's `partyHosting` option, the backend reads the hosts from the topology it hashed and returns them with
the operation as `hosting`, signed in the binding token. The browser shows them. It never sees the topology, so it trusts
the backend for them, as it does for a transaction's external calls. Without the option the party is on the server's own
participant alone, and the intent carries no `hosting`.

An organization's member does not have to trust the backend. `verifyCantonPrivyOrganizationTicket` reads the hosts from
the ticket's topology, always lists them, and compares them with the `participantUid` or the `partyHosting` the member's
own app pins. It takes exactly one of the two. Keep the pinned value in the app's own configuration, never in what the
server sends with the ticket.

## Known limits

- **`readAs` is not hashed or checked.** It is not in the prepared transaction, only in the prepare request. The
  ledger port sets it: the built-in port sends `readAs: []`, and the `CantonLedgerPort` contract requires it,
  but the backend cannot verify it. Nothing the browser sends reaches it.
- **Ledger effects are not compared with the approved command.** The backend binds the transaction's metadata to the
  request, but not its nodes, `mediatorGroup` or `transactionUuid`. The participant is trusted for what the
  transaction does: the signature covers the nodes, so a participant that changed them gets the changed transaction
  signed.
- **The network's record-time tolerance bounds the lifetime.** The 24-hour ceiling assumes the synchronizer accepts a
  transaction executed up to 24 hours after its preparation (`preparationTimeRecordTimeTolerance`, which Splice sets
  to 24 hours by default). On a network with a shorter tolerance, keep lifetimes under it. The SDK reports both
  refusals below as `-32003` (rejected: this submission did not execute, so prepare again unless an earlier send of the
  same payment is still unknown). The LocalNet record-time check (`demo/scripts/localnet-record-time.ts`,
  [CONTRIBUTING.md](../CONTRIBUTING.md#live-checks))
  lowers the tolerance to 180 seconds to show the mechanism, not what a given network runs:
  - a late approval executes inside the tolerance, and the ledger refuses it outside
    (`LOCAL_VERDICT_PREPARATION_TIME_OUT_OF_BOUND`);
  - under V3/V4 the ledger refuses one past the signed `maxRecordTime` (`LOCAL_VERDICT_MAX_RECORD_TIME_EXCEEDED`),
    whatever the backend's clock says.
- **The ledger enforces the expiry by default.** The server prepares under V3 unless configured otherwise, so every
  transaction signs the operation's expiry as its `maxRecordTime` and the synchronizer refuses it after that.
  `hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2"` is opt-in, for a synchronizer older than protocol version 35.
  V2 signs no `maxRecordTime`, so the ledger does not bound the operation: the binding token alone does.
- **External calls are shown, not interpreted.** The SDK does not know what an extension does. By default it does not
  limit which extensions a transaction may call: the `externalCalls` option refuses every call or allows listed
  extensions only (not functions). A command policy cannot see calls at `prepare`; the app's managed-wallet policy
  receives them in `intent.prepared.externalCalls`.
- **Identity is the app's.** `authenticate` and `policy.account` decide who the caller is and which keys they own.
- **The prompt's words are the app's to choose.** An app describer may describe any exercise or create command, a token
  transfer included, and its prompt takes precedence over the SDK's own. The SDK enforces no boundary on what an app
  tells its users: the title, button, labels and values may be any text in any language, refused only when empty or
  holding a hidden or control character. The SDK keeps its own output complete: every value is shown losslessly (a value
  too large to show in full refuses the approval), and its own lines (the template, an exercise's choice and contract,
  external calls, the submission, the party and the expiry) are added after the app's.
  See [Describing app choices](token-standard.md#describing-app-choices).

## Negative tests

The signing boundary's negative tests. The names are stable: renaming one changes this table. Run one with
`npx vitest run <file> -t "<name>"`.

| Case                                       | File                                     | Test                                                                                                 |
| ------------------------------------------ | ---------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Wrong linked key                           | `test/unit/server/handler.test.ts`       | refuses a key that is not linked to the caller's identity with 4100                                  |
| Wrong linked key                           | `test/integration/index.test.ts`         | rejects an unlinked key, and a missing identity                                                      |
| Wrong linked key                           | `test/integration/index.test.ts`         | refuses another chain, a wallet that is not Privy's embedded one, or another key's address           |
| Party fingerprint mismatch                 | `test/integration/cip103.test.ts`        | refuses callers that do not own the claimed account                                                  |
| Party fingerprint mismatch                 | `test/integration/cip103.test.ts`        | refuses a party, network or wallet the provider cannot serve                                         |
| Party fingerprint mismatch                 | `test/integration/index.test.ts`         | refuses a canton wallet whose address is not exactly its key's fingerprint, before any signature     |
| Payload substitution                       | `test/integration/cip103.test.ts`        | refuses execute when a transport substitutes the prepared transaction                                |
| Payload substitution                       | `test/integration/cip103.test.ts`        | signs nothing when the backend returns a different operation                                         |
| Payload substitution                       | `test/unit/server/prepared-hash.test.ts` | refuses a participant's hash of another transaction (a substituted transaction)                      |
| Payload substitution                       | `test/unit/server/prepared-hash.test.ts` | refuses to execute an operation whose binding token carries another transaction than the hash signed |
| Managed path without the authorization key | `test/integration/index.test.ts`         | refuses onboarding with no authorization key, creating no wallet and allocating nothing              |
| Managed path without the authorization key | `test/integration/cip103.test.ts`        | refuses a wallet with no authorization key, before Privy, without leaking it                         |
