# Signing boundary

What the browser can and cannot get prepared and executed for a Canton party, and what the backend checks before
anything reaches the ledger. It describes the code in `src/server/**` and `src/internal/**`; where this page and the code disagree, the code
wins and this page is wrong.

The model is a hostile browser: the page, its scripts and the transport can send anything. The backend
(`createCantonPrivyServer`) and the app's participant are trusted. Privy holds the key and signs the bytes it is given.
Server wallets and organizations call the same backend in process, so they pass the same checks.

On the user path the browser signs through Privy's `signRawHash` (`src/browser/user-seam.ts`), so a hostile page can
get the party's signature over any bytes, including a transaction hash or a topology multi-hash it chose. The backend
does not bound what is signed. It bounds what is prepared and executed through it: the binding token, the recomputed
hash and the replay claim. On the managed path (server wallets and organizations) signing happens on the server,
behind the server seam and the wallet's Privy authorization key, so the browser cannot ask for a raw signature.

Every refusal before the ledger carries `data.submitted: false`, except `-32002` (an expired or already-claimed
operation), whose outcome is unknown because an earlier request may have submitted it. A prepared transaction that is not the request's
also carries `category: "integrity"`.

## What the browser may hold and propose

| Item                                | The browser                                                                                                             | The backend                                                                                                                                                                                                                                                                                        |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Session                             | Sends its credentials in headers                                                                                        | `authenticate` reads the headers, never the body. A refusal or throw is 401 / 4100.                                                                                                                                                                                                                |
| Account (`partyId`, `publicKeyDer`) | Names it on every call                                                                                                  | The party's namespace must be the key's fingerprint, then `policy.account` must admit the pair (for a user, `assertPrivyIdentityLinkedCantonKey`). Every call is pinned to that account.                                                                                                           |
| `commandId`                         | Proposes it (1-255 characters, no surrounding space)                                                                    | Uses it as the operation's `requestId`. The transaction must carry it. The ledger deduplicates on it.                                                                                                                                                                                              |
| `command`                           | Proposes exactly one Ledger API command                                                                                 | The command policy (`policy.commands`, else `tokenStandardPolicy()`) must answer exactly `{ allow: true }`. Deny wins, and a throw denies.                                                                                                                                                         |
| `disclosedContracts`                | Proposes up to 100 (each blob at most 1,048,576 base64 characters, 2,097,152 in all; about 768 KiB and 1.5 MiB decoded) | The command policy judges them, and may refuse or replace them. See [Disclosed contracts](#disclosed-contracts).                                                                                                                                                                                   |
| `synchronizerId`                    | May propose one                                                                                                         | Else the disclosed contracts' one synchronizer, else the configured or the one connected synchronizer. The transaction must name it, or its physical form.                                                                                                                                         |
| `packageIdSelectionPreference`      | May propose one                                                                                                         | `allowChoices` and `tokenStandardPolicy` refuse any non-empty list.                                                                                                                                                                                                                                |
| `organization.ttlMs`                | May propose a lifetime                                                                                                  | From 1 second to `organization.maxTtlMs` (24 hours at most), after `policy.organization.actor` allowed the proposal.                                                                                                                                                                               |
| `actAs`, `readAs`                   | Cannot send them: the wire `prepare` has neither. The provider refuses any party but its own, then drops both.          | Passes only `partyId` to the ledger port. The shipped node-sdk port (`src/node-sdk/cip103-ledger.ts`) sends `actAs: [partyId]` and `readAs: []`, and a custom `CantonLedgerPort` must do the same (`src/server/backend/ports.ts`). `actAs` is checked in the transaction; `readAs` is not checked. |
| Hashing scheme, times               | Cannot propose them                                                                                                     | Chooses the scheme (`hashingSchemeVersion`) and the operation's lifetime.                                                                                                                                                                                                                          |
| Binding token                       | Holds it between `prepare` and `execute`                                                                                | HMAC-SHA256 under the server's `secret`, bound to the audience, the operation and request IDs, the party, the key, the hash and the expiry. A token the browser altered does not verify.                                                                                                           |
| Signature                           | Submits Privy's signature                                                                                               | Verifies it against the operation's key at `execute`, before the replay claim and the ledger.                                                                                                                                                                                                      |

## What the backend recomputes and checks

At `prepare` (`src/server/backend/prepare.ts`) everything below is checked before an operation is issued, so before
any approval or signature. At `execute` (`src/server/backend/execute.ts`) the binding token is checked again before
the replay claim, so a refused submission never uses the operation up.

| Check                 | At `prepare`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | At `execute`                                                                                                                                                                          |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hash                  | The participant must answer under the requested scheme. The backend recomputes the hash from the transaction bytes with `@fairmint/canton-protocol/transaction` (`src/internal/prepared-transaction.ts`), refuses a different or malformed participant hash, and issues its own. A transaction longer than a binding token is refused unread.                                                                                                                                                                                | The hash is recomputed from the bytes the token carries and must be the hash the party signed. A token prepared under another scheme is refused.                                      |
| `actAs`               | Exactly `[partyId]`: no other party, and no more than one.                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | The same, against the operation's party.                                                                                                                                              |
| Command ID            | The transaction's must be the request's.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | The same, against the token's.                                                                                                                                                        |
| Synchronizer          | The transaction's must be the resolved one, or its physical form (`<id>::<pv>-<serial>`).                                                                                                                                                                                                                                                                                                                                                                                                                                    | The same, against the operation's.                                                                                                                                                    |
| Times                 | `preparationTime` within the prepare call, widened by 5 minutes of clock skew (`CLOCK_SKEW_MS`). Under V3, a `maxRecordTime` is required, no later than requested and after `preparationTime`; the expiry is clamped to it and must leave a second to sign (`src/server/prepared-hash.ts`). The expiry is also clamped to a transfer's or burn request's `executeBefore` and to 5 minutes before a transfer's `requestedAt` is 24 hours old, and never exceeds 24 hours (`MAX_PREPARED_TTL_MS`, `src/internal/lifetime.ts`). | `preparationTime` within `[expiresAt - 24 h - skew, issuedAt + skew]`; under V3 a `maxRecordTime` no later than the expiry. The token's expiry is checked again after every await.    |
| Disclosed contracts   | The command policy's decision (see below). The ledger receives the policy's replacement list when it gave one.                                                                                                                                                                                                                                                                                                                                                                                                               | For an organization operation the command policy in force at `execute` decides again, on the list the token kept.                                                                     |
| Topology multi-hash   | For onboarding (`src/internal/party-topology.ts`): one canonical `PartyToParticipant` (v30 or v31) adding `hint::fingerprint` of the caller's key, threshold 1, hosted by this participant alone with `CONFIRMATION`, whose only key is the caller's with `NAMESPACE`, `PROTOCOL` and `PROOF_OF_OWNERSHIP`. Anything else is refused, including a second mapping or a namespace delegation. The backend recomputes the multi-hash of those bytes and issues its own. At most 4096 base64 characters.                         | `allocateParty` checks the same topology and multi-hash again before it allocates.                                                                                                    |
| Party and key binding | The account's namespace is its key's fingerprint, and `policy.account` admits it. The operation is issued for that party and key.                                                                                                                                                                                                                                                                                                                                                                                            | The submitted key and the operation's party and key must be the caller's account, and the signature must verify against the operation's key over its payload. Either refusal is 4100. |
| Replay                | None.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | One claim per operation in the replay store, after every check. The execute asks the ledger to deduplicate for at least the operation's lifetime plus 5 minutes.                      |

The user's browser checks the prepared operation the backend returns (audience, party, key, purpose, request ID, and
a lifetime within `maxPreparedTtlMs`) before `appConfirm`, and verifies Privy's signature against the party's key
before `execute`. It does not recompute the hash: the user approves the command the app sent, and trusts the backend
that the hash is that command's transaction. An organization member can check the hash in the browser with
`verifyCantonPrivyOrganizationTicket`, which recomputes it from the ticket's bytes and reads the transaction back as a
command.

## What a signature authorizes

This section is about what the backend will execute with a signature. It does not limit what a hostile page on the
user path can get signed (see above).

Through the backend, a signature over a prepared transaction's hash executes that one transaction, as the party, at
most once, until the operation expires. The hash covers the transaction's nodes and its metadata: the submitting party, the command ID, the
synchronizer, the preparation time, the input contracts and, under V3, the `maxRecordTime`.

A signature over a topology multi-hash authorizes the one `PartyToParticipant` mapping above, and nothing else.

The browser provider's `signMessage` signs only 64-8192 bytes of text without control characters, so through an honest
provider it is never a 32-byte transaction hash or a 34-byte multi-hash. That is the provider's domain separation for
honest apps (`src/provider/requests.ts`), not a backend check: a hostile page can call `signRawHash` directly.

Through the backend, a signature does not authorize:

- another transaction or another command: any change to the bytes changes the hash, and the backend executes only the
  bytes the token carries;
- acting as another party: `actAs` is exactly the party, and the party's namespace is its key's fingerprint;
- a second execution: the replay store and the ledger's deduplication accept it once;
- anything after the expiry: the binding token bounds it, and under V3 the synchronizer refuses it after
  `maxRecordTime`;
- authority over a disclosed contract (see below);
- what the approval prompt says: the prompt is the app's rendering of the command, and the signature covers the
  transaction's bytes.

## Disclosed contracts

The browser may pass disclosed contracts so the participant can use contracts the party cannot see. Each needs a
`contractId` and a `createdEventBlob`, and may carry `templateId` and `synchronizerId`; any other key is refused
(`parseCip103DisclosedContracts`, `src/internal/cip103.ts`). Both optional fields are the browser's claims. When the
browser names no synchronizer, the backend uses the disclosed contracts' one.

- The participant authenticates each `createdEventBlob` against its contract ID: a blob that is not the contract's is
  refused by the ledger. Disclosed contracts appear in the transaction's input contracts, which both hashing schemes
  cover (each contract's `createdAt` and the hash of its create node). The blob itself is not hashed, and the backend
  does not compare it.
- Disclosure grants no authority. It lets the participant read a contract; who may act is still decided by the Daml
  model's signatories and controllers, and the transaction acts as the party alone.
- **Expected templates per rule (D6).** Each command rule declares the template IDs it expects among the disclosed
  contracts (`disclosed`). `allowChoices` and `tokenStandardPolicy` refuse a disclosed contract of any other template,
  or one with no `templateId`, before the ledger: `prepare` answers `-32000`, `category: "not-allowed"`,
  `data.backendCode: "DISCLOSED_CONTRACT_REFUSED"`, `data.submitted: false`. At an organization's `execute` the
  refusal answers `4100` ("no longer allowed") with the same `backendCode`, `submitted: false`. The default token
  rules expect the choice-context templates of Canton Coin's registry and the DA Utility Registry
  (`AMULET_REGISTRY_DISCLOSURES`, `DA_UTILITY_REGISTRY_DISCLOSURES`); actions that disclose nothing expect none.
  `tokenStandardPolicy({ disclosedContracts })` replaces this check with the app's own (it receives the default check
  to reuse). The check narrows what a submission carries; it is not a security boundary: a package-id template
  matches on `Module:Entity`, so it does not pin the package, and the `templateId` is the browser's claim. The
  participant's authentication of the blob, and disclosure granting no authority, are what make disclosure safe.
- A command policy may instead answer `{ allow: true, replaceDisclosedContracts }`. The ledger then receives that list,
  parsed with the same bounds; an invalid one refuses the prepare (`-32603`, `submitted: false`). An organization's
  binding token keeps the caller's list, which the policy judges again at `execute`.

## Known limits

- **`readAs` is not hashed or checked.** It is not in the prepared transaction at all, only in the prepare request.
  The ledger port sets it: the shipped node-sdk port sends `readAs: []`, and the `CantonLedgerPort` contract requires
  it, but the backend cannot verify it. Nothing the browser sends reaches it.
- **Ledger effects are not compared with the approved command.** The backend binds the transaction's metadata to the
  request, but not its nodes, `mediatorGroup` or `transactionUuid`: the participant is trusted for what the
  transaction does. The signature covers the nodes, so a participant that changed them gets the changed transaction
  signed: the app trusts its own participant for this.
- **The record-time tolerance check is pending.** The 24-hour ceiling assumes the synchronizer accepts a transaction
  executed about 24 hours after its preparation. Until the live check confirms it, a lifetime near 24 hours is
  unverified; if it fails, `MAX_PREPARED_TTL_MS` and the times policy in `src/server/prepared-hash.ts` come down.
- **Under V2 the ledger does not bound the operation.** V2 signs no `maxRecordTime`, so the binding token alone
  bounds it. Configure `hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3"` for a ledger-enforced expiry.
- **Identity is the app's.** `authenticate` and `policy.account` decide who the caller is and which keys they own.

## Grant M1 negative tests

The grant's milestone 1 negative tests. The names are stable: renaming one changes this table. Run one with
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
