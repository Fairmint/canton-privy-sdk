# Security boundary

The application backend prepares and submits Canton work. Privy controls the signing key. This
package validates the envelope between them, but the integrating application remains responsible
for authentication, authorization, durable operation state, replay prevention, and Canton command
correctness.

## Required invariants

- Never send private keys, recovery material, or unrestricted raw-signing capability to the browser
  or application backend.
- Verify that a browser key belongs to the authenticated Privy identity before preparing work.
- Bind each operation to an audience, unique operation and request IDs, party, key fingerprint,
  synchronizer, exact payload bytes, issuance time, expiry, and backend-controlled token.
- Re-parse requests and receipts with the exported strict schemas; do not trust TypeScript types at
  a network boundary.
- Verify Ed25519 signatures over the exact prepared bytes and reject party/key mismatches.
- Store operation state durably and make submit handling idempotent. A timeout does not prove that a
  Canton command was not sequenced.
- Keep logs and error responses free of signatures, tokens, raw authorization material, and
  sensitive unvalidated context. Use `toSafeCantonPrivyError` at an external boundary.

## Browser signing

Browser signing must remain an explicit user approval for the described Canton action. Enforce an
expiry and abort/timeout path; a generic login signature must not be reused as Canton transaction
authorization. Selecting among multiple linked wallets requires an explicit, verified key match.

## Managed signing

Managed wallets permit unattended server-side signing and therefore require a narrow, audited
policy. Match the expected Privy user, wallet, chain, public key, party, operation purpose, and
business limits before calling the adapter. Treat recovery-required or ambiguous wallet state as a
hard failure, not a reason to create or substitute a key automatically.

Read [`src/browser.ts`](../src/browser.ts) and [`src/server.ts`](../src/server.ts) with the calling
application's threat model before deploying either flow.
