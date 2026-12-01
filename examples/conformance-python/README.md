# canton-privy-rpc conformance server in Python

A `canton-privy-rpc` v1 backend in Python 3, standard library only, written from
[`docs/wire-spec.md`](../../docs/wire-spec.md) alone. It shows that a backend in another language can implement the
server side, and the conformance runner checks it in CI. Private: it is not published and is not a production server.

## What it computes and what it fakes

It computes, as the spec requires:

- the configuration `GET`;
- envelope validation (method, size, content type, JSON, op, `protocol`, `version`, unknown fields, params) with the
  spec's codes, HTTP statuses and `data.submitted`;
- account checks (key encodings, the Canton fingerprint, the party namespace);
- the binding token: issue and verify, HMAC-SHA256 over `cpb1.<body>`, base64url;
- the operation ID (`stableId("op", ...)`), expiry, the 30-second issue-time check and the 5-minute clock-skew window
  on the transaction's `preparationTime`;
- Ed25519 signature verification (RFC 8032, in pure Python);
- claim-once replay rejection, which also covers idempotency-key reuse.

It fakes, as the spec allows for conformance:

- the participant: prepare, execute and the ledger-end read come from
  [`docs/vectors/ledger-fixtures/conformance.json`](../../docs/vectors/ledger-fixtures/conformance.json), by command
  ID;
- the Canton hash and the transaction's metadata: a lookup in
  [`docs/vectors/prepared-transactions.json`](../../docs/vectors/prepared-transactions.json). A real backend
  recomputes both from the transaction bytes with its language's Canton hashing library.

It offers no party onboarding (`onboarding: false`), no organization operations and no active-contracts reads, and it
has no rate limiter.

## Run

The server reads its configuration (audience, network, secret, 4-second lifetime) from
[`docs/vectors/conformance.json`](../../docs/vectors/conformance.json). Its clock starts at the fixture epoch, so run
the runner within 5 minutes of starting it.

```bash
python3 examples/conformance-python/server.py --port 8788 &
npm run build
node scripts/conformance.mjs http://127.0.0.1:8788/rpc
```

`--vectors <dir>` reads the vectors from another directory.
