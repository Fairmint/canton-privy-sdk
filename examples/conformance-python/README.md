# canton-privy-rpc conformance server in Python

A `canton-privy-rpc` v1 backend in Python 3, standard library only, written from
[`docs/wire-spec.md`](../../docs/wire-spec.md). It shows that a backend in another language can implement the
server side, and the conformance runner checks it in CI. It is not published and not a production server.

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
- claim-once replay rejection, which also covers idempotency-key reuse;
- with `--onboarding`, [the party topology checks](../../docs/wire-spec.md#party-topology-checks): the strict decoding of
  the topology transaction, its comparison with the request, and Canton's multi-hash.

It fakes, as the spec allows for conformance:

- the participant: prepare, execute and the ledger-end read come from
  [`docs/vectors/ledger-fixtures/conformance.json`](../../docs/vectors/ledger-fixtures/conformance.json), by command
  ID;
- the participant's party calls, with `--onboarding`:
  [`docs/vectors/ledger-fixtures/parties.json`](../../docs/vectors/ledger-fixtures/parties.json). It keeps the parties it
  creates until the server stops;
- a prepared transaction's hash and metadata: a lookup in
  [`docs/vectors/prepared-transactions.json`](../../docs/vectors/prepared-transactions.json). A real backend
  recomputes both from the transaction bytes with its language's Canton hashing library.

It offers no organization operations, no active-contracts reads and no parties on several participants, and it has no
rate limiter. Without `--onboarding` it offers no party ops (`onboarding: false`).

## Run

The server reads its configuration (audience, network, secret, 4-second lifetime) from
[`docs/vectors/conformance.json`](../../docs/vectors/conformance.json). Its clock starts at the fixture epoch, so run
the runner within 5 minutes of starting it. Start it again before each run.

```bash
python3 examples/conformance-python/server.py --port 8788 &
npm run build
node scripts/conformance.mjs http://127.0.0.1:8788/rpc --onboarding off

python3 examples/conformance-python/server.py --port 8789 --onboarding &
node scripts/conformance.mjs http://127.0.0.1:8789/rpc --onboarding on
```

`test_topology.py` checks the topology decoder and the multi-hash alone, against
[`docs/vectors/topology.json`](../../docs/vectors/topology.json):

```bash
python3 examples/conformance-python/test_topology.py
```

`--vectors <dir>` reads the vectors from another directory.
