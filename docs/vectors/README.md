# Test vectors

JSON test vectors generated from the test suite by `scripts/docs-vectors.mjs`.

The entries of `prepared-transactions.json` whose `source` names Digital Asset's wallet tx-hashing vectors come from
[canton-network/wallet](https://github.com/canton-network/wallet) and stay under the Apache License 2.0
([LICENSE-APACHE-2.0](LICENSE-APACHE-2.0)). So do the entries of `topology.json` whose `id` starts with
`digital-asset-`: their transactions and multi-hashes come from that repository's
[tx-visualizer](https://github.com/canton-network/wallet/tree/91627a6901d6360426b8169f3a7e0d2b3f994c4a/core/tx-visualizer/src)
(Copyright Digital Asset (Switzerland) GmbH and/or its affiliates). The rest of this directory is under this repository's license.

The keys of `conformance.json` are throwaway test keys made for these vectors, with public seeds (`01` repeated, `02`
repeated and so on). The parties of `party-envelopes.json` and `ledger-fixtures/parties.json` exist on no network. Their
signatures are real ones by the key `carol`, unless a note names another key. Never use one of these keys for anything else.
