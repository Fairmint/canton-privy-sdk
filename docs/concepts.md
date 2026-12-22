# Concepts

The Canton and Privy words these docs use, and how to choose a wallet kind. Canton's own terms are defined in full in
its [glossary](https://docs.canton.network/overview/understand/glossary).

## Which wallet do I need?

Start from who approves a signature. One app can use several kinds behind one server.

| You want                                                                  | Wallet kind                     | Who approves each signature               | Setup beyond a user's login                             | Start at                                                           |
| ------------------------------------------------------------------------- | ------------------------------- | ----------------------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------ |
| Each user holds and approves their own assets                             | **User wallet**                 | The user, in your page's dialog           | None                                                    | [Browser quick start](../README.md#browser-quick-start)            |
| Your server acts with no person involved: a treasury, a bot, a payout job | **Server wallet**               | Your code (the wallet's `policy`)         | An authorization key and a Privy policy                 | [Server wallet](integration-guide.md#policy-managed-server-wallet) |
| Your server acts for a user who agreed to it once                         | **Delegated wallet**            | Your code, on the user's own wallet       | The same, and the user's grant                          | [Delegated wallets](privy-setup.md#delegated-wallets)              |
| Several people approve together: 2 of 3 directors                         | **Organization wallet**         | m of n members, each in their own browser | A key quorum, a Privy policy and a durable replay store | [Organizations](organizations.md)                                  |
| Users bring a Canton wallet they already have                             | **None: use a CIP-0103 wallet** | That wallet                               | This SDK is not involved                                | [CIP-0103](cip-0103.md)                                            |

If the user loses their Privy login, or your key leaks, what survives depends on the kind: read
[Recovery](recovery.md) before you choose.

## Canton

- **Participant** (participant node): the server that stores your parties' contracts and submits their transactions.
  On the Canton Network it is also called a **validator**. You run one, or a provider hosts one for you. This SDK talks
  to its **Ledger JSON API**.
- **Participant user**: an account on the participant, with a token and rights. Your server uses one (`userId`).
- **Synchronizer**: the service that orders transactions between participants. The Canton Network's public one is the
  Global Synchronizer. Submissions there cost **traffic**, paid by the participant.
- **Party**: an identity on the ledger that owns and signs. Its ID is `<hint>::<fingerprint>`: a public, permanent name
  you choose, and the fingerprint of its key.
- **External party**: a party whose key is held outside the participant, so the participant cannot sign for it. Every
  party this SDK creates is external, and its key is a Privy wallet's.
- **Topology**: the signed records that say which key a party has and which participant hosts it. Creating a party signs
  one.
- **Template, contract, choice**: Daml's class, instance and method. A command **creates** a contract from a template or
  **exercises** a choice on one.
- **DAR**: a compiled Daml package. It must be uploaded to your participant, and vetted there, before a command can use
  its templates.
- **Disclosed contract**: a contract a command needs that the user's party cannot see, attached to the submission.
- **Hashing scheme**: how a prepared transaction becomes the hash that is signed. V3 is the default
  ([supported versions](supported-versions.md#canton)).
- **Canton Coin** (CC, Amulet in code): the network's own token. **Splice** is the open source software behind it and
  the Global Synchronizer.

## Token and wallet standards

- **CIP**: a Canton Improvement Proposal, the network's standards.
- **CIP-56**: the [token standard](https://docs.canton.network/overview/reference/cip-0056). One set of interfaces to
  hold, transfer and allocate any token.
- **CIP-0103**: the dApp API, how a page talks to a wallet (`connect`, `prepareExecuteAndWait`). This SDK's
  **provider** speaks it, so dApp code written for one CIP-0103 wallet works with it.
- **Registry**: the service of a token's issuer. It answers the **choice context**: the extra data and disclosed
  contracts a token command needs.
- **CNTN**: in this SDK, the DA Utility Registry, Digital Asset's app for issuing tokens, and its actions: mint offers,
  burn requests and transfer pre-approvals. It appears in names such as `cntnRegistryPack`. The list
  `CNTN_TOKEN_ACTIONS` also holds the four CIP-56 transfer actions; `cntnRegistryPack` does not
  ([token standard](token-standard.md#packs-and-defaults)).

## Privy

- **Embedded wallet**: a wallet Privy creates for a signed-in user. This SDK uses those of chain type `canton`
  (Ed25519). Privy holds the key and signs hashes with it (**raw signing**).
- **Access token and identity token**: Privy's two signed statements about a user. The first says who is calling. The
  second also lists the user's wallets.
- **Authorization key**: your app's P-256 key. Privy asks for its signature before a wallet it owns can sign.
- **Key quorum**: a set of Privy users and keys, and a threshold. A wallet it owns signs only when the threshold is met.
- **Intent**: at Privy, a request waiting for a key quorum's approvals.

## This SDK

- **Signing intent**: what a signature would do, as data (`CantonPrivySigningIntent`). Your dialog shows it, and a
  server wallet's policy judges it. It is not a Privy intent.
- **Prepared operation**: one transaction or new party, ready to sign. It expires, after 5 minutes by default.
- **Binding token**: the server's sealed note that travels with a prepared operation. It proves the server prepared
  exactly this, for this party. Your `secret` seals it.
- **Replay store**: the record of operations already submitted, so none runs twice. The default one is in memory, for
  one process. Several instances need a shared one ([replay stores](replay-stores.md)).
- **Command policy** (`policy.commands`): your rules for what may be submitted. Anything not allowed is refused.
