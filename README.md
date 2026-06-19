# canton-privy-sdk

Reusable TypeScript helpers for integrating Privy Solana wallets with Canton
external signing flows.

The package keeps the approval boundary explicit:

- derive Canton public key fingerprints and Solana addresses without a node call
- adapt Privy Solana `signMessage` prompts to Canton transaction hash signing
- build canonical user-approval messages for backend authorization checks
- verify that a submitted public key belongs to a linked Privy Solana wallet
- normalize common Canton wallet responses for browser UIs

It does not create Canton backend clients, hold private keys, or perform
unattended signing.

```ts
import {
  createSolanaPrivyCantonWalletCandidate,
  deriveCantonEd25519PublicKeyFingerprint,
} from "canton-privy-sdk";

const candidate = createSolanaPrivyCantonWalletCandidate(wallet, signMessage);

const publicKeyFingerprint = deriveCantonEd25519PublicKeyFingerprint(
  candidate.publicKeyBase64,
);

const signatureBase64 = await candidate.signHashHex(
  preparedTransactionHashHex,
  {
    title: "Approve Canton transaction",
    description: "Sign the prepared Canton transaction hash.",
  },
);
```

See the GitHub wiki for integration guidance and API notes.
