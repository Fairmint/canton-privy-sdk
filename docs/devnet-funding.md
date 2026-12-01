# DevNet funding

A user's external party needs Canton Coin (CC) to send, and the validator hosting it needs traffic to submit its
transactions. This page lists the DevNet sources this repository uses, and marks what it has not verified.

On MainNet none of this applies: there is no tap, and CC comes from a real transfer. Never reuse DevNet keys there.

## CC to a user's party

### 1. The DevNet tap, signed by the user (what the reference uses)

Splice's `AmuletRules` on DevNet and LocalNet has the choice `AmuletRules_DevNet_Tap`, which creates CC for a receiver.
`examples/devnet-reference` uses it as the grant's "receive CC" step:

1. The backend builds the command with DA's wallet-sdk: `sdk.amulet.tap(partyId, amount)` returns
   `[command, disclosedContracts]`. It reads `AmuletRules` and the open mining round from Scan (`SCAN_API_URL`). It
   signs and submits nothing.
2. The page submits it through its CIP-0103 provider (`prepareExecuteAndWait`). The user approves it, and the user's
   Privy wallet signs it as the receiving party.
3. The default command policy refuses `AmuletRules_DevNet_Tap`. The reference adds an explicit rule
   (`devnetTapRule` in `examples/devnet-reference/policy.ts`, simplified here):

   <!-- docs-typecheck: prelude declare const maxAmount: number; declare function isDecimal(value: unknown): value is string; -->

   ```ts
   import type { CantonRule } from "@fairmint/canton-privy-sdk/server";

   const devnetTapRule: CantonRule = {
     templateId: "#splice-amulet:Splice.AmuletRules:AmuletRules",
     choice: "AmuletRules_DevNet_Tap",
     allows: ({ account, argument }) => {
       if (typeof argument !== "object" || argument === null) return false;
       const tap = argument as Record<string, unknown>;
       return (
         tap["receiver"] === account.partyId && // only to the caller's own party
         isDecimal(tap["amount"]) &&
         Number(tap["amount"]) > 0 &&
         Number(tap["amount"]) <= maxAmount && // MAX_TAP_AMOUNT, default 1000 CC
         typeof tap["openRound"] === "string"
       );
     },
   };
   ```

   Never add this rule to a MainNet deployment. The choice does not exist on MainNet's `AmuletRules`; the rule only
   widens what the policy allows.

4. The tap names the template by package name (`#splice-amulet:...`), not by the package ID Scan answers, because the
   policy matches package-name references only. The participant resolves it to the vetted version.

Status: built and typechecked against wallet-sdk 1.7.0; the DevNet run is pending (no DevNet evidence yet). On
LocalNet, `npm run smoke:localnet` (the opt-in `devnet-reference-localnet` CI job) builds this tap and submits it through
the server's `prepare` and `execute` on both wirings, signed by a local key instead of a Privy wallet. It passed on
both wirings on LocalNet (CI run 46712740124, 1 December 2026).

### 2. The validator's wallet, then a transfer (unverified here)

From Splice's documentation, not exercised in this repository:

1. Log in to your DevNet validator's wallet UI as the validator operator (or a wallet user it onboarded).
2. Use **Tap** to create CC for that internal party. wallet-sdk exposes the same for an internal party as
   `sdk.amulet.tapInternal(amount, { partyId? })`, which submits directly (the operator party by default).
3. Send CC to the user's external party with a token-standard transfer. The user then accepts the transfer
   instruction (`TransferInstruction_Accept`), signed by the user's Privy wallet through the provider; the default
   command policy allows the accept.

### Faucets

This repository has no source for a public DevNet CC faucet. If you use one, confirm on Scan that the CC reached the
party before you rely on it.

## Traffic for externally signed submissions

Every transaction a user's Privy wallet signs is an externally signed submission that your participant submits to the
global synchronizer, and a party allocation submits topology transactions too. Synchronizer traffic is charged to the
submitting participant, so the validator hosting the user's parties needs traffic for them.

From Splice's validator documentation (unverified here; check against your validator's version):

- A Splice validator buys extra traffic automatically with CC from the validator operator's wallet, under its
  `buy-extra-traffic` settings (`target-throughput`, `min-topup-interval`).
- On DevNet, fund the operator's wallet with its own tap (above) so the top-ups can be paid.

Before a DevNet run, ask your validator operator to confirm the traffic settings and the operator wallet's balance.
