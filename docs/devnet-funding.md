# DevNet funding

How to get Canton Coin (CC) to a user's party on DevNet, and what the hosting validator needs to submit. Sources not
exercised in this repository are marked unverified. MainNet has no tap: CC comes from a real transfer, and DevNet
keys are never reused there (see the [MainNet checklist](mainnet-checklist.md)).

## CC to a user's party

### 1. The DevNet tap, signed by the user (what the reference uses)

Splice's `AmuletRules` on DevNet and LocalNet has the choice `AmuletRules_DevNet_Tap`, which creates CC for a receiver.
`examples/devnet-reference` uses it as its "receive CC" step:

1. The backend builds the command with `@canton-network/wallet-sdk`: `sdk.amulet.tap(partyId, amount)` returns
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
     disclosed: [
       "#splice-amulet:Splice.AmuletRules:AmuletRules",
       "#splice-amulet:Splice.Round:OpenMiningRound",
     ],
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

4. Adjust what `sdk.amulet.tap` returns before you submit it, or the policy refuses it. Name the template by package name
   (Scan answers a package ID), and keep only the two contracts the rule expects
   ([`commands.ts`](../examples/devnet-reference/commands.ts)):

   <!-- docs-typecheck: prelude
   import type { Cip103Command, Cip103DisclosedContract } from "@fairmint/canton-privy-sdk";
   declare const sdk: { amulet: { tap(partyId: string, amount: string): Promise<[Extract<Cip103Command, { ExerciseCommand: unknown }>, Cip103DisclosedContract[]]> } };
   declare const partyId: string; -->

   ```ts
   const [command, disclosed] = await sdk.amulet.tap(partyId, "100");
   const needed = [
     "Splice.AmuletRules:AmuletRules",
     "Splice.Round:OpenMiningRound",
   ];
   const params = {
     commands: [
       {
         ExerciseCommand: {
           ...command.ExerciseCommand,
           templateId: "#splice-amulet:Splice.AmuletRules:AmuletRules",
         },
       },
     ],
     disclosedContracts: disclosed.filter(({ templateId }) =>
       needed.some((name) => templateId?.endsWith(`:${name}`)),
     ),
   };
   ```

Status: built and typechecked against wallet-sdk 1.9.0. On LocalNet, `npm run smoke:localnet` (the opt-in
`devnet-reference-localnet` CI job) builds this tap and submits it through the server's `prepare` and `execute` on both
wirings, signed by a local key instead of a Privy wallet. It passed on both.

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

Your participant submits every transaction a user's Privy wallet signs, and party allocations, to the global
synchronizer. Traffic is charged to the submitting participant, so the validator hosting the user's parties needs
traffic ([how it is bought and spent](mainnet-checklist.md#traffic)).

From Splice's validator documentation (unverified here; check against your validator's version):

- A Splice validator buys extra traffic automatically with CC from the validator operator's wallet, under its
  `buy-extra-traffic` settings (`target-throughput`, `min-topup-interval`).
- On DevNet, fund the operator's wallet with its own tap (above) so the top-ups can be paid.

Before a DevNet run, ask your validator operator to confirm the traffic settings and the operator wallet's balance.
