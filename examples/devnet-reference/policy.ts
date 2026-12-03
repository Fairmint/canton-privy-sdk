/**
 * The reference backend's policy: who may write, which account a caller is, and the commands it may submit. Deny by
 * default: the default token-standard policy (CC transfer and accept, V1) plus explicit rules for what this page adds.
 */
import {
  assertPrivyIdentityLinkedCantonKey,
  tokenStandardPolicy,
  type CantonPrivyPolicy,
  type CantonRule,
  type CantonRuleInput,
  type CantonTemplateReference,
} from "@fairmint/canton-privy-sdk/server";

import type { ReferenceEnv } from "./env.js";

/** A signed-in Privy user: its Privy DID and the identity token's verified user (with its linked accounts). */
export interface ReferenceCaller {
  readonly subject: string;
  readonly identity: unknown;
}

const DECIMAL = /^\d{1,28}(?:\.\d{1,10})?$/u;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * The contracts a tap needs disclosed: an external party sees neither the DSO's AmuletRules it exercises nor the
 * OpenMiningRound it names. wallet-sdk's `sdk.amulet.tap` discloses the registry's whole transfer-factory choice
 * context; the command builder keeps only these (commands.ts).
 */
export const DEVNET_TAP_DISCLOSURES: readonly CantonTemplateReference[] = [
  "#splice-amulet:Splice.AmuletRules:AmuletRules",
  "#splice-amulet:Splice.Round:OpenMiningRound",
];

/**
 * Receive CC on DevNet: Splice's `AmuletRules_DevNet_Tap` (what wallet-sdk's `sdk.amulet.tap` builds), which the default
 * policy refuses. Only to the caller's own party, a positive amount up to `MAX_TAP_AMOUNT`, and an open round named;
 * the submission may disclose the AmuletRules and the open round only (`DEVNET_TAP_DISCLOSURES`). DevNet and LocalNet
 * only: the choice does not exist on MainNet's AmuletRules.
 */
export function devnetTapRule(maxAmount: number): CantonRule {
  return {
    templateId: "#splice-amulet:Splice.AmuletRules:AmuletRules",
    choice: "AmuletRules_DevNet_Tap",
    disclosed: DEVNET_TAP_DISCLOSURES,
    allows: ({ account, argument }: CantonRuleInput) =>
      isRecord(argument) &&
      argument["receiver"] === account.partyId &&
      typeof argument["amount"] === "string" &&
      DECIMAL.test(argument["amount"]) &&
      Number(argument["amount"]) > 0 &&
      Number(argument["amount"]) <= maxAmount &&
      typeof argument["openRound"] === "string",
  };
}

/**
 * TODO(H2): token standard V2. H2's `tokenStandardPolicy()` will accept DA's V1 and V2 transfer commands with their
 * argument checks; until it lands, these explicit rules allow V2's transfer from the caller's own account and V2's
 * accept (the ledger lets only the instruction's receiver exercise it). Remove them once H2's policy covers V2.
 */
export const TOKEN_STANDARD_V2_RULES: readonly CantonRule[] = [
  {
    templateId:
      "#splice-api-token-transfer-instruction-v2:Splice.Api.Token.TransferInstructionV2:TransferFactory",
    choice: "TransferFactory_Transfer",
    allows: ({ account, argument }: CantonRuleInput) =>
      isRecord(argument) &&
      isRecord(argument["transfer"]) &&
      isRecord(argument["transfer"]["sender"]) &&
      argument["transfer"]["sender"]["owner"] === account.partyId,
  },
  {
    templateId:
      "#splice-api-token-transfer-instruction-v2:Splice.Api.Token.TransferInstructionV2:TransferInstruction",
    choice: "TransferInstruction_Accept",
    allows: ({ argument }: CantonRuleInput) => isRecord(argument),
  },
];

/**
 * TODO(H2): the non-CC choice from H2's examples/daml (the Note package, its DAR and its rule with `describe`). Until
 * it lands this slot allows exactly the template and choice that NOTE_TEMPLATE_ID and NOTE_CHOICE name, any argument,
 * and nothing when they are unset. Replace it with H2's exported rule.
 */
export function noteChoiceRules(env: ReferenceEnv): readonly CantonRule[] {
  if (env.noteTemplateId === undefined || env.noteChoice === undefined) {
    return [];
  }
  return [{ templateId: env.noteTemplateId, choice: env.noteChoice }];
}

/** The fingerprints (Privy `canton` addresses) of the verified identity's linked Privy `canton` embedded wallets. */
export function linkedCantonAddresses(identity: unknown): readonly string[] {
  if (!isRecord(identity)) return [];
  const accounts = identity["linked_accounts"] ?? identity["linkedAccounts"];
  if (!Array.isArray(accounts)) return [];
  return accounts.flatMap((account: unknown) =>
    isRecord(account) &&
    account["type"] === "wallet" &&
    (account["chain_type"] ?? account["chainType"]) === "canton" &&
    typeof account["address"] === "string"
      ? [account["address"]]
      : [],
  );
}

/** Whether `partyId` (`hint::fingerprint`) is a party of one of the caller's linked Privy `canton` wallets. */
export function callerOwnsParty(
  caller: ReferenceCaller,
  partyId: string,
): boolean {
  const separator = partyId.indexOf("::");
  if (separator <= 0) return false;
  return linkedCantonAddresses(caller.identity).includes(
    partyId.slice(separator + 2),
  );
}

/**
 * The server's policy. Every signed-in user may write; `account` holds every call to a key the verified Privy identity
 * links, and every call but onboarding to a party under that key (a party's namespace is its key's fingerprint, so a
 * party of the user's key is the user's: this reference keeps no party records).
 */
export function referencePolicy(
  env: ReferenceEnv,
): CantonPrivyPolicy<ReferenceCaller> {
  return {
    writes: () => true,
    account: async (caller, claimed, op) => {
      const linked = assertPrivyIdentityLinkedCantonKey({
        verifiedIdentity: caller.identity,
        publicKeyDer: claimed.publicKeyDer,
      });
      if (
        op === "listParties" ||
        op === "findParty" ||
        op === "prepareParty" ||
        op === "allocateParty"
      ) {
        return claimed;
      }
      return claimed.partyId.endsWith(`::${linked.address}`) ? claimed : null;
    },
    commands: tokenStandardPolicy({
      rules: [
        devnetTapRule(env.maxTapAmount),
        ...TOKEN_STANDARD_V2_RULES,
        ...noteChoiceRules(env),
      ],
    }),
  };
}
