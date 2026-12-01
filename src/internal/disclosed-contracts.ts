/**
 * The disclosed-contracts policy of the command rules (owner decision D6): each rule names the templates a submission of
 * its command may disclose, and anything else is refused before the ledger. Pure; not a package entry point.
 *
 * Disclosure grants no authority: the participant authenticates each `createdEventBlob` (its contract id commits to the
 * template and the arguments), and a disclosed contract is only read, or acted on through its own signatories' choices.
 * The check keeps a submission to the contracts its commands are expected to need (a registry's choice context).
 */
import type {
  Cip103Command,
  Cip103DisclosedContract,
} from "../core/cip103-types.js";
import type { CantonPrivyCommandDecision } from "../core/policy-types.js";
import { isRecord, parseCip103DisclosedContracts } from "./cip103.js";

/** A template (or interface) in package-name form: `#package-name:Module:Entity`. */
export type CantonTemplateReference = `#${string}:${string}:${string}`;

/**
 * The contracts Canton Coin's registry (Splice Scan's token-standard API, `ChoiceContextBuilder`) discloses for a
 * transfer factory and a transfer instruction's accept, reject and withdraw: the rules, the open round, the external
 * party rules and their config state, the receiver's preapproval and its provider's featured app right, and the
 * instruction's locked holding.
 */
export const AMULET_REGISTRY_DISCLOSURES: readonly CantonTemplateReference[] =
  Object.freeze([
    "#splice-amulet:Splice.AmuletRules:AmuletRules",
    "#splice-amulet:Splice.Round:OpenMiningRound",
    "#splice-amulet:Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules",
    "#splice-amulet:Splice.ExternalPartyConfigState:ExternalPartyConfigState",
    "#splice-amulet:Splice.AmuletRules:TransferPreapproval",
    "#splice-amulet:Splice.Amulet:FeaturedAppRight",
    "#splice-amulet:Splice.Amulet:LockedAmulet",
  ]);

/**
 * The contracts the DA Utility Registry's API (CNTN) discloses in a choice context: the factory it names (transfer
 * rule, allocation factory or the receiver's preapproval), the instrument configuration, the parties' credentials, the
 * provider configuration, the holdings a party cannot see, and the offer or request the choice acts on.
 */
export const DA_UTILITY_REGISTRY_DISCLOSURES: readonly CantonTemplateReference[] =
  Object.freeze([
    "#utility-registry-v0:Utility.Registry.V0.Rule.Transfer:TransferRule",
    "#utility-registry-v0:Utility.Registry.V0.Configuration.Instrument:InstrumentConfiguration",
    "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory",
    "#utility-registry-app-v0:Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval",
    "#utility-registry-app-v0:Utility.Registry.App.V0.Configuration.Provider:ProviderConfiguration",
    "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
    "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Burn:BurnRequest",
    "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Transfer:TransferOffer",
    "#utility-registry-holding-v0:Utility.Registry.Holding.V0.Holding:Holding",
    "#utility-credential-v0:Utility.Credential.V0.Credential:Credential",
  ]);

/**
 * A package id: lowercase hex (64 characters on a participant). Only the package-name form pins the package; the
 * package-id form is matched on `Module:Entity` alone, so any package that reuses an expected module and entity name
 * passes (the participant still authenticates the blob against that id).
 */
const PACKAGE_ID_PATTERN = /^[0-9a-f]+$/u;
const QUALIFIED_NAME_PATTERN = /^[^:\s]+:[^:\s]+$/u;

/** `Module:Entity` of a `#pkg:Module:Entity` reference. */
function qualifiedNameOf(reference: string): string {
  return reference.slice(reference.indexOf(":") + 1);
}

/**
 * Whether a disclosed contract's `templateId` is one of `expected`: the same reference in package-name form, or the
 * same `Module:Entity` under any package id (which pins neither the package name nor the package). Anything else (no
 * `templateId`, another shape) is not.
 */
export function expectedDisclosure(
  templateId: unknown,
  expected: ReadonlySet<string>,
): boolean {
  if (typeof templateId !== "string") return false;
  const separator = templateId.indexOf(":");
  if (separator <= 0) return false;
  const reference = templateId.slice(0, separator);
  const name = templateId.slice(separator + 1);
  if (!QUALIFIED_NAME_PATTERN.test(name)) return false;
  if (reference.startsWith("#")) return expected.has(templateId);
  if (!PACKAGE_ID_PATTERN.test(reference)) return false;
  for (const candidate of expected) {
    if (qualifiedNameOf(candidate) === name) return true;
  }
  return false;
}

/** The denial of a disclosure no rule expects. */
export function disclosedContractsRefusal(
  reason: string,
): CantonPrivyCommandDecision {
  return Object.freeze({
    allow: false,
    code: "DISCLOSED_CONTRACT_REFUSED",
    reason,
  });
}

/**
 * Null when every disclosed contract is of a template in `expected`; otherwise the denial. Each contract must carry its
 * `templateId`: one without it is refused, since nothing could be checked.
 */
export function checkDisclosedContracts(
  contracts: readonly Cip103DisclosedContract[],
  expected: ReadonlySet<string>,
): CantonPrivyCommandDecision | null {
  for (const [index, contract] of contracts.entries()) {
    const templateId: unknown = isRecord(contract)
      ? contract["templateId"]
      : undefined;
    if (typeof templateId !== "string") {
      return disclosedContractsRefusal(
        `Disclosed contract ${index} has no templateId.`,
      );
    }
    if (!expectedDisclosure(templateId, expected)) {
      return disclosedContractsRefusal(
        `Disclosed contract ${index} is of a template no rule of the submission's commands expects.`,
      );
    }
  }
  return null;
}

/**
 * The default check, handed to the app's disclosure hook as its third argument so the hook can build on the rules'
 * templates (for example: accept what the default accepts, plus one more registry's) instead of rebuilding them.
 */
export interface CantonDisclosedContractsDefaults {
  /** The templates the rules that allowed the submission's commands expect disclosed. */
  readonly expected: readonly string[];
  /** Whether the default check accepts `contracts`: each carries a `templateId` of a template in `expected`. */
  readonly accepts: (contracts: readonly Cip103DisclosedContract[]) => boolean;
}

/**
 * The app's disclosure hook (`tokenStandardPolicy({ disclosedContracts })`). It replaces the rule-level template check:
 * the list it returns is what the ledger gets, so returning `contracts` unchanged forwards the caller's list unchecked.
 * Call `defaults.accepts` to keep the default check.
 */
export type CantonDisclosedContractsHook = (
  contracts: readonly Cip103DisclosedContract[],
  commands: readonly Cip103Command[],
  defaults: CantonDisclosedContractsDefaults,
) =>
  | readonly Cip103DisclosedContract[]
  | Promise<readonly Cip103DisclosedContract[]>;

/** The default check over `expected`, as the hook gets it. */
export function disclosedContractsDefaults(
  expected: ReadonlySet<string>,
): CantonDisclosedContractsDefaults {
  const templates = new Set(expected);
  return Object.freeze({
    expected: Object.freeze([...templates]),
    accepts: (contracts: readonly Cip103DisclosedContract[]) =>
      Array.isArray(contracts) &&
      checkDisclosedContracts(contracts, templates) === null,
  });
}

/**
 * The app's own disclosure decision (`tokenStandardPolicy({ disclosedContracts })`): the list it returns, checked as a
 * submission's disclosed contracts (`parseCip103DisclosedContracts`) and frozen, is what the ledger gets; a throw,
 * anything but an array, or an invalid list refuses with `DISCLOSED_CONTRACT_REFUSED`.
 */
export async function replacedDisclosedContracts(
  hook: CantonDisclosedContractsHook,
  contracts: readonly Cip103DisclosedContract[],
  commands: readonly Cip103Command[],
  expected: ReadonlySet<string>,
): Promise<
  | { readonly replaced: readonly Cip103DisclosedContract[] }
  | { readonly refused: CantonPrivyCommandDecision }
> {
  let result: unknown;
  try {
    result = await hook(
      contracts,
      commands,
      disclosedContractsDefaults(expected),
    );
  } catch {
    return {
      refused: disclosedContractsRefusal(
        "The disclosed-contracts policy refused the submission.",
      ),
    };
  }
  if (!Array.isArray(result)) {
    return {
      refused: disclosedContractsRefusal(
        "The disclosed-contracts policy returned no list.",
      ),
    };
  }
  const parsed = parseCip103DisclosedContracts(result);
  if (parsed === null) {
    return {
      refused: disclosedContractsRefusal(
        "The disclosed-contracts policy returned an invalid list.",
      ),
    };
  }
  return { replaced: Object.freeze([...parsed]) };
}
