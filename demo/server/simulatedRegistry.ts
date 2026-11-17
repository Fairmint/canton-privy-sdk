/**
 * Stand-in for DA's Utility Registry HTTP API; production uses `createWallet({ provider, network: "devnet" })` /
 * `createDaUtilitiesClient`. Contracts use DA's real qualified template names only because the token-wallet rules
 * (`CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES`) and node-sdk's parsers match on them: nothing here is DA's code or data.
 *
 * Browser-safe (type imports and the decimal helpers of node-sdk's browser-safe wallets entry only), so the static
 * build runs it in the page.
 */
import type {
  ActiveContract,
  ChoiceContext,
  ContractFilter,
  DaUtilitiesClient,
  DisclosedContract,
  TransferFactory,
  TransferOffer,
} from "@fairmint/canton-node-sdk/build/src/wallets/index.js";

/**
 * Ids copied from `@fairmint/canton-node-sdk` 0.0.280: `da-registry/templates.ts` (`DA_REGISTRY_TEMPLATES`) and
 * `utils/token-standard/v1/constants.ts` (the CIP-56 interface ids and the reason metadata key).
 */
export const DA_TEMPLATES = {
  mintOffer:
    "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Mint:MintOffer",
  holding:
    "#utility-registry-holding-v0:Utility.Registry.Holding.V0.Holding:Holding",
  transferOffer:
    "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Transfer:TransferOffer",
  transferRule:
    "#utility-registry-v0:Utility.Registry.V0.Rule.Transfer:TransferRule",
} as const;
export const TOKEN_INTERFACES = {
  holding: "#splice-api-token-holding-v1:Splice.Api.Token.HoldingV1:Holding",
  transferFactory:
    "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
  transferInstruction:
    "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction",
} as const;
export const REASON_META_KEY = "splice.lfdecentralizedtrust.org/reason";

/** Deterministic simulated parties. Alice is a constant: she has no key, is never onboarded and is not in the party table. */
export const SIM_REGISTRAR = `demo-registrar::1220${"a1".repeat(32)}`;
export const SIM_OPERATOR = `demo-operator::1220${"b2".repeat(32)}`;
export const SIM_ALICE = `alice::1220${"c3".repeat(32)}`;
export const SIM_INSTRUMENT = { admin: SIM_REGISTRAR, id: "DEMO" } as const;

/** The registrar's one transfer factory, a `TransferRule` the simulated ledger seeds and the registry discloses. */
export const SIM_TRANSFER_FACTORY_CID = "00simulated-transfer-rule";
export const SIM_SYNCHRONIZER_ID = "local-simulation-synchronizer";

/** `Module:Entity` of a `#pkg:Module:Entity` or `pkgId:Module:Entity` id, or null. */
export function qualifiedName(id: string): string | null {
  const separator = id.indexOf(":");
  if (separator <= 0) return null;
  const rest = id.slice(separator + 1);
  return /^[A-Za-z0-9_.]+:[A-Za-z0-9_.]+$/u.test(rest) ? rest : null;
}

/** The package name of a `#pkg:Module:Entity` id. */
export function packageNameOf(id: string): string {
  return id.slice(1, id.indexOf(":"));
}

/** The package-id form the ledger reports for a `#pkg:Module:Entity` id (the simulation's package id is the name). */
export function reportedId(id: string): string {
  return `sim-${packageNameOf(id)}:${qualifiedName(id) ?? ""}`;
}

const EMPTY_CONTEXT: ChoiceContext = {
  choiceContextData: { values: {} },
  disclosedContracts: [],
};

function base64Json(value: unknown): string {
  return btoa(JSON.stringify(value));
}

/** The factory contract as the registry discloses it with a transfer. */
export const SIM_TRANSFER_FACTORY_DISCLOSED: DisclosedContract = {
  contractId: SIM_TRANSFER_FACTORY_CID,
  templateId: reportedId(DA_TEMPLATES.transferRule),
  createdEventBlob: base64Json({
    simulated: true,
    template: DA_TEMPLATES.transferRule,
    admin: SIM_REGISTRAR,
  }),
  synchronizerId: SIM_SYNCHRONIZER_ID,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isDamlHolding(contract: ActiveContract): boolean {
  return (
    qualifiedName(contract.templateId) ===
      qualifiedName(DA_TEMPLATES.holding) &&
    contract.packageName === packageNameOf(DA_TEMPLATES.holding)
  );
}

/** A transfer offer of the simulated registrar, read the way node-sdk's DA client reads DA's. */
function readTransferOffer(contract: ActiveContract): TransferOffer | null {
  if (
    qualifiedName(contract.templateId) !==
      qualifiedName(DA_TEMPLATES.transferOffer) ||
    contract.packageName !== packageNameOf(DA_TEMPLATES.transferOffer)
  ) {
    return null;
  }
  const args = contract.createArgument;
  const transfer = args?.["transfer"];
  if (!args || !isRecord(transfer) || !isRecord(transfer["instrumentId"])) {
    return null;
  }
  const meta = transfer["meta"];
  const values = isRecord(meta) ? meta["values"] : undefined;
  const memo = isRecord(values) ? values[REASON_META_KEY] : undefined;
  const fields = [
    args["operator"],
    args["provider"],
    transfer["sender"],
    transfer["receiver"],
    transfer["amount"],
    transfer["requestedAt"],
    transfer["executeBefore"],
    transfer["instrumentId"]["admin"],
    transfer["instrumentId"]["id"],
  ];
  if (!fields.every((field) => typeof field === "string" && field.length > 0)) {
    return null;
  }
  const [
    operator,
    provider,
    sender,
    receiver,
    amount,
    requestedAt,
    executeBefore,
    admin,
    id,
  ] = fields as string[];
  return {
    contractId: contract.contractId,
    operator: operator!,
    provider: provider!,
    sender: sender!,
    receiver: receiver!,
    amount: amount!,
    requestedAt: requestedAt!,
    executeBefore: executeBefore!,
    instrumentId: { admin: admin!, id: id! },
    memo: typeof memo === "string" ? memo : null,
  };
}

const HOLDING_FILTER: ContractFilter = { templateId: DA_TEMPLATES.holding };
const TRANSFER_OFFER_FILTER: ContractFilter = {
  templateId: DA_TEMPLATES.transferOffer,
};

/**
 * A structural `DaUtilitiesClient` (it passes node-sdk's `isDaUtilitiesClient`, so `createWallet` offers DA's mint
 * actions) for the simulated registrar. It trusts only `SIM_REGISTRAR`'s own signature, as DA's client trusts a
 * registrar that is its own provider.
 */
export function createSimulatedRegistry(): DaUtilitiesClient {
  return {
    baseUrl: "https://simulated-registry.invalid",
    expectedTransferFactoryTemplates: [
      qualifiedName(DA_TEMPLATES.transferRule) ?? "",
    ],
    holdingFilters: [HOLDING_FILTER],
    pendingTransferFilters: [TRANSFER_OFFER_FILTER],
    trustedProvidersOf: (admin) =>
      admin === SIM_REGISTRAR ? [SIM_REGISTRAR] : [],
    operatorParty: async () => SIM_OPERATOR,

    servesHolding(contract) {
      if (!isDamlHolding(contract)) return false;
      const instrument = contract.createArgument?.["instrument"];
      return (
        isRecord(instrument) &&
        instrument["source"] === SIM_REGISTRAR &&
        contract.signatories.includes(SIM_REGISTRAR)
      );
    },

    async pendingTransfers(read) {
      return (await read(TRANSFER_OFFER_FILTER)).flatMap((contract) => {
        const offer = readTransferOffer(contract);
        return offer !== null &&
          offer.operator === SIM_OPERATOR &&
          offer.provider === SIM_REGISTRAR &&
          contract.signatories.includes(SIM_REGISTRAR)
          ? [offer]
          : [];
      });
    },

    async transferFactory({
      expectedAdmin,
      transfer,
    }): Promise<TransferFactory> {
      if (expectedAdmin !== SIM_REGISTRAR) {
        throw new Error(`The simulated registry serves only ${SIM_REGISTRAR}.`);
      }
      return {
        factoryId: SIM_TRANSFER_FACTORY_CID,
        disclosedContracts: [SIM_TRANSFER_FACTORY_DISCLOSED],
        choiceContextData: { values: {} },
        // No simulated preapprovals: every transfer to another party is an offer the receiver accepts.
        transferKind: transfer.receiver === transfer.sender ? "self" : "offer",
      };
    },
    transferInstructionContext: async () => EMPTY_CONTEXT,
    mintOfferAcceptContext: async () => EMPTY_CONTEXT,
    burnRequestContext: async () => {
      throw new Error("Burn requests are not simulated.");
    },
  };
}
