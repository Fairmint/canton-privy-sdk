/**
 * Stand-in for DA's Utilities API (the HTTP API `createWallet`'s registry client calls): production leaves
 * `registry` out and node-sdk calls DA's own URL for the network. Contracts use DA's real qualified template names only
 * because the token-wallet rules (`TOKEN_WALLET_ACTIONS`) and node-sdk's parsers match on them:
 * nothing here is DA's code or data.
 *
 * Browser-safe (type imports of node-sdk's browser-safe wallets entry only), so the static build runs it in the page.
 */
import type {
  DaRegistryOptions,
  FetchLike,
} from "@fairmint/canton-node-sdk/wallets";

/**
 * Ids copied from `@fairmint/canton-node-sdk` 0.0.288: `da-registry/templates.ts` (`DA_REGISTRY_TEMPLATES`) and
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
export const SIM_TRANSFER_FACTORY_CID = `00${"f0".repeat(32)}`;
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

/**
 * The package-id form the ledger reports for a `#pkg:Module:Entity` id. A participant reports a lowercase-hex package
 * id; the simulation's is the hex of the package name's bytes, so it stays deterministic and is still a package id the
 * SDK's checks (the disclosed-contracts check among them) accept.
 */
export function reportedId(id: string): string {
  const packageId = Array.from(
    new TextEncoder().encode(packageNameOf(id)),
    (byte) => byte.toString(16).padStart(2, "0"),
  ).join("");
  return `${packageId}:${qualifiedName(id) ?? ""}`;
}

/** A contract the registry discloses, as DA's Utilities API answers it. */
interface DisclosedContract {
  readonly contractId: string;
  readonly templateId: string;
  readonly createdEventBlob: string;
  readonly synchronizerId: string;
}

const EMPTY_CONTEXT = {
  choiceContextData: { values: {} },
  disclosedContracts: [],
} as const;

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

export const SIM_REGISTRY_BASE_URL = "https://simulated-registry.invalid";

/**
 * The `registry` option of node-sdk's `createWallet` for the simulated registrar: a `fetch` that answers the
 * Utilities API routes node-sdk's client calls (operator, transfer factory, transfer-instruction and mint-offer choice
 * contexts) in DA's wire format. The wallet trusts only `SIM_REGISTRAR`'s own signature, as it trusts a registrar that is
 * its own provider by default. Burn requests and instrument metadata are not simulated (404).
 */
export function createSimulatedRegistry(): DaRegistryOptions {
  const registrarPath = `/api/token-standard/v0/registrars/${encodeURIComponent(SIM_REGISTRAR)}/registry`;
  const answer = (status: number, body: unknown) => ({
    ok: status >= 200 && status < 300,
    status,
    text: async () => JSON.stringify(body),
  });
  const fetch: FetchLike = async (url, init) => {
    if (!url.startsWith(SIM_REGISTRY_BASE_URL)) {
      return answer(404, { error: "not the simulated registry" });
    }
    const path = url.slice(SIM_REGISTRY_BASE_URL.length);
    if (init.method === "GET" && path === "/api/utilities/v0/operator") {
      return answer(200, { partyId: SIM_OPERATOR });
    }
    if (init.method !== "POST") return answer(404, { error: "not simulated" });
    if (path === `${registrarPath}/transfer-instruction/v1/transfer-factory`) {
      const body: unknown = JSON.parse(init.body ?? "null");
      const choice = isRecord(body) ? body["choiceArguments"] : undefined;
      const transfer = isRecord(choice) ? choice["transfer"] : undefined;
      if (
        !isRecord(choice) ||
        choice["expectedAdmin"] !== SIM_REGISTRAR ||
        !isRecord(transfer)
      ) {
        return answer(400, {
          error: `The simulated registry serves only ${SIM_REGISTRAR}.`,
        });
      }
      return answer(200, {
        factoryId: SIM_TRANSFER_FACTORY_CID,
        choiceContext: {
          choiceContextData: { values: {} },
          disclosedContracts: [SIM_TRANSFER_FACTORY_DISCLOSED],
        },
        // No simulated preapprovals: every transfer to another party is an offer the receiver accepts.
        transferKind:
          transfer["receiver"] === transfer["sender"] ? "self" : "offer",
      });
    }
    const instructionPrefix = `${registrarPath}/transfer-instruction/v1/`;
    const instructionContext =
      path.startsWith(instructionPrefix) &&
      /^[^/]+\/choice-contexts\/(?:accept|reject|withdraw)$/u.test(
        path.slice(instructionPrefix.length),
      );
    const mintAcceptContext =
      /^\/api\/utilities\/v0\/registry\/mint\/v0\/offer\/[^/]+\/choice-contexts\/accept$/u.test(
        path,
      );
    if (instructionContext || mintAcceptContext) {
      return answer(200, EMPTY_CONTEXT);
    }
    return answer(404, { error: "not simulated" });
  };
  return { baseUrl: SIM_REGISTRY_BASE_URL, fetch };
}
