/**
 * Stand-in for DA's Utility Registry: its Utilities API and the CIP-56 token-standard registry API both SDK paths
 * call (node-sdk's `createWallet` registry client, DA wallet-sdk's `TokenStandardClient`). Contracts use DA's real
 * qualified template names only because the token-wallet rules (`TOKEN_WALLET_ACTIONS`) and both SDKs' parsers match
 * on them: nothing here is DA's code or data.
 *
 * Plain Fetch API (`Request` in, `Response` out) at a fixed URL that `simulatedNetwork.ts` answers, so neither SDK's
 * code names the simulation. Browser-safe, and imports neither SDK.
 */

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
  allocationFactory:
    "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory",
  burnRequest:
    "#utility-registry-app-v0:Utility.Registry.App.V0.Model.Burn:BurnRequest",
  transferPreapproval:
    "#utility-registry-app-v0:Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval",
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
/** The registrar's allocation factory, which files burn requests: like the transfer factory, only ever disclosed. */
export const SIM_ALLOCATION_FACTORY_CID = `00${"f1".repeat(32)}`;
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
 * The package-id form the ledger reports for a `#pkg:Module:Entity` id. A participant reports a package id of 64
 * lowercase hex characters (a SHA-256); the simulation's is derived from the package name (eight FNV-1a hashes), so it
 * stays deterministic, synchronous and browser-safe, and is a package id the SDK's checks (canton-protocol's
 * `parseTemplateId`, the disclosed-contracts check among them) accept.
 */
export function reportedId(id: string): string {
  const name = packageNameOf(id);
  let packageId = "";
  for (let round = 0; round < 8; round += 1) {
    let hash = 0x811c9dc5;
    for (const byte of new TextEncoder().encode(`${String(round)}:${name}`)) {
      hash = Math.imul(hash ^ byte, 0x01000193) >>> 0;
    }
    packageId += hash.toString(16).padStart(8, "0");
  }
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

/** The allocation factory as the registry discloses it with a burn request. */
export const SIM_ALLOCATION_FACTORY_DISCLOSED: DisclosedContract = {
  contractId: SIM_ALLOCATION_FACTORY_CID,
  templateId: reportedId(DA_TEMPLATES.allocationFactory),
  createdEventBlob: base64Json({
    simulated: true,
    template: DA_TEMPLATES.allocationFactory,
    admin: SIM_REGISTRAR,
  }),
  synchronizerId: SIM_SYNCHRONIZER_ID,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The simulated registry's origin: DA's Utilities API host for the network, in a real app. */
export const SIM_REGISTRY_URL = "https://registry.simulated.invalid";
/**
 * The registrar's CIP-56 registry URL (DA wallet-sdk's `registryUrl`): its `/registry/...` paths are the ones node-sdk
 * reaches from `SIM_REGISTRY_URL`.
 */
export const SIM_REGISTRAR_REGISTRY_URL = `${SIM_REGISTRY_URL}/api/token-standard/v0/registrars/${encodeURIComponent(SIM_REGISTRAR)}`;

const SUPPORTED_APIS = {
  "splice-api-token-metadata-v1": 1,
  "splice-api-token-holding-v1": 1,
  "splice-api-token-transfer-instruction-v1": 1,
} as const;

const DEMO_INSTRUMENT = {
  id: SIM_INSTRUMENT.id,
  name: "Demo token",
  symbol: "DEMO",
  decimals: 10,
  paused: false,
  supportedApis: SUPPORTED_APIS,
  showAccountInputFields: false,
} as const;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/**
 * Answers one request to the simulated registrar in DA's wire format: the operator, the registry metadata (info and
 * the DEMO instrument), the transfer and burn factories, and the transfer-instruction and mint-offer choice contexts.
 * The wallet trusts only `SIM_REGISTRAR`'s own signature, as it trusts a registrar that is its own provider by default.
 * Preapprovals need no registry call.
 */
export async function handleSimulatedRegistry(
  request: Request,
): Promise<Response> {
  const url = new URL(request.url);
  if (url.origin !== SIM_REGISTRY_URL) {
    return json(404, { error: "not the simulated registry" });
  }
  const path = url.pathname;
  const registryPath = `${new URL(SIM_REGISTRAR_REGISTRY_URL).pathname}/registry`;
  if (request.method === "GET") {
    if (path === "/api/utilities/v0/operator") {
      return json(200, { partyId: SIM_OPERATOR });
    }
    if (path === `${registryPath}/metadata/v1/info`) {
      return json(200, {
        adminId: SIM_REGISTRAR,
        adminDisplayName: "Simulated registrar",
        supportedApis: SUPPORTED_APIS,
      });
    }
    if (path === `${registryPath}/metadata/v1/instruments`) {
      return json(200, { instruments: [DEMO_INSTRUMENT] });
    }
    if (
      path === `${registryPath}/metadata/v1/instruments/${SIM_INSTRUMENT.id}`
    ) {
      return json(200, DEMO_INSTRUMENT);
    }
    return json(404, { error: "not simulated" });
  }
  if (request.method !== "POST") return json(404, { error: "not simulated" });
  if (path === `${registryPath}/transfer-instruction/v1/transfer-factory`) {
    const body: unknown = await request.json().catch(() => null);
    const choice = isRecord(body) ? body["choiceArguments"] : undefined;
    const transfer = isRecord(choice) ? choice["transfer"] : undefined;
    if (
      !isRecord(choice) ||
      choice["expectedAdmin"] !== SIM_REGISTRAR ||
      !isRecord(transfer)
    ) {
      return json(400, {
        error: `The simulated registry serves only ${SIM_REGISTRAR}.`,
      });
    }
    return json(200, {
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
  if (path === "/api/utilities/v0/registry/burn/v0/request") {
    const body: unknown = await request.json().catch(() => null);
    const instrument = isRecord(body) ? body["instrumentId"] : undefined;
    if (!isRecord(instrument) || instrument["admin"] !== SIM_REGISTRAR) {
      return json(400, {
        error: `The simulated registry serves only ${SIM_REGISTRAR}.`,
      });
    }
    return json(200, {
      factoryId: SIM_ALLOCATION_FACTORY_CID,
      choiceContext: {
        choiceContextData: { values: {} },
        disclosedContracts: [SIM_ALLOCATION_FACTORY_DISCLOSED],
      },
    });
  }
  const instructionPrefix = `${registryPath}/transfer-instruction/v1/`;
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
    return json(200, EMPTY_CONTEXT);
  }
  return json(404, { error: "not simulated" });
}
