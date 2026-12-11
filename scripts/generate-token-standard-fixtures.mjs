/**
 * Regenerates `test/fixtures/token-standard/*.json`: the token-standard commands DA's wallet-sdk and Fairmint's
 * node-sdk build, captured from their own pure builders.
 *
 *   npm run fixtures:token-standard            # rewrite the fixtures
 *   npm run fixtures:token-standard -- --check # fail when the committed fixtures differ from a fresh run
 *
 * The builders are installed at exact pins into a fresh directory under `os.tmpdir()` and run there: neither package
 * becomes a dependency of this SDK (node-sdk must not become a dependency of any kind for these tests). Nothing reaches
 * a ledger or a registry: the registry client each builder calls is stubbed with canned answers, the ledger provider
 * throws if anything touches it, and the clock is pinned. Every party id, contract id, blob and amount is fake.
 *
 * The DA fixtures include one Canton Coin (Amulet) transfer: wallet-sdk 1.7.0 sends Canton Coin through its token
 * namespace (`token.v1.transfer.create` with the instrument `Amulet`, whose admin is the DSO party and whose registry is
 * Scan), which lands on the same service method as any other V1 transfer. Its canned registry answer is shaped like
 * Scan's token-standard transfer factory for an offer: the `ExternalPartyAmuletRules` factory, and a choice context
 * naming the DSO's `AmuletRules`, the open mining round and the external-party config state, each disclosed. Scan
 * answers with package-id template ids; the fixture writes the package-name form (`#splice-amulet:...`).
 *
 * Needs network access to the npm registry. Not run in CI; the committed JSON is what the tests read.
 */
import { execFileSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  mkdirSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const packageRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const fixturesDir = join(packageRoot, "test", "fixtures", "token-standard");
const check = process.argv.includes("--check");

/** Exact pins. Bump them here (and regenerate) to move the parity target. */
const PINS = Object.freeze({
  "@canton-network/wallet-sdk": "1.7.0",
  // The service wallet-sdk 1.7.0 builds every token-standard command through (its own exact dependency).
  "@canton-network/core-token-standard-service": "2.4.0",
  "@fairmint/canton-node-sdk": "0.0.301",
});

/** The fixtures' clock: every `requestedAt` and `executeBefore` derives from it. */
const NOW = Date.parse("2026-11-20T12:00:00.000Z");
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const iso = (offsetMs) => new Date(NOW + offsetMs).toISOString();

// ---- Fake data. Obviously fake: repeated hex digits, never a real party, contract or amount. ----
const party = (hint, digit) => `${hint}::1220${digit.repeat(64)}`;
const ADMIN = party("registrar", "1");
const OPERATOR = party("operator", "2");
const BOB = party("bob", "3");
const ALICE = party("alice", "4");
const DSO = party("dso", "5");
const EXECUTOR = party("executor", "6");
const SYNCHRONIZER = party("fixture-synchronizer", "7");
/** A fake contract id: `00` and a two-hex-digit tag repeated. */
const cid = (tag) => `00${tag.repeat(32)}`;
const CID = Object.freeze({
  transferFactory: cid("fa"),
  transferInstruction: cid("f1"),
  holding1: cid("c1"),
  holding2: cid("c2"),
  mintOffer: cid("d1"),
  allocationFactory: cid("a1"),
  burnRequest: cid("b0"),
  preapproval: cid("e0"),
  lockedAmulet: cid("a0"),
  allocation: cid("a2"),
  allocationInstruction: cid("a3"),
  allocationRequest: cid("a4"),
  contextContract: cid("0c"),
  externalPartyAmuletRules: cid("ea"),
  amuletRules: cid("ae"),
  openMiningRound: cid("af"),
  externalPartyConfigState: cid("ec"),
});
const INSTRUMENT = Object.freeze({ admin: ADMIN, id: "TOKEN" });
const REGISTRY_URL = "https://registry.fixture.invalid";
/** Canton Coin: the instrument `Amulet`, administered by the DSO party, whose token-standard registry is Scan. */
const AMULET = Object.freeze({ admin: DSO, id: "Amulet" });
const SCAN_URL = "https://scan.fixture.invalid";
const blob = (name) =>
  Buffer.from(`fixture created event blob: ${name}`).toString("base64");

/** A registry's choice context, as DA's and Splice's registries answer: Splice `AnyValue`s under the context keys. */
function choiceContextData(name) {
  return {
    values: {
      [`fixture/${name}`]: {
        tag: "AV_ContractId",
        value: CID.contextContract,
      },
    },
  };
}

/** A disclosed contract as a registry returns it (DA adds `createdAt` and `domainId`, which node-sdk strips). */
function disclosed(templateId, contractId, name, { extraFields = false } = {}) {
  return {
    templateId,
    contractId,
    createdEventBlob: blob(name),
    synchronizerId: SYNCHRONIZER,
    ...(extraFields ? { createdAt: iso(-DAY), domainId: SYNCHRONIZER } : {}),
  };
}

function run(command, args, cwd) {
  execFileSync(command, args, { cwd, stdio: ["ignore", "inherit", "inherit"] });
}

function readPackageJson(dir, name) {
  return JSON.parse(
    readFileSync(join(dir, "node_modules", name, "package.json"), "utf8"),
  );
}

/** Runs `fn` with `Date.now` pinned to {@link NOW}. */
async function atFixtureClock(fn) {
  const realNow = Date.now;
  Date.now = () => NOW;
  try {
    return await fn();
  } finally {
    Date.now = realNow;
  }
}

const json = (value) => JSON.parse(JSON.stringify(value));

// ---- DA wallet-sdk 1.7.0 (through core-token-standard-service 2.4.0) ----

/** Canned registry answers, keyed by the token-standard registry path the service posts to. */
function daRegistry() {
  const factoryAnswer = (name, factoryId, templateId, extra = {}) => ({
    factoryId,
    ...extra,
    choiceContext: {
      choiceContextData: choiceContextData(name),
      disclosedContracts: [disclosed(templateId, factoryId, name)],
    },
  });
  const contextAnswer = (name, templateId, contractId) => ({
    choiceContextData: choiceContextData(name),
    disclosedContracts: [disclosed(templateId, contractId, name)],
  });
  const FACTORY_TEMPLATE = "#fixture-registry:Fixture.Registry:TransferFactory";
  const RULES_TEMPLATE = "#fixture-registry:Fixture.Registry:Rules";
  const ALLOCATION_FACTORY_TEMPLATE =
    "#fixture-registry:Fixture.Registry:AllocationFactory";
  return {
    "/registry/transfer-instruction/v1/transfer-factory": factoryAnswer(
      "transfer-factory-v1",
      CID.transferFactory,
      FACTORY_TEMPLATE,
      { transferKind: "offer" },
    ),
    "/registry/transfer-instruction/v2/transfer-factory": factoryAnswer(
      "transfer-factory-v2",
      CID.transferFactory,
      FACTORY_TEMPLATE,
      { transferKind: "offer" },
    ),
    ...Object.fromEntries(
      ["v1", "v2"].flatMap((version) =>
        ["accept", "reject", "withdraw"].map((action) => [
          `/registry/transfer-instruction/${version}/{transferInstructionId}/choice-contexts/${action}`,
          contextAnswer(
            `transfer-instruction-${version}-${action}`,
            RULES_TEMPLATE,
            CID.contextContract,
          ),
        ]),
      ),
    ),
    "/registry/allocation-instruction/v1/allocation-factory": factoryAnswer(
      "allocation-factory-v1",
      CID.allocationFactory,
      ALLOCATION_FACTORY_TEMPLATE,
    ),
    "/registry/allocation-instruction/v2/allocation-factory": factoryAnswer(
      "allocation-factory-v2",
      CID.allocationFactory,
      ALLOCATION_FACTORY_TEMPLATE,
    ),
    ...Object.fromEntries(
      ["execute-transfer", "withdraw", "cancel"].map((action) => [
        `/registry/allocations/v1/{allocationId}/choice-contexts/${action}`,
        contextAnswer(
          `allocation-v1-${action}`,
          RULES_TEMPLATE,
          CID.contextContract,
        ),
      ]),
    ),
    ...Object.fromEntries(
      ["withdraw", "cancel"].map((action) => [
        `/registry/allocations/v2/{allocationId}/choice-contexts/${action}`,
        contextAnswer(
          `allocation-v2-${action}`,
          RULES_TEMPLATE,
          CID.contextContract,
        ),
      ]),
    ),
  };
}

/**
 * Scan's canned answer to a Canton Coin transfer factory request (an offer: the receiver has no preapproval). The
 * factory is the DSO's `ExternalPartyAmuletRules`; the context names the rules, the open round and the external-party
 * config state under Splice's context keys, and each named contract, and the factory, is disclosed.
 */
function scanRegistry() {
  const amulet = (module, entity) => `#splice-amulet:${module}:${entity}`;
  const named = [
    [
      "amulet-rules",
      amulet("Splice.AmuletRules", "AmuletRules"),
      CID.amuletRules,
    ],
    [
      "open-round",
      amulet("Splice.Round", "OpenMiningRound"),
      CID.openMiningRound,
    ],
    [
      "external-party-config-state",
      amulet("Splice.ExternalPartyConfigState", "ExternalPartyConfigState"),
      CID.externalPartyConfigState,
    ],
  ];
  return {
    "/registry/transfer-instruction/v1/transfer-factory": {
      factoryId: CID.externalPartyAmuletRules,
      transferKind: "offer",
      choiceContext: {
        choiceContextData: {
          values: Object.fromEntries(
            named.map(([key, , contractId]) => [
              key,
              { tag: "AV_ContractId", value: contractId },
            ]),
          ),
        },
        disclosedContracts: [
          ...named.map(([key, templateId, contractId]) =>
            disclosed(templateId, contractId, `amulet-${key}`),
          ),
          disclosed(
            amulet(
              "Splice.ExternalPartyAmuletRules",
              "ExternalPartyAmuletRules",
            ),
            CID.externalPartyAmuletRules,
            "amulet-external-party-amulet-rules",
          ),
        ],
      },
    },
  };
}

async function generateDa(dir) {
  const serviceEntry = join(
    dir,
    "node_modules",
    "@canton-network",
    "core-token-standard-service",
    "dist",
    "index.js",
  );
  const { TokenStandardService } = await import(
    pathToFileURL(serviceEntry).href
  );
  const registries = {
    [new URL(REGISTRY_URL).origin]: daRegistry(),
    [new URL(SCAN_URL).origin]: scanRegistry(),
  };
  let calls = [];
  const stubClient = (version, url) => ({
    post: async (path, _body, options) => {
      const answer = registries[new URL(String(url)).origin]?.[path];
      if (answer === undefined) {
        throw new Error(
          `No canned ${version} registry answer for ${String(url)} ${path}`,
        );
      }
      calls.push({
        method: "POST",
        path,
        ...(options?.path !== undefined ? { pathParams: options.path } : {}),
        answer,
      });
      return json(answer);
    },
    get: async (path) => {
      throw new Error(`Unexpected registry GET ${path}`);
    },
  });
  const ledgerProvider = {
    request: async () => {
      throw new Error("Fixtures never read the ledger");
    },
  };
  const service = new TokenStandardService(
    ledgerProvider,
    async () => "fixture-token",
    false,
  );
  service.core.getTokenStandardClient = (url) => stubClient("v1", url);
  service.core.getTokenStandardClientV2 = (url) => stubClient("v2", url);
  service.core.getTokenStandardClientWithVersion = (url, version) =>
    stubClient(version, url);
  const registryUrl = new URL(REGISTRY_URL);
  const account = (owner) => service.core.toBasicAccount(owner);

  const settlementV1 = {
    executor: EXECUTOR,
    settlementRef: { id: "fixture-settlement-1", cid: null },
    requestedAt: iso(-MINUTE),
    allocateBefore: iso(DAY),
    settleBefore: iso(2 * DAY),
    meta: { values: {} },
  };
  const allocationSpecV1 = {
    settlement: settlementV1,
    transferLegId: "leg-0",
    transferLeg: {
      sender: ALICE,
      receiver: BOB,
      amount: "12.5",
      instrumentId: INSTRUMENT,
      meta: { values: {} },
    },
  };
  const settlementV2 = {
    executors: [EXECUTOR],
    id: "fixture-settlement-2",
    cid: null,
    meta: { values: {} },
  };
  const allocationSpecV2 = {
    admin: ADMIN,
    authorizer: account(ALICE),
    transferLegSides: [
      {
        transferLegId: "leg-0",
        side: "SenderSide",
        otherside: account(BOB),
        amount: "12.5",
        instrumentId: INSTRUMENT.id,
        meta: { values: {} },
      },
    ],
    settlementDeadline: iso(2 * DAY),
    nextIterationFunding: null,
    committed: false,
    meta: { values: {} },
  };

  /** Each case: what wallet-sdk calls, the service method it lands on, who acts, and the frozen action it is. */
  const cases = [
    {
      id: "v1.transfer",
      standard: "cip56-v1",
      action: "transfer",
      actAs: [ALICE],
      builder: "TokenStandardService.transfer.createTransfer",
      build: () =>
        service.transfer.createTransfer(
          ALICE,
          BOB,
          "12.5",
          ADMIN,
          INSTRUMENT.id,
          registryUrl,
          [CID.holding1, CID.holding2],
          "rent",
          new Date(NOW + DAY),
        ),
    },
    {
      // Canton Coin, as wallet-sdk's `token.v1.transfer.create({ instrumentId: "Amulet", registryUrl: <Scan> })` sends
      // it: the namespace resolves the instrument's admin (the DSO) and registry, then calls this method.
      id: "v1.transfer.amulet",
      standard: "cip56-v1",
      action: "transfer",
      actAs: [ALICE],
      builder:
        "TokenStandardService.transfer.createTransfer (wallet-sdk token.v1.transfer.create, instrument Amulet at Scan)",
      build: () =>
        service.transfer.createTransfer(
          ALICE,
          BOB,
          "25.0",
          AMULET.admin,
          AMULET.id,
          new URL(SCAN_URL),
          [CID.holding1],
          "dinner",
          new Date(NOW + DAY),
        ),
    },
    ...[
      ["accept", "transfer.accept", BOB],
      ["reject", "transfer.reject", BOB],
      ["withdraw", "transfer.withdraw", ALICE],
    ].map(([verb, action, actor]) => {
      const method = `create${verb[0].toUpperCase()}${verb.slice(1)}TransferInstruction`;
      return {
        id: `v1.transfer-instruction.${verb}`,
        standard: "cip56-v1",
        action,
        actAs: [actor],
        builder: `TokenStandardService.transfer.${method}`,
        build: () =>
          service.transfer[method](CID.transferInstruction, registryUrl),
      };
    }),
    {
      id: "v2.transfer",
      standard: "cip56-v2",
      action: "transfer",
      actAs: [ALICE],
      builder: "TokenStandardService.v2.transfer.createTransfer",
      build: () =>
        service.v2.transfer.createTransfer(
          {
            sender: account(ALICE),
            receiver: account(BOB),
            amount: "12.5",
            instrumentAdmin: ADMIN,
            instrumentId: INSTRUMENT.id,
            inputUtxos: [CID.holding1, CID.holding2],
            memo: "rent",
            expiryDate: new Date(NOW + DAY),
          },
          registryUrl,
        ),
    },
    ...[
      ["accept", "transfer.accept", BOB],
      ["reject", "transfer.reject", BOB],
      ["withdraw", "transfer.withdraw", ALICE],
    ].map(([verb, action, actor]) => ({
      id: `v2.transfer-instruction.${verb}`,
      standard: "cip56-v2",
      action,
      actAs: [actor],
      builder: `TokenStandardService.v2.transfer.${verb}TransferInstruction`,
      build: () =>
        service.v2.transfer[`${verb}TransferInstruction`](
          CID.transferInstruction,
          [actor],
          registryUrl,
        ),
    })),
    {
      id: "v1.allocation.allocate",
      standard: "cip56-v1",
      action: "allocation.allocate",
      actAs: [ALICE],
      builder: "TokenStandardService.allocation.createAllocationInstruction",
      build: () =>
        service.allocation.createAllocationInstruction(
          allocationSpecV1,
          ADMIN,
          registryUrl,
          [CID.holding1],
          iso(-MINUTE),
        ),
    },
    {
      id: "v1.allocation.execute",
      standard: "cip56-v1",
      action: "allocation.execute",
      actAs: [EXECUTOR],
      builder:
        "TokenStandardService.allocation.createExecuteTransferAllocation",
      build: () =>
        service.allocation.createExecuteTransferAllocation(
          CID.allocation,
          registryUrl,
        ),
    },
    {
      id: "v1.allocation.withdraw",
      standard: "cip56-v1",
      action: "allocation.withdraw",
      actAs: [ALICE],
      builder: "TokenStandardService.allocation.createWithdrawAllocation",
      build: () =>
        service.allocation.createWithdrawAllocation(
          CID.allocation,
          registryUrl,
        ),
    },
    {
      id: "v1.allocation.cancel",
      standard: "cip56-v1",
      action: null,
      actAs: [EXECUTOR],
      builder: "TokenStandardService.allocation.createCancelAllocation",
      build: () =>
        service.allocation.createCancelAllocation(CID.allocation, registryUrl),
    },
    {
      id: "v1.allocation-instruction.withdraw",
      standard: "cip56-v1",
      action: null,
      actAs: [ALICE],
      builder:
        "TokenStandardService.allocation.createWithdrawAllocationInstruction",
      build: () =>
        service.allocation.createWithdrawAllocationInstruction(
          CID.allocationInstruction,
        ),
    },
    {
      id: "v1.allocation-request.reject",
      standard: "cip56-v1",
      action: null,
      actAs: [ALICE],
      builder: "TokenStandardService.allocation.createRejectAllocationRequest",
      build: () =>
        service.allocation.createRejectAllocationRequest(
          CID.allocationRequest,
          ALICE,
        ),
    },
    {
      id: "v1.allocation-request.withdraw",
      standard: "cip56-v1",
      action: null,
      actAs: [EXECUTOR],
      builder:
        "TokenStandardService.allocation.createWithdrawAllocationRequest",
      build: () =>
        service.allocation.createWithdrawAllocationRequest(
          CID.allocationRequest,
        ),
    },
    {
      id: "v2.allocation.allocate",
      standard: "cip56-v2",
      action: "allocation.allocate",
      actAs: [ALICE],
      builder: "TokenStandardService.v2.allocation.createAllocation",
      build: () =>
        service.v2.allocation.createAllocation(
          {
            settlement: settlementV2,
            spec: allocationSpecV2,
            admin: ADMIN,
            inputUtxos: [CID.holding1],
            requestedAt: iso(-MINUTE),
          },
          registryUrl,
        ),
    },
    ...[
      ["withdraw", "allocation.withdraw", ALICE],
      ["cancel", null, EXECUTOR],
    ].map(([verb, action, actor]) => ({
      id: `v2.allocation.${verb}`,
      standard: "cip56-v2",
      action,
      actAs: [actor],
      builder: "TokenStandardService.v2.allocation.createAllocationChoice",
      build: () =>
        service.v2.allocation.createAllocationChoice(
          verb,
          CID.allocation,
          [actor],
          registryUrl,
        ),
    })),
    ...["accept", "reject", "withdraw"].map((verb) => ({
      id: `v2.allocation-request.${verb}`,
      standard: "cip56-v2",
      action: null,
      actAs: [verb === "withdraw" ? EXECUTOR : ALICE],
      builder:
        "TokenStandardService.v2.allocation.createAllocationRequestChoice",
      build: async () =>
        service.v2.allocation.createAllocationRequestChoice(
          verb,
          CID.allocationRequest,
          [verb === "withdraw" ? EXECUTOR : ALICE],
        ),
    })),
  ];

  const fixtures = [];
  for (const { build, ...meta } of cases) {
    calls = [];
    const [exercise, disclosedContracts] = await atFixtureClock(build);
    if (calls.length > 1) {
      throw new Error(`${meta.id}: more than one registry call`);
    }
    const [call] = calls;
    const choiceArgument = exercise.choiceArgument;
    fixtures.push({
      ...meta,
      registry: call ?? null,
      // wallet-sdk wraps the service's exercise as a CIP-0103 command: `[{ ExerciseCommand }, disclosedContracts]`.
      commands: [{ ExerciseCommand: exercise }],
      disclosedContracts: disclosedContracts ?? [],
      choiceContext: choiceArgument?.extraArgs?.context?.values ?? null,
    });
  }
  return json(fixtures);
}

// ---- Fairmint node-sdk 0.0.301 ----

async function generateNodeSdk(dir) {
  const require = createRequire(join(dir, "package.json"));
  const root = join(
    dir,
    "node_modules",
    "@fairmint",
    "canton-node-sdk",
    "build",
    "src",
    "wallets",
  );
  // `wallets/commands.js` and `wallets/da-utilities/client.js` are not in node-sdk's export map; they are the pure
  // builders and the registry client `createWallet` runs, reached by file path.
  const commands = require(join(root, "commands.js"));
  const { createDaUtilitiesClient } = require(
    join(root, "da-utilities", "client.js"),
  );
  const { MINT_OFFER_REJECT_REASON } = require(join(root, "wallet.js"));
  if (typeof MINT_OFFER_REJECT_REASON !== "string") {
    throw new Error("node-sdk no longer exports MINT_OFFER_REJECT_REASON");
  }

  const DA_TEMPLATES = {
    transferFactory:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Service.TransferRule:TransferRule",
    allocationFactory:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Service.AllocationFactory:AllocationFactory",
    rules: "#fixture-registry:Fixture.Registry:Rules",
  };
  const context = (name, templateId, contractId) => ({
    choiceContextData: choiceContextData(name),
    disclosedContracts: [
      disclosed(templateId, contractId, name, { extraFields: true }),
    ],
  });
  const registrar = `/api/token-standard/v0/registrars/${encodeURIComponent(ADMIN)}/registry`;
  const answers = {
    [`GET /api/utilities/v0/operator`]: { partyId: OPERATOR },
    [`POST ${registrar}/transfer-instruction/v1/transfer-factory`]: {
      factoryId: CID.transferFactory,
      transferKind: "offer",
      choiceContext: context(
        "transfer-factory",
        DA_TEMPLATES.transferFactory,
        CID.transferFactory,
      ),
    },
    ...Object.fromEntries(
      ["accept", "reject", "withdraw"].map((action) => [
        `POST ${registrar}/transfer-instruction/v1/${CID.transferInstruction}/choice-contexts/${action}`,
        context(
          `transfer-instruction-${action}`,
          DA_TEMPLATES.rules,
          CID.contextContract,
        ),
      ]),
    ),
    [`POST /api/utilities/v0/registry/mint/v0/offer/${CID.mintOffer}/choice-contexts/accept`]:
      context("mint-offer-accept", DA_TEMPLATES.rules, CID.contextContract),
    [`POST /api/utilities/v0/registry/burn/v0/request`]: {
      factoryId: CID.allocationFactory,
      choiceContext: context(
        "burn-request",
        DA_TEMPLATES.allocationFactory,
        CID.allocationFactory,
      ),
    },
  };
  let calls = [];
  const fetch = async (url, init) => {
    const path = url.slice(REGISTRY_URL.length);
    const key = `${init.method} ${path}`;
    const answer = answers[key];
    if (answer === undefined) throw new Error(`No canned answer for ${key}`);
    calls.push({ method: init.method, path, answer });
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify(answer),
    };
  };
  const client = createDaUtilitiesClient("devnet", {
    baseUrl: REGISTRY_URL,
    fetch,
  });

  const transferSpec = {
    sender: ALICE,
    receiver: BOB,
    amount: "12.5",
    instrumentId: INSTRUMENT,
    requestedAt: iso(-MINUTE),
    executeBefore: iso(DAY),
    inputHoldingCids: [CID.holding1, CID.holding2],
    meta: { values: { "splice.lfdecentralizedtrust.org/reason": "rent" } },
  };
  const burn = {
    instrumentId: INSTRUMENT,
    amount: "3.0",
    holder: ALICE,
    reference: "fixture-burn-0001",
    requestedAt: iso(-MINUTE),
    executeBefore: iso(7 * DAY),
  };

  const cases = [
    {
      id: "transfer",
      action: "transfer",
      actAs: [ALICE],
      builder: "transferCommand",
      build: async () => {
        const factory = await client.transferFactory(ADMIN, transferSpec);
        return [
          commands.transferCommand({
            factoryId: factory.factoryId,
            expectedAdmin: ADMIN,
            transfer: transferSpec,
            context: factory.choiceContextData,
          }),
          factory.disclosedContracts,
        ];
      },
    },
    ...[
      ["accept", "transfer.accept", BOB],
      ["reject", "transfer.reject", BOB],
      ["withdraw", "transfer.withdraw", ALICE],
    ].map(([verb, action, actor]) => ({
      id: `transfer-instruction.${verb}`,
      action,
      actAs: [actor],
      builder: `transferInstructionCommand(…, "${verb}", …)`,
      build: async () => {
        const ctx = await client.transferInstructionContext(
          ADMIN,
          CID.transferInstruction,
          verb,
        );
        return [
          commands.transferInstructionCommand(
            CID.transferInstruction,
            verb,
            ctx.choiceContextData,
          ),
          ctx.disclosedContracts,
        ];
      },
    })),
    {
      id: "mint-offer.accept",
      action: "mintOffer.accept",
      actAs: [ALICE],
      builder: "acceptMintOfferCommand",
      build: async () => {
        const ctx = await client.mintOfferAcceptContext(CID.mintOffer);
        return [
          commands.acceptMintOfferCommand(CID.mintOffer, ctx.choiceContextData),
          ctx.disclosedContracts,
        ];
      },
    },
    {
      id: "mint-offer.reject",
      action: "mintOffer.reject",
      actAs: [ALICE],
      builder:
        "rejectMintOfferCommand (reason: wallet.js MINT_OFFER_REJECT_REASON)",
      build: async () => [
        commands.rejectMintOfferCommand(
          CID.mintOffer,
          MINT_OFFER_REJECT_REASON,
        ),
        [],
      ],
    },
    {
      id: "burn.request",
      action: "burn.request",
      actAs: [ALICE],
      builder: "requestBurnCommand",
      build: async () => {
        const factory = await client.burnRequestContext({
          holder: ALICE,
          holdingContractIds: [CID.holding1],
          instrumentId: INSTRUMENT,
        });
        return [
          commands.requestBurnCommand({
            allocationFactoryCid: factory.factoryId,
            expectedAdmin: ADMIN,
            burn,
            holdingCids: [CID.holding1],
            context: factory.choiceContextData,
          }),
          factory.disclosedContracts,
        ];
      },
    },
    {
      id: "burn.cancel",
      action: "burn.cancel",
      actAs: [ALICE],
      builder: "cancelBurnRequestCommand",
      build: async () => [
        commands.cancelBurnRequestCommand(CID.burnRequest),
        [],
      ],
    },
    {
      id: "preapproval.create",
      action: "preapproval.create",
      actAs: [ALICE],
      builder: "createDaTransferPreapprovalCommand",
      build: async () => [
        commands.createDaTransferPreapprovalCommand({
          operator: await client.operatorParty(),
          receiver: ALICE,
          instrumentAdmin: ADMIN,
          instrumentIds: [INSTRUMENT.id],
        }),
        [],
      ],
    },
    {
      id: "preapproval.remove",
      action: "preapproval.remove",
      actAs: [ALICE],
      builder: "withdrawTransferPreapprovalCommand",
      build: async () => [
        commands.withdrawTransferPreapprovalCommand(CID.preapproval, ALICE),
        [],
      ],
    },
    {
      id: "lock.release",
      action: "lock.release",
      actAs: [ALICE],
      builder: "ownerExpireLockCommand",
      build: async () => [
        commands.ownerExpireLockCommand(CID.lockedAmulet),
        [],
      ],
    },
  ];

  const fixtures = [];
  for (const { build, ...meta } of cases) {
    calls = [];
    const [command, disclosedContracts] = await atFixtureClock(build);
    if (calls.length > 1) throw new Error(`${meta.id}: more than one call`);
    const [call] = calls;
    const body = command.ExerciseCommand ?? command.CreateCommand;
    fixtures.push({
      ...meta,
      standard:
        meta.action === "lock.release"
          ? "amulet"
          : meta.action.startsWith("transfer")
            ? "cip56-v1"
            : "da-utility-registry",
      registry: call ?? null,
      commands: [command],
      disclosedContracts,
      choiceContext: body?.choiceArgument?.extraArgs?.context?.values ?? null,
    });
  }
  if (fixtures.length !== 11) {
    throw new Error(
      `Expected node-sdk's 11 token-wallet actions, got ${fixtures.length}`,
    );
  }
  return json(fixtures);
}

// ---- Main ----

function header(dir, packages, builtWith) {
  return {
    generatedBy: "scripts/generate-token-standard-fixtures.mjs",
    regenerate: "npm run fixtures:token-standard",
    notice:
      "Generated: do not edit by hand. Outputs of the packages' own command builders, run with canned registry answers and no ledger. Every party id, contract id, blob and amount is fake.",
    clock: new Date(NOW).toISOString(),
    builtWith,
    sources: packages.map((name) => {
      const pkg = readPackageJson(dir, name);
      return { package: name, version: pkg.version, license: pkg.license };
    }),
  };
}

async function format(path, value) {
  const prettier = await import("prettier");
  const options = (await prettier.resolveConfig(path)) ?? {};
  return prettier.format(JSON.stringify(value), {
    ...options,
    filepath: path,
  });
}

async function main() {
  const dir = mkdtempSync(join(tmpdir(), "canton-privy-token-fixtures-"));
  try {
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({ name: "token-standard-fixtures", private: true }),
    );
    run(
      "npm",
      [
        "install",
        "--no-audit",
        "--no-fund",
        "--ignore-scripts",
        "--package-lock=false",
        "--save-exact",
        ...Object.entries(PINS).map(([name, version]) => `${name}@${version}`),
      ],
      dir,
    );
    for (const [name, version] of Object.entries(PINS)) {
      const installed = readPackageJson(dir, name).version;
      if (installed !== version) {
        throw new Error(`${name}: installed ${installed}, pinned ${version}`);
      }
    }
    const walletSdk = readPackageJson(dir, "@canton-network/wallet-sdk");
    const servicePin =
      walletSdk.dependencies?.["@canton-network/core-token-standard-service"];
    if (servicePin !== PINS["@canton-network/core-token-standard-service"]) {
      throw new Error(
        `wallet-sdk ${walletSdk.version} builds through core-token-standard-service ${servicePin}, not the pinned one`,
      );
    }

    const outputs = {
      [`da-wallet-sdk-${PINS["@canton-network/wallet-sdk"]}.json`]: {
        header: header(
          dir,
          [
            "@canton-network/wallet-sdk",
            "@canton-network/core-token-standard-service",
          ],
          "wallet-sdk's token namespace calls TokenStandardService (core-token-standard-service) for every command below; each fixture runs that service method, with its registry client stubbed.",
        ),
        fixtures: await generateDa(dir),
      },
      [`node-sdk-${PINS["@fairmint/canton-node-sdk"]}.json`]: {
        header: header(
          dir,
          ["@fairmint/canton-node-sdk"],
          "createWallet's pure builders (build/src/wallets/commands.js), fed by its DA Utilities client (build/src/wallets/da-utilities/client.js) over a stubbed fetch: node-sdk's 11 token-wallet actions.",
        ),
        fixtures: await generateNodeSdk(dir),
      },
    };

    mkdirSync(fixturesDir, { recursive: true });
    const drift = [];
    for (const [name, value] of Object.entries(outputs)) {
      const path = join(fixturesDir, name);
      const text = await format(path, value);
      if (check) {
        let current = "";
        try {
          current = readFileSync(path, "utf8");
        } catch {
          // Missing counts as drift.
        }
        if (current !== text) drift.push(name);
      } else {
        writeFileSync(path, text);
        console.log(`wrote test/fixtures/token-standard/${name}`);
      }
    }
    if (drift.length > 0) {
      throw new Error(
        `Token-standard fixtures differ from the builders: ${drift.join(", ")}. Run npm run fixtures:token-standard.`,
      );
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

await main();
