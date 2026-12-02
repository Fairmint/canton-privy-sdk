/**
 * buildCntnRegistryCommand (D9) against the golden vector: test/vectors/submissions/node-sdk.json holds
 * @fairmint/canton-node-sdk 0.0.301's own builders' output (generate-node-sdk.mjs); for the same inputs the builder's
 * JSON is byte-identical, for every CNTN action. Anything the SDK's token reader would refuse is refused here.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  CNTN_TOKEN_ACTIONS,
  buildCntnRegistryCommand,
  type BuildCntnRegistryCommandOptions,
  type CantonRegistryChoiceContext,
} from "../../../src/index.js";

interface Golden {
  readonly organization: string;
  readonly now: string;
  readonly fixtures: readonly {
    readonly name: string;
    readonly submission: unknown;
  }[];
}

const golden = JSON.parse(
  readFileSync(
    new URL("../../vectors/submissions/node-sdk.json", import.meta.url),
    "utf8",
  ),
) as Golden;

// The generator's inputs (generate-node-sdk.mjs).
const NOW = Date.parse(golden.now);
const HOUR = 60 * 60_000;
const ORGANIZATION = golden.organization;
const RECEIVER = `receiver::1220${"bb".repeat(32)}`;
const ADMIN = `cntn-admin::1220${"cc".repeat(32)}`;
const OPERATOR = `da-operator::1220${"dd".repeat(32)}`;
const instrumentId = { admin: ADMIN, id: "CNTN" };
const cid = (byte: string) => `00${byte.repeat(33)}`;
/** The registry's answer, with the `debug*` fields DA's registry adds (dropped from the submission). */
const choiceContext: CantonRegistryChoiceContext = {
  choiceContextData: {
    values: {
      "utility.digitalasset.com/instrument-configuration": {
        tag: "AV_ContractId",
        value: cid("11"),
      },
    },
  },
  disclosedContracts: [
    {
      templateId:
        "#utility-registry-v0:Utility.Registry.V0.Configuration.Instrument:InstrumentConfiguration",
      contractId: cid("11"),
      createdEventBlob: "CgMyLjESBnJlZ2lzdHJ5",
      synchronizerId: `global-domain::1220${"ee".repeat(32)}`,
      debugPackageName: "utility-registry-v0",
    } as CantonRegistryChoiceContext["disclosedContracts"][number],
  ],
};
const transferDeadline = new Date(NOW + (24 * HOUR - 5 * 60_000) + 24 * HOUR);
const burnDeadline = new Date(NOW + 24 * HOUR + 7 * 24 * HOUR);
const requestedAt = new Date(NOW - 60_000);

const OPTIONS: Readonly<Record<string, BuildCntnRegistryCommandOptions>> = {
  transfer: {
    action: "transfer",
    partyId: ORGANIZATION,
    factoryId: cid("21"),
    expectedAdmin: ADMIN,
    receiver: RECEIVER,
    amount: "10",
    instrumentId,
    inputHoldingCids: [cid("31")],
    requestedAt,
    executeBefore: transferDeadline,
    choiceContext,
  },
  "transfer.accept": {
    action: "transfer.accept",
    contractId: cid("41"),
    choiceContext,
  },
  "transfer.reject": {
    action: "transfer.reject",
    contractId: cid("41"),
    choiceContext,
  },
  "transfer.withdraw": {
    action: "transfer.withdraw",
    contractId: cid("41"),
    choiceContext,
  },
  "mintOffer.accept": {
    action: "mintOffer.accept",
    contractId: cid("51"),
    choiceContext,
  },
  "mintOffer.reject": {
    action: "mintOffer.reject",
    contractId: cid("51"),
    reason: "Not expected",
  },
  "burn.request": {
    action: "burn.request",
    partyId: ORGANIZATION,
    factoryId: cid("61"),
    expectedAdmin: ADMIN,
    amount: "2.5",
    instrumentId,
    holdingCids: [cid("32")],
    reference: "burn-2026-11-24",
    requestedAt,
    executeBefore: burnDeadline,
    choiceContext,
  },
  "burn.cancel": { action: "burn.cancel", contractId: cid("71") },
  "preapproval.create": {
    action: "preapproval.create",
    partyId: ORGANIZATION,
    operator: OPERATOR,
    instrumentAdmin: ADMIN,
    instrumentIds: ["CNTN"],
  },
  "preapproval.remove": {
    action: "preapproval.remove",
    partyId: ORGANIZATION,
    contractId: cid("81"),
  },
};

describe("buildCntnRegistryCommand", () => {
  it("covers every CNTN action of the golden vector", () => {
    expect(golden.fixtures.map((fixture) => fixture.name).sort()).toEqual(
      [...CNTN_TOKEN_ACTIONS].sort(),
    );
  });

  it.each(golden.fixtures.map((fixture) => [fixture.name, fixture] as const))(
    "builds %s byte-identical to node-sdk 0.0.301",
    (name, fixture) => {
      const options = OPTIONS[name] as BuildCntnRegistryCommandOptions;
      expect(JSON.stringify(buildCntnRegistryCommand(options))).toBe(
        JSON.stringify(fixture.submission),
      );
    },
  );

  it("writes a transfer's memo, defaults requestedAt to now, and copies the choice context", () => {
    const values = {
      "utility.digitalasset.com/instrument-configuration": {
        tag: "AV_ContractId",
        value: cid("11"),
      },
    };
    const before = Date.now();
    const { requestedAt: _omitted, ...transfer } = OPTIONS[
      "transfer"
    ] as Extract<BuildCntnRegistryCommandOptions, { action: "transfer" }>;
    const built = buildCntnRegistryCommand({
      ...transfer,
      memo: "Invoice 7",
      choiceContext: { ...choiceContext, choiceContextData: { values } },
    });
    values["utility.digitalasset.com/instrument-configuration"].value =
      cid("99");
    const argument = (
      built.commands[0].ExerciseCommand as {
        choiceArgument: {
          transfer: { requestedAt: string; meta: unknown };
          extraArgs: unknown;
        };
      }
    ).choiceArgument;
    expect(argument.transfer.meta).toEqual({
      values: { "splice.lfdecentralizedtrust.org/reason": "Invoice 7" },
    });
    expect(Date.parse(argument.transfer.requestedAt)).toBeGreaterThanOrEqual(
      before,
    );
    expect(JSON.stringify(argument.extraArgs)).toContain(cid("11"));
  });

  it("reads a registry answer with no values as node-sdk 0.0.301 does (values ?? {})", () => {
    const fixture = golden.fixtures.find(
      (entry) => entry.name === "mintOffer.accept",
    );
    // node-sdk's parseChoiceContext takes `values ?? {}`, then acceptMintOfferCommand writes that empty context.
    const expected = JSON.parse(JSON.stringify(fixture?.submission)) as {
      commands: { ExerciseCommand: { choiceArgument: unknown } }[];
    };
    expected.commands[0]!.ExerciseCommand.choiceArgument = {
      extraArgs: { context: { values: {} }, meta: { values: {} } },
    };
    for (const choiceContextData of [{}, { values: null }]) {
      const built = buildCntnRegistryCommand({
        ...OPTIONS["mintOffer.accept"],
        choiceContext: {
          ...choiceContext,
          choiceContextData,
        } as unknown as CantonRegistryChoiceContext,
      } as BuildCntnRegistryCommandOptions);
      expect(JSON.stringify(built)).toBe(JSON.stringify(expected));
    }
  });

  it.each<[string, Record<string, unknown>]>([
    ["an unknown action", { action: "lock.release", contractId: cid("41") }],
    ["a malformed contract id", { contractId: "not-hex" }],
    ["a party that is no party", { partyId: "nobody" }],
    ["an amount with 11 places", { amount: "1.00000000001" }],
    ["a negative amount", { amount: "-1" }],
    ["a burn reference with personal data", { reference: "Jane Doe" }],
    ["an invalid deadline", { executeBefore: new Date(Number.NaN) }],
    ["no choice context", { choiceContext: undefined }],
    [
      "context values that are no object",
      {
        choiceContext: {
          ...choiceContext,
          choiceContextData: { values: ["a"] },
        },
      },
    ],
    [
      "a malformed disclosed contract",
      {
        choiceContext: {
          ...choiceContext,
          disclosedContracts: [{ contractId: cid("11") }],
        },
      },
    ],
    ["too many instruments", { instrumentIds: "abcdefghijk".split("") }],
  ])("refuses %s with INVALID_SIGNING_REQUEST", (_label, change) => {
    const base =
      "instrumentIds" in change
        ? OPTIONS["preapproval.create"]
        : "contractId" in change && !("action" in change)
          ? OPTIONS["mintOffer.accept"]
          : OPTIONS["burn.request"];
    expect(() =>
      buildCntnRegistryCommand({
        ...base,
        ...change,
      } as unknown as BuildCntnRegistryCommandOptions),
    ).toThrow(
      expect.objectContaining({
        code: "INVALID_SIGNING_REQUEST",
        outcome: "not-submitted",
      }) as Error,
    );
  });

  it("never echoes a throwing input into the error", () => {
    const hostile = {
      ...OPTIONS["mintOffer.accept"],
      get contractId(): string {
        throw new Error("secret-token-value");
      },
    } as unknown as BuildCntnRegistryCommandOptions;
    expect(() => buildCntnRegistryCommand(hostile)).toThrow(
      expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
    );
    try {
      buildCntnRegistryCommand(hostile);
    } catch (error) {
      expect(String((error as Error).message)).not.toContain("secret");
    }
  });

  it("never echoes an action whose getter answers differently on a second read", () => {
    let reads = 0;
    const hostile = {
      ...OPTIONS["burn.cancel"],
      get action(): string {
        reads += 1;
        return reads === 1 ? "burn.cancel" : "eyJhbGciOiJ-SECRET-JWT";
      },
    } as unknown as BuildCntnRegistryCommandOptions;
    // Read once: the command is the one the first answer asked for.
    expect(buildCntnRegistryCommand(hostile)).toEqual(
      golden.fixtures.find((entry) => entry.name === "burn.cancel")?.submission,
    );
    expect(reads).toBe(1);
    const refused = {
      ...OPTIONS["burn.cancel"],
      contractId: "not-hex",
      get action(): string {
        reads += 1;
        return reads % 2 === 0 ? "burn.cancel" : "eyJhbGciOiJ-SECRET-JWT";
      },
    } as unknown as BuildCntnRegistryCommandOptions;
    try {
      buildCntnRegistryCommand(refused);
      expect.unreachable();
    } catch (error) {
      expect(error).toMatchObject({ code: "INVALID_SIGNING_REQUEST" });
      expect(String((error as Error).message)).not.toContain("SECRET");
    }
  });
});
