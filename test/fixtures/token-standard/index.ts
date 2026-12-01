/**
 * The generated token-standard fixtures (`npm run fixtures:token-standard`): the commands DA's wallet-sdk 1.7.0 and
 * Fairmint's node-sdk 0.0.301 build, with the disclosed contracts and choice context of a canned registry answer. Read
 * and checked here so every suite gets the same typed view; never edit the JSON by hand.
 */
import { readFileSync } from "node:fs";

import { z } from "zod";

import type {
  CantonTokenAction,
  Cip103Command,
  Cip103DisclosedContract,
} from "../../../src/index.js";

/** The fixture files, by source. */
export const TOKEN_STANDARD_FIXTURE_FILES = Object.freeze({
  "da-wallet-sdk": "da-wallet-sdk-1.7.0.json",
  "node-sdk": "node-sdk-0.0.301.json",
} as const);

export type TokenStandardFixtureSource =
  keyof typeof TOKEN_STANDARD_FIXTURE_FILES;

const ACTIONS = [
  "transfer",
  "transfer.accept",
  "transfer.reject",
  "transfer.withdraw",
  "mintOffer.accept",
  "mintOffer.reject",
  "burn.request",
  "burn.cancel",
  "preapproval.create",
  "preapproval.remove",
  "lock.release",
  "allocation.allocate",
  "allocation.withdraw",
  "allocation.execute",
] as const satisfies readonly CantonTokenAction[];

const COMMAND_KINDS = [
  "CreateCommand",
  "ExerciseCommand",
  "CreateAndExerciseCommand",
  "ExerciseByKeyCommand",
] as const;

const record = z.record(z.string(), z.unknown());

/** One CIP-0103 command: exactly one command kind. */
const command = z
  .partialRecord(z.enum(COMMAND_KINDS), record)
  .refine((value) => Object.keys(value).length === 1, "one command kind")
  // The refine leaves exactly one kind, which is what the union states.
  .transform((value) => value as Cip103Command);

const disclosedContract = z
  .object({
    templateId: z.string().optional(),
    contractId: z.string(),
    createdEventBlob: z.string(),
    synchronizerId: z.string().optional(),
  })
  .strict()
  .transform(
    ({ templateId, synchronizerId, ...rest }): Cip103DisclosedContract => ({
      ...rest,
      ...(templateId !== undefined ? { templateId } : {}),
      ...(synchronizerId !== undefined ? { synchronizerId } : {}),
    }),
  );

const fixture = z
  .object({
    id: z.string(),
    standard: z.enum(["cip56-v1", "cip56-v2", "da-utility-registry", "amulet"]),
    /** The frozen token action the command is, or null when it is none of them (an allocation request choice). */
    action: z.enum(ACTIONS).nullable(),
    actAs: z.array(z.string()).min(1),
    builder: z.string(),
    registry: z
      .object({
        method: z.enum(["GET", "POST"]),
        path: z.string(),
        pathParams: record.optional(),
        answer: z.unknown(),
      })
      .strict()
      .nullable(),
    commands: z.array(command).min(1),
    disclosedContracts: z.array(disclosedContract),
    choiceContext: record.nullable(),
  })
  .strict();

const file = z
  .object({
    header: z
      .object({
        generatedBy: z.literal("scripts/generate-token-standard-fixtures.mjs"),
        regenerate: z.string(),
        notice: z.string(),
        clock: z.iso.datetime(),
        builtWith: z.string(),
        sources: z
          .array(
            z
              .object({
                package: z.string(),
                version: z.string(),
                license: z.string(),
              })
              .strict(),
          )
          .min(1),
      })
      .strict(),
    fixtures: z.array(fixture).min(1),
  })
  .strict();

export type TokenStandardFixtureFile = z.infer<typeof file>;
export type TokenStandardFixture = z.infer<typeof fixture> & {
  readonly source: TokenStandardFixtureSource;
};

/** One fixture file, parsed and checked. */
export function loadTokenStandardFixtureFile(
  source: TokenStandardFixtureSource,
): TokenStandardFixtureFile {
  const text = readFileSync(
    new URL(`./${TOKEN_STANDARD_FIXTURE_FILES[source]}`, import.meta.url),
    "utf8",
  );
  return file.parse(JSON.parse(text));
}

/** Every generated fixture of every source, each tagged with its source. Ids are unique per source. */
export function loadTokenStandardFixtures(): readonly TokenStandardFixture[] {
  return Object.keys(TOKEN_STANDARD_FIXTURE_FILES).flatMap((key) => {
    const source = key as TokenStandardFixtureSource;
    return loadTokenStandardFixtureFile(source).fixtures.map((entry) => ({
      ...entry,
      source,
    }));
  });
}

/** The fixture `<source>:<id>`, or a thrown error naming it. */
export function tokenStandardFixture(
  key: `${TokenStandardFixtureSource}:${string}`,
): TokenStandardFixture {
  const found = loadTokenStandardFixtures().find(
    (entry) => `${entry.source}:${entry.id}` === key,
  );
  if (found === undefined) throw new Error(`No token-standard fixture ${key}`);
  return found;
}
