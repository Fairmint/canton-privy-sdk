/**
 * The deadline of the offer an organization accepts or rejects, read by the offer's ID through the built-in ledger port
 * over a participant that behaves as Canton 3.5 to 3.7 does (read in its source, not recorded): it filters by party and
 * by template or interface, answers `CONTRACT_EVENTS_NOT_FOUND` for what it does not show, and refuses an unpaged list
 * above its limit with 413. Each failure comes with a status, as `createLedgerApiFetch` throws it, and as the bare body
 * DA's `LedgerProvider` rejects with.
 */
import { describe, expect, it } from "vitest";
import type { CantonLedgerApi } from "../../../../src/server.js";
import { createBuiltInLedgerPort } from "../../../../src/server/ledger/ports.js";
import { readOfferDeadline } from "../../../../src/server/organization/proposal.js";

const ORG = `org::1220${"a".repeat(64)}`;
const OTHER = `other::1220${"b".repeat(64)}`;
const OFFER = `00${"41".repeat(33)}`;
const PACKAGE = "ab".repeat(32);
const DEADLINE = "2026-12-24T12:00:00Z";
const LIST_LIMIT = 200;

const BY_ID = "/v2/events/events-by-contract-id";
const LEDGER_END = "/v2/state/ledger-end";
const LIST = "/v2/state/active-contracts";

type Kind = "transfer v1" | "transfer v2" | "mint";
type Style = "status" | "bare body";

interface Contract {
  readonly contractId: string;
  readonly kind: Kind;
  readonly party: string;
  readonly deadline?: string;
  readonly archived?: true;
  /** Reached this participant by reassignment or party replication: active, without a create event here. */
  readonly assigned?: true;
  readonly viewFailed?: true;
}

const offerOf = (kind: Kind, fields: Partial<Contract> = {}): Contract => ({
  contractId: OFFER,
  kind,
  party: ORG,
  ...fields,
});

/** More offers than the participant lists, none of them `OFFER`. */
const crowd = (kind: Kind): readonly Contract[] =>
  Array.from({ length: LIST_LIMIT + 1 }, (_, index) => ({
    contractId: `00${index.toString(16).padStart(66, "0")}`,
    kind,
    party: ORG,
  }));

const interfaceOf = (kind: Kind) =>
  `Splice.Api.Token.TransferInstruction${kind === "transfer v2" ? "V2" : "V1"}:TransferInstruction`;

function createdEvent(contract: Contract): Record<string, unknown> {
  const deadline = contract.deadline ?? DEADLINE;
  if (contract.kind === "mint") {
    return {
      contractId: contract.contractId,
      templateId: `${PACKAGE}:Utility.Registry.App.V0.Model.Mint:MintOffer`,
      createArgument: { mint: { executeBefore: deadline } },
    };
  }
  return {
    contractId: contract.contractId,
    templateId: `${PACKAGE}:Utility.Registry.App.V0.Model.Transfer:TransferOffer`,
    createArgument: {},
    interfaceViews: [
      {
        interfaceId: `${PACKAGE}:${interfaceOf(contract.kind)}`,
        ...(contract.viewFailed === true
          ? { viewStatus: { code: 9 } }
          : { viewValue: { transfer: { executeBefore: deadline } } }),
      },
    ],
  };
}

/** A participant's refusal, as each kind of transport throws it. */
function refusal(style: Style, status: number, body: unknown): unknown {
  if (style === "bare body") return body;
  const code = (body as { code?: unknown } | undefined)?.code;
  return Object.assign(new Error(`HTTP ${String(status)}`), {
    status,
    ...(typeof code === "string" ? { cantonError: body } : {}),
  });
}

function participant(
  contracts: readonly Contract[],
  style: Style = "status",
  overrides: Readonly<Record<string, () => unknown>> = {},
) {
  const reads: string[] = [];
  const ledgerApi: CantonLedgerApi = {
    async request({ params }) {
      reads.push(params.resource);
      const override = overrides[params.resource];
      if (override !== undefined) return override();
      if (params.resource === LEDGER_END) return { offset: 9 };
      const body = params.body as {
        readonly contractId?: string;
        readonly eventFormat: {
          readonly filtersByParty: Readonly<Record<string, unknown>>;
        };
      };
      const [[party, filter]] = Object.entries(
        body.eventFormat.filtersByParty,
      ) as [[string, unknown]];
      const wanted = JSON.stringify(filter);
      const visible = contracts.filter(
        (contract) =>
          contract.party === party &&
          wanted.includes(
            contract.kind === "mint"
              ? "Utility.Registry.App.V0.Model.Mint:MintOffer"
              : interfaceOf(contract.kind),
          ),
      );
      if (params.resource === BY_ID) {
        const found = visible.find(
          (contract) =>
            contract.contractId === body.contractId &&
            contract.assigned !== true,
        );
        if (found === undefined) {
          throw refusal(style, 404, {
            code: "CONTRACT_EVENTS_NOT_FOUND",
            cause: "Contract events not found, or not visible.",
            errorCategory: 11,
            grpcCodeValue: 5,
          });
        }
        return {
          created: { createdEvent: createdEvent(found), synchronizerId: "s" },
          ...(found.archived === true
            ? {
                archived: {
                  archivedEvent: { contractId: found.contractId },
                  synchronizerId: "s",
                },
              }
            : {}),
        };
      }
      const active = visible.filter((contract) => contract.archived !== true);
      if (active.length > LIST_LIMIT) {
        throw refusal(style, 413, {
          code: "JSON_API_MAXIMUM_LIST_ELEMENTS_NUMBER_REACHED",
          cause: "The number of matching elements is greater than the limit.",
          errorCategory: 2,
        });
      }
      return active.map((contract) => ({
        contractEntry: {
          JsActiveContract: { createdEvent: createdEvent(contract) },
        },
      }));
    },
  };
  return {
    reads,
    port: createBuiltInLedgerPort({ ledgerApi, userId: "app-user" }),
  };
}

const deadlineOf = (
  port: Parameters<typeof readOfferDeadline>[0],
  kind: Kind,
) =>
  readOfferDeadline(
    port,
    ORG,
    kind === "mint" ? "mint offer" : "transfer offer",
    OFFER,
    kind === "transfer v2" ? "v2" : "v1",
  );

const KINDS: readonly Kind[] = ["transfer v1", "transfer v2", "mint"];
const CASES = KINDS.flatMap((kind) =>
  (["status", "bare body"] as const).map((style) => [kind, style] as const),
);

describe.each(CASES)("a %s offer's deadline (%s refusals)", (kind, style) => {
  it("is read by the offer's ID, however many offers the party has", async () => {
    const { port, reads } = participant([...crowd(kind), offerOf(kind)], style);
    await expect(deadlineOf(port, kind)).resolves.toBe(DEADLINE);
    expect(reads).toEqual([BY_ID]);
  });

  it("refuses an archived offer, one that is unknown or pruned, and one only another party sees", async () => {
    for (const contracts of [
      [offerOf(kind, { archived: true })],
      [],
      [offerOf(kind, { party: OTHER })],
    ]) {
      await expect(
        deadlineOf(participant(contracts, style).port, kind),
      ).rejects.toMatchObject({ code: "STATE_CONFLICT", retryable: false });
    }
  });

  it("does not call an offer inactive when neither read could tell", async () => {
    // Active or gone, the participant answers the same: not found by its ID, and too many offers to list.
    for (const contracts of [
      [...crowd(kind), offerOf(kind, { assigned: true })],
      crowd(kind),
    ]) {
      await expect(
        deadlineOf(participant(contracts, style).port, kind),
      ).rejects.toMatchObject({
        code: "TRANSPORT_FAILED",
        outcome: "not-submitted",
        retryable: false,
        message: expect.stringContaining("is not known") as unknown,
      });
    }
  });

  it("finds an active offer that has no create event on this participant", async () => {
    const { port, reads } = participant(
      [offerOf(kind, { assigned: true })],
      style,
    );
    await expect(deadlineOf(port, kind)).resolves.toBe(DEADLINE);
    expect(reads).toEqual([BY_ID, LEDGER_END, LIST]);
  });

  it("looks in the list when the endpoint is not served, and never reads that as a missing offer", async () => {
    for (const status of [404, 405, 501]) {
      const unserved = {
        [BY_ID]: () => {
          throw refusal(style, status, "Not served here.");
        },
      };
      await expect(
        deadlineOf(participant([offerOf(kind)], style, unserved).port, kind),
      ).resolves.toBe(DEADLINE);
      await expect(
        deadlineOf(participant([], style, unserved).port, kind),
      ).rejects.toMatchObject({ code: "STATE_CONFLICT" });
      await expect(
        deadlineOf(
          participant([...crowd(kind), offerOf(kind)], style, unserved).port,
          kind,
        ),
      ).rejects.toMatchObject({
        code: "TRANSPORT_FAILED",
        outcome: "not-submitted",
        retryable: false,
        message: expect.stringContaining("http-list-max-elements-limit"),
      });
    }
  });

  it("refuses when the participant is unavailable, without asking it for the list", async () => {
    const { port, reads } = participant([offerOf(kind)], style, {
      [BY_ID]: () => {
        throw refusal(style, 503, {
          code: "SERVICE_NOT_RUNNING",
          errorCategory: 1,
        });
      },
    });
    await expect(deadlineOf(port, kind)).rejects.toMatchObject({
      code: "TRANSPORT_FAILED",
      outcome: "not-submitted",
      retryable: true,
    });
    expect(reads).toEqual([BY_ID]);
  });

  it("refuses when the list cannot be read either, whatever the first read said", async () => {
    for (const contracts of [[offerOf(kind, { assigned: true })], []]) {
      const { port } = participant(contracts, style, {
        [LIST]: () => {
          throw refusal(style, 503, {
            code: "SERVICE_NOT_RUNNING",
            errorCategory: 1,
          });
        },
      });
      await expect(deadlineOf(port, kind)).rejects.toMatchObject({
        code: "TRANSPORT_FAILED",
        retryable: true,
      });
    }
  });

  it("refuses an answer about another contract, one without events, and one without a deadline", async () => {
    const other = offerOf(kind, { contractId: `00${"99".repeat(33)}` });
    const ours = { createdEvent: createdEvent(offerOf(kind)) };
    for (const answer of [
      { created: { createdEvent: createdEvent(other) } },
      { created: ours, archived: { archivedEvent: other } },
      { created: ours, archived: {} },
      { created: null, archived: null },
      {},
      [],
      undefined,
      { created: { createdEvent: { contractId: OFFER } } },
      {
        created: {
          createdEvent: createdEvent(offerOf(kind, { deadline: "soon" })),
        },
      },
    ]) {
      const { port, reads } = participant([offerOf(kind)], style, {
        [BY_ID]: () => answer,
      });
      await expect(deadlineOf(port, kind)).rejects.toMatchObject({
        code: "TRANSPORT_INVALID_RESPONSE",
        outcome: "not-submitted",
      });
      expect(reads).toEqual([BY_ID]);
    }
  });
});

describe("an offer's deadline", () => {
  it("may be retried after a failure that can pass, also when the party has too many offers to list", async () => {
    for (const [thrown, retryable] of [
      [new TypeError("fetch failed"), true],
      [refusal("status", 500, { code: "INTERNAL", errorCategory: 4 }), true],
      [refusal("bare body", 500, { code: "INTERNAL", errorCategory: 4 }), true],
      [refusal("status", 501, undefined), false],
      [refusal("status", 403, undefined), false],
      [
        refusal("status", 400, {
          code: "DEPRECATED_API_DISABLED",
          errorCategory: 9,
        }),
        false,
      ],
    ] as const) {
      const { port } = participant(crowd("mint"), "status", {
        [BY_ID]: () => {
          throw thrown;
        },
      });
      await expect(deadlineOf(port, "mint")).rejects.toMatchObject({
        code: "TRANSPORT_FAILED",
        outcome: "not-submitted",
        retryable,
      });
    }
    const { port } = participant(crowd("mint"));
    const own = {
      read: async (input: Parameters<typeof port.read>[0]) => {
        if (input.resource === BY_ID) throw { code: 4200 };
        return port.read(input);
      },
    };
    await expect(deadlineOf(own, "mint")).rejects.toMatchObject({
      code: "TRANSPORT_FAILED",
      retryable: false,
    });
  });

  it("is refused when the participant could not compute the offer's view", async () => {
    for (const kind of ["transfer v1", "transfer v2"] as const) {
      const { port } = participant([offerOf(kind, { viewFailed: true })]);
      await expect(deadlineOf(port, kind)).rejects.toMatchObject({
        code: "TRANSPORT_INVALID_RESPONSE",
      });
    }
  });

  it("is still found through an app's own port that does not know the read", async () => {
    const { port } = participant([offerOf("mint")]);
    for (const thrown of [
      new Error("Unsupported read."),
      { code: 4200, message: "This ledger read is not offered." },
      { status: 400 },
      { status: 403 },
      undefined,
    ]) {
      const own = {
        read: async (input: Parameters<typeof port.read>[0]) => {
          if (input.resource === BY_ID) throw thrown;
          return port.read(input);
        },
      };
      await expect(deadlineOf(own, "mint")).resolves.toBe(DEADLINE);
    }
  });
});
