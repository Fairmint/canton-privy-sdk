/** The ledger failure classifier: Canton's error model read from a `CantonLedgerPortError`, and nothing else. */
import { describe, expect, it } from "vitest";

import {
  CANTON_ERROR_CATEGORY,
  classifyCantonLedgerPortError,
  classifyLedgerFailure,
} from "../../../src/internal/ledger-errors.js";
import {
  createLedgerApiFetch,
  type CantonLedgerPortError,
} from "../../../src/server.js";
import { CantonPrivyError } from "../../../src/core/errors.js";
import {
  CANTON_ERROR_FIXTURES,
  jsCantonError,
} from "../../fixtures/canton-errors.js";

const BASE = "https://participant.example/api/json-api";

/** What `createLedgerApiFetch` throws for one answer (or a fetch that rejects), as a read or a mutation. */
async function fetchFailure(
  answer: () => Promise<Response>,
  semantics: "read" | "mutation",
): Promise<unknown> {
  const ledgerApi = createLedgerApiFetch({
    url: BASE,
    token: async () => "token-1",
    fetch: answer as typeof fetch,
  });
  return ledgerApi
    .request(
      {
        method: "ledgerApi",
        params: {
          requestMethod: "post",
          resource: "/v2/interactive-submission/executeAndWait",
          body: {},
        },
      },
      { semantics },
    )
    .then(
      () => {
        throw new Error("expected a failure");
      },
      (error: unknown) => error,
    );
}

const json = (body: unknown, status: number) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

describe("classifyCantonLedgerPortError", () => {
  it("knows each of Canton's error category ids", () => {
    expect(Object.values(CANTON_ERROR_CATEGORY)).toEqual([
      1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    ]);
  });

  const table: readonly [string, CantonLedgerPortError, string][] = [
    // A duplicate is named by its ID, whatever else the error says.
    [
      "duplicate, indefinite",
      {
        status: 409,
        cantonError: {
          code: "DUPLICATE_COMMAND",
          errorCategory: 10,
          definiteAnswer: false,
        },
        outcomeUnknown: true,
      },
      "duplicate",
    ],
    [
      "duplicate, ID only",
      { cantonError: { code: "DUPLICATE_COMMAND" } },
      "duplicate",
    ],
    [
      "duplicate for submission",
      { cantonError: { code: "DUPLICATE_COMMAND_FOR_SUBMISSION" } },
      "duplicate",
    ],
    // An unknown outcome or an indefinite answer is never a refusal.
    [
      "outcome unknown over a refusal",
      {
        status: 404,
        cantonError: { code: "CONTRACT_NOT_FOUND", errorCategory: 11 },
        outcomeUnknown: true,
      },
      "unknown",
    ],
    [
      "indefinite refusal",
      {
        status: 400,
        cantonError: {
          code: "CONTRACT_NOT_FOUND",
          errorCategory: 11,
          definiteAnswer: false,
        },
      },
      "unknown",
    ],
    ["outcome unknown alone", { outcomeUnknown: true }, "unknown"],
    // The numeric category wins over the status and the gRPC code.
    [
      "category over status (transient on 400)",
      { status: 400, cantonError: { code: "X_ERROR", errorCategory: 1 } },
      "unavailable",
    ],
    [
      "category over status (refusal on 500)",
      {
        status: 500,
        cantonError: { code: "DAML_INTERPRETATION_ERROR", errorCategory: 9 },
      },
      "ledger-rejected",
    ],
    [
      "category over gRPC code",
      {
        cantonError: {
          code: "X_ERROR",
          errorCategory: 8,
          grpcCodeValue: 5,
        },
      },
      "invalid-command",
    ],
    [
      "resource exists is not a duplicate",
      {
        status: 409,
        cantonError: { code: "PARTY_ALREADY_EXISTS", errorCategory: 10 },
      },
      "unknown",
    ],
    [
      "definite answer keeps the category",
      {
        cantonError: {
          code: "CONTRACT_NOT_FOUND",
          errorCategory: 11,
          definiteAnswer: true,
        },
      },
      "ledger-rejected",
    ],
    // A rate limit, by status or gRPC code.
    ["429", { status: 429 }, "rate-limited"],
    [
      "RESOURCE_EXHAUSTED",
      { cantonError: { code: "X_ERROR", errorCategory: 2, grpcCodeValue: 8 } },
      "rate-limited",
    ],
    // Without a known category: the ID, the gRPC code, then the status.
    [
      "unknown category, overload ID",
      {
        status: 409,
        cantonError: { code: "SEQUENCER_BACKPRESSURE", errorCategory: 99 },
      },
      "unavailable",
    ],
    [
      "no category, malformed ID",
      { status: 400, cantonError: { code: "INVALID_ARGUMENT" } },
      "invalid-command",
    ],
    [
      "no category, NOT_FOUND",
      { cantonError: { code: "X_ERROR", grpcCodeValue: 5 } },
      "ledger-rejected",
    ],
    [
      "no category, ALREADY_EXISTS",
      { cantonError: { code: "X_ERROR", grpcCodeValue: 6 } },
      "unknown",
    ],
    ["409", { status: 409 }, "unknown"],
    ["404", { status: 404 }, "ledger-rejected"],
    ["425", { status: 425 }, "unknown"],
    ["503", { status: 503 }, "unavailable"],
    ["504", { status: 504 }, "timeout"],
    ["500", { status: 500 }, "unknown"],
    // Nothing answered (a network failure on a read, a token that could not be obtained).
    ["no fields", {}, "unknown"],
  ];
  for (const [name, error, category] of table) {
    it(`${name}: ${category}`, () => {
      expect(classifyCantonLedgerPortError(error).category).toBe(category);
    });
  }

  it("reports only a well-formed Canton error ID and the status", () => {
    expect(
      classifyCantonLedgerPortError({
        status: 404,
        cantonError: { code: "CONTRACT_NOT_FOUND", errorCategory: 11 },
      }),
    ).toEqual({
      category: "ledger-rejected",
      cantonErrorId: "CONTRACT_NOT_FOUND",
      status: 404,
    });
    expect(
      classifyCantonLedgerPortError({
        cantonError: { code: "contract 00secret of alice", errorCategory: 11 },
      }),
    ).toEqual({ category: "ledger-rejected" });
  });
});

describe("classifyLedgerFailure", () => {
  it("classifies DA's bare JsCantonError bodies (no status) by their category", () => {
    for (const { name, body, category } of CANTON_ERROR_FIXTURES) {
      const cause = classifyLedgerFailure(body);
      expect(cause.category, name).toBe(category);
      expect(cause.status, name).toBeUndefined();
      expect(cause.cantonErrorId, name).toBe(body["code"]);
      // Nothing of the participant's text or context.
      expect(JSON.stringify(cause), name).not.toMatch(/alice|00secret|corr-1/u);
    }
  });

  it("classifies what createLedgerApiFetch throws: the status and the Canton body", async () => {
    for (const { name, body, category } of CANTON_ERROR_FIXTURES) {
      // A 4xx: the participant answered, so even a mutation's outcome is what the body says.
      const error = await fetchFailure(async () => json(body, 400), "mutation");
      expect(classifyLedgerFailure(error), name).toMatchObject({
        category,
        status: 400,
      });
    }
    // A 5xx to a mutation, without a definite answer, may have run.
    const unavailable = jsCantonError("SERVICE_NOT_RUNNING", {
      errorCategory: 1,
      grpcCodeValue: 14,
    });
    await expect(
      fetchFailure(async () => json(unavailable, 503), "mutation"),
    ).resolves.toMatchObject({ outcomeUnknown: true });
    expect(
      classifyLedgerFailure(
        await fetchFailure(async () => json(unavailable, 503), "mutation"),
      ).category,
    ).toBe("unknown");
    expect(
      classifyLedgerFailure(
        await fetchFailure(async () => json(unavailable, 503), "read"),
      ).category,
    ).toBe("unavailable");
    // A definite 5xx refusal is read as one.
    const definite = jsCantonError("DAML_INTERPRETATION_ERROR", {
      errorCategory: 9,
      definiteAnswer: true,
    });
    expect(
      classifyLedgerFailure(
        await fetchFailure(async () => json(definite, 500), "mutation"),
      ).category,
    ).toBe("ledger-rejected");
    // A non-JSON error answer: the status alone.
    expect(
      classifyLedgerFailure(
        await fetchFailure(
          async () => new Response("Too many requests", { status: 429 }),
          "read",
        ),
      ),
    ).toEqual({ category: "rate-limited", status: 429 });
  });

  it("classifies transport failures: nothing answered is unknown, and a mutation's outcome is unknown", async () => {
    for (const thrown of [
      new TypeError("fetch failed"),
      Object.assign(new Error("timed out"), { name: "TimeoutError" }),
      Object.assign(new Error("aborted"), { name: "AbortError" }),
    ]) {
      const read = await fetchFailure(() => Promise.reject(thrown), "read");
      expect(read).not.toHaveProperty("outcomeUnknown");
      expect(classifyLedgerFailure(read)).toEqual({ category: "unknown" });
      const mutation = await fetchFailure(
        () => Promise.reject(thrown),
        "mutation",
      );
      expect(mutation).toMatchObject({ outcomeUnknown: true });
      expect(classifyLedgerFailure(mutation)).toEqual({ category: "unknown" });
    }
  });

  it("reads a port error a custom port throws, on the error or its cause chain", () => {
    expect(
      classifyLedgerFailure({
        status: 404,
        cantonError: { code: "CONTRACT_NOT_FOUND", errorCategory: 11 },
      }),
    ).toEqual({
      category: "ledger-rejected",
      cantonErrorId: "CONTRACT_NOT_FOUND",
      status: 404,
    });
    expect(
      classifyLedgerFailure(
        Object.assign(new Error("wrapped"), {
          cause: { outcomeUnknown: true, status: 400 },
        }),
      ).category,
    ).toBe("unknown");
    // A DA body kept as the cause of a wrapper.
    expect(
      classifyLedgerFailure(
        Object.assign(new Error("wrapped"), {
          cause: jsCantonError("DUPLICATE_COMMAND", { errorCategory: 10 }),
        }),
      ).category,
    ).toBe("duplicate");
  });

  it("never reads an error's own name or code, or this SDK's own errors, as Canton's", () => {
    for (const error of [
      Object.assign(new Error("x"), { name: "ValidationError" }),
      Object.assign(new Error("x"), { name: "NetworkError" }),
      Object.assign(new Error("x"), { code: "DUPLICATE_COMMAND" }),
      new CantonPrivyError("TRANSPORT_INVALID_RESPONSE", "transport", "x"),
      { code: -32003, message: "rejected" },
      "a string",
      undefined,
    ]) {
      expect(classifyLedgerFailure(error)).toEqual({ category: "unknown" });
    }
  });
});
