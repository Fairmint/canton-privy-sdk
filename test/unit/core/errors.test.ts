/** The error model: codes, phases, categories and outcomes, and the two error classes. */
import { describe, expect, it } from "vitest";

import {
  CANTON_PRIVY_ERROR_CATEGORIES,
  CANTON_PRIVY_ERROR_CODES,
  CANTON_PRIVY_ERROR_OUTCOMES,
  CANTON_PRIVY_ERROR_PHASES,
  CIP103_ERROR_CODES,
  CantonPrivyError,
  CantonProviderError,
  toSafeCantonPrivyError,
} from "../../../src/index.js";
import {
  toCantonPrivyError,
  withCantonPrivyErrors,
} from "../../../src/core/rpc-errors.js";

describe("error codes, phases, categories and outcomes", () => {
  it("lists every code once, the reserved ones included", () => {
    expect(new Set(CANTON_PRIVY_ERROR_CODES).size).toBe(
      CANTON_PRIVY_ERROR_CODES.length,
    );
    for (const reserved of [
      "PRIVY_POLICY_DENIED",
      "PRIVY_MFA_REQUIRED",
      "PRIVY_MFA_FAILED",
      "PRIVY_RATE_LIMITED",
      "NO_CANTON_WALLET",
      "SIGNER_NOT_GRANTED",
      "WEBHOOK_INVALID",
      "DISCLOSED_CONTRACT_REFUSED",
      "HASH_MISMATCH",
      "LEDGER_OUTCOME_UNKNOWN",
      "SUBMISSION_MISMATCH",
      "UNSUPPORTED_TRANSACTION",
      "MANAGED_POLICY_DENIED",
    ] as const) {
      expect(CANTON_PRIVY_ERROR_CODES).toContain(reserved);
    }
    expect(CANTON_PRIVY_ERROR_PHASES).toContain("backend");
    expect(CANTON_PRIVY_ERROR_OUTCOMES).toEqual([
      "not-submitted",
      "unknown",
      "rejected",
    ]);
    expect(CANTON_PRIVY_ERROR_CATEGORIES).toContain("integrity");
  });

  it("gives every code a category and an outcome, unless the error names its own", () => {
    for (const code of CANTON_PRIVY_ERROR_CODES) {
      const error = new CantonPrivyError(code, "input", "x");
      expect(CANTON_PRIVY_ERROR_CATEGORIES, code).toContain(error.category);
      expect(CANTON_PRIVY_ERROR_OUTCOMES, code).toContain(error.outcome);
    }
    expect(new CantonPrivyError("HASH_MISMATCH", "verify", "x")).toMatchObject({
      category: "integrity",
      outcome: "not-submitted",
    });
    expect(
      new CantonPrivyError("MANAGED_POLICY_DENIED", "policy", "x"),
    ).toMatchObject({ category: "not-allowed" });
    expect(
      new CantonPrivyError("LEDGER_OUTCOME_UNKNOWN", "backend", "x").outcome,
    ).toBe("unknown");
    expect(
      new CantonPrivyError("LEDGER_REJECTED", "backend", "x").outcome,
    ).toBe("rejected");
    // An answer lost or unreadable: the service may have acted (Privy signed, the participant executed).
    for (const code of [
      "PRIVY_UNAVAILABLE",
      "PRIVY_INVALID_RESPONSE",
      "TRANSPORT_FAILED",
      "TRANSPORT_INVALID_RESPONSE",
      "BACKEND_REFUSED",
    ] as const) {
      expect(new CantonPrivyError(code, "wallet", "x").outcome, code).toBe(
        "unknown",
      );
    }
    expect(
      new CantonPrivyError("PRIVY_UNAVAILABLE", "wallet", "x", {
        outcome: "not-submitted",
      }).outcome,
    ).toBe("not-submitted");
    const own = new CantonPrivyError("PRIVY_RATE_LIMITED", "transport", "x", {
      outcome: "unknown",
      category: "timeout",
      retryAfterMs: 1_000,
      rpcCode: -32005,
      cantonErrorId: "SOME_ERROR",
      reason: "later",
    });
    expect(own).toMatchObject({
      outcome: "unknown",
      category: "timeout",
      retryAfterMs: 1_000,
      rpcCode: -32005,
      cantonErrorId: "SOME_ERROR",
      reason: "later",
    });
    // Optional fields are absent, not undefined.
    expect(
      new CantonPrivyError("STATE_CONFLICT", "state", "x"),
    ).not.toHaveProperty("rpcCode");
  });

  it("toSafeCantonPrivyError keeps the typed fields and calls anything else's outcome unknown", () => {
    const cause = new Error("secret-token-123");
    const safe = toSafeCantonPrivyError(
      new CantonPrivyError("BACKEND_REFUSED", "backend", "Refused.", {
        rpcCode: -32000,
        outcome: "not-submitted",
        category: "invalid-input",
        cause,
      }),
    );
    expect(safe).toEqual({
      code: "BACKEND_REFUSED",
      phase: "backend",
      retryable: false,
      message: "Refused.",
      safeContext: {},
      outcome: "not-submitted",
      category: "invalid-input",
      rpcCode: -32000,
    });
    expect(JSON.stringify(safe)).not.toContain("secret-token-123");
    expect(toSafeCantonPrivyError(new Error("x"))).toMatchObject({
      code: "PRIVY_UNAVAILABLE",
      outcome: "unknown",
      category: "unknown",
    });
  });
});

describe("CantonProviderError", () => {
  it("reads its outcome from the code and data.submitted", () => {
    const outcome = (code: number, data?: Record<string, unknown>) =>
      new CantonProviderError(code, "x", data).outcome;
    expect(outcome(CIP103_ERROR_CODES.userRejected)).toBe("not-submitted");
    expect(outcome(CIP103_ERROR_CODES.invalidInput)).toBe("not-submitted");
    expect(outcome(CIP103_ERROR_CODES.resourceUnavailable)).toBe("unknown");
    expect(
      outcome(CIP103_ERROR_CODES.resourceUnavailable, { submitted: false }),
    ).toBe("unknown");
    expect(outcome(CIP103_ERROR_CODES.transactionRejected)).toBe("rejected");
    expect(outcome(CIP103_ERROR_CODES.internalError)).toBe("unknown");
    expect(
      outcome(CIP103_ERROR_CODES.internalError, { submitted: false }),
    ).toBe("not-submitted");
  });

  it("reads its category, Canton error ID, reason and retry hint from data, bounded", () => {
    const error = new CantonProviderError(-32003, "Rejected.", {
      category: "ledger-rejected",
      cantonErrorId: "CONTRACT_NOT_FOUND",
      reason: "Not yours.",
      retryAfterMs: 60_000,
    });
    expect(error).toMatchObject({
      outcome: "rejected",
      category: "ledger-rejected",
      cantonErrorId: "CONTRACT_NOT_FOUND",
      reason: "Not yours.",
      retryAfterMs: 60_000,
    });
    const odd = new CantonProviderError(-32603, "x", {
      category: "made-up",
      cantonErrorId: "lower case",
      reason: "two\nlines",
      retryAfterMs: -1,
    });
    expect(odd.category).toBe("unknown");
    expect(odd).not.toHaveProperty("cantonErrorId");
    expect(odd).not.toHaveProperty("reason");
    expect(odd).not.toHaveProperty("retryAfterMs");
    expect(new CantonProviderError(4001, "x").category).toBe("user-rejected");
    expect(new CantonProviderError(-32005, "x").category).toBe("rate-limited");
  });
});

describe("toCantonPrivyError", () => {
  it("wraps a backend failure as the SDK's error, with the backend's code as rpcCode", () => {
    const cases: readonly [CantonProviderError, Record<string, unknown>][] = [
      [
        new CantonProviderError(-32002, "Unknown.", { partyId: "p::1220" }),
        {
          code: "LEDGER_OUTCOME_UNKNOWN",
          outcome: "unknown",
          safeContext: { partyId: "p::1220" },
        },
      ],
      [
        new CantonProviderError(-32003, "Rejected.", {
          cantonErrorId: "CONTRACT_NOT_FOUND",
        }),
        {
          code: "LEDGER_REJECTED",
          outcome: "rejected",
          cantonErrorId: "CONTRACT_NOT_FOUND",
        },
      ],
      [
        new CantonProviderError(4100, "Not yours.", { submitted: false }),
        { code: "POLICY_DENIED", category: "not-allowed" },
      ],
      [
        new CantonProviderError(-32000, "Party not allowed.", {
          category: "not-allowed",
          reason: "Taken.",
          submitted: false,
        }),
        { code: "POLICY_DENIED", reason: "Taken." },
      ],
      [
        new CantonProviderError(-32603, "Not the command's.", {
          category: "integrity",
          submitted: false,
        }),
        {
          code: "HASH_MISMATCH",
          category: "integrity",
          outcome: "not-submitted",
        },
      ],
      [
        new CantonProviderError(-32005, "Too many.", {
          category: "rate-limited",
          retryAfterMs: 60_000,
          submitted: false,
        }),
        { code: "RATE_LIMITED", retryAfterMs: 60_000, retryable: true },
      ],
      [
        new CantonProviderError(-32000, "Denied.", {
          category: "not-allowed",
          backendCode: "MANAGED_POLICY_DENIED",
        }),
        { code: "MANAGED_POLICY_DENIED" },
      ],
      [new CantonProviderError(4001, "No."), { code: "USER_REJECTED" }],
      [
        new CantonProviderError(-32602, "Bad.", { submitted: false }),
        { code: "INVALID_SIGNING_REQUEST" },
      ],
      [new CantonProviderError(-32601, "No op."), { code: "BACKEND_REFUSED" }],
      // The browser transport's own failures: a read (nothing submitted) may be retried, a sent write may not.
      [
        new CantonProviderError(-32603, "Timed out.", {
          transport: "timeout",
          submitted: false,
        }),
        {
          code: "TRANSPORT_FAILED",
          category: "timeout",
          outcome: "not-submitted",
          retryable: true,
        },
      ],
      [
        new CantonProviderError(-32603, "Timed out.", { transport: "timeout" }),
        {
          code: "TRANSPORT_FAILED",
          category: "timeout",
          outcome: "unknown",
          retryable: false,
        },
      ],
      [
        new CantonProviderError(-32603, "Unreachable.", {
          transport: "network",
          submitted: false,
        }),
        {
          code: "TRANSPORT_FAILED",
          category: "unavailable",
          outcome: "not-submitted",
          retryable: true,
        },
      ],
      [
        new CantonProviderError(-32603, "Lost.", { transport: "network" }),
        {
          code: "TRANSPORT_FAILED",
          category: "unavailable",
          outcome: "unknown",
          retryable: false,
        },
      ],
      // The provider's pre-submit -32000 keeps the transport's marker (a prepare that timed out): retryable.
      [
        new CantonProviderError(-32000, "Timed out.", {
          transport: "timeout",
          submitted: false,
          backendCode: -32603,
        }),
        {
          code: "TRANSPORT_FAILED",
          category: "timeout",
          outcome: "not-submitted",
          retryable: true,
        },
      ],
      // A timed-out execute is -32002: outcome unknown, never a transport failure.
      [
        new CantonProviderError(-32002, "Unknown.", { transport: "timeout" }),
        {
          code: "LEDGER_OUTCOME_UNKNOWN",
          outcome: "unknown",
          retryable: false,
        },
      ],
      // Whatever a backend says beside it: the ledger may have executed the operation.
      [
        new CantonProviderError(-32002, "Unknown.", {
          category: "unavailable",
        }),
        { code: "LEDGER_OUTCOME_UNKNOWN", retryable: false },
      ],
      [
        new CantonProviderError(-32002, "Unknown.", {
          backendCode: "SIGNING_TIMEOUT",
          retryable: true,
        }),
        { code: "LEDGER_OUTCOME_UNKNOWN", retryable: false },
      ],
      // A named category still wins over the transport's; the code stays TRANSPORT_FAILED.
      [
        new CantonProviderError(-32603, "Lost.", {
          transport: "network",
          category: "not-allowed",
        }),
        {
          code: "TRANSPORT_FAILED",
          category: "not-allowed",
          outcome: "unknown",
          retryable: false,
        },
      ],
    ];
    for (const [rpc, expected] of cases) {
      const wrapped = toCantonPrivyError(rpc);
      expect(wrapped, rpc.message).toBeInstanceOf(CantonPrivyError);
      expect(wrapped, rpc.message).toMatchObject({
        phase: "backend",
        rpcCode: rpc.code,
        message: rpc.message,
        cause: rpc,
        ...expected,
      });
    }
    // Anything else passes through unchanged.
    const other = new Error("x");
    expect(toCantonPrivyError(other)).toBe(other);
  });

  it("lets the thrower say the outcome is unknown where the code reads as not submitted", () => {
    expect(new CantonProviderError(4900, "x").outcome).toBe("not-submitted");
    const error = new CantonProviderError(4900, "x", undefined, {
      outcome: "unknown",
    });
    expect(error.outcome).toBe("unknown");
    expect(toCantonPrivyError(error)).toMatchObject({
      outcome: "unknown",
      retryable: false,
    });
  });

  it("keeps only primitive, bounded data in safeContext", () => {
    const wrapped = toCantonPrivyError(
      new CantonProviderError(-32000, "x", {
        submitted: false,
        superseded: true,
        nested: { a: 1 },
        long: "x".repeat(301),
      }),
    ) as CantonPrivyError;
    expect(wrapped.safeContext).toEqual({ submitted: false, superseded: true });
  });

  it("withCantonPrivyErrors rethrows a backend failure wrapped", async () => {
    await expect(
      withCantonPrivyErrors(async () => {
        throw new CantonProviderError(-32002, "Unknown.");
      }),
    ).rejects.toMatchObject({ code: "LEDGER_OUTCOME_UNKNOWN" });
    await expect(withCantonPrivyErrors(async () => 7)).resolves.toBe(7);
  });
});
