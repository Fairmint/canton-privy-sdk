/**
 * Canton error bodies (`JsCantonError`, the Ledger JSON API's error answer) as DA's `LedgerProvider` rejects with them:
 * the parsed body alone, no HTTP status. `cause` and `context` name parties and contracts, as the participant's do; the
 * classifier must never need or repeat them.
 */

const ALICE = `alice::1220${"4".repeat(64)}`;

/** One `JsCantonError` body: the decision fields, plus the participant's text and context. */
export function jsCantonError(
  code: string,
  fields: {
    readonly errorCategory: number;
    readonly grpcCodeValue?: number;
    readonly definiteAnswer?: boolean;
    readonly retryInfo?: string;
  },
): Record<string, unknown> {
  return {
    code,
    cause: `${code}: contract 00secret of ${ALICE}`,
    correlationId: "corr-1",
    traceId: "trace-1",
    context: { participant: "participant1", party: ALICE },
    resources: [["CONTRACT_ID", "00secret"]],
    ...fields,
  };
}

/** Bodies Canton answers, with the category each must classify as. */
export const CANTON_ERROR_FIXTURES: readonly {
  readonly name: string;
  readonly body: Record<string, unknown>;
  readonly category: string;
}[] = [
  {
    name: "a deduplicated command (ALREADY_EXISTS, not a definite answer)",
    body: jsCantonError("DUPLICATE_COMMAND", {
      errorCategory: 10,
      grpcCodeValue: 6,
      definiteAnswer: false,
    }),
    category: "duplicate",
  },
  {
    name: "a submission already in flight",
    body: jsCantonError("SUBMISSION_ALREADY_IN_FLIGHT", {
      errorCategory: 2,
      grpcCodeValue: 10,
      retryInfo: "1 second",
    }),
    category: "duplicate",
  },
  {
    name: "an archived contract",
    body: jsCantonError("CONTRACT_NOT_FOUND", {
      errorCategory: 11,
      grpcCodeValue: 5,
    }),
    category: "ledger-rejected",
  },
  {
    name: "a Daml error",
    body: jsCantonError("DAML_INTERPRETATION_ERROR", {
      errorCategory: 9,
      grpcCodeValue: 9,
    }),
    category: "ledger-rejected",
  },
  {
    name: "a malformed command",
    body: jsCantonError("INVALID_ARGUMENT", {
      errorCategory: 8,
      grpcCodeValue: 3,
    }),
    category: "invalid-command",
  },
  {
    name: "a missing permission",
    body: jsCantonError("PERMISSION_DENIED", {
      errorCategory: 7,
      grpcCodeValue: 7,
    }),
    category: "ledger-rejected",
  },
  {
    name: "an unknown token",
    body: jsCantonError("UNAUTHENTICATED", {
      errorCategory: 6,
      grpcCodeValue: 16,
    }),
    category: "ledger-rejected",
  },
  {
    name: "sequencer backpressure",
    body: jsCantonError("SEQUENCER_BACKPRESSURE", {
      errorCategory: 2,
      grpcCodeValue: 10,
      retryInfo: "1 second",
    }),
    category: "unavailable",
  },
  {
    name: "a participant that is not running",
    body: jsCantonError("SERVICE_NOT_RUNNING", {
      errorCategory: 1,
      grpcCodeValue: 14,
      retryInfo: "1 second",
    }),
    category: "unavailable",
  },
  {
    name: "a request whose state is unknown after its deadline",
    body: jsCantonError("REQUEST_TIME_OUT", {
      errorCategory: 3,
      grpcCodeValue: 4,
    }),
    category: "timeout",
  },
  {
    name: "a rate limit",
    body: jsCantonError("PARTICIPANT_BACKPRESSURE", {
      errorCategory: 2,
      grpcCodeValue: 8,
    }),
    category: "rate-limited",
  },
  {
    name: "a party that already exists",
    body: jsCantonError("PARTY_ALREADY_EXISTS", {
      errorCategory: 10,
      grpcCodeValue: 6,
    }),
    category: "unknown",
  },
  {
    name: "an internal error",
    body: jsCantonError("LEDGER_API_INTERNAL_ERROR", {
      errorCategory: 4,
      grpcCodeValue: 13,
    }),
    category: "unknown",
  },
  {
    name: "an unsupported operation",
    body: jsCantonError("UNSUPPORTED_OPERATION", {
      errorCategory: 14,
      grpcCodeValue: 12,
    }),
    category: "ledger-rejected",
  },
  {
    name: "a Daml error that is not a definite answer",
    body: jsCantonError("DAML_INTERPRETATION_ERROR", {
      errorCategory: 9,
      grpcCodeValue: 9,
      definiteAnswer: false,
    }),
    category: "unknown",
  },
];
