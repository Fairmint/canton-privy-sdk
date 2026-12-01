/**
 * The inline node-sdk adapter (`nodeSdkLedgerApi`) against a stub `LedgerJsonApiClient`: the URL, query, body and
 * options it hands node-sdk for a GET, a POST read and a POST mutation, and that node-sdk's `ApiError` for a duplicate
 * command still classifies as a duplicate once it passes through the adapter.
 *
 *   npm test
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { ApiError, type LedgerJsonApiClient } from "@fairmint/canton-node-sdk";

// The SDK's own classifier (internal: the built-in ports run it on every transport failure).
import { classifyLedgerFailure } from "../../../src/internal/ledger-errors.js";
import { nodeSdkLedgerApi } from "../node-sdk-transport.js";

const API_URL = "http://participant.test:7575";

interface Call {
  readonly method: "get" | "post";
  readonly url: string;
  readonly body?: unknown;
  readonly auth: unknown;
  readonly options: unknown;
}

function stubClient(answer: () => Promise<unknown> = async () => ({})): {
  readonly client: LedgerJsonApiClient;
  readonly calls: Call[];
} {
  const calls: Call[] = [];
  const stub = {
    getApiUrl: () => API_URL,
    makeGetRequest: (url: string, auth: unknown, options: unknown) => {
      calls.push({ method: "get", url, auth, options });
      return answer();
    },
    makePostRequest: (
      url: string,
      body: unknown,
      auth: unknown,
      options: unknown,
    ) => {
      calls.push({ method: "post", url, body, auth, options });
      return answer();
    },
  };
  return { client: stub as unknown as LedgerJsonApiClient, calls };
}

describe("nodeSdkLedgerApi", () => {
  it("fills path parameters, encodes the query and keeps the signal on a GET", async () => {
    const { client, calls } = stubClient();
    const signal = new AbortController().signal;
    await nodeSdkLedgerApi(client).request(
      {
        method: "ledgerApi",
        params: {
          requestMethod: "get",
          resource: "/v2/parties/{party}",
          path: { party: "alice::1220ab" },
          query: { identityProviderId: "", limit: 5 },
        },
      },
      { signal, semantics: "read" },
    );
    assert.deepEqual(calls, [
      {
        method: "get",
        url: `${API_URL}/v2/parties/alice%3A%3A1220ab?identityProviderId=&limit=5`,
        auth: { includeBearerToken: true },
        options: { signal },
      },
    ]);
  });

  it("marks a POST read as a read, so node-sdk may retry it", async () => {
    const { client, calls } = stubClient();
    const body = { beginExclusive: 0, userId: "u", parties: ["alice::1220ab"] };
    await nodeSdkLedgerApi(client).request(
      {
        method: "ledgerApi",
        params: {
          requestMethod: "post",
          resource: "/v2/commands/completions",
          body,
          query: { limit: 20 },
        },
      },
      { semantics: "read" },
    );
    assert.deepEqual(calls, [
      {
        method: "post",
        url: `${API_URL}/v2/commands/completions?limit=20`,
        body,
        auth: { includeBearerToken: true },
        options: { requestSemantics: "read" },
      },
    ]);
  });

  it("sends a POST mutation without read semantics", async () => {
    const { client, calls } = stubClient();
    const signal = new AbortController().signal;
    const body = { submissionId: "s-1" };
    await nodeSdkLedgerApi(client).request(
      {
        method: "ledgerApi",
        params: {
          requestMethod: "post",
          resource: "/v2/interactive-submission/executeAndWait",
          body,
        },
      },
      { signal, semantics: "mutation" },
    );
    assert.deepEqual(calls, [
      {
        method: "post",
        url: `${API_URL}/v2/interactive-submission/executeAndWait`,
        body,
        auth: { includeBearerToken: true },
        options: { signal },
      },
    ]);
  });

  it("passes node-sdk's ApiError through so a 409 DUPLICATE_COMMAND classifies as a duplicate", async () => {
    const duplicate = new ApiError("HTTP 409: Conflict", 409, "Conflict", {
      code: "DUPLICATE_COMMAND",
      cause: "A command with the given command id has already been submitted.",
      errorCategory: 10,
      grpcCodeValue: 6,
      definiteAnswer: false,
    });
    const { client } = stubClient(() => Promise.reject(duplicate));
    const thrown = await nodeSdkLedgerApi(client)
      .request(
        {
          method: "ledgerApi",
          params: {
            requestMethod: "post",
            resource: "/v2/interactive-submission/executeAndWait",
            body: {},
          },
        },
        { semantics: "mutation" },
      )
      .then(
        () => assert.fail("the adapter resolved"),
        (error: unknown) => error,
      );
    assert.equal(thrown, duplicate);
    assert.equal(classifyLedgerFailure(thrown).category, "duplicate");
  });
});
