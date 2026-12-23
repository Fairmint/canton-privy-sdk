import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

import { MAX_PENDING_READ, readPendingTransfers } from "../active-contracts.js";
import { MAX_NOTES_READ, readActiveNotes } from "../notes.js";

const PARTY = "alice::1220aa";

function entry(index: number): unknown {
  return {
    contractEntry: {
      JsActiveContract: {
        createdEvent: {
          contractId: `00cid${String(index)}`,
          createArgument: { text: `note ${String(index)}` },
        },
      },
    },
  };
}

function fakeLedger(answer: (resource: string, body: unknown) => unknown): {
  readonly ledgerApi: CantonLedgerApi;
  readonly resources: string[];
  readonly bodies: unknown[];
} {
  const resources: string[] = [];
  const bodies: unknown[] = [];
  return {
    resources,
    bodies,
    ledgerApi: {
      request: async ({ params }) => {
        resources.push(params.resource);
        bodies.push(params.body);
        if (params.resource === "/v2/state/ledger-end") return { offset: 42 };
        return answer(params.resource, params.body);
      },
    },
  };
}

describe("readActiveNotes", () => {
  it("reads one capped page and reports a next page token as truncated", async () => {
    const { ledgerApi, resources, bodies } = fakeLedger(() => ({
      activeContracts: [entry(1), entry(2)],
      activeAtOffset: 42,
      nextPageToken: "token",
    }));
    const result = await readActiveNotes(ledgerApi, PARTY);
    assert.equal(result.truncated, true);
    assert.deepEqual(
      result.notes.map((note) => note.text),
      ["note 1", "note 2"],
    );
    assert.deepEqual(resources, [
      "/v2/state/ledger-end",
      "/v2/state/active-contracts-page",
    ]);
    const sent = bodies[1] as { maxPageSize: number; activeAtOffset: number };
    assert.equal(sent.maxPageSize, MAX_NOTES_READ);
    assert.equal(sent.activeAtOffset, 42);
  });

  it("is not truncated on the last page", async () => {
    const { ledgerApi } = fakeLedger(() => ({
      activeContracts: [entry(1)],
      activeAtOffset: 42,
    }));
    assert.equal((await readActiveNotes(ledgerApi, PARTY)).truncated, false);
  });

  it("falls back to the unpaged read when the paged endpoint answers 405", async () => {
    const { ledgerApi, resources } = fakeLedger((resource) => {
      if (resource === "/v2/state/active-contracts-page") {
        throw Object.assign(new Error("method not allowed"), { status: 405 });
      }
      return [entry(1)];
    });
    const result = await readActiveNotes(ledgerApi, PARTY);
    assert.deepEqual(
      result.notes.map((note) => note.text),
      ["note 1"],
    );
    assert.equal(result.truncated, false);
    assert.equal(resources.at(-1), "/v2/state/active-contracts");
  });

  it("turns the unpaged 413 into a clear error", async () => {
    const { ledgerApi } = fakeLedger((resource) => {
      throw Object.assign(new Error("too large"), {
        status: resource === "/v2/state/active-contracts" ? 413 : 405,
      });
    });
    await assert.rejects(
      readActiveNotes(ledgerApi, PARTY),
      /more notes than the participant lists at once/u,
    );
  });

  it("does not fall back on other paged failures", async () => {
    const { ledgerApi, resources } = fakeLedger(() => {
      throw Object.assign(new Error("boom"), { status: 500 });
    });
    await assert.rejects(readActiveNotes(ledgerApi, PARTY), /boom/u);
    assert.equal(resources.includes("/v2/state/active-contracts"), false);
  });
});

describe("readPendingTransfers", () => {
  it("still lists a party's transfers when it has more than the participant lists at once", async () => {
    const { ledgerApi, resources, bodies } = fakeLedger((resource) => {
      // The unpaged list DA's wallet-sdk reads is refused above the participant's limit.
      if (resource === "/v2/state/active-contracts") {
        throw Object.assign(new Error("too large"), { status: 413 });
      }
      return {
        activeContracts: [entry(1), { contractEntry: { JsEmpty: {} } }],
        nextPageToken: "token",
      };
    });
    assert.deepEqual(await readPendingTransfers(ledgerApi, PARTY), [
      { contractId: "00cid1" },
    ]);
    assert.deepEqual(resources, [
      "/v2/state/ledger-end",
      "/v2/state/active-contracts-page",
    ]);
    const sent = bodies[1] as { maxPageSize: number; eventFormat: unknown };
    assert.equal(sent.maxPageSize, MAX_PENDING_READ);
    assert.match(
      JSON.stringify(sent.eventFormat),
      /alice::1220aa.*TransferInstructionV1:TransferInstruction/u,
    );
  });
});
