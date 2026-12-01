/**
 * The party-allocation update lookup (`findPartyTopologyUpdate`) against a fake `CantonLedgerApi` answering in the
 * Ledger JSON API's shapes (`openapi.yaml`: `JsGetUpdatesResponse` items holding `TopologyTransaction`,
 * `OffsetCheckpoint` and `Transaction` updates): the request it sends, paging, not found and the page bound.
 *
 *   npm test
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { CantonLedgerApi } from "@fairmint/canton-privy-sdk/server";

import {
  findPartyTopologyUpdate,
  readLedgerEnd,
  readPrunedOffset,
} from "./topology-update.js";

const PARTY = "alice::1220aa";
const OTHER = "bob::1220bb";
const PARTICIPANT = "PAR::participant1::1220cc";

interface Sent {
  readonly params: {
    readonly requestMethod: string;
    readonly resource: string;
    readonly body?: unknown;
    readonly query?: unknown;
  };
  readonly options: unknown;
}

function fakeLedger(answer: (params: Sent["params"]) => unknown): {
  readonly ledgerApi: CantonLedgerApi;
  readonly sent: Sent[];
} {
  const sent: Sent[] = [];
  return {
    sent,
    ledgerApi: {
      request: async ({ params }, options) => {
        sent.push({ params, options });
        return answer(params);
      },
    },
  };
}

function topology(
  offset: number,
  updateId: string,
  events: readonly unknown[],
): unknown {
  return {
    update: {
      TopologyTransaction: {
        value: {
          updateId,
          offset,
          synchronizerId: "global-domain::1220dd",
          recordTime: "2026-12-01T00:00:00Z",
          events,
        },
      },
    },
  };
}

function added(partyId: string): unknown {
  return {
    event: {
      ParticipantAuthorizationAdded: {
        value: {
          partyId,
          participantId: PARTICIPANT,
          participantPermission: "PARTICIPANT_PERMISSION_CONFIRMATION",
        },
      },
    },
  };
}

function checkpoint(offset: number): unknown {
  return {
    update: { OffsetCheckpoint: { value: { offset, synchronizerTimes: [] } } },
  };
}

function bodyOf(sent: Sent): Record<string, unknown> {
  return sent.params.body as Record<string, unknown>;
}

describe("findPartyTopologyUpdate", () => {
  it("asks for the party's authorization events only, bounded, and returns the hosting update", async () => {
    const { ledgerApi, sent } = fakeLedger((params) =>
      params.resource === "/v2/state/ledger-end"
        ? { offset: 40 }
        : [topology(17, "upd-17", [added(OTHER), added(PARTY)])],
    );
    const found = await findPartyTopologyUpdate(ledgerApi, {
      partyId: PARTY,
      beginExclusive: 10,
    });
    assert.deepEqual(found, {
      status: "found",
      updateId: "upd-17",
      offset: 17,
      event: "ParticipantAuthorizationAdded",
      participantId: PARTICIPANT,
      recordTime: "2026-12-01T00:00:00Z",
      synchronizerId: "global-domain::1220dd",
    });
    assert.equal(sent.length, 2);
    assert.equal(sent[0]?.params.resource, "/v2/state/ledger-end");
    const updates = sent[1];
    assert.equal(updates?.params.requestMethod, "post");
    assert.equal(updates?.params.resource, "/v2/updates");
    assert.deepEqual(updates?.params.query, { limit: 100 });
    assert.deepEqual(updates?.options, { semantics: "read" });
    assert.deepEqual(bodyOf(updates!), {
      beginExclusive: 10,
      endInclusive: 40,
      updateFormat: {
        includeTopologyEvents: {
          includeParticipantAuthorizationEvents: { parties: [PARTY] },
        },
      },
    });
  });

  it("accepts a changed authorization", async () => {
    const changed = {
      event: {
        ParticipantAuthorizationChanged: {
          value: {
            partyId: PARTY,
            participantId: PARTICIPANT,
            participantPermission: "PARTICIPANT_PERMISSION_SUBMISSION",
          },
        },
      },
    };
    const { ledgerApi } = fakeLedger(() => [
      topology(12, "other", [added(OTHER)]),
      topology(13, "here", [changed]),
    ]);
    const found = await findPartyTopologyUpdate(ledgerApi, {
      partyId: PARTY,
      beginExclusive: 0,
      endInclusive: 20,
    });
    assert.equal(found.status, "found");
    assert.equal(found.status === "found" && found.updateId, "here");
    assert.equal(
      found.status === "found" && found.event,
      "ParticipantAuthorizationChanged",
    );
  });

  it("pages from the highest offset a full page carried", async () => {
    const pages: unknown[][] = [
      [checkpoint(5), topology(8, "other", [added(OTHER)])],
      [checkpoint(12), topology(15, "upd-15", [added(PARTY)])],
    ];
    const { ledgerApi, sent } = fakeLedger(() => pages.shift() ?? []);
    const found = await findPartyTopologyUpdate(ledgerApi, {
      partyId: PARTY,
      beginExclusive: 0,
      endInclusive: 30,
      pageSize: 2,
    });
    assert.equal(found.status === "found" && found.updateId, "upd-15");
    assert.deepEqual(
      sent.map((call) => bodyOf(call)["beginExclusive"]),
      [0, 8],
    );
    assert.deepEqual(sent[0]?.params.query, { limit: 2 });
  });

  it("answers not found once a short page ends the range", async () => {
    const { ledgerApi, sent } = fakeLedger(() => [
      topology(4, "other", [added(OTHER)]),
      // A revocation is not a hosting.
      {
        update: {
          TopologyTransaction: {
            value: {
              updateId: "revoked",
              offset: 6,
              synchronizerId: "s",
              recordTime: "t",
              events: [
                {
                  event: {
                    ParticipantAuthorizationRevoked: {
                      value: { partyId: PARTY, participantId: PARTICIPANT },
                    },
                  },
                },
              ],
            },
          },
        },
      },
    ]);
    const found = await findPartyTopologyUpdate(ledgerApi, {
      partyId: PARTY,
      beginExclusive: 0,
      endInclusive: 9,
    });
    assert.deepEqual(found, { status: "not-found", scannedTo: 9 });
    assert.equal(sent.length, 1);
  });

  it("asks nothing when the range is empty", async () => {
    const { ledgerApi, sent } = fakeLedger(() => {
      throw new Error("no request expected");
    });
    assert.deepEqual(
      await findPartyTopologyUpdate(ledgerApi, {
        partyId: PARTY,
        beginExclusive: 9,
        endInclusive: 9,
      }),
      { status: "not-found", scannedTo: 9 },
    );
    assert.equal(sent.length, 0);
  });

  it("stops at maxPages and says how far it read", async () => {
    let offset = 0;
    const { ledgerApi, sent } = fakeLedger(() => {
      offset += 2;
      return [checkpoint(offset - 1), checkpoint(offset)];
    });
    const found = await findPartyTopologyUpdate(ledgerApi, {
      partyId: PARTY,
      beginExclusive: 0,
      endInclusive: 1_000,
      pageSize: 2,
      maxPages: 3,
    });
    assert.deepEqual(found, { status: "bounded", scannedTo: 6 });
    assert.equal(sent.length, 3);
  });

  it("stops when a full page does not advance", async () => {
    const { ledgerApi, sent } = fakeLedger(() => [
      checkpoint(3),
      checkpoint(3),
    ]);
    const found = await findPartyTopologyUpdate(ledgerApi, {
      partyId: PARTY,
      beginExclusive: 3,
      endInclusive: 50,
      pageSize: 2,
    });
    assert.deepEqual(found, { status: "bounded", scannedTo: 3 });
    assert.equal(sent.length, 1);
  });

  it("refuses an answer that is not a list, and bad bounds", async () => {
    const { ledgerApi } = fakeLedger(() => ({ code: "SOMETHING" }));
    await assert.rejects(
      findPartyTopologyUpdate(ledgerApi, {
        partyId: PARTY,
        beginExclusive: 0,
        endInclusive: 5,
      }),
      /answered no list/u,
    );
    await assert.rejects(
      findPartyTopologyUpdate(ledgerApi, {
        partyId: PARTY,
        beginExclusive: -1,
        endInclusive: 5,
      }),
      /beginExclusive/u,
    );
    await assert.rejects(
      findPartyTopologyUpdate(ledgerApi, {
        partyId: PARTY,
        beginExclusive: 0,
        endInclusive: 5,
        maxPages: 0,
      }),
      /maxPages/u,
    );
  });
});

describe("readLedgerEnd and readPrunedOffset", () => {
  it("read the offsets, 0 when the participant leaves them out", async () => {
    const { ledgerApi } = fakeLedger((params) =>
      params.resource === "/v2/state/ledger-end"
        ? { offset: 42 }
        : { allDivulgedContractsPrunedUpToInclusive: 0 },
    );
    assert.equal(await readLedgerEnd(ledgerApi), 42);
    assert.equal(await readPrunedOffset(ledgerApi), 0);
    const pruned = fakeLedger(() => ({ participantPrunedUpToInclusive: 7 }));
    assert.equal(await readPrunedOffset(pruned.ledgerApi), 7);
    const bad = fakeLedger(() => ({ offset: "x" }));
    await assert.rejects(readLedgerEnd(bad.ledgerApi), /no offset/u);
  });
});
