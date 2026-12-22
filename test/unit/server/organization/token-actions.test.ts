/**
 * The organization token actions' deadline clamps (`offerTtl`, `settlementWindow`, `transferTtl`) and command binding
 * (`bindingMatches`), as plain functions: what an organization action proposal is held to, whoever built its command.
 */
import { describe, expect, it } from "vitest";

import {
  CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS,
  DEFAULT_BURN_WINDOW_MS,
  DEFAULT_TRANSFER_WINDOW_MS,
  MIN_PROPOSAL_TTL_MS,
  OFFER_DEADLINE_MARGIN_MS,
  TRANSFER_MAX_TTL_MS,
  bindingMatches,
  offerTtl,
  settlementWindow,
  transferTtl,
} from "../../../../src/server/organization/token-actions.js";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const NOW = Date.parse("2026-11-24T12:00:00.000Z");
const iso = (ms: number) => new Date(ms).toISOString();
const OPERATOR = `operator::1220${"2".repeat(64)}`;
const REGISTRAR = `registrar::1220${"1".repeat(64)}`;
const SENDER = `sender::1220${"5".repeat(64)}`;
const RECEIVER = `receiver::1220${"6".repeat(64)}`;
const CNTN = { admin: REGISTRAR, id: "CNTN" } as const;
const FACTORY_CID =
  "00fa00000000000000000000000000000000000000000000000000000000000000";

describe("the deadline constants", () => {
  it("keep the documented deadline values", () => {
    expect(MIN_PROPOSAL_TTL_MS).toBe(MINUTE);
    expect(OFFER_DEADLINE_MARGIN_MS).toBe(MINUTE);
    expect(DEFAULT_TRANSFER_WINDOW_MS).toBe(DAY);
    expect(DEFAULT_BURN_WINDOW_MS).toBe(7 * DAY);
    expect(CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS).toBe(HOUR);
    // Splice's 24 hours less its 5-minute margin.
    expect(TRANSFER_MAX_TTL_MS).toBe(DAY - 5 * MINUTE);
  });
});

describe("offerTtl", () => {
  it("keeps the offer's deadline: a minute short of it, at most maxTtlMs", () => {
    expect(offerTtl(iso(NOW + 2 * HOUR), NOW, DAY, "mint offer")).toBe(
      2 * HOUR - MINUTE,
    );
    expect(offerTtl(iso(NOW + 3 * DAY), NOW, DAY, "mint offer")).toBe(DAY);
  });

  it("refuses an offer too close to its deadline, and an expired one", () => {
    expect(() => offerTtl(iso(NOW + 90_000), NOW, DAY, "mint offer")).toThrow(
      expect.objectContaining({ code: "SIGNING_REQUEST_EXPIRED" }) as Error,
    );
    for (const deadline of [iso(NOW - MINUTE), iso(NOW), "not a time"]) {
      expect(() => offerTtl(deadline, NOW, DAY, "transfer offer")).toThrow(
        expect.objectContaining({ code: "STATE_CONFLICT" }) as Error,
      );
    }
  });
});

describe("settlementWindow", () => {
  it("defaults the deadline to the window's end plus the default window", () => {
    expect(
      settlementWindow(undefined, NOW, 4 * HOUR, DEFAULT_TRANSFER_WINDOW_MS),
    ).toEqual({
      ttlMs: 4 * HOUR,
      executeBefore: new Date(NOW + 4 * HOUR + DAY),
    });
    expect(
      settlementWindow(undefined, NOW, 4 * HOUR, DEFAULT_BURN_WINDOW_MS),
    ).toEqual({
      ttlMs: 4 * HOUR,
      executeBefore: new Date(NOW + 4 * HOUR + 7 * DAY),
    });
  });

  it("shortens the window so an hour of settlement stays after a given deadline", () => {
    const given = new Date(NOW + 3 * HOUR);
    expect(
      settlementWindow(given, NOW, 4 * HOUR, DEFAULT_TRANSFER_WINDOW_MS),
    ).toEqual({
      ttlMs: 3 * HOUR - CANTON_PRIVY_ORGANIZATION_MIN_SETTLEMENT_MS,
      executeBefore: given,
    });
  });

  it("refuses a deadline that leaves less than a minute of approval and then an hour", () => {
    for (const given of [
      new Date(NOW + HOUR + 30_000),
      new Date(NOW + HOUR),
      new Date(NOW - DAY),
    ]) {
      expect(() =>
        settlementWindow(given, NOW, 4 * HOUR, DEFAULT_BURN_WINDOW_MS),
      ).toThrow(
        expect.objectContaining({ code: "INVALID_SIGNING_REQUEST" }) as Error,
      );
    }
  });
});

describe("transferTtl", () => {
  it("ends a transfer's approval window before Splice 0.10.x's 24-hour requestedAt limit", () => {
    // A requestedAt of now - 60 s: the window ends 5 minutes before it turns 24 hours old.
    expect(transferTtl(iso(NOW - MINUTE), NOW, DAY)).toBe(
      DAY - 5 * MINUTE - MINUTE,
    );
    expect(transferTtl(iso(NOW - MINUTE), NOW, 4 * HOUR)).toBe(4 * HOUR);
  });

  it("refuses a requestedAt too old to approve", () => {
    for (const requestedAt of [
      iso(NOW - DAY + 5 * MINUTE),
      iso(NOW - 2 * DAY),
      "not a time",
    ]) {
      expect(() => transferTtl(requestedAt, NOW, DAY)).toThrow(
        expect.objectContaining({
          code: "SIGNING_REQUEST_EXPIRED",
          message: expect.stringContaining("requestedAt is too old") as unknown,
        }) as Error,
      );
    }
  });
});

describe("bindingMatches", () => {
  const party = `acme::1220${"4".repeat(64)}`;

  it("binds the command to the action asked for", () => {
    const transfer = {
      action: "transfer",
      standard: "v1",
      factoryId: FACTORY_CID,
      expectedAdmin: REGISTRAR,
      sender: party,
      receiver: RECEIVER,
      amount: "1.5000000000",
      instrumentId: CNTN,
      requestedAt: iso(NOW - MINUTE),
      executeBefore: iso(NOW + DAY),
      inputHoldingCids: [
        "00a100000000000000000000000000000000000000000000000000000000000000",
      ],
      choiceContext: {},
      meta: {},
    } as const;
    const asked = {
      type: "transfer",
      receiver: RECEIVER,
      instrumentId: CNTN,
      amount: "1.5",
      requirePreapproval: false,
    } as const;
    const deadline = new Date(NOW + DAY);
    expect(bindingMatches(transfer, asked, party, deadline)).toBe(true);
    expect(
      bindingMatches({ ...transfer, amount: "1.6" }, asked, party, deadline),
    ).toBe(false);
    expect(
      bindingMatches({ ...transfer, receiver: SENDER }, asked, party, deadline),
    ).toBe(false);
    expect(
      bindingMatches({ ...transfer, sender: SENDER }, asked, party, deadline),
    ).toBe(false);
    expect(
      bindingMatches(transfer, asked, party, new Date(NOW + 2 * DAY)),
    ).toBe(false);
    expect(
      bindingMatches({ ...transfer, memo: "x" }, asked, party, deadline),
    ).toBe(false);
    const accept = {
      action: "mintOffer.accept",
      contractId:
        "00d100000000000000000000000000000000000000000000000000000000000000",
      choiceContext: {},
    } as const;
    expect(
      bindingMatches(
        accept,
        {
          type: "mintOffer.accept",
          mintOfferCid:
            "00d100000000000000000000000000000000000000000000000000000000000000",
        },
        party,
        undefined,
      ),
    ).toBe(true);
    expect(
      bindingMatches(
        accept,
        {
          type: "mintOffer.accept",
          mintOfferCid:
            "00d200000000000000000000000000000000000000000000000000000000000000",
        },
        party,
        undefined,
      ),
    ).toBe(false);
    expect(
      bindingMatches(
        accept,
        {
          type: "mintOffer.reject",
          mintOfferCid:
            "00d100000000000000000000000000000000000000000000000000000000000000",
        },
        party,
        undefined,
      ),
    ).toBe(false);
    const preapproval = {
      action: "preapproval.create",
      operator: OPERATOR,
      receiver: party,
      instrumentAdmin: REGISTRAR,
      instrumentIds: ["CNTN"],
    } as const;
    const askedPreapproval = {
      type: "preapproval.create",
      instrumentAdmin: REGISTRAR,
      instrumentIds: ["CNTN"],
    } as const;
    expect(
      bindingMatches(preapproval, askedPreapproval, party, undefined),
    ).toBe(true);
    expect(
      bindingMatches(
        { ...preapproval, receiver: SENDER },
        askedPreapproval,
        party,
        undefined,
      ),
    ).toBe(false);
    expect(
      bindingMatches(
        { ...preapproval, instrumentIds: [] },
        askedPreapproval,
        party,
        undefined,
      ),
    ).toBe(false);
  });

  const deadline = new Date(NOW + DAY);
  const v2Transfer = {
    action: "transfer",
    standard: "v2",
    factoryId: FACTORY_CID,
    actors: [party],
    sender: party,
    receiver: RECEIVER,
    senderAccount: { owner: party, provider: null, id: "" },
    receiverAccount: { owner: RECEIVER, provider: null, id: "" },
    amount: "1.5",
    instrumentId: CNTN,
    requestedAt: iso(NOW - MINUTE),
    executeBefore: iso(NOW + DAY),
    inputHoldingCids: [
      "00a100000000000000000000000000000000000000000000000000000000000000",
    ],
    choiceContext: {},
    meta: {},
  } as const;
  const v1Transfer = (() => {
    const {
      actors: _actors,
      senderAccount: _s,
      receiverAccount: _r,
      ...rest
    } = v2Transfer;
    return {
      ...rest,
      standard: "v1",
      expectedAdmin: REGISTRAR,
    } as const;
  })();
  const asked = {
    type: "transfer",
    receiver: RECEIVER,
    instrumentId: CNTN,
    amount: "1.5",
    requirePreapproval: false,
  } as const;
  const matches = (
    command: Parameters<typeof bindingMatches>[0],
    request: Parameters<typeof bindingMatches>[1] = asked,
  ) => bindingMatches(command, request, party, deadline);

  it("binds a V2 transfer whose only actor is the organization, and no other", () => {
    expect(matches(v2Transfer)).toBe(true);
    const { actors: _actors, ...unnamed } = v2Transfer;
    for (const [label, command] of [
      ["another actor", { ...v2Transfer, actors: [SENDER] }],
      ["a second actor", { ...v2Transfer, actors: [party, SENDER] }],
      ["no actor", { ...v2Transfer, actors: [] }],
      ["no actors field", unnamed],
      ["another sender", { ...v2Transfer, sender: SENDER }],
      ["another receiver", { ...v2Transfer, receiver: SENDER }],
      ["another amount", { ...v2Transfer, amount: "1.6" }],
      [
        "another instrument",
        { ...v2Transfer, instrumentId: { admin: REGISTRAR, id: "USDC" } },
      ],
      ["another deadline", { ...v2Transfer, executeBefore: iso(NOW + HOUR) }],
    ] as const) {
      expect(matches(command), label).toBe(false);
    }
  });

  it("binds a V2 transfer's accounts: the default one unless the app names another", () => {
    const custody = { provider: REGISTRAR, id: "custody" } as const;
    for (const side of ["senderAccount", "receiverAccount"] as const) {
      const moved = {
        ...v2Transfer,
        [side]: { ...v2Transfer[side], ...custody },
      };
      expect(matches(moved), side).toBe(false);
      expect(matches(moved, { ...asked, [side]: custody }), side).toBe(true);
      // Named, but the command carries another provider, another ID or the default account.
      expect(
        matches(moved, { ...asked, [side]: { ...custody, provider: null } }),
      ).toBe(false);
      expect(matches(moved, { ...asked, [side]: { ...custody, id: "" } })).toBe(
        false,
      );
      expect(matches(v2Transfer, { ...asked, [side]: custody })).toBe(false);
      expect(
        matches(v2Transfer, { ...asked, [side]: { provider: null, id: "" } }),
      ).toBe(true);
      // A V1 command has no accounts, so even the default one is refused.
      expect(
        matches(v1Transfer, { ...asked, [side]: { provider: null, id: "" } }),
      ).toBe(false);
    }
    expect(matches(v1Transfer)).toBe(true);
  });

  it("reads an empty memo as none, and refuses any other difference", () => {
    for (const transfer of [v1Transfer, v2Transfer]) {
      expect(matches({ ...transfer, memo: "" })).toBe(true);
      expect(matches(transfer, { ...asked, memo: "" })).toBe(true);
      expect(matches({ ...transfer, memo: "rent" })).toBe(false);
      expect(matches(transfer, { ...asked, memo: "rent" })).toBe(false);
      expect(
        matches({ ...transfer, memo: "rent" }, { ...asked, memo: "Rent" }),
      ).toBe(false);
      expect(
        matches({ ...transfer, memo: "rent" }, { ...asked, memo: "rent" }),
      ).toBe(true);
    }
  });

  it.each(["accept", "reject", "withdraw"] as const)(
    "binds a V1 or V2 %s, V2 only with the organization as its only actor",
    (verb) => {
      const offer =
        "00f100000000000000000000000000000000000000000000000000000000000000";
      const answer = {
        action: `transfer.${verb}`,
        contractId: offer,
        choiceContext: {},
      } as const;
      const askedAnswer = {
        type: `transfer.${verb}`,
        transferOfferCid: offer,
      } as const;
      expect(matches({ ...answer, standard: "v1" }, askedAnswer)).toBe(true);
      expect(
        matches({ ...answer, standard: "v2", actors: [party] }, askedAnswer),
      ).toBe(true);
      for (const actors of [[], [SENDER], [party, SENDER]]) {
        expect(
          matches({ ...answer, standard: "v2", actors }, askedAnswer),
        ).toBe(false);
      }
      expect(matches({ ...answer, standard: "v2" }, askedAnswer)).toBe(false);
    },
  );
});
