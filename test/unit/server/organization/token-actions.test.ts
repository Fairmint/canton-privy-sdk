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

  it("binds only V1 token-standard commands: a V2 transfer or offer answer with the same fields is not the action", () => {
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
    const asked = {
      type: "transfer",
      receiver: RECEIVER,
      instrumentId: CNTN,
      amount: "1.5",
      requirePreapproval: false,
    } as const;
    expect(bindingMatches(v2Transfer, asked, party, deadline)).toBe(false);
    const {
      actors: _actors,
      senderAccount: _s,
      receiverAccount: _r,
      ...v1
    } = v2Transfer;
    expect(
      bindingMatches(
        { ...v1, standard: "v1", expectedAdmin: REGISTRAR },
        asked,
        party,
        deadline,
      ),
    ).toBe(true);
    const offer =
      "00f100000000000000000000000000000000000000000000000000000000000000";
    const answer = {
      action: "transfer.accept",
      contractId: offer,
      choiceContext: {},
    } as const;
    const askedAnswer = {
      type: "transfer.accept",
      transferOfferCid: offer,
    } as const;
    expect(
      bindingMatches(
        { ...answer, standard: "v1" },
        askedAnswer,
        party,
        undefined,
      ),
    ).toBe(true);
    expect(
      bindingMatches(
        { ...answer, standard: "v2", actors: [party] },
        askedAnswer,
        party,
        undefined,
      ),
    ).toBe(false);
  });
});
