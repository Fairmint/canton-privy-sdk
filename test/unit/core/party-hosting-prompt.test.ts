/**
 * The approval prompt of a new party names every host and how many must confirm. The first prompt is also the example in
 * docs/signing-boundary.md, so the page and the describer change together.
 */
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  CantonPrivyError,
  type CantonPrivySigningIntent,
  type CantonPrivyTopologyHosting,
  describeCantonPrivySigningIntent,
} from "../../../src/index.js";

const PARTY =
  "alice::12204444444444444444444444444444444444444444444444444444444444444444";
const host = (name: string, byte: string) => `${name}::1220${byte.repeat(32)}`;
const ONE = host("operator-one", "a1");
const TWO = host("operator-two", "b2");
const THREE = host("operator-three", "c3");

function partyIntent(hosting?: unknown): CantonPrivySigningIntent {
  return {
    kind: "party",
    partyId: PARTY,
    partyHint: "alice",
    publicKeyDer: "",
    ...(hosting !== undefined
      ? { hosting: hosting as CantonPrivyTopologyHosting }
      : {}),
    prepared: {} as Extract<
      CantonPrivySigningIntent,
      { kind: "party" }
    >["prepared"],
  };
}

const linesOf = (hosting?: unknown) =>
  describeCantonPrivySigningIntent(partyIntent(hosting)).lines;

const confirms = (participantUid: string) => ({
  participantUid,
  permission: "CONFIRMATION",
});

describe("the approval of a party's hosting", () => {
  it("shows three hosts at 2 of 3, as docs/signing-boundary.md prints it", () => {
    const { title, description } = describeCantonPrivySigningIntent(
      partyIntent({
        participants: [confirms(ONE), confirms(TWO), confirms(THREE)],
        threshold: 2,
      }),
    );
    expect(title).toBe("Create Canton party");
    const expected = [
      "Create a Canton party controlled by this wallet's key.",
      "",
      "Action: Create Canton party",
      `Party: ${PARTY}`,
      "Party hint: alice",
      `Host: ${ONE} confirms`,
      `Host: ${TWO} confirms`,
      `Host: ${THREE} confirms`,
      "Confirmations needed: 2 of 3",
    ].join("\n");
    expect(description).toBe(expected);
    const page = readFileSync(
      new URL("../../../docs/signing-boundary.md", import.meta.url),
      "utf8",
    );
    expect(page).toContain(`\`\`\`text\n${expected}\n\`\`\``);
  });

  it("shows a single host", () => {
    expect(linesOf({ participants: [confirms(ONE)], threshold: 1 })).toEqual([
      ["Action", "Create Canton party"],
      ["Party", PARTY],
      ["Party hint", "alice"],
      ["Host", `${ONE} confirms`],
      ["Confirmations needed", "1 of 1"],
    ]);
  });

  it("says that one host can confirm alone at threshold 1", () => {
    expect(
      linesOf({
        participants: [confirms(ONE), confirms(TWO)],
        threshold: 1,
      }).at(-1),
    ).toEqual([
      "Confirmations needed",
      "1 of 2. Any one of these confirming hosts can confirm for the party alone.",
    ]);
  });

  it("names a host that can act without the key, which confirms, and one that only observes, which does not", () => {
    expect(
      linesOf({
        participants: [
          { participantUid: ONE, permission: "SUBMISSION" },
          confirms(TWO),
          { participantUid: THREE, permission: "OBSERVATION" },
        ],
        threshold: 2,
      }).slice(3),
    ).toEqual([
      ["Host", `${ONE} can act for this party without its key`],
      ["Host", `${TWO} confirms`],
      ["Host", `${THREE} observes only`],
      ["Confirmations needed", "2 of 2"],
    ]);
  });

  it("shows no hosting line when the intent carries none", () => {
    expect(linesOf().map(([label]) => label)).toEqual([
      "Action",
      "Party",
      "Party hint",
    ]);
  });

  it.each([
    ["not an object", null],
    ["no hosts", { participants: [], threshold: 1 }],
    [
      "a repeated host",
      { participants: [confirms(ONE), confirms(ONE)], threshold: 1 },
    ],
    [
      "an unknown permission",
      {
        participants: [{ participantUid: ONE, permission: "toString" }],
        threshold: 1,
      },
    ],
    [
      "a UID that is not one",
      { participants: [confirms(`PAR::${ONE} x`)], threshold: 1 },
    ],
    ["threshold 0", { participants: [confirms(ONE)], threshold: 0 }],
    [
      "a threshold that counts an observer",
      {
        participants: [
          confirms(ONE),
          { participantUid: TWO, permission: "OBSERVATION" },
        ],
        threshold: 2,
      },
    ],
  ])("refuses to describe %s", (_name, hosting) => {
    expect(() => linesOf(hosting)).toThrow(CantonPrivyError);
  });
});
