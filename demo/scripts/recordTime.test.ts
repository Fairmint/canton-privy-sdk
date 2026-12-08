import { createHmac } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  MAX_RECORD_TIME_EXCEEDED,
  PREPARATION_TIME_OUT_OF_BOUND,
  SettingsError,
  exitCode,
  judgeCase,
  localnetLedgerToken,
  readRecordTimeSettings,
  recordTimeCases,
  type RecordTimeCase,
} from "./recordTime.js";

const defaults = readRecordTimeSettings({});

function byName(name: string): RecordTimeCase {
  const found = recordTimeCases(defaults).find((c) => c.name === name);
  if (found === undefined) throw new Error(`no case ${name}`);
  return found;
}

describe("readRecordTimeSettings", () => {
  it("defaults to LocalNet and a 180-second tolerance", () => {
    expect(defaults).toEqual({
      ledgerApiUrl: "http://localhost:3975",
      ledgerUserId: "ledger-api-user",
      ledgerAudience: "https://canton.network.global",
      ledgerSharedSecret: "unsafe",
      toleranceS: 180,
      insideS: 120,
      outsideS: 225,
    });
  });

  it("reads overrides and trims a trailing slash", () => {
    const settings = readRecordTimeSettings({
      LEDGER_API_URL: "http://participant:7575/",
      TOLERANCE_S: "120",
      INSIDE_S: "60",
      OUTSIDE_S: "150",
    });
    expect(settings.ledgerApiUrl).toBe("http://participant:7575");
    expect([settings.toleranceS, settings.insideS, settings.outsideS]).toEqual([
      120, 60, 150,
    ]);
  });

  it.each([
    [{ TOLERANCE_S: "abc" }, /TOLERANCE_S must be a positive/u],
    [{ INSIDE_S: "0" }, /INSIDE_S must be a positive/u],
    [{ INSIDE_S: "170" }, /TOLERANCE_S must be more than 185/u],
    [{ TOLERANCE_S: "80" }, /TOLERANCE_S must be more than/u],
    [{ OUTSIDE_S: "190" }, /OUTSIDE_S must be more than/u],
  ])(
    "refuses settings whose cases would not test what they say: %j",
    (env, message) => {
      expect(() => readRecordTimeSettings(env)).toThrow(SettingsError);
      expect(() => readRecordTimeSettings(env)).toThrow(message);
    },
  );
});

describe("recordTimeCases", () => {
  it("approves inside the tolerance except the V2 outside case", () => {
    for (const c of recordTimeCases(defaults)) {
      if (c.name === "v2-outside") {
        expect(c.approveAfterS).toBeGreaterThan(defaults.toleranceS);
      } else {
        expect(c.approveAfterS).toBeLessThan(defaults.toleranceS);
      }
    }
  });

  it("keeps the SDK's own expiry out of the way where only the ledger may refuse", () => {
    const outside = byName("v2-outside");
    expect(outside.ttlMs).toBeGreaterThan(outside.approveAfterS * 1000);
    for (const name of ["v3-after", "v4-after"]) {
      const after = byName(name);
      // Past the signed maxRecordTime by the ledger's clock, still open by the lagging approver's.
      expect(after.approveAfterS * 1000).toBeGreaterThan(after.ttlMs);
      expect(after.approveAfterS * 1000 - after.approverLagMs).toBeLessThan(
        after.ttlMs,
      );
      // The SDK refuses a binding token issued more than 30 s in its future (src/internal/signing.ts): issued when
      // the prepare answers, it must not look that far ahead to the lagging approver at the approval.
      expect(
        after.approveAfterS * 1000 - after.approverLagMs,
      ).toBeGreaterThanOrEqual(-30_000 + 10_000);
      expect(after.expect).toEqual({
        kind: "refused",
        cantonErrorId: MAX_RECORD_TIME_EXCEEDED,
      });
    }
    for (const name of ["v3-before", "v4-before"]) {
      const before = byName(name);
      expect(before.approveAfterS * 1000).toBeLessThan(before.ttlMs);
    }
  });
});

describe("judgeCase", () => {
  it("passes an executed case with its update id", () => {
    expect(
      judgeCase(byName("v2-inside"), {
        elapsedS: 120.2,
        updateId: "update-1",
        cantonErrorIds: [],
      }),
    ).toEqual({ result: "pass", detail: "executed (update update-1)" });
  });

  it("passes a refusal only on the expected Canton error id", () => {
    const outside = byName("v2-outside");
    expect(
      judgeCase(outside, {
        elapsedS: 225.1,
        updateId: null,
        cantonErrorIds: [PREPARATION_TIME_OUT_OF_BOUND],
      }).result,
    ).toBe("pass");
    expect(
      judgeCase(outside, {
        elapsedS: 225.1,
        updateId: null,
        cantonErrorIds: [MAX_RECORD_TIME_EXCEEDED],
      }),
    ).toEqual({
      result: "fail",
      detail: `expected ${PREPARATION_TIME_OUT_OF_BOUND}; not executed, Canton error ids [${MAX_RECORD_TIME_EXCEEDED}]`,
    });
  });

  it("names the missing override when the outside case executes", () => {
    const verdict = judgeCase(byName("v2-outside"), {
      elapsedS: 225,
      updateId: "update-2",
      cantonErrorIds: [],
    });
    expect(verdict.result).toBe("fail");
    expect(verdict.detail).toContain("is the compose override applied?");
  });

  it("fails an expected execution that was refused", () => {
    expect(
      judgeCase(byName("v3-before"), {
        elapsedS: 60,
        updateId: null,
        cantonErrorIds: [MAX_RECORD_TIME_EXCEEDED],
      }).result,
    ).toBe("fail");
  });

  it("does not judge a case whose timer fired too late", () => {
    expect(
      judgeCase(byName("v2-inside"), {
        elapsedS: 136,
        updateId: "update-3",
        cantonErrorIds: [],
      }).result,
    ).toBe("not-run");
  });
});

describe("exitCode", () => {
  const pass = { result: "pass", detail: "" } as const;
  const fail = { result: "fail", detail: "" } as const;
  const notRun = { result: "not-run", detail: "" } as const;
  it("is 0, 3 or 1, a failure first", () => {
    expect(exitCode([pass, pass])).toBe(0);
    expect(exitCode([pass, notRun])).toBe(3);
    expect(exitCode([notRun, fail])).toBe(1);
  });
});

describe("localnetLedgerToken", () => {
  it("is an HS256 token for the participant user, signed with the shared secret", () => {
    const token = localnetLedgerToken(defaults, 1_000);
    const [header, payload, signature] = token.split(".");
    expect(
      JSON.parse(Buffer.from(header ?? "", "base64url").toString()),
    ).toEqual({ alg: "HS256", typ: "JWT" });
    expect(
      JSON.parse(Buffer.from(payload ?? "", "base64url").toString()),
    ).toEqual({
      sub: "ledger-api-user",
      aud: "https://canton.network.global",
      iat: 1_000,
      exp: 4_600,
    });
    expect(signature).toBe(
      createHmac("sha256", "unsafe")
        .update(`${header ?? ""}.${payload ?? ""}`)
        .digest("base64url"),
    );
  });
});
