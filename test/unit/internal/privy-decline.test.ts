import { readFileSync, readdirSync } from "node:fs";

import { errorIndicatesMfaCanceled } from "@privy-io/js-sdk-core";
import {
  errorIndicatesMaxMfaRetries,
  errorIndicatesMfaTimeout,
  errorIndicatesMfaVerificationFailed,
} from "@privy-io/react-auth";
import { describe, expect, it } from "vitest";

import { PrivyApiError } from "@privy-io/js-sdk-core";
import { PrivyErrorCode } from "@privy-io/api-base";

import { CantonPrivyError } from "../../../src/core/errors.js";
import {
  classifyPrivySignFailure,
  classifyPrivySignRejection,
  privySignFailureError,
} from "../../../src/internal/privy-decline.js";
import {
  PRIVY_DECLINES,
  PRIVY_FAILURES,
  mfaEnrollmentCanceled,
} from "../../support/privy-errors.js";

interface PackageJson {
  readonly version: string;
  readonly dependencies?: Readonly<Record<string, string>>;
  readonly devDependencies?: Readonly<Record<string, string>>;
  readonly peerDependencies?: Readonly<Record<string, string>>;
  readonly peerDependenciesMeta?: Readonly<
    Record<string, { readonly optional?: boolean }>
  >;
}

function readPackage(path: string): PackageJson {
  return JSON.parse(
    readFileSync(new URL(path, import.meta.url), "utf8"),
  ) as PackageJson;
}

describe("classifyPrivySignRejection", () => {
  it.each(PRIVY_DECLINES)(
    "%s is the user declining, in %s",
    (_name, make, declinedIn) => {
      expect(classifyPrivySignRejection(make())).toEqual({ declinedIn });
    },
  );

  it.each(PRIVY_FAILURES)("%s is a failure", (_name, make) => {
    expect(classifyPrivySignRejection(make())).toBe("failure");
  });

  it.each(PRIVY_FAILURES)(
    "%s surfaces as the code the shared fixtures expect",
    (_name, make, code) => {
      expect(classifyPrivySignFailure(make()).code).toBe(code);
    },
  );

  it("agrees with Privy's own predicates", () => {
    expect(errorIndicatesMfaCanceled(mfaEnrollmentCanceled())).toBe(true);
    const failures = new Map(
      PRIVY_FAILURES.map(([name, make]) => [name, make] as const),
    );
    expect(
      errorIndicatesMfaTimeout(failures.get("react-auth MFA timeout")?.()),
    ).toBe(true);
    expect(
      errorIndicatesMfaVerificationFailed(
        failures.get("react-auth failed MFA verification")?.(),
      ),
    ).toBe(true);
    expect(
      errorIndicatesMaxMfaRetries(
        failures.get("react-auth MFA max attempts")?.(),
      ),
    ).toBe(true);
  });

  it("fails closed on anything that is not an object, or that throws when read", () => {
    for (const value of [
      null,
      undefined,
      "cancel",
      "MFA canceled",
      4001,
      true,
    ]) {
      expect(classifyPrivySignRejection(value)).toBe("failure");
    }
    const hostile = new Proxy(
      {},
      {
        get() {
          throw new Error("no");
        },
      },
    );
    expect(classifyPrivySignRejection(hostile)).toBe("failure");
    const getter = Object.defineProperty({}, "code", {
      get() {
        throw new Error("no");
      },
    });
    expect(classifyPrivySignRejection(getter)).toBe("failure");
  });
});

describe("supported @privy-io/react-auth", () => {
  const own = readPackage("../../../package.json");
  const reactAuth = readPackage(
    "../../../node_modules/@privy-io/react-auth/package.json",
  );
  const sdkCore = readPackage(
    "../../../node_modules/@privy-io/js-sdk-core/package.json",
  );

  it("is an optional peer, and the pinned devDependencies are react-auth's own", () => {
    expect(own.peerDependencies?.["@privy-io/react-auth"]).toBe(">=3.51.4 <4");
    expect(own.peerDependenciesMeta?.["@privy-io/react-auth"]).toEqual({
      optional: true,
    });
    expect(own.dependencies?.["@privy-io/react-auth"]).toBeUndefined();
    expect(own.devDependencies?.["@privy-io/react-auth"]).toBe(
      reactAuth.version,
    );
    expect(reactAuth.dependencies?.["@privy-io/js-sdk-core"]).toBe(
      own.devDependencies?.["@privy-io/js-sdk-core"],
    );
    expect(sdkCore.version).toBe(
      own.devDependencies?.["@privy-io/js-sdk-core"],
    );
    expect(sdkCore.dependencies?.["@privy-io/api-base"]).toBe(
      own.devDependencies?.["@privy-io/api-base"],
    );
  });

  it("tests a version inside the peer range", () => {
    const [major, minor, patch] = reactAuth.version
      .split(/[.-]/u)
      .slice(0, 3)
      .map(Number);
    expect(major).toBe(3);
    expect(
      (minor ?? 0) > 51 || ((minor ?? 0) === 51 && (patch ?? 0) >= 4),
    ).toBe(true);
  });

  it("still throws its unexported MFA verification cancel as a client error named 'MFA canceled'", () => {
    // The class is not exported, so a react-auth bump that renames it must fail here, not silently turn a decline
    // into a failure. Chunk names are hashed: scan them all.
    const dir = new URL(
      "../../../node_modules/@privy-io/react-auth/dist/esm/",
      import.meta.url,
    );
    const matches = readdirSync(dir)
      .filter((name) => name.endsWith(".mjs"))
      .filter((name) => {
        const source = readFileSync(new URL(name, dir), "utf8");
        // `useMfa().cancel()` rejects with the client error, and Privy's own check reads `type` and the message.
        return (
          /\.reject\(new [\w$]+\("MFA canceled"\)\)/u.test(source) &&
          source.includes('"client_error"===') &&
          source.includes('"MFA canceled"===')
        );
      });
    expect(matches.length).toBeGreaterThan(0);
  });
});

describe("classifyPrivySignFailure", () => {
  const mfaTypes = [
    ["missing_or_invalid_mfa", errorIndicatesMfaVerificationFailed, true],
    ["mfa_timeout", errorIndicatesMfaTimeout, true],
    [
      "mfa_verification_max_attempts_reached",
      errorIndicatesMaxMfaRetries,
      false,
    ],
  ] as const;
  it.each(mfaTypes)(
    "maps react-auth's %s (as its own helper reads it) to PRIVY_MFA_FAILED",
    (type, indicates, retryable) => {
      const error = Object.assign(new Error("any message"), { type });
      expect(indicates(error)).toBe(true);
      expect(classifyPrivySignFailure(error)).toEqual({
        code: "PRIVY_MFA_FAILED",
        retryable,
      });
    },
  );

  it("maps PrivyApiError codes, never the message", () => {
    const api = (
      code: PrivyErrorCode,
      status = 400,
      retryAfterSeconds?: number,
    ) =>
      new PrivyApiError({
        error: "User rejected: mfa_required policy_violation",
        code,
        status,
        ...(retryAfterSeconds !== undefined ? { retryAfterSeconds } : {}),
      });
    expect(
      classifyPrivySignFailure(api(PrivyErrorCode.MFA_REQUIRED, 403)),
    ).toEqual({
      code: "PRIVY_MFA_REQUIRED",
      retryable: false,
    });
    expect(
      classifyPrivySignFailure(api(PrivyErrorCode.MISSING_MFA_ENROLLMENT)).code,
    ).toBe("PRIVY_MFA_REQUIRED");
    expect(
      classifyPrivySignFailure(api(PrivyErrorCode.EXPIRED_OR_INVALID_MFA_TOKEN))
        .code,
    ).toBe("PRIVY_MFA_FAILED");
    expect(
      classifyPrivySignFailure(api(PrivyErrorCode.POLICY_VIOLATION)).code,
    ).toBe("PRIVY_POLICY_DENIED");
    expect(
      classifyPrivySignFailure(api(PrivyErrorCode.TOO_MANY_REQUESTS, 429, 20)),
    ).toEqual({
      code: "PRIVY_RATE_LIMITED",
      retryable: true,
      retryAfterMs: 20_000,
    });
    expect(
      classifyPrivySignFailure(
        api(PrivyErrorCode.ALLOWLIST_REJECTED, 429, 10 ** 9),
      ),
    ).toEqual({
      code: "PRIVY_RATE_LIMITED",
      retryable: true,
      retryAfterMs: 60 * 60_000,
    });
    expect(
      classifyPrivySignFailure(api(PrivyErrorCode.ALLOWLIST_REJECTED, 403)),
    ).toEqual({ code: "PRIVY_SIGNING_FAILED", retryable: true });
  });

  it("is a generic retryable failure for anything else, a hostile value included", () => {
    const hostile = new Proxy(
      {},
      {
        get() {
          throw new Error("trap");
        },
      },
    );
    for (const value of [
      new Error("MFA required"),
      { message: "policy_violation" },
      "mfa_required",
      null,
      hostile,
      { code: "__proto__" },
      { type: "toString" },
    ]) {
      expect(classifyPrivySignFailure(value)).toEqual({
        code: "PRIVY_SIGNING_FAILED",
        retryable: true,
      });
    }
  });

  it("builds a not-submitted CantonPrivyError with the cause", () => {
    const cause = Object.assign(new Error("Invalid MFA code"), {
      type: "missing_or_invalid_mfa",
    });
    const error = privySignFailureError(cause);
    expect(error).toBeInstanceOf(CantonPrivyError);
    expect(error).toMatchObject({
      code: "PRIVY_MFA_FAILED",
      phase: "browser-sign",
      outcome: "not-submitted",
      retryable: true,
    });
    expect(error.cause).toBe(cause);
    expect(error.message).not.toContain("Invalid MFA code");
  });

  it("keeps declines and failures apart", () => {
    for (const [, make] of PRIVY_DECLINES) {
      expect(classifyPrivySignRejection(make())).not.toBe("failure");
    }
    for (const [, make] of PRIVY_FAILURES) {
      expect(classifyPrivySignRejection(make())).toBe("failure");
    }
  });
});
