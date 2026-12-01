import { readFileSync, readdirSync } from "node:fs";

import { errorIndicatesMfaCanceled } from "@privy-io/js-sdk-core";
import {
  errorIndicatesMaxMfaRetries,
  errorIndicatesMfaTimeout,
  errorIndicatesMfaVerificationFailed,
} from "@privy-io/react-auth";
import { describe, expect, it } from "vitest";

import { classifyPrivySignRejection } from "../../../src/internal/privy-decline.js";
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

  it("agrees with Privy's own predicates", () => {
    expect(errorIndicatesMfaCanceled(mfaEnrollmentCanceled())).toBe(true);
    const failures = new Map(PRIVY_FAILURES);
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
