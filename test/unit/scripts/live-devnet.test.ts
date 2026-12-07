/**
 * The unit-testable parts of the live DevNet checks (scripts/live-devnet-shared.ts, scripts/live-devnet-raw-key-topology.ts):
 * how a refusal is read (a reverse proxy's plain 403 is "blocked", not an OAuth or Canton error), the preflight that
 * runs before a check creates anything, and the RAW-key check's request bodies and topology reading. The topology
 * vectors are a real participant's (test/vectors/topology.ts) and, for a RAW key, the test encoder with the multi-hash
 * of `@canton-network/core-tx-hashing` (the oracle).
 */
import { generateKeyPairSync } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  allocateBody,
  generateTopologyBody,
  partyHint,
  publicKeyForms,
  readGeneratedTopology,
  readPartyDetails,
  soleSynchronizer,
} from "../../../scripts/live-devnet-raw-key-topology.ts";
import {
  allocatedPartyMatches,
  isPartyNotFound,
  readPartyBack,
  resolveSynchronizer,
} from "../../../scripts/live-devnet-raw-key-ledger.ts";
import {
  cantonErrorCode,
  createLedgerClient,
  createOAuthToken,
  isBlockedRefusal,
  LedgerHttpError,
  oauthErrorCode,
  preflight,
  tokenRequestForm,
} from "../../../scripts/live-devnet-shared.ts";
import {
  TEST_PARTICIPANT_UID,
  encodePartyTopology,
  oracleMultiHashHex,
} from "../../support/topology.js";
import {
  GENERATED_TOPOLOGY,
  GENERATED_TOPOLOGY_PARTICIPANT_UID,
  GENERATED_TOPOLOGY_PUBLIC_KEY,
} from "../../vectors/topology.js";

const OAUTH = {
  tokenUrl: "https://auth.example/token/",
  clientId: "client",
  clientSecret: "secret",
};

/** A fake fetch answering by URL: `[status, body]`. */
function fakeFetch(
  answers: Readonly<Record<string, readonly [number, string]>>,
): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = String(input);
    const answer = answers[url];
    if (answer === undefined) throw new Error(`unexpected request ${url}`);
    return new Response(answer[1], { status: answer[0] });
  }) as typeof fetch;
}

function freshRawKey(): Uint8Array {
  const spki = generateKeyPairSync("ed25519").publicKey.export({
    format: "der",
    type: "spki",
  });
  return new Uint8Array(spki.subarray(spki.length - 32));
}

describe("reading a refusal", () => {
  it("reads OAuth's error and Canton's error id, never anything else", () => {
    expect(oauthErrorCode('{"error":"invalid_client"}')).toBe("invalid_client");
    expect(oauthErrorCode("Forbidden")).toBeNull();
    expect(oauthErrorCode('{"error":"has spaces in it"}')).toBeNull();
    expect(cantonErrorCode('{"code":"PERMISSION_DENIED","cause":"x"}')).toBe(
      "PERMISSION_DENIED",
    );
    expect(cantonErrorCode('{"code":"not an id"}')).toBeNull();
  });

  it("calls a plain 403 blocked, and an OAuth or Canton 403 not", () => {
    // What the DevNet validator's reverse proxy answers an unlisted source IP (Caddy, text/plain).
    expect(isBlockedRefusal(403, "Forbidden")).toBe(true);
    expect(isBlockedRefusal(403, "")).toBe(true);
    expect(isBlockedRefusal(403, '{"error":"access_denied"}')).toBe(false);
    expect(isBlockedRefusal(403, '{"code":"PERMISSION_DENIED"}')).toBe(false);
    expect(isBlockedRefusal(401, "Unauthorized")).toBe(false);
    expect(isBlockedRefusal(500, "Forbidden")).toBe(false);
  });
});

describe("the OAuth token", () => {
  it("sends the audience and scope only when set", () => {
    expect([...tokenRequestForm(OAUTH).keys()]).toEqual([
      "grant_type",
      "client_id",
      "client_secret",
    ]);
    const form = tokenRequestForm({ ...OAUTH, audience: "a", scope: "openid" });
    expect(form.get("audience")).toBe("a");
    expect(form.get("scope")).toBe("openid");
  });

  it("records a reverse proxy's 403 as blocked (run 47259876506's failure)", async () => {
    const oauth = createOAuthToken(
      OAUTH,
      fakeFetch({ [OAUTH.tokenUrl]: [403, "Forbidden"] }),
    );
    await expect(oauth.token()).rejects.toThrow("answered 403");
    expect(oauth.failure()).toEqual({
      status: 403,
      error: null,
      blocked: true,
    });
  });

  it("records an OAuth refusal with its code, not as blocked", async () => {
    const oauth = createOAuthToken(
      OAUTH,
      fakeFetch({
        [OAUTH.tokenUrl]: [401, '{"error":"invalid_client"}'],
      }),
    );
    await expect(oauth.token()).rejects.toThrow("answered 401");
    expect(oauth.failure()).toEqual({
      status: 401,
      error: "invalid_client",
      blocked: false,
    });
  });

  it("caches a token and clears the failure", async () => {
    let calls = 0;
    const fetchImpl = (async () => {
      calls += 1;
      return new Response('{"access_token":"t","expires_in":300}');
    }) as typeof fetch;
    const oauth = createOAuthToken(OAUTH, fetchImpl);
    expect(await oauth.token()).toBe("t");
    expect(await oauth.token()).toBe("t");
    expect(calls).toBe(1);
    expect(oauth.failure()).toBeNull();
  });
});

describe("the preflight", () => {
  const ledgerUrl = "https://ledger.example";
  const participant = `${ledgerUrl}/v2/parties/participant-id`;
  const token: readonly [number, string] = [200, '{"access_token":"t"}'];

  it("answers the participant id", async () => {
    const fetchImpl = fakeFetch({
      [OAUTH.tokenUrl]: token,
      [participant]: [200, `{"participantId":"${TEST_PARTICIPANT_UID}"}`],
    });
    const oauth = createOAuthToken(OAUTH, fetchImpl);
    expect(
      await preflight(createLedgerClient(ledgerUrl, oauth, fetchImpl), oauth),
    ).toEqual({ ok: true, participantId: TEST_PARTICIPANT_UID });
  });

  it("is blocked when the token endpoint's proxy refuses the runner", async () => {
    const fetchImpl = fakeFetch({ [OAUTH.tokenUrl]: [403, "Forbidden"] });
    const oauth = createOAuthToken(OAUTH, fetchImpl);
    expect(
      await preflight(createLedgerClient(ledgerUrl, oauth, fetchImpl), oauth),
    ).toEqual({
      ok: false,
      blocked: true,
      observed: {
        preflightOAuthStatus: 403,
        preflightOAuthError: null,
        preflightOAuthBlocked: true,
      },
    });
  });

  it("is blocked when the participant's proxy refuses the runner, and not when Canton refuses the user", async () => {
    const blockedFetch = fakeFetch({
      [OAUTH.tokenUrl]: token,
      [participant]: [403, "Forbidden"],
    });
    const blockedOAuth = createOAuthToken(OAUTH, blockedFetch);
    expect(
      await preflight(
        createLedgerClient(ledgerUrl, blockedOAuth, blockedFetch),
        blockedOAuth,
      ),
    ).toEqual({
      ok: false,
      blocked: true,
      observed: {
        preflightHttpStatus: 403,
        preflightCantonErrorId: null,
        preflightBlocked: true,
      },
    });
    const deniedFetch = fakeFetch({
      [OAUTH.tokenUrl]: token,
      [participant]: [403, '{"code":"PERMISSION_DENIED","cause":"no"}'],
    });
    const deniedOAuth = createOAuthToken(OAUTH, deniedFetch);
    expect(
      await preflight(
        createLedgerClient(ledgerUrl, deniedOAuth, deniedFetch),
        deniedOAuth,
      ),
    ).toEqual({
      ok: false,
      blocked: false,
      observed: {
        preflightHttpStatus: 403,
        preflightCantonErrorId: "PERMISSION_DENIED",
      },
    });
  });
});

describe("the RAW-key check's requests", () => {
  it("names a fresh test party per variant and run", () => {
    const at = Date.UTC(2026, 11, 7, 5, 17, 3, 456);
    expect(partyHint("RAW", at)).toBe("privy-live-rawkey-20261207T051703Z");
    expect(partyHint("DER", at)).toBe("privy-live-derkey-20261207T051703Z");
  });

  it("sends the key raw or as DER SPKI, in the matching format", () => {
    const raw = freshRawKey();
    const forms = publicKeyForms(raw);
    expect(Buffer.from(forms.raw, "base64")).toEqual(Buffer.from(raw));
    expect(Buffer.from(forms.der, "base64").subarray(12)).toEqual(
      Buffer.from(raw),
    );
    const common = { synchronizerId: "global::1220ab", partyHint: "h" };
    expect(
      generateTopologyBody({ ...common, rawPublicKey: raw, variant: "RAW" }),
    ).toEqual({
      synchronizer: "global::1220ab",
      partyHint: "h",
      publicKey: {
        format: "CRYPTO_KEY_FORMAT_RAW",
        keyData: forms.raw,
        keySpec: "SIGNING_KEY_SPEC_EC_CURVE25519",
      },
      localParticipantObservationOnly: false,
      confirmationThreshold: 0,
    });
    expect(
      generateTopologyBody({ ...common, rawPublicKey: raw, variant: "DER" }),
    ).toMatchObject({
      publicKey: {
        format: "CRYPTO_KEY_FORMAT_DER_X509_SUBJECT_PUBLIC_KEY_INFO",
        keyData: forms.der,
      },
    });
  });

  it("allocates with the raw signature of the multi-hash and no user", () => {
    expect(
      allocateBody({
        synchronizerId: "s",
        topologyTransactions: ["dHg="],
        signatureBase64: "c2ln",
        publicKeyFingerprint: "1220ff",
      }),
    ).toEqual({
      synchronizer: "s",
      identityProviderId: "",
      onboardingTransactions: [{ transaction: "dHg=" }],
      multiHashSignatures: [
        {
          format: "SIGNATURE_FORMAT_RAW",
          signature: "c2ln",
          signedBy: "1220ff",
          signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
        },
      ],
    });
  });
});

describe("reading the generated topology", () => {
  it("reads a real participant's DER topology as canton-protocol accepts it", () => {
    const raw = new Uint8Array(
      Buffer.from(GENERATED_TOPOLOGY_PUBLIC_KEY, "base64").subarray(12),
    );
    const reading = readGeneratedTopology(
      {
        partyId: `alice::${publicKeyForms(raw).fingerprint}`,
        ...GENERATED_TOPOLOGY.v31,
      },
      {
        variant: "DER",
        partyHint: "alice",
        rawPublicKey: raw,
        participantUid: GENERATED_TOPOLOGY_PARTICIPANT_UID,
      },
    );
    expect(reading.observed).toEqual({
      partyIdAsExpected: true,
      transactionCount: 1,
      protoVersion: 31,
      storedKeyCount: 1,
      storedKeyFormat: 4,
      storedKeyFormatName: "DER_X509_SUBJECT_PUBLIC_KEY_INFO",
      storedKeyBytes: "der-spki",
      multiHashMatches: true,
      protocolVerify: "ok",
    });
    expect(reading.multiHashHex).toBe(
      Buffer.from(GENERATED_TOPOLOGY.v31.multiHash, "base64").toString("hex"),
    );
  });

  it("reads a topology that keeps the key RAW: the hash matches, canton-protocol refuses the format", async () => {
    const raw = freshRawKey();
    const forms = publicKeyForms(raw);
    const partyId = `privy-live-rawkey-x::${forms.fingerprint}`;
    const transaction = encodePartyTopology({
      partyId,
      participants: [{ participantUid: TEST_PARTICIPANT_UID }],
      keys: [{ format: 3, publicKeyDer: forms.raw }],
    });
    const multiHash = Buffer.from(
      await oracleMultiHashHex([transaction]),
      "hex",
    ).toString("base64");
    const reading = readGeneratedTopology(
      { partyId, topologyTransactions: [transaction], multiHash },
      {
        variant: "RAW",
        partyHint: "privy-live-rawkey-x",
        rawPublicKey: raw,
        participantUid: TEST_PARTICIPANT_UID,
      },
    );
    expect(reading.observed).toMatchObject({
      partyIdAsExpected: true,
      storedKeyFormat: 3,
      storedKeyFormatName: "RAW",
      storedKeyBytes: "raw",
      multiHashMatches: true,
      protocolVerify: "UNEXPECTED:partySigningKeys.keys[0].format",
    });
    // The hash is still Canton's, so the check signs it and asks the participant to allocate.
    expect(reading.multiHashHex).toBe(await oracleMultiHashHex([transaction]));
  });

  it("names the legacy DER format (2) as DER, not RAW", async () => {
    const raw = freshRawKey();
    const forms = publicKeyForms(raw);
    const partyId = `privy-live-derkey-x::${forms.fingerprint}`;
    const transaction = encodePartyTopology({
      partyId,
      participants: [{ participantUid: TEST_PARTICIPANT_UID }],
      keys: [{ format: 2, publicKeyDer: forms.der }],
    });
    const multiHash = Buffer.from(
      await oracleMultiHashHex([transaction]),
      "hex",
    ).toString("base64");
    const reading = readGeneratedTopology(
      { partyId, topologyTransactions: [transaction], multiHash },
      {
        variant: "DER",
        partyHint: "privy-live-derkey-x",
        rawPublicKey: raw,
        participantUid: TEST_PARTICIPANT_UID,
      },
    );
    expect(reading.observed).toMatchObject({
      storedKeyFormat: 2,
      storedKeyFormatName: "DER",
      storedKeyBytes: "der-spki",
      multiHashMatches: true,
      protocolVerify: "UNEXPECTED:partySigningKeys.keys[0].format",
    });
  });

  it("signs nothing when the participant's multi-hash is not the transactions'", () => {
    const raw = new Uint8Array(
      Buffer.from(GENERATED_TOPOLOGY_PUBLIC_KEY, "base64").subarray(12),
    );
    const reading = readGeneratedTopology(
      {
        partyId: `alice::${publicKeyForms(raw).fingerprint}`,
        topologyTransactions: GENERATED_TOPOLOGY.v31.topologyTransactions,
        multiHash: GENERATED_TOPOLOGY.v30.multiHash,
      },
      {
        variant: "DER",
        partyHint: "alice",
        rawPublicKey: raw,
        participantUid: GENERATED_TOPOLOGY_PARTICIPANT_UID,
      },
    );
    expect(reading.observed).toMatchObject({
      multiHashMatches: false,
      protocolVerify: "HASH_MISMATCH:multiHash",
    });
    expect(reading.multiHashHex).toBeNull();
  });

  it("reads an answer without transactions as unreadable", () => {
    const reading = readGeneratedTopology(
      { partyId: "x::1220" },
      {
        variant: "RAW",
        partyHint: "x",
        rawPublicKey: freshRawKey(),
        participantUid: TEST_PARTICIPANT_UID,
      },
    );
    expect(reading.observed).toEqual({
      partyIdAsExpected: false,
      transactionCount: 0,
      topologyReadable: false,
    });
    expect(reading.multiHashHex).toBeNull();
  });
});

describe("reading the participant back", () => {
  it("finds the party and whether it is local", () => {
    expect(
      readPartyDetails(
        { partyDetails: [{ party: "p::1220", isLocal: true }] },
        "p::1220",
      ),
    ).toEqual({ listed: true, isLocal: true });
    expect(readPartyDetails({ partyDetails: [] }, "p::1220")).toEqual({
      listed: false,
      isLocal: null,
    });
    expect(readPartyDetails(null, "p::1220")).toEqual({
      listed: false,
      isLocal: null,
    });
  });

  it("takes the synchronizer only when the participant is connected to exactly one", () => {
    expect(
      soleSynchronizer({
        connectedSynchronizers: [
          { synchronizerId: "global::1220aa", permission: "x" },
          { synchronizerId: "global::1220aa", permission: "y" },
        ],
      }),
    ).toBe("global::1220aa");
    expect(
      soleSynchronizer({
        connectedSynchronizers: [
          { synchronizerId: "a::1220aa" },
          { synchronizerId: "b::1220bb" },
        ],
      }),
    ).toBeNull();
    expect(soleSynchronizer({})).toBeNull();
  });
});

describe("the RAW-key check's ledger steps", () => {
  const ledgerUrl = "https://ledger.example";
  const token: readonly [number, string] = [200, '{"access_token":"t"}'];
  const partyId = `privy-live-derkey-x::1220${"cd".repeat(32)}`;
  const partyUrl = `${ledgerUrl}/v2/parties/${encodeURIComponent(partyId)}`;
  const synchronizersUrl = `${ledgerUrl}/v2/state/connected-synchronizers`;

  function clients(
    answers: Readonly<Record<string, readonly [number, string]>>,
  ) {
    const fetchImpl = fakeFetch({ [OAUTH.tokenUrl]: token, ...answers });
    const oauth = createOAuthToken(OAUTH, fetchImpl);
    return { oauth, ledger: createLedgerClient(ledgerUrl, oauth, fetchImpl) };
  }

  /** A clock the fake sleep advances, so a read-back times out without waiting. */
  function clock() {
    let t = 0;
    return {
      now: () => t,
      sleep: async (ms: number) => {
        t += ms;
      },
    };
  }

  it("takes only a 404 or PARTY_NOT_FOUND as not found", () => {
    expect(isPartyNotFound(new LedgerHttpError("/p", 404, null, false))).toBe(
      true,
    );
    expect(
      isPartyNotFound(new LedgerHttpError("/p", 400, "PARTY_NOT_FOUND", false)),
    ).toBe(true);
    expect(isPartyNotFound(new LedgerHttpError("/p", 403, null, true))).toBe(
      false,
    );
    expect(
      isPartyNotFound(
        new LedgerHttpError("/p", 403, "PERMISSION_DENIED", false),
      ),
    ).toBe(false);
    expect(isPartyNotFound(new Error("network"))).toBe(false);
  });

  it("reads the party back once it is listed", async () => {
    const { oauth, ledger } = clients({
      [partyUrl]: [
        200,
        JSON.stringify({ partyDetails: [{ party: partyId, isLocal: true }] }),
      ],
    });
    expect(
      await readPartyBack(ledger, oauth, partyId, {
        timeoutMs: 10,
        intervalMs: 1,
        ...clock(),
      }),
    ).toEqual({ listed: true, isLocal: true, blocked: false, failure: null });
  });

  it("reports a party never found as not listed, with no failure", async () => {
    const { oauth, ledger } = clients({
      [partyUrl]: [404, '{"code":"PARTY_NOT_FOUND"}'],
    });
    expect(
      await readPartyBack(ledger, oauth, partyId, {
        timeoutMs: 10,
        intervalMs: 5,
        ...clock(),
      }),
    ).toEqual({ listed: false, isLocal: null, blocked: false, failure: null });
  });

  it("stops a read-back the proxy refuses as blocked, not as absent", async () => {
    const { oauth, ledger } = clients({ [partyUrl]: [403, "Forbidden"] });
    expect(
      await readPartyBack(ledger, oauth, partyId, {
        timeoutMs: 10,
        intervalMs: 5,
        ...clock(),
      }),
    ).toEqual({
      listed: false,
      isLocal: null,
      blocked: true,
      failure: {
        readBackHttpStatus: 403,
        readBackCantonErrorId: null,
        readBackBlocked: true,
      },
    });
  });

  it("keeps a read-back refused by Canton as a failure, not as absent", async () => {
    const { oauth, ledger } = clients({
      [partyUrl]: [403, '{"code":"PERMISSION_DENIED"}'],
    });
    expect(
      await readPartyBack(ledger, oauth, partyId, {
        timeoutMs: 10,
        intervalMs: 5,
        ...clock(),
      }),
    ).toEqual({
      listed: false,
      isLocal: null,
      blocked: false,
      failure: {
        readBackHttpStatus: 403,
        readBackCantonErrorId: "PERMISSION_DENIED",
      },
    });
  });

  it("counts an allocation only when its answer names the signed party", () => {
    expect(allocatedPartyMatches({ partyId }, partyId)).toBe(true);
    expect(allocatedPartyMatches({ partyId: "other::1220ab" }, partyId)).toBe(
      false,
    );
    expect(allocatedPartyMatches({}, partyId)).toBe(false);
    expect(allocatedPartyMatches(null, partyId)).toBe(false);
  });

  it("takes the configured synchronizer without asking", async () => {
    const { oauth, ledger } = clients({});
    expect(await resolveSynchronizer(ledger, oauth, "global::1220aa")).toEqual({
      ok: true,
      synchronizerId: "global::1220aa",
    });
  });

  it("reports a blocked synchronizer discovery as blocked", async () => {
    const { oauth, ledger } = clients({
      [synchronizersUrl]: [403, "Forbidden"],
    });
    expect(await resolveSynchronizer(ledger, oauth, undefined)).toEqual({
      ok: false,
      blocked: true,
      observed: {
        synchronizersHttpStatus: 403,
        synchronizersCantonErrorId: null,
        synchronizersBlocked: true,
      },
    });
  });

  it("asks for CANTON_SYNCHRONIZER_ID only when the participant names no single synchronizer", async () => {
    const { oauth, ledger } = clients({
      [synchronizersUrl]: [
        200,
        JSON.stringify({
          connectedSynchronizers: [
            { synchronizerId: "a::1220aa" },
            { synchronizerId: "b::1220bb" },
          ],
        }),
      ],
    });
    expect(await resolveSynchronizer(ledger, oauth, undefined)).toEqual({
      ok: false,
      blocked: false,
      observed: {
        synchronizerError:
          "not exactly one connected synchronizer: set CANTON_SYNCHRONIZER_ID",
      },
    });
  });
});
