/**
 * The driver's signing boundary, over a real `PrivyClient` and the SDK's fake Privy API (no network). Local only: it
 * uses this repository's test support, which upstream lacks.
 */
import {
  connection,
  migrator,
  StoreSql,
} from "@canton-network/core-signing-store-sql";
import { generateP256KeyPair, PrivyClient } from "@privy-io/node";
import { describe, expect, test } from "vitest";

import PrivySigningDriver from "../core/signing-privy/src/index.ts";
import {
  buildPreparedTransaction,
  createEd25519Key,
  fromHex,
  TEST_PARTICIPANT_UID,
} from "../../../test/support/index.ts";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  createFakePrivyApi,
} from "../../../test/support/privy-api.ts";
import { generatedTopology } from "../../../test/support/topology.ts";

const base64OfHex = (hex: string): string =>
  Buffer.from(fromHex(hex)).toString("base64");

async function setup() {
  const key = await createEd25519Key("alice");
  const api = createFakePrivyApi(key);
  const client = new PrivyClient({
    appId: APP_ID,
    appSecret: APP_SECRET,
    apiUrl: API_URL,
    fetch: api.fetch,
    maxRetries: 0,
    logLevel: "off",
  });
  const app = await generateP256KeyPair();
  const db = connection({ connection: { type: "memory" } });
  await migrator(db).up();
  const driver = new PrivySigningDriver(
    {
      appId: APP_ID,
      appSecret: APP_SECRET,
      authorizationKey: app.privateKey,
      participantId: TEST_PARTICIPANT_UID,
      privyPolicyIds: ["policy-1"],
    },
    new StoreSql(db),
    client,
  );
  const alice = driver.controller({ sub: "alice" });
  const created = await alice.createKey({ name: "main" });
  if ("error" in created) throw new Error(created.error);
  const rawSigns = () => api.calls("POST", /\/raw_sign$/u).length;
  return { api, key, alice, created, driver, rawSigns };
}

describe("PrivySigningDriver signing boundary", () => {
  test("refuses a hash it cannot recompute, signing nothing", async () => {
    const s = await setup();
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
      scheme: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime: "2100-01-01T00:00:00Z",
    });

    const result = await s.alice.signTransaction({
      tx: tx.preparedTransaction,
      txHash: base64OfHex("ab".repeat(32)),
      keyIdentifier: { id: s.created.id },
    });

    // V3 does not match, and a V3 transaction has no V2 hash to try.
    expect(result).toEqual(
      expect.objectContaining({ error: "UNSUPPORTED_TRANSACTION" }),
    );
    expect(s.rawSigns()).toBe(0);
  });

  test("signs a V3 or a V2 transaction, and refuses another transaction's hash", async () => {
    const s = await setup();
    const v3 = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
      scheme: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime: "2100-01-01T00:00:00Z",
    });
    const v2 = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-2",
      scheme: "HASHING_SCHEME_VERSION_V2",
    });
    const sign = (tx: typeof v2, hashHex: string) =>
      s.alice.signTransaction({
        tx: tx.preparedTransaction,
        txHash: base64OfHex(hashHex),
        keyIdentifier: { id: s.created.id },
      });

    expect(await sign(v2, v3.preparedTransactionHashHex)).toEqual(
      expect.objectContaining({ error: "HASH_MISMATCH" }),
    );
    expect(s.rawSigns()).toBe(0);
    for (const tx of [v3, v2]) {
      expect(await sign(tx, tx.preparedTransactionHashHex)).toEqual(
        expect.objectContaining({ status: "signed" }),
      );
    }
    expect(s.rawSigns()).toBe(2);
  });

  test("signs a topology hosted on its participant and refuses one for another", async () => {
    const s = await setup();
    const request = (participantUid: string) =>
      generatedTopology({
        partyId: s.key.partyId,
        publicKeyDer: s.key.publicKeyDer,
        participantUid,
      }).then((topology) => ({
        tx: Buffer.from(JSON.stringify(topology.topologyTransactions)).toString(
          "base64",
        ),
        txHash: base64OfHex(topology.multiHashHex),
        keyIdentifier: { id: s.created.id },
        extraParams: { txPurpose: "topology" },
      }));
    const elsewhere = `participant2::1220${"cd".repeat(32)}`;

    expect(
      await s.alice.signTransaction(await request(elsewhere)),
    ).toHaveProperty("error");
    expect(s.rawSigns()).toBe(0);
    expect(
      await s.alice.signTransaction(await request(TEST_PARTICIPANT_UID)),
    ).toEqual(expect.objectContaining({ status: "signed" }));
  });

  test("keeps subjects that one Privy user ID would merge apart", async () => {
    const s = await setup();
    const other = s.driver.controller({ sub: "did:privy:alice" });
    const created = await other.createKey({ name: "main" });
    if ("error" in created) throw new Error(created.error);
    const externalIds = s.api
      .calls("POST", /\/v1\/wallets$/u)
      .map((call) => call.body?.["external_id"]);

    expect(created.id).not.toBe(s.created.id);
    expect(new Set(externalIds).size).toBe(2);
    expect(await s.alice.getKeys()).toEqual({
      keys: [expect.objectContaining({ id: s.created.id })],
    });
    expect(await other.getKeys()).toEqual({
      keys: [expect.objectContaining({ id: created.id })],
    });
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
      scheme: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime: "2100-01-01T00:00:00Z",
    });
    expect(
      await other.signTransaction({
        tx: tx.preparedTransaction,
        txHash: base64OfHex(tx.preparedTransactionHashHex),
        keyIdentifier: { id: s.created.id },
      }),
    ).toEqual(expect.objectContaining({ error: "NO_CANTON_WALLET" }));
    expect(s.rawSigns()).toBe(0);
  });

  test("refuses a message for a real key, without calling Privy", async () => {
    const s = await setup();

    const result = await s.alice.signMessage({
      message: "hello",
      keyIdentifier: { id: s.created.id },
    });

    expect(result).toEqual(expect.objectContaining({ error: "not_allowed" }));
    expect(s.rawSigns()).toBe(0);
  });
});
