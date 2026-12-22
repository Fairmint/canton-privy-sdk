/**
 * `privySigningDriverMethods`: a Wallet Gateway signing driver's nine methods over Privy, under the external signer
 * rule (the gateway hands only `tx` and `txHash`), over a real `PrivyClient` and the fake Privy API in its live shape.
 */
import { readFileSync } from "node:fs";

import { generateP256KeyPair, PrivyClient } from "@privy-io/node";
import { verifyCantonHashSignature } from "@fairmint/canton-protocol/signature";
import { decodePartyToParticipantTransaction } from "@fairmint/canton-protocol/topology";
import { describe, expect, it, vi } from "vitest";

import {
  privySigningDriverMethods,
  type PrivyDriverTransaction,
  type PrivySigningDriverPolicy,
} from "../../../src/privy-node.js";
import { MAX_COMMANDS_PER_SUBMISSION } from "../../../src/index.js";
import { driverWalletExternalId } from "../../../src/privy-node/signing-driver.js";
import {
  buildPreparedTransaction,
  createEd25519Key,
  fromHex,
  TEST_EXTERNAL_CALL,
  TEST_PARTICIPANT_UID,
} from "../../support/index.js";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  createFakePrivyApi,
} from "../../support/privy-api.js";
import { buildRootsTransaction } from "../../support/privy-signer.js";
import { generatedTopology } from "../../support/topology.js";
import {
  GENERATED_TOPOLOGY,
  GENERATED_TOPOLOGY_PARTY_ID,
} from "../../vectors/topology.js";

const base64OfHex = (hex: string) =>
  Buffer.from(fromHex(hex)).toString("base64");

function driverPolicy(
  overrides: Partial<PrivySigningDriverPolicy> = {},
): PrivySigningDriverPolicy {
  return {
    id: "gateway-v1",
    privyPolicyIds: ["policy-1"],
    authorize: vi.fn<PrivySigningDriverPolicy["authorize"]>(async () => ({
      allow: true,
      decisionId: "d-1",
    })),
    ...overrides,
  };
}

async function setup(policy = driverPolicy()) {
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
  const driverFor = (userId: string, participantId = TEST_PARTICIPANT_UID) =>
    privySigningDriverMethods({
      client,
      authorizationKey: app.privateKey,
      policy,
      participantId,
      userId,
    });
  return {
    key,
    api,
    client,
    app,
    policy,
    driverFor,
    alice: driverFor("did:privy:alice"),
  };
}

function signed(result: unknown): PrivyDriverTransaction {
  expect(result).toMatchObject({ status: "signed" });
  return result as PrivyDriverTransaction;
}

describe("privySigningDriverMethods", () => {
  it("creates a key per (user, name), idempotently, owned by the gateway's key, and lists only the user's keys", async () => {
    const s = await setup();
    const created = await s.alice.createKey({ name: "main" });
    expect(created).toMatchObject({ name: "main" });
    if ("error" in created) throw new Error(created.error);
    expect(Buffer.from(created.publicKey, "base64")).toHaveLength(32);
    await expect(s.alice.createKey({ name: "main" })).resolves.toEqual(created);
    const [wallet] = s.api.wallets;
    expect(wallet?.external_id).toBe(driverWalletExternalId("alice", "main"));
    expect(wallet?.display_name).toBe("main");
    expect(wallet?.policy_ids).toEqual(["policy-1"]);
    await expect(s.alice.getKeys()).resolves.toEqual({ keys: [created] });
    const bob = s.driverFor("bob");
    await bob.createKey({ name: "main" });
    await expect(bob.getKeys()).resolves.toMatchObject({
      keys: [{ name: "main" }],
    });
    await expect(s.alice.getKeys()).resolves.toEqual({ keys: [created] });
    // Bob never reaches Alice's key by its ID.
    await expect(
      bob.signTransaction({
        tx: "AA==",
        txHash: "AA==",
        keyIdentifier: { id: created.id },
      }),
    ).resolves.toMatchObject({ error: "NO_CANTON_WALLET" });
  });

  it("lists a user's keys across every page of other users' wallets, with no page cap", async () => {
    const s = await setup();
    const created = await s.alice.createKey({ name: "main" });
    if ("error" in created) throw new Error(created.error);
    const bob = s.driverFor("bob");
    for (let i = 0; i < 11; i += 1) await bob.createKey({ name: `k${i}` });
    // One wallet per page: 12 pages, past the old cap of 10. Every page is read.
    s.api.state.pageSize = 1;
    const before = s.api.calls("GET", /^\/v1\/wallets$/u).length;
    await expect(s.driverFor("alice").getKeys()).resolves.toEqual({
      keys: [created],
    });
    expect(s.api.calls("GET", /^\/v1\/wallets$/u).length - before).toBe(12);
    await expect(bob.getKeys()).resolves.toMatchObject({
      keys: Array.from({ length: 11 }, (_, i) => ({ name: `k${i}` })),
    });
  });

  it("looks a key up by public key with one listing filtered to its address, and only ever the user's own", async () => {
    const s = await setup();
    const created = await s.alice.createKey({ name: "main" });
    if ("error" in created) throw new Error(created.error);
    const bob = s.driverFor("bob");
    for (let i = 0; i < 11; i += 1) await bob.createKey({ name: `k${i}` });
    // The fake gives every wallet one key: move Bob's to other addresses, so only Alice's has her key's.
    for (const wallet of s.api.wallets.slice(1)) {
      wallet.address = `other-${wallet.id}`;
    }
    s.api.state.pageSize = 1;
    const byKey = { keyIdentifier: { publicKey: created.publicKey } };
    const address = s.api.wallets[0]?.address;
    expect(address).toBeTruthy();
    const listings = () => s.api.calls("GET", /^\/v1\/wallets$/u);
    const before = listings().length;
    const reached = await s
      .driverFor("alice")
      .signTransaction({ tx: "AA==", txHash: "AA==", ...byKey });
    expect(reached).toHaveProperty("error");
    expect(reached).not.toMatchObject({ error: "NO_CANTON_WALLET" });
    const made = listings().slice(before);
    expect(made).toHaveLength(1);
    expect(made[0]?.search.get("address")).toBe(address);
    expect(made[0]?.search.get("chain_type")).toBe("canton");
    // Bob's filtered listing finds Alice's wallet, which is not his.
    await expect(
      s
        .driverFor("bob")
        .signTransaction({ tx: "AA==", txHash: "AA==", ...byKey }),
    ).resolves.toMatchObject({ error: "NO_CANTON_WALLET" });
    // A Privy that ignored the address filter: every page is read and the address is checked here.
    s.api.state.ignoreAddressFilter = true;
    const unfiltered = await s
      .driverFor("alice")
      .signTransaction({ tx: "AA==", txHash: "AA==", ...byKey });
    expect(unfiltered).not.toMatchObject({ error: "NO_CANTON_WALLET" });
    await expect(
      s
        .driverFor("bob")
        .signTransaction({ tx: "AA==", txHash: "AA==", ...byKey }),
    ).resolves.toMatchObject({ error: "NO_CANTON_WALLET" });
  });

  it("refuses a wallet listing that repeats a page cursor, rather than loop", async () => {
    const s = await setup();
    await s.alice.createKey({ name: "main" });
    s.api.state.override = (request) =>
      request.method === "GET" && request.path === "/v1/wallets"
        ? new Response(JSON.stringify({ data: [], next_cursor: "same" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          })
        : undefined;
    await expect(s.driverFor("alice").getKeys()).resolves.toMatchObject({
      error: "PRIVY_INVALID_RESPONSE",
    });
  });

  it("derives external IDs exactly (golden vectors)", () => {
    const vectors = JSON.parse(
      readFileSync(
        new URL("../../vectors/derivations/stable-ids.json", import.meta.url),
        "utf8",
      ),
    ) as readonly { prefix: string; parts: [string, string]; id: string }[];
    const driver = vectors.filter((v) => v.prefix === "canton_privy_driver");
    expect(driver.length).toBeGreaterThan(0);
    for (const vector of driver) {
      expect(driverWalletExternalId(...vector.parts)).toBe(vector.id);
      expect(
        driverWalletExternalId(`did:privy:${vector.parts[0]}`, vector.parts[1]),
      ).toBe(vector.id);
    }
  });

  it("signs a transaction of the key's party from tx and txHash alone, verified, asking the policy with the commands", async () => {
    const s = await setup();
    const key = await s.alice.createKey({ name: "main" });
    if ("error" in key) throw new Error(key.error);
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
      scheme: "HASHING_SCHEME_VERSION_V2",
    });
    const result = signed(
      await s.alice.signTransaction({
        tx: tx.preparedTransaction,
        txHash: base64OfHex(tx.preparedTransactionHashHex),
        keyIdentifier: { publicKey: key.publicKey },
        internalTxId: "gw-1",
      }),
    );
    expect(result.txId).toBe("gw-1");
    await expect(
      verifyCantonHashSignature({
        hash: tx.preparedTransactionHashHex,
        signature: result.signature ?? "",
        publicKey: key.publicKey,
      }),
    ).resolves.toBe(true);
    expect(vi.mocked(s.policy.authorize).mock.calls[0]?.[0]).toMatchObject({
      kind: "transaction",
      partyId: s.key.partyId,
    });
    await expect(s.alice.getTransaction({ txId: "gw-1" })).resolves.toEqual(
      result,
    );
    // V3 too, with no scheme named.
    const v3 = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-2",
      scheme: "HASHING_SCHEME_VERSION_V3",
      maxRecordTime: new Date(Date.now() + 60 * 60_000).toISOString(),
    });
    signed(
      await s.alice.signTransaction({
        tx: v3.preparedTransaction,
        txHash: v3.preparedTransactionHashHex,
        keyIdentifier: { id: key.id },
      }),
    );
    // V4 only when named: with no scheme named the driver tries V3 then V2. Neither hashes a V4 transaction to its
    // hash, and V2 cannot hash its max record time at all (UNSUPPORTED_TRANSACTION), with or without an external call,
    // so nothing is asked or signed.
    const maxRecordTime = new Date(Date.now() + 60 * 60_000).toISOString();
    const v4 = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-3",
      scheme: "HASHING_SCHEME_VERSION_V4",
      maxRecordTime,
      externalCalls: [TEST_EXTERNAL_CALL],
    });
    const v4NoCalls = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-4",
      scheme: "HASHING_SCHEME_VERSION_V4",
      maxRecordTime,
    });
    const asked = vi.mocked(s.policy.authorize).mock.calls.length;
    const rawSigns = s.api.calls("POST", /\/raw_sign$/u).length;
    for (const tx of [v4, v4NoCalls]) {
      await expect(
        s.alice.signTransaction({
          tx: tx.preparedTransaction,
          txHash: tx.preparedTransactionHashHex,
          keyIdentifier: { id: key.id },
        }),
      ).resolves.toMatchObject({ error: "UNSUPPORTED_TRANSACTION" });
    }
    expect(s.policy.authorize).toHaveBeenCalledTimes(asked);
    expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(rawSigns);
    // Named, it signs, and the policy is asked with the transaction's external call.
    signed(
      await s.alice.signTransaction({
        tx: v4.preparedTransaction,
        txHash: v4.preparedTransactionHashHex,
        keyIdentifier: { id: key.id },
        extraParams: { hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4" },
      }),
    );
    const intent = vi.mocked(s.policy.authorize).mock.lastCall?.[0];
    expect(
      intent?.kind === "transaction" ? intent.prepared.externalCalls : [],
    ).toEqual([TEST_EXTERNAL_CALL]);
  });

  it("signs a two-root transaction, asking the policy with both commands, and refuses a rollback root as UNSUPPORTED_TRANSACTION", async () => {
    const s = await setup();
    const key = await s.alice.createKey({ name: "main" });
    if ("error" in key) throw new Error(key.error);
    const tx = await buildRootsTransaction(s.key.partyId, ["create", "create"]);
    const result = signed(
      await s.alice.signTransaction({
        tx: tx.preparedTransaction,
        txHash: tx.preparedTransactionHashHex,
        keyIdentifier: { id: key.id },
      }),
    );
    await expect(
      verifyCantonHashSignature({
        hash: tx.preparedTransactionHashHex,
        signature: result.signature ?? "",
        publicKey: key.publicKey,
      }),
    ).resolves.toBe(true);
    const intent = vi.mocked(s.policy.authorize).mock.calls[0]?.[0];
    expect(intent?.kind === "transaction" ? intent.commands : []).toHaveLength(
      2,
    );
    for (const roots of [["rollback"], ["create", "rollback"]] as const) {
      const refused = await buildRootsTransaction(s.key.partyId, roots);
      await expect(
        s.alice.signTransaction({
          tx: refused.preparedTransaction,
          txHash: refused.preparedTransactionHashHex,
          keyIdentifier: { id: key.id },
        }),
      ).resolves.toMatchObject({ error: "UNSUPPORTED_TRANSACTION" });
    }
    expect(s.policy.authorize).toHaveBeenCalledTimes(1);
    expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(1);
  });

  it("refuses a fetch root among creates and one root too many as UNSUPPORTED_TRANSACTION, before the policy or Privy", async () => {
    const s = await setup();
    const key = await s.alice.createKey({ name: "main" });
    if ("error" in key) throw new Error(key.error);
    for (const roots of [
      ["create", "fetch"],
      Array.from(
        { length: MAX_COMMANDS_PER_SUBMISSION + 1 },
        () => "create" as const,
      ),
    ] as const) {
      const tx = await buildRootsTransaction(s.key.partyId, roots);
      await expect(
        s.alice.signTransaction({
          tx: tx.preparedTransaction,
          txHash: tx.preparedTransactionHashHex,
          keyIdentifier: { id: key.id },
        }),
      ).resolves.toMatchObject({ error: "UNSUPPORTED_TRANSACTION" });
    }
    expect(s.policy.authorize).not.toHaveBeenCalled();
    expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
  });

  it("refuses a hashing scheme it does not know rather than fall back to V2, signing nothing", async () => {
    const s = await setup();
    const key = await s.alice.createKey({ name: "main" });
    if ("error" in key) throw new Error(key.error);
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    for (const hashingSchemeVersion of [
      "V3",
      3,
      null,
      "HASHING_SCHEME_VERSION_V5",
    ]) {
      await expect(
        s.alice.signTransaction({
          tx: tx.preparedTransaction,
          txHash: tx.preparedTransactionHashHex,
          keyIdentifier: { id: key.id },
          extraParams: { hashingSchemeVersion },
        }),
      ).resolves.toMatchObject({ error: "INVALID_SIGNING_REQUEST" });
    }
    expect(s.policy.authorize).not.toHaveBeenCalled();
    expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
  });

  it("refuses a hash it cannot recompute and another party's transaction, signing nothing", async () => {
    const s = await setup();
    const key = await s.alice.createKey({ name: "main" });
    if ("error" in key) throw new Error(key.error);
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    await expect(
      s.alice.signTransaction({
        tx: tx.preparedTransaction,
        txHash: "ab".repeat(32),
        keyIdentifier: { id: key.id },
      }),
    ).resolves.toMatchObject({ error: "HASH_MISMATCH" });
    const other = await createEd25519Key("bob");
    const theirs = await buildPreparedTransaction({
      partyId: other.partyId,
      commandId: "cmd-1",
    });
    await expect(
      s.alice.signTransaction({
        tx: theirs.preparedTransaction,
        txHash: theirs.preparedTransactionHashHex,
        keyIdentifier: { id: key.id },
      }),
    ).resolves.toMatchObject({ error: "SIGNER_PARTY_MISMATCH" });
    expect(s.policy.authorize).not.toHaveBeenCalled();
    expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
  });

  it("signs the gateway's topology (base64 of the JSON list) hosted on its participant, and refuses another", async () => {
    const s = await setup();
    const key = await s.alice.createKey({ name: "main" });
    if ("error" in key) throw new Error(key.error);
    const topology = await generatedTopology({
      partyId: s.key.partyId,
      publicKeyDer: s.key.publicKeyDer,
    });
    const params = {
      tx: Buffer.from(JSON.stringify(topology.topologyTransactions)).toString(
        "base64",
      ),
      txHash: base64OfHex(topology.multiHashHex),
      keyIdentifier: { id: key.id },
      extraParams: { txPurpose: "topology" },
    };
    const result = signed(await s.alice.signTransaction(params));
    await expect(
      verifyCantonHashSignature({
        hash: topology.multiHashHex,
        signature: result.signature ?? "",
        publicKey: key.publicKey,
      }),
    ).resolves.toBe(true);
    const elsewhere = s.driverFor(
      "did:privy:alice",
      `participant2::1220${"cd".repeat(32)}`,
    );
    await expect(elsewhere.signTransaction(params)).resolves.toMatchObject({
      error: "HASH_MISMATCH",
    });
  });

  it("reads the party a topology onboards with canton-protocol's decoder and refuses any other", async () => {
    for (const version of ["v30", "v31"] as const) {
      expect(
        decodePartyToParticipantTransaction(
          GENERATED_TOPOLOGY[version].topologyTransactions[0] ?? "",
        ).party,
      ).toBe(GENERATED_TOPOLOGY_PARTY_ID);
    }
    const s = await setup();
    const key = await s.alice.createKey({ name: "main" });
    if ("error" in key) throw new Error(key.error);
    const request = (
      topology: { topologyTransactions: string[]; multiHashHex: string },
      extraParams: Record<string, unknown>,
    ) => ({
      tx: Buffer.from(JSON.stringify(topology.topologyTransactions)).toString(
        "base64",
      ),
      txHash: base64OfHex(topology.multiHashHex),
      keyIdentifier: { id: key.id },
      extraParams: { txPurpose: "topology", ...extraParams },
    });
    const own = await generatedTopology({
      partyId: s.key.partyId,
      publicKeyDer: s.key.publicKeyDer,
    });
    // The gateway's party ID must be the one the transaction onboards.
    await expect(
      s.alice.signTransaction(
        request(own, { partyId: GENERATED_TOPOLOGY_PARTY_ID }),
      ),
    ).resolves.toMatchObject({
      error: "INVALID_SIGNING_REQUEST",
      error_description:
        "extraParams.partyId is not the party the topology transaction onboards.",
    });
    // Without one, the decoded party is the expectation: another party's topology is refused.
    const bob = await createEd25519Key("bob");
    const theirs = await generatedTopology({
      partyId: bob.partyId,
      publicKeyDer: bob.publicKeyDer,
    });
    await expect(
      s.alice.signTransaction(request(theirs, {})),
    ).resolves.toMatchObject({ error: "SIGNER_PARTY_MISMATCH" });
    // Bytes that are not a PartyToParticipant transaction name no party.
    await expect(
      s.alice.signTransaction({
        ...request(own, {}),
        tx: Buffer.from(JSON.stringify(["AAAA"])).toString("base64"),
      }),
    ).resolves.toMatchObject({
      error: "INVALID_SIGNING_REQUEST",
      error_description: "The topology transaction names no party to onboard.",
    });
    expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(0);
    // The same party, named or not, signs.
    signed(
      await s.alice.signTransaction(request(own, { partyId: s.key.partyId })),
    );
    expect(s.api.calls("POST", /\/raw_sign$/u)).toHaveLength(1);
  });

  it("signs messages only when the policy allows them", async () => {
    const s = await setup();
    const key = await s.alice.createKey({ name: "main" });
    if ("error" in key) throw new Error(key.error);
    await expect(
      s.alice.signMessage({ message: "hi", keyIdentifier: { id: key.id } }),
    ).resolves.toMatchObject({ error: "MANAGED_POLICY_DENIED" });
    const allowing = await setup(
      driverPolicy({ allowMessage: (message) => message === "hi" }),
    );
    const own = await allowing.alice.createKey({ name: "main" });
    if ("error" in own) throw new Error(own.error);
    await expect(
      allowing.alice.signMessage({
        message: "hi",
        keyIdentifier: { id: own.id },
      }),
    ).resolves.toMatchObject({ status: "signed" });
  });

  it("opens an intent for a key-quorum key: pending with txId the intent ID, then its state", async () => {
    const s = await setup();
    const member = await s.api.addUser("carol");
    const quorum = await s.client.keyQuorums().create({
      user_ids: [member.userId],
      authorization_threshold: 1,
      display_name: "org",
    });
    const wallet = await s.client.wallets().create({
      chain_type: "canton",
      external_id: driverWalletExternalId("alice", "org"),
      display_name: "org",
      owner_id: quorum.id,
      policy_ids: ["policy-1"],
      idempotency_key: "org-1",
    });
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    const pending = await s.alice.signTransaction({
      tx: tx.preparedTransaction,
      txHash: tx.preparedTransactionHashHex,
      keyIdentifier: { id: wallet.id },
    });
    expect(pending).toMatchObject({ status: "pending" });
    const { txId } = pending as PrivyDriverTransaction;
    expect(s.api.intents.has(txId)).toBe(true);
    await expect(s.alice.getTransaction({ txId })).resolves.toMatchObject({
      status: "pending",
    });
    const intent = s.api.intents.get(txId);
    if (!intent) throw new Error("no intent");
    intent.status = "executed";
    intent.signatureHex = `0x${await s.key.signHex(tx.preparedTransactionHashHex)}`;
    intent.signers.add(member.userId);
    await expect(
      s.alice.subscribeTransactions({ txIds: [txId] }),
    ).resolves.toMatchObject({ txId, status: "signed" });
    await expect(
      s.alice.getTransactions({ txIds: [txId] }),
    ).resolves.toMatchObject({ transactions: [{ txId, status: "signed" }] });
    intent.status = "rejected";
    await expect(s.alice.getTransaction({ txId })).resolves.toMatchObject({
      status: "rejected",
    });
    intent.status = "expired";
    await expect(s.alice.getTransaction({ txId })).resolves.toMatchObject({
      status: "failed",
      failureReason: "SIGNING_REQUEST_EXPIRED",
    });
    // Another user cannot read it.
    await expect(
      s.driverFor("bob").getTransaction({ txId }),
    ).resolves.toMatchObject({ error: "NO_CANTON_WALLET" });
  });

  it("lists every transaction of a key-quorum key by public key, across every page of intents, with no cap", async () => {
    const s = await setup();
    await s.alice.getKeys();
    const gatewayKey = s.api
      .calls("GET", /^\/v1\/wallets$/u)
      .at(-1)
      ?.search.get("authorization_key");
    if (!gatewayKey) throw new Error("no gateway key");
    const member = await s.api.addUser("carol");
    const quorum = await s.client.keyQuorums().create({
      user_ids: [member.userId],
      public_keys: [gatewayKey],
      authorization_threshold: 1,
      display_name: "org",
    });
    const wallet = await s.client.wallets().create({
      chain_type: "canton",
      external_id: driverWalletExternalId("alice", "org"),
      display_name: "org",
      owner_id: quorum.id,
      policy_ids: ["policy-1"],
      idempotency_key: "org-1",
    });
    const tx = await buildPreparedTransaction({
      partyId: s.key.partyId,
      commandId: "cmd-1",
    });
    const pending = await s.alice.signTransaction({
      tx: tx.preparedTransaction,
      txHash: tx.preparedTransactionHashHex,
      keyIdentifier: { id: wallet.id },
    });
    expect(pending).toMatchObject({ status: "pending" });
    const { txId, publicKey } = pending as PrivyDriverTransaction;
    const opened = s.api.intents.get(txId);
    if (!opened || publicKey === undefined) throw new Error("no intent");
    // 150 intents, 10 to a page: past the old cap of 100 transactions. Every page is read.
    for (let i = 1; i < 150; i += 1) {
      s.api.intents.set(`more-${i}`, { ...opened, id: `more-${i}` });
    }
    s.api.state.pageSize = 10;
    const listings = () => s.api.calls("GET", /^\/v1\/intents$/u).length;
    const walletReads = () =>
      s.api.calls("GET", /^\/v1\/wallets\/[^/]+$/u).length;
    const before = listings();
    const readsBefore = walletReads();
    const listed = await s.alice.getTransactions({ publicKeys: [publicKey] });
    expect(listings() - before).toBe(15);
    // The key's wallet is read once, not once per intent.
    expect(walletReads() - readsBefore).toBeLessThanOrEqual(2);
    expect(listed).toHaveProperty("transactions");
    const { transactions } = listed as {
      transactions: PrivyDriverTransaction[];
    };
    expect(new Set(transactions.map((t) => t.txId))).toEqual(
      new Set([
        txId,
        ...Array.from({ length: 149 }, (_, i) => `more-${i + 1}`),
      ]),
    );
    expect(transactions.every((t) => t.status === "pending")).toBe(true);
    // Every named transaction is read too, past 100.
    const named = await s.alice.getTransactions({
      txIds: transactions.map((t) => t.txId),
    });
    expect((named as { transactions: unknown[] }).transactions).toHaveLength(
      150,
    );
    // subscribeTransactions watches every txId: the 150th, past the old cap of 100, settles first.
    const last = s.api.intents.get("more-149");
    if (!last) throw new Error("no intent");
    last.status = "rejected";
    await expect(
      s.alice.subscribeTransactions({
        txIds: [
          txId,
          ...Array.from({ length: 149 }, (_, i) => `more-${i + 1}`),
        ],
      }),
    ).resolves.toMatchObject({ txId: "more-149", status: "rejected" });
    // A raw sign of `bytes`, opened by another tool with the app's secret, is left out and fails nothing.
    s.api.state.transformIntent = (intent) =>
      intent["intent_id"] === "more-7"
        ? {
            ...intent,
            request_details: {
              ...(intent["request_details"] as object),
              body: {
                params: {
                  bytes: "0x00",
                  encoding: "hex",
                  hash_function: "sha256",
                },
              },
            },
          }
        : intent;
    const mixed = await s.alice.getTransactions({ publicKeys: [publicKey] });
    expect(mixed).toHaveProperty("transactions");
    const ids = (
      mixed as { transactions: PrivyDriverTransaction[] }
    ).transactions.map((t) => t.txId);
    expect(ids).toHaveLength(149);
    expect(ids).not.toContain("more-7");
    // A listing whose cursor repeats is refused, not followed in a loop.
    s.api.state.replaceResponse = (request) =>
      request.method === "GET" && request.path === "/v1/intents"
        ? new Response(JSON.stringify({ data: [], next_cursor: "again" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          })
        : undefined;
    await expect(
      s.alice.getTransactions({ publicKeys: [publicKey] }),
    ).resolves.toMatchObject({ error: "PRIVY_INVALID_RESPONSE" });
  });

  it("reports a configuration without secrets, and takes none at run time", async () => {
    const s = await setup();
    const config = await s.alice.getConfiguration();
    expect(config).toEqual({
      signingProvider: "privy",
      partyMode: "external",
      participantId: TEST_PARTICIPANT_UID,
      policyId: "gateway-v1",
    });
    await expect(
      s.alice.setConfiguration({ authorizationKey: "x" }),
    ).resolves.toEqual(config);
    expect(JSON.stringify(config)).not.toContain(s.app.privateKey);
  });

  it("refuses to build without a participant or the policy's Privy policies", async () => {
    const s = await setup();
    expect(() =>
      privySigningDriverMethods({
        client: s.client,
        authorizationKey: s.app.privateKey,
        policy: s.policy,
        participantId: "",
        userId: "alice",
      }),
    ).toThrow(/participant/u);
    const { privyPolicyIds: _ids, ...withoutIds } = s.policy;
    expect(() =>
      privySigningDriverMethods({
        client: s.client,
        authorizationKey: s.app.privateKey,
        policy: withoutIds as PrivySigningDriverPolicy,
        participantId: TEST_PARTICIPANT_UID,
        userId: "alice",
      }),
    ).toThrow(/privyPolicyIds/u);
  });
});
