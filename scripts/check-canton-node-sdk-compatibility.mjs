import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const compatibilityDir = mkdtempSync(
  join(tmpdir(), "canton-privy-node-sdk-compatibility-"),
);
const packageJson = JSON.parse(
  readFileSync(join(packageRoot, "package.json"), "utf8"),
);
// node-sdk is an optional peer, used only by the `/node-sdk` entry; the core never imports it.
if (
  typeof packageJson.peerDependencies?.["@fairmint/canton-node-sdk"] !==
  "string"
) {
  throw new Error(
    "package.json must list @fairmint/canton-node-sdk in peerDependencies (optional, for the /node-sdk entry).",
  );
}
/** The node-sdk the tests run against (the devDependency pin), unless one is requested. */
const pinnedNodeSdkVersion =
  packageJson.devDependencies["@fairmint/canton-node-sdk"];
const requestedNodeSdkVersion =
  process.env.CANTON_NODE_SDK_VERSION?.trim() || pinnedNodeSdkVersion;
let tarballPath;

/**
 * Both wallet kinds' providers in the real node-sdk wallets. User wallet: an ownership proof the root
 * `verifyWalletOwnership` accepts, a holdings read, a transfer-offer accept, and `createWallet(...).acceptMintOffer`
 * (the drop-in path) through the backend over the fetch transport and its token-wallet command rules. Server wallet: the
 * party onboarded through the same backend (in memory), then the same ownership proof, holdings read and
 * `mintOffer.accept`, with the backend called in-process.
 */
const RUNTIME_SMOKE = `
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { createRequire } from "node:module";
import { fingerprintEd25519PublicKey } from "@fairmint/canton-protocol/party";
import {
  createCantonPrivyFetchTransport,
  createCantonPrivyProvider,
  listCantonPrivyParties,
} from "@fairmint/canton-privy-sdk/browser";
import {
  assertPrivyIdentityLinkedCantonKey,
  createCantonPrivyServer,
  createInMemoryCantonPrivyReplayStore,
} from "@fairmint/canton-privy-sdk/server";
import {
  createNodeSdkCantonPrivyServer,
  createNodeSdkLedgerPort,
  createNodeSdkPartyPort,
} from "@fairmint/canton-privy-sdk/node-sdk";
import { onboardCantonPrivyParty as onboardUserSignedParty } from "@fairmint/canton-privy-sdk/browser";
import { PreparedTransaction, TopologyTransaction } from "@canton-network/core-ledger-proto";
import { computePreparedTransactionHash } from "@canton-network/core-tx-hashing";

const require = createRequire(import.meta.url);
// The linked-key check: the claimed key must be a Privy canton embedded wallet linked to the caller's identity.
const linkedKeyAccount = async (caller, claimed) => {
  assertPrivyIdentityLinkedCantonKey({ verifiedIdentity: caller.identity, publicKeyDer: claimed.publicKeyDer });
  return claimed;
};
const bytesToBase64 = (bytes) => Buffer.from(bytes).toString("base64");
const Wallets = require("@fairmint/canton-node-sdk/wallets");
const { verifyWalletOwnership } = require("@fairmint/canton-node-sdk");

const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const publicKeyDer = bytesToBase64(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
const partyId = "alice::" + fingerprintEd25519PublicKey(publicKeyDer);
// A Privy canton embedded wallet as usePrivy().user.linkedAccounts lists it: its address is the key's fingerprint and
// its public key is hex, 00 then the 32-byte key. signRawHash is shaped like useSignRawHash() (extended-chains).
const toHex = (bytes) => Buffer.from(bytes).toString("hex");
const privyCantonWallet = (rawKeyBase64) => ({
  type: "wallet",
  chainType: "canton",
  walletClientType: "privy",
  address: fingerprintEd25519PublicKey(rawKeyBase64),
  publicKey: "00" + toHex(Buffer.from(rawKeyBase64, "base64")),
});
const signRawHashWith = (privateKey, address) => async (input) => {
  assert.equal(input.chainType, "canton");
  assert.equal(input.address, address);
  assert.match(input.hash, /^0x(?:[0-9a-f]{2})+$/);
  const signature = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, Buffer.from(input.hash.slice(2), "hex"));
  return { signature: "0x" + toHex(new Uint8Array(signature)) };
};
const privyWallet = privyCantonWallet(publicKeyDer);
const signRawHash = signRawHashWith(pair.privateKey, privyWallet.address);

async function preparedTransactionFor(input, note) {
  const templateId = { packageId: "ab".repeat(32), moduleName: "Test", entityName: "Note" };
  const field = (label, sum) => ({ label, value: { sum } });
  const create = {
    lfVersion: "2.1",
    contractId: "00" + "cd".repeat(33),
    packageName: "test",
    templateId,
    argument: {
      sum: {
        oneofKind: "record",
        record: {
          recordId: templateId,
          fields: [
            field("owner", { oneofKind: "party", party: input.partyId }),
            field("note", { oneofKind: "text", text: note }),
          ],
        },
      },
    },
    signatories: [input.partyId],
    stakeholders: [input.partyId],
  };
  const bytes = PreparedTransaction.toBinary(
    PreparedTransaction.create({
      transaction: {
        version: "2.1",
        roots: ["0"],
        nodes: [{ nodeId: "0", versionedNode: { oneofKind: "v1", v1: { nodeType: { oneofKind: "create", create } } } }],
        nodeSeeds: [{ nodeId: 0, seed: new Uint8Array(32).fill(1) }],
      },
      metadata: {
        submitterInfo: { actAs: [input.partyId], commandId: input.commandId },
        synchronizerId: input.synchronizerId,
        transactionUuid: "53a00b41-b390-4313-80eb-f3ae2f7112e1",
        // Prepared now (the backend refuses a transaction prepared outside its prepare call), with the expiry the
        // backend requires under V3 (V2 has none).
        preparationTime: BigInt(Date.now()) * 1000n,
        inputContracts: [],
        ...(input.hashingSchemeVersion === "HASHING_SCHEME_VERSION_V3"
          ? { maxRecordTime: BigInt(Date.parse(input.maxRecordTime)) * 1000n }
          : {}),
      },
    }),
  );
  // The backend names the scheme (V2 by default); the participant prepares under it.
  const hash = await computePreparedTransactionHash(bytes, input.hashingSchemeVersion);
  return {
    preparedTransaction: bytesToBase64(bytes),
    preparedTransactionHashHex: toHex(hash),
    hashingSchemeVersion: input.hashingSchemeVersion,
  };
}

let hashes = 0;
let failNextPrepare = false;
const submitted = [];
const holders = new Set([partyId]);
const ledger = {
  async prepareSubmission(input) {
    if (failNextPrepare) {
      failNextPrepare = false;
      throw { status: 500 };
    }
    submitted.push(input.command);
    hashes += 1;
    // A real prepared transaction (one create node, fresh per prepare) with its Canton hash: the backend recomputes it.
    return preparedTransactionFor(input, String(hashes));
  },
  async executeSubmissionAndWait(input) {
    // The backend's ledger-side replay guard: the default 5-minute token lifetime plus the 5-minute skew margin.
    assert.equal(input.deduplicationPeriodMs, 10 * 60_000);
    return { updateId: "update-1", completionOffset: 6 };
  },
  async read(input) {
    if (input.resource === "/v2/state/ledger-end") return { offset: 5 };
    // One mint offer per party, to a read whose filter names the MintOffer template.
    const [party] = Object.keys(input.body.eventFormat.filtersByParty);
    const filter = JSON.stringify(input.body);
    const entries = holders.has(party)
      ? [
          ...(filter.includes("MintOffer") ? [mintOfferEntry(party)] : []),
          ...(filter.includes("TransferOffer") ? [transferOfferEntry(party)] : []),
        ]
      : [];
    if (input.resource === "/v2/state/active-contracts-page") {
      return { activeContracts: entries, activeAtOffset: input.body.activeAtOffset, nextPageToken: null };
    }
    return entries;
  },
};
const parties = new Set();
const participantUid = "participant1::1220" + "ab".repeat(32);
// Canton's hash: 0x12 0x20 and SHA-256 of the 4-byte big-endian purpose and the bytes.
const cantonHash = (purpose, bytes) => {
  const prefix = Buffer.alloc(4);
  prefix.writeInt32BE(purpose);
  return Buffer.concat([Buffer.from([0x12, 0x20]), createHash("sha256").update(prefix).update(bytes).digest()]);
};
const varint = (value) => {
  const out = [];
  while (value >= 0x80) {
    out.push((value % 0x80) | 0x80);
    value = Math.floor(value / 0x80);
  }
  out.push(value);
  return out;
};
const partyLedger = {
  async participantId() {
    return participantUid;
  },
  // What a Canton 3.7 participant generates on a protocol 36 synchronizer: one v30 PartyToParticipant transaction,
  // wrapped in its UntypedVersionedMessage, and its multi-hash.
  async generateTopology(input) {
    const partyId = input.partyHint + "::" + input.publicKeyFingerprint;
    const data = TopologyTransaction.toBinary(
      TopologyTransaction.create({
        operation: 1,
        serial: 1,
        mapping: {
          mapping: {
            oneofKind: "partyToParticipant",
            partyToParticipant: {
              party: partyId,
              threshold: 1,
              participants: [{ participantUid, permission: 2 }],
              partySigningKeys: {
                keys: [{ format: 4, publicKey: Buffer.from(input.publicKeyDer, "base64"), scheme: 0, usage: [1, 5, 4], keySpec: 1 }],
                threshold: 1,
              },
            },
          },
        },
      }),
    );
    const wrapped = Buffer.from([0x0a, ...varint(data.length), ...data, 0x10, 30]);
    const transactionHash = cantonHash(11, wrapped);
    const count = Buffer.alloc(4);
    count.writeInt32BE(1);
    const length = Buffer.alloc(4);
    length.writeInt32BE(transactionHash.length);
    return {
      partyId,
      multiHashHex: toHex(cantonHash(55, Buffer.concat([count, length, transactionHash]))),
      topologyTransactions: [wrapped.toString("base64")],
    };
  },
  async allocate(input) {
    const existed = parties.has(input.partyId);
    parties.add(input.partyId);
    return { outcome: existed ? "already-existed" : "created" };
  },
  async findParty(input) {
    return parties.has(input.partyId) ? { exists: true, hostedHere: true } : { exists: false };
  },
  // A complete listing of the key's namespace, as the node-sdk port gives when its scan finishes.
  async listParties(input) {
    return {
      parties: [...parties]
        .filter((partyId) => partyId.endsWith("::" + input.publicKeyFingerprint))
        .map((partyId) => ({ partyId, hostedHere: true })),
      complete: true,
    };
  },
};
const operator = "operator::1220" + "2".repeat(64);
const registryProvider = "provider::1220" + "3".repeat(64);
const registrar = "registrar::1220" + "1".repeat(64);
function mintOfferEntry(holder) {
  return {
    contractEntry: {
      JsActiveContract: {
        synchronizerId: "global-domain::1220abcd",
        createdEvent: {
          contractId: "00d1",
          templateId: "0123abcd:Utility.Registry.App.V0.Model.Mint:MintOffer",
          packageName: "utility-registry-app-v0",
          signatories: [registryProvider],
          createArgument: {
            operator,
            provider: registryProvider,
            mint: {
              instrumentId: { admin: registrar, id: "TOKEN" },
              amount: "1.0",
              holder,
              reference: "",
              requestedAt: new Date().toISOString(),
              executeBefore: new Date(Date.now() + 60_000).toISOString(),
            },
          },
        },
      },
    },
  };
}
function transferOfferEntry(receiver) {
  return {
    contractEntry: {
      JsActiveContract: {
        synchronizerId: "global-domain::1220abcd",
        createdEvent: {
          contractId: "00ff",
          templateId: "0123abcd:Utility.Registry.App.V0.Model.Transfer:TransferOffer",
          packageName: "utility-registry-app-v0",
          signatories: [registryProvider],
          createArgument: {
            operator,
            provider: registryProvider,
            transfer: {
              sender: "bob::1220" + "0".repeat(64),
              receiver,
              amount: "1.0",
              instrumentId: { admin: registrar, id: "TOKEN" },
              requestedAt: new Date().toISOString(),
              executeBefore: new Date(Date.now() + 60_000).toISOString(),
              meta: { values: {} },
              inputHoldingCids: [],
            },
          },
        },
      },
    },
  };
}
// DA's Utilities API, answered in memory: the operator and the choice contexts (instrument metadata is unavailable).
const registry = {
  fetch: async (url, init) => {
    const answer = (body) => ({ ok: true, status: 200, text: async () => JSON.stringify(body) });
    if (url.endsWith("/api/utilities/v0/operator")) return answer({ partyId: operator });
    if (url.includes("/choice-contexts/")) {
      return answer({ choiceContextData: { values: {} }, disclosedContracts: [] });
    }
    return { ok: false, status: 404, text: async () => "not found" };
  },
  trustedProviders: { [registrar]: [registryProvider] },
};
// The server kind's Privy (in memory, node:crypto Ed25519): the server's privy option.
const managedKey = generateKeyPairSync("ed25519");
const managedPublicKeyDer = managedKey.publicKey.export({ type: "spki", format: "der" }).toString("base64");
const wallets = new Map();
const privy = {
  async findWalletByExternalId({ externalId }) {
    return wallets.get(externalId) ?? null;
  },
  async createWallet(input) {
    const wallet = {
      walletId: "managed-wallet-1",
      externalId: input.externalId,
      address: fingerprintEd25519PublicKey(managedPublicKeyDer),
      publicKeyDer: managedPublicKeyDer,
      ownerAuthorizationPublicKeyDer: input.ownerAuthorizationPublicKeyDer,
      additionalSignerIds: [],
      policyIds: [...input.policyIds],
    };
    wallets.set(input.externalId, wallet);
    return wallet;
  },
  async rawSign({ payloadHex }) {
    return { signatureHex: nodeSign(null, Buffer.from(payloadHex, "hex"), managedKey.privateKey).toString("hex") };
  },
};
// One server for both kinds: the route passes the session's caller to call(); the server wallet passes its own.
const backend = await createCantonPrivyServer({
  audience: "compat",
  networkId: "canton:devnet",
  secret: "compatibility-binding-secret-32-bytes!",
  replayStore: createInMemoryCantonPrivyReplayStore(),
  ledger,
  parties: partyLedger,
  privy,
  policy: {
    writes: () => true,
    account: async (caller, claimed) =>
      caller === "session" || (caller?.type === "managed" && caller.publicKeyDer === claimed.publicKeyDer)
        ? claimed
        : null,
    // No commands: the default token-wallet policy judges node-sdk's real commands, arguments included.
  },
  synchronizerId: "global-domain::1220abcd",
});
const provider = await createCantonPrivyProvider({
  wallet: {
    kind: "user",
    privyWallet,
    signRawHash,
    appConfirm: async () => true,
  },
  audience: "compat",
  partyId,
  networkId: "canton:devnet",
  transport: createCantonPrivyFetchTransport({
    url: "/api/canton",
    fetch: async (_url, init) => {
      const response = await backend.call(JSON.parse(init.body), "session");
      return new Response(JSON.stringify(response.body), { status: response.status });
    },
  }),
});

const issuedAt = new Date();
const challenge = {
  domain: "app.example.com",
  nonce: "nonce-0123456789abcdef",
  issuedAt: issuedAt.toISOString(),
  expiresAt: new Date(issuedAt.getTime() + 5 * 60_000).toISOString(),
  network: "canton:devnet",
};
const proof = await Wallets.proveWalletOwnership({ provider, partyId, network: "devnet" }, { challenge });
const verification = verifyWalletOwnership(proof, {
  expectedNonce: challenge.nonce,
  expectedDomain: challenge.domain,
  expectedPartyId: partyId,
});
assert.equal(verification.verified, true, JSON.stringify(verification));

const tokenWallet = Wallets.createWallet({ provider, partyId, network: "devnet", registry });
const state = await tokenWallet.loadState();
assert.deepEqual(state.holdings, []);
assert.equal(state.transferOffers.incoming.length, 1);
const accepted = await tokenWallet.acceptTransferOffer("00ff");
assert.equal(accepted.updateId, "update-1");
assert.equal(submitted.at(-1).ExerciseCommand.choice, "TransferInstruction_Accept");

// The drop-in path: a DA token wallet over the provider, its MintOffer_Accept allowed by the token-wallet rules.
const daWallet = tokenWallet;
const before = submitted.length;
const minted = await daWallet.acceptMintOffer("00d1");
assert.equal(minted.updateId, "update-1");
assert.equal(submitted.length, before + 1, "the backend prepared the MintOffer_Accept");
assert.equal(submitted.at(-1).ExerciseCommand.choice, "MintOffer_Accept");
assert.equal(submitted.at(-1).ExerciseCommand.contractId, "00d1");

// A prepare failure: nothing was submitted, so node-sdk must report "failed", never "unknown".
failNextPrepare = true;
await assert.rejects(daWallet.acceptMintOffer("00d1"), (error) => {
  assert.equal(error.outcome, "failed", String(error));
  return true;
});

// The server kind: a Privy-held wallet (in memory, node:crypto Ed25519), onboarded and then used through the
// same backend and the same node-sdk wallet.
const managedWallet = {
  kind: "server",
  resourceKey: "compat/treasury",
  displayName: "Compat treasury",
  authorizationKey: {
    keyRef: "memory://compat",
    publicKeyDer:
      "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9eMtfmx4TfWXuCK+nGARS3eZbyK5yt1R7kgJKxXle/idvDTRMkaxQggcr6NZt+74VE6X0iq9d/+Ze1ZMNHycew==",
  },
  policy: { id: "compat-allow-all", privyPolicyIds: ["policy-1"], authorize: async () => ({ allow: true, decisionId: "compat" }) },
};
const managedAuth = (account) => ({ type: "managed", publicKeyDer: account.publicKeyDer });
const treasury = backend.serverWallet(managedWallet);
const party = await treasury.onboard({
  allowCreate: true,
  caller: managedAuth,
  requestId: "compat-treasury",
  partyHint: "treasury",
});
assert.equal(party.outcome, "created");
assert.equal(party.walletKind, "server");
holders.add(party.partyId);
const managedProvider = await treasury.provider({
  partyId: party.partyId,
  caller: managedAuth,
  // node-sdk's ownership proof is the only message this server signs.
  allowMessage: (message) => message.startsWith("Canton wallet ownership proof\\n"),
});
const managedStatus = await managedProvider.request({ method: "status" });
assert.equal(managedStatus.provider.providerType, "remote");
assert.equal(managedStatus.provider.walletKind, "server");
const managedChallenge = { ...challenge, nonce: "nonce-managed-0123456789" };
const managedProof = await Wallets.proveWalletOwnership({ provider: managedProvider, partyId: party.partyId, network: "devnet" }, { challenge: managedChallenge });
const managedVerification = verifyWalletOwnership(managedProof, {
  expectedNonce: managedChallenge.nonce,
  expectedDomain: managedChallenge.domain,
  expectedPartyId: party.partyId,
});
assert.equal(managedVerification.verified, true, JSON.stringify(managedVerification));
assert.deepEqual(
  (await Wallets.createWallet({ provider: managedProvider, partyId: party.partyId, network: "devnet", registry }).loadState()).holdings,
  [],
);
const managedDaWallet = Wallets.createWallet({ provider: managedProvider, partyId: party.partyId, network: "devnet", registry });
const managedMinted = await managedDaWallet.acceptMintOffer("00d1");
assert.equal(managedMinted.updateId, "update-1");
assert.equal(submitted.at(-1).ExerciseCommand.choice, "MintOffer_Accept");
assert.equal(typeof createNodeSdkLedgerPort, "function");

// The managed party again: found on the ledger, so recovered without the policy or Privy signing.
const recoveredManaged = await backend
  .serverWallet({ ...managedWallet, policy: { ...managedWallet.policy, authorize: async () => { throw new Error("recovery must not ask the policy"); } } })
  .onboard({ allowCreate: false, caller: managedAuth, partyHint: "treasury" });
assert.equal(recoveredManaged.outcome, "recovered");
assert.equal(recoveredManaged.partyId, party.partyId);

// createCantonPrivyServer over the same ports: onboard a new user (find, prepare, allocate), recover it (find only),
// then the node-sdk wallet through the provider over the server's fetch handler.
const serverPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const serverKey = bytesToBase64(new Uint8Array(await crypto.subtle.exportKey("raw", serverPair.publicKey)));
const serverCantonWallet = privyCantonWallet(serverKey);
const serverAddress = serverCantonWallet.address;
const server = await createCantonPrivyServer({
  ledger,
  audience: "compat-server",
  networkId: "canton:devnet",
  secret: "compatibility-server-secret-32-bytes!!",
  synchronizerId: "global-domain::1220abcd",
  authenticate: async (request) =>
    request.headers.get("authorization") === "Bearer session"
      ? { subject: "user-1", identity: { linked_accounts: [{ type: "wallet", chain_type: "canton", wallet_client_type: "privy", address: serverAddress }] } }
      : null,
  parties: partyLedger,
  policy: { writes: () => true, account: linkedKeyAccount },
});
const serverOps = [];
const serverBackend = createCantonPrivyFetchTransport({
  url: "https://app.example/api/canton",
  getHeaders: () => ({ authorization: "Bearer session" }),
  fetch: async (url, init) => {
    serverOps.push(JSON.parse(init.body).op);
    return server.handle(new Request(url, init));
  },
});
const serverWallet = {
  kind: "user",
  privyWallet: serverCantonWallet,
  signRawHash: signRawHashWith(serverPair.privateKey, serverAddress),
  appConfirm: async () => true,
};
const onboarded = await onboardUserSignedParty({ wallet: serverWallet, audience: "compat-server", transport: serverBackend });
assert.equal(onboarded.outcome, "created");
assert.equal(onboarded.partyId, "wallet::" + fingerprintEd25519PublicKey(serverKey));
// Default onboarding lists the key's parties first, then looks the chosen one up exactly.
assert.deepEqual(serverOps, ["listParties", "findParty", "prepareParty", "allocateParty"]);
serverOps.length = 0;
const recoveredUser = await onboardUserSignedParty({ wallet: serverWallet, audience: "compat-server", transport: serverBackend });
assert.equal(recoveredUser.outcome, "recovered");
assert.deepEqual(serverOps, ["listParties", "findParty"]);
serverOps.length = 0;
// Listing is read-only: one listParties, never findParty.
const discovered = await listCantonPrivyParties({ wallet: serverWallet, transport: serverBackend });
assert.deepEqual(serverOps, ["listParties"]);
assert.deepEqual(discovered.parties.map((party) => party.partyId), [onboarded.partyId]);
assert.equal(discovered.suggestedHint, "wallet-2");

// The node-sdk party port lists the key's parties over GET /v2/parties, through the published server.
const serverFingerprint = fingerprintEd25519PublicKey(serverKey);
const partyGets = [];
const portServer = await createCantonPrivyServer({
  ledger,
  audience: "compat-port",
  networkId: "canton:devnet",
  secret: "compatibility-server-secret-32-bytes!!",
  synchronizerId: "global-domain::1220abcd",
  authenticate: async () => ({
    subject: "user-1",
    identity: { linked_accounts: [{ type: "wallet", chain_type: "canton", wallet_client_type: "privy", address: serverAddress }] },
  }),
  policy: { writes: () => false, account: linkedKeyAccount },
  parties: createNodeSdkPartyPort({
      ledgerClient: {
        getApiUrl: () => "https://participant.example",
        makeGetRequest: async (url, _config, options) => {
          partyGets.push(url);
          assert.ok(options.signal instanceof AbortSignal);
          return {
            partyDetails: [
              { party: "nick::" + serverFingerprint, isLocal: true },
              { party: "other::1220" + "9".repeat(64), isLocal: true },
            ],
            nextPageToken: "",
          };
        },
        makePostRequest: async () => ({}),
      },
    }),
});
const portDiscovered = await listCantonPrivyParties({
  wallet: serverWallet,
  transport: createCantonPrivyFetchTransport({
    url: "https://app.example/api/canton",
    fetch: async (url, init) => portServer.handle(new Request(url, init)),
  }),
  hintBase: "nick",
});
assert.deepEqual(portDiscovered, {
  parties: [{ partyId: "nick::" + serverFingerprint, partyHint: "nick", hostedHere: true }],
  complete: true,
  suggestedHint: "nick-2",
});
// One listing scan; the exact lookups of the requested hints follow it.
assert.equal(partyGets.filter((url) => url.includes("/v2/parties?")).length, 1);
holders.add(onboarded.partyId);
const serverProvider = await createCantonPrivyProvider({
  wallet: serverWallet,
  audience: "compat-server",
  partyId: onboarded.partyId,
  networkId: "canton:devnet",
  transport: serverBackend,
});
const serverMinted = await Wallets.createWallet({ provider: serverProvider, partyId: onboarded.partyId, network: "devnet", registry }).acceptMintOffer("00d1");
assert.equal(serverMinted.updateId, "update-1");

// The one-call server over node-sdk's client: constructs with the node-sdk ports, and needs a configured party when
// it must look the synchronizer up.
const nodeSdkClient = {
  getApiUrl: () => "https://participant.example",
  makeGetRequest: async () => ({}),
  makePostRequest: async () => ({}),
};
const nodeSdkServer = await createNodeSdkCantonPrivyServer({
  ledgerClient: nodeSdkClient,
  userId: "app-user",
  audience: "compat-node-sdk",
  networkId: "canton:devnet",
  secret: "compatibility-server-secret-32-bytes!!",
  synchronizerId: "global-domain::1220abcd",
  policy: { writes: () => false, account: async () => null },
});
assert.equal(typeof nodeSdkServer.handle, "function");
await assert.rejects(
  createNodeSdkCantonPrivyServer({
    ledgerClient: nodeSdkClient,
    userId: "app-user",
    audience: "compat-node-sdk",
    networkId: "canton:devnet",
    secret: "compatibility-server-secret-32-bytes!!",
    policy: { writes: () => false, account: async () => null },
  }),
  /synchronizerId/,
);
await assert.rejects(
  createCantonPrivyServer({
    ledgerClient: nodeSdkClient,
    userId: "app-user",
    audience: "compat-node-sdk",
    networkId: "canton:devnet",
    secret: "compatibility-server-secret-32-bytes!!",
    policy: { writes: () => false, account: async () => null },
  }),
  /ledger must implement CantonLedgerPort/,
);
// Unknown port options (such as a hashing scheme, which is the backend's) are refused, not silently ignored.
assert.throws(
  () => createNodeSdkLedgerPort({ ledgerClient: nodeSdkClient, userId: "app-user", hashingSchemeVersion: "HASHING_SCHEME_VERSION_V3" }),
  /createNodeSdkLedgerPort takes only ledgerClient, userId and synchronizerParty/,
);
await assert.rejects(
  createNodeSdkCantonPrivyServer({
    ledgerClient: nodeSdkClient,
    userId: "app-user",
    audience: "compat-node-sdk",
    networkId: "canton:devnet",
    secret: "compatibility-server-secret-32-bytes!!",
    synchronizerId: "global-domain::1220abcd",
    policy: { writes: () => false, account: async () => null },
    hashingSchemeVersion: "HASHING_SCHEME_VERSION_V4",
  }),
  /hashingSchemeVersion must be/,
);
console.log("CIP-0103 provider runtime smoke passed for both wallet kinds, createCantonPrivyServer and createNodeSdkCantonPrivyServer.");
`;

try {
  const packOutput = execFileSync("npm", ["pack", "--json", "--silent"], {
    cwd: packageRoot,
    encoding: "utf8",
  });
  const jsonStart = packOutput.indexOf("[");
  if (jsonStart === -1) {
    throw new Error("npm pack did not return JSON output.");
  }
  const [{ filename }] = JSON.parse(packOutput.slice(jsonStart));
  tarballPath = join(packageRoot, filename);

  execFileSync("npm", ["init", "-y"], {
    cwd: compatibilityDir,
    stdio: "ignore",
  });
  execFileSync(
    "npm",
    [
      "install",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--package-lock=false",
      tarballPath,
      `@fairmint/canton-node-sdk@${requestedNodeSdkVersion}`,
      // The smoke's fake participant builds real prepared transactions with core-ledger-proto and hashes them with
      // core-tx-hashing. The tarball depends on core-ledger-proto (the browser's organization-ticket check reads the
      // messages back) but not on core-tx-hashing (only @fairmint/canton-protocol, which the smoke also derives
      // fingerprints with, does), so install both at the package's pins, the versions canton-protocol pins, so npm
      // keeps one copy of each.
      `@canton-network/core-ledger-proto@${packageJson.dependencies["@canton-network/core-ledger-proto"]}`,
      `@canton-network/core-tx-hashing@${packageJson.devDependencies["@canton-network/core-tx-hashing"]}`,
    ],
    { cwd: compatibilityDir, stdio: "inherit" },
  );

  const nodeSdkDir = join(
    compatibilityDir,
    "node_modules/@fairmint/canton-node-sdk",
  );
  // The CIP-0103 wallets module with one createWallet (createWallet({ provider, partyId, network })) is public as the
  // "./wallets" entry point from @fairmint/canton-node-sdk 0.0.288; this check imports it only through that entry.
  // Without it the drop-in claim is untested, so fail rather than skip; an older version is checked only on request.
  const nodeSdkExports = JSON.parse(
    readFileSync(join(nodeSdkDir, "package.json"), "utf8"),
  ).exports;
  const hasWallets =
    typeof nodeSdkExports === "object" &&
    nodeSdkExports !== null &&
    Object.hasOwn(nodeSdkExports, "./wallets");
  if (!hasWallets) {
    if (process.env.CANTON_NODE_SDK_ALLOW_NO_WALLETS !== "1") {
      throw new Error(
        `@fairmint/canton-node-sdk ${requestedNodeSdkVersion} does not export "./wallets" (needs >= 0.0.288), so the CIP-0103 provider cannot be checked. Set CANTON_NODE_SDK_ALLOW_NO_WALLETS=1 to check only the package install.`,
      );
    }
    console.log(
      "Skipping the CIP-0103 provider checks (CANTON_NODE_SDK_ALLOW_NO_WALLETS=1).",
    );
  }

  writeFileSync(
    join(compatibilityDir, "compatibility.ts"),
    `type Assert<T extends true> = T;
type IsAssignable<From, To> = [From] extends [To] ? true : false;
${
  hasWallets
    ? `
import type { Cip103Provider, DaRegistryOptions, WalletState } from "@fairmint/canton-node-sdk/wallets";
import type { createCantonPrivyProvider as createUserSignedProvider } from "@fairmint/canton-privy-sdk/browser";
import type { CantonPrivyServerWallet } from "@fairmint/canton-privy-sdk/server";
import type {
  CantonPrivyNodeSdkLedgerClient,
  CantonPrivyNodeSdkOrganizationTokenWalletOptions,
  CantonPrivyOrganizationTokenWallet,
} from "@fairmint/canton-privy-sdk/node-sdk";
import type { LedgerJsonApiClient } from "@fairmint/canton-node-sdk";

// createNodeSdkLedgerPort takes node-sdk's own client, with no cast.
type LedgerClientFitsTheNodeSdkPort = Assert<IsAssignable<LedgerJsonApiClient, CantonPrivyNodeSdkLedgerClient>>;

type UserSignedProviderImplementsNodeSdkProvider = Assert<
  IsAssignable<Awaited<ReturnType<typeof createUserSignedProvider>>, Cip103Provider>
>;
type ManagedProviderImplementsNodeSdkProvider = Assert<
  IsAssignable<Awaited<ReturnType<CantonPrivyServerWallet<unknown>["provider"]>>, Cip103Provider>
>;

// The organization wallet reads node-sdk's own wallet state and takes its registry options.
type OrganizationStateIsNodeSdkState = Assert<
  IsAssignable<Awaited<ReturnType<CantonPrivyOrganizationTokenWallet<"mintOffer.accept">["loadState"]>>, WalletState>
>;
type OrganizationTakesNodeSdkRegistry = Assert<
  IsAssignable<DaRegistryOptions, NonNullable<CantonPrivyNodeSdkOrganizationTokenWalletOptions<"mintOffer.accept", unknown>["registry"]>>
>;
`
    : ""
}
export {};
`,
  );
  writeFileSync(
    join(compatibilityDir, "tsconfig.json"),
    JSON.stringify(
      {
        compilerOptions: {
          exactOptionalPropertyTypes: true,
          lib: ["ES2022", "DOM"],
          module: "ES2022",
          moduleResolution: "Bundler",
          noEmit: true,
          skipLibCheck: true,
          strict: true,
          target: "ES2022",
        },
        include: ["compatibility.ts"],
      },
      null,
      2,
    ),
  );

  execFileSync(
    process.execPath,
    [join(packageRoot, "node_modules/typescript/bin/tsc"), "-p", "."],
    { cwd: compatibilityDir, stdio: "inherit" },
  );
  if (hasWallets) {
    writeFileSync(join(compatibilityDir, "smoke.mjs"), RUNTIME_SMOKE);
    execFileSync(process.execPath, ["smoke.mjs"], {
      cwd: compatibilityDir,
      stdio: "inherit",
    });
  }
  const installedNodeSdk = JSON.parse(
    readFileSync(
      join(
        compatibilityDir,
        "node_modules/@fairmint/canton-node-sdk/package.json",
      ),
      "utf8",
    ),
  );
  console.log(
    `Canton node SDK compatibility passed for ${installedNodeSdk.version}.`,
  );
} finally {
  rmSync(compatibilityDir, { force: true, recursive: true });
  if (tarballPath) rmSync(tarballPath, { force: true });
}
