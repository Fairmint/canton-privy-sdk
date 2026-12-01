/**
 * `archivePrivyCantonWallet` against a real `PrivyClient` over the fake Privy API (Privy answers 404 to an archive of a
 * wallet already archived, and hides archived wallets unless asked).
 */
import { generateP256KeyPair, PrivyClient } from "@privy-io/node";
import { describe, expect, it } from "vitest";

import { CantonPrivyError } from "../../../src/index.js";
import { archivePrivyCantonWallet } from "../../../src/privy-node.js";
import { createEd25519Key } from "../../support/index.js";
import {
  API_URL,
  APP_ID,
  APP_SECRET,
  createFakePrivyApi,
  json,
} from "../../support/privy-api.js";

async function setup() {
  const key = await createEd25519Key("treasury");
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
  const wallet = await client.wallets().create({
    chain_type: "canton",
    external_id: "treasury",
    owner: { public_key: app.publicKey },
    policy_ids: ["policy-1"],
    idempotency_key: "treasury-1",
  });
  const archives = () => api.calls("POST", /^\/v1\/wallets\/[^/]+\/archive$/u);
  const owner = { authorizationKey: app.privateKey } as const;
  return { api, client, app, wallet, archives, owner };
}

async function expectCode(promise: Promise<unknown>, code: string) {
  const error: unknown = await promise.then(
    () => undefined,
    (thrown: unknown) => thrown,
  );
  expect(error).toBeInstanceOf(CantonPrivyError);
  expect((error as CantonPrivyError).code).toBe(code);
  return error as CantonPrivyError;
}

describe("archivePrivyCantonWallet", () => {
  it("archives a canton wallet, and answers a second call as already archived without asking Privy again", async () => {
    const s = await setup();
    const archived = await archivePrivyCantonWallet({
      client: s.client,
      owner: s.owner,
      walletId: s.wallet.id,
    });
    expect(archived).toEqual({
      walletId: s.wallet.id,
      address: s.wallet.address,
      archivedAtMs: expect.any(Number),
      alreadyArchived: false,
    });
    expect(s.api.wallets[0]?.archived_at).toBe(archived.archivedAtMs);
    await expect(
      archivePrivyCantonWallet({
        client: s.client,
        owner: s.owner,
        walletId: s.wallet.id,
      }),
    ).resolves.toEqual({ ...archived, alreadyArchived: true });
    expect(s.archives()).toHaveLength(1);
    // Read with archived wallets included: Privy hides them otherwise.
    expect(
      s.api
        .calls("GET", /^\/v1\/wallets\/[^/]+$/u)
        .every((request) => request.search.get("include_archived") === "true"),
    ).toBe(true);
  });

  it("reads Privy's 404 for a wallet archived meanwhile back as already archived", async () => {
    const s = await setup();
    s.api.state.override = (request) => {
      if (request.method !== "POST" || !request.path.endsWith("/archive")) {
        return undefined;
      }
      s.api.wallets[0]!.archived_at = 1_700_000_000_000;
      return json(404, { error: "Not found" });
    };
    await expect(
      archivePrivyCantonWallet({
        client: s.client,
        owner: s.owner,
        walletId: s.wallet.id,
      }),
    ).resolves.toMatchObject({
      archivedAtMs: 1_700_000_000_000,
      alreadyArchived: true,
    });
  });

  it("refuses a wallet of another chain and one Privy does not have, archiving nothing", async () => {
    const s = await setup();
    s.api.wallets.push({
      ...s.wallet,
      id: "evm-wallet",
      chain_type: "ethereum",
      address: "0x0000000000000000000000000000000000000001",
    } as (typeof s.api.wallets)[number]);
    await expectCode(
      archivePrivyCantonWallet({
        client: s.client,
        owner: { anyOwner: true },
        walletId: "evm-wallet",
      }),
      "WALLET_KIND_UNSUPPORTED",
    );
    await expectCode(
      archivePrivyCantonWallet({
        client: s.client,
        owner: { anyOwner: true },
        walletId: "missing",
      }),
      "NO_CANTON_WALLET",
    );
    expect(s.archives()).toHaveLength(0);
    expect(s.api.wallets.find((w) => w.id === "evm-wallet")?.archived_at).toBe(
      undefined,
    );
  });

  it("with the app's key, archives only a wallet that key alone owns", async () => {
    const s = await setup();
    const other = await generateP256KeyPair();
    const refused = await expectCode(
      archivePrivyCantonWallet({
        client: s.client,
        owner: { authorizationKey: other.privateKey },
        walletId: s.wallet.id,
      }),
      "WALLET_OWNERSHIP_MISMATCH",
    );
    expect(String(refused)).not.toContain(other.privateKey);
    expect(s.archives()).toHaveLength(0);

    // A quorum of the app's key and a user is not the key alone.
    const alice = await s.api.addUser("alice");
    const quorum = await s.client.keyQuorums().create({
      user_ids: [alice.userId],
      public_keys: [s.app.publicKey],
      authorization_threshold: 1,
      display_name: "org",
    });
    const org = await s.client.wallets().create({
      chain_type: "canton",
      external_id: "org",
      owner_id: quorum.id,
      policy_ids: ["policy-1"],
      idempotency_key: "org-1",
    });
    await expectCode(
      archivePrivyCantonWallet({
        client: s.client,
        owner: { authorizationKey: s.app.privateKey },
        walletId: org.id,
      }),
      "WALLET_OWNERSHIP_MISMATCH",
    );
    expect(s.archives()).toHaveLength(0);

    await expect(
      archivePrivyCantonWallet({
        client: s.client,
        owner: { authorizationKey: s.app.privateKey },
        walletId: s.wallet.id,
      }),
    ).resolves.toMatchObject({ alreadyArchived: false });
    expect(s.archives()).toHaveLength(1);
  });

  it("refuses a malformed wallet ID before any request, and maps Privy's failures without its error", async () => {
    const s = await setup();
    const before = s.api.requests.length;
    for (const walletId of ["", "a/b", "x".repeat(129), 42]) {
      await expectCode(
        archivePrivyCantonWallet({
          client: s.client,
          owner: s.owner,
          walletId: walletId as string,
        }),
        "INVALID_SIGNING_REQUEST",
      );
    }
    expect(s.api.requests).toHaveLength(before);
    s.api.state.override = (request) =>
      request.method === "POST" && request.path.endsWith("/archive")
        ? json(500, { error: `leak ${APP_SECRET}` })
        : undefined;
    const failed = await expectCode(
      archivePrivyCantonWallet({
        client: s.client,
        owner: s.owner,
        walletId: s.wallet.id,
      }),
      "PRIVY_UNAVAILABLE",
    );
    expect(failed.safeContext).toMatchObject({ privyStatus: 500 });
    expect(String(failed)).not.toContain(APP_SECRET);
  });

  it("has no default owner: refuses a missing or ambiguous owner before any request, and archives a quorum's wallet only with anyOwner", async () => {
    const s = await setup();
    const alice = await s.api.addUser("alice");
    const quorum = await s.client.keyQuorums().create({
      user_ids: [alice.userId],
      authorization_threshold: 1,
      display_name: "org",
    });
    const org = await s.client.wallets().create({
      chain_type: "canton",
      external_id: "org",
      owner_id: quorum.id,
      policy_ids: ["policy-1"],
      idempotency_key: "org-1",
    });
    const before = s.api.requests.length;
    for (const owner of [
      undefined,
      {},
      { anyOwner: false },
      { anyOwner: true, authorizationKey: s.app.privateKey },
    ]) {
      await expectCode(
        archivePrivyCantonWallet({
          client: s.client,
          walletId: org.id,
          owner: owner as never,
        }),
        "INVALID_SIGNING_REQUEST",
      );
    }
    expect(s.api.requests).toHaveLength(before);
    // The app's key does not own the quorum's wallet.
    await expectCode(
      archivePrivyCantonWallet({
        client: s.client,
        owner: s.owner,
        walletId: org.id,
      }),
      "WALLET_OWNERSHIP_MISMATCH",
    );
    expect(s.archives()).toHaveLength(0);
    await expect(
      archivePrivyCantonWallet({
        client: s.client,
        owner: { anyOwner: true },
        walletId: org.id,
      }),
    ).resolves.toMatchObject({ walletId: org.id, alreadyArchived: false });
    expect(s.archives()).toHaveLength(1);
  });
});
