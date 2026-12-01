#!/usr/bin/env node
/**
 * Live checks of Privy behaviour the SDK relies on but cannot prove with its fakes. Not run by CI: it needs Privy's dev
 * app secret, and it creates users, key quorums and `canton` wallets on that app (they cannot be deleted). Run it
 * against Privy's DEV app only, with Node 24 (it runs as TypeScript with type stripping):
 *
 *   npm run build && PRIVY_APP_ID=... PRIVY_APP_SECRET=... node scripts/live-privy-checks.ts
 *
 * Optional: PRIVY_API_URL (Privy's default otherwise).
 *
 * It never prints the app secret or a key: only Privy user IDs, resource IDs, booleans and HTTP status codes. Privy's
 * error bodies are not printed either (they can echo the request).
 *
 * What it answers (each printed as a finding):
 *   delegated-owner: a delegated wallet's ownership. Privy's wallet carries no user field, so the SDK takes ownership
 *     from `wallets().list({ user_id, chain_type: "canton" })` listing the wallet under that user, plus, when Privy
 *     names one, an `owner_id` key quorum of exactly that user. This shows what `owner_id` a user's pregenerated canton
 *     wallet has (null, or a quorum of the user alone), that another user's listing never includes it, and whether the
 *     user's `linked_accounts` name it.
 */
import { generateP256KeyPair, PrivyClient } from "@privy-io/node";

interface PrivyNodeModule {
  createPrivyKeyQuorum(options: {
    client: PrivyClient;
    userIds: readonly string[];
    includeAppKey: { publicKeyDer: string };
    threshold: number;
    displayName: string;
  }): Promise<{ keyQuorumId: string }>;
  pregenerateCantonPrivyUserWallet(options: {
    client: PrivyClient;
    user: { email: string };
    delegatedSigner: { signerId: string };
  }): Promise<{ userId: string; walletId: string; address: string }>;
  privyNodeAuthorizationKey(options: {
    keyRef: string;
    privateKey: string;
  }): Promise<{ publicKeyDer: string }>;
}

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    console.error(`Missing ${name}.`);
    process.exit(2);
  }
  return value;
}

/** Privy's HTTP status of a failed call, or the error's name: never its message or body. */
function failure(error: unknown): string {
  if (
    typeof error === "object" &&
    error !== null &&
    "status" in error &&
    typeof error.status === "number"
  ) {
    return `HTTP ${String(error.status)}`;
  }
  return error instanceof Error ? error.name : "unknown error";
}

function finding(id: string, text: string): void {
  console.log(`- ${id}: ${text}`);
}

const did = (userId: string) =>
  userId.startsWith("did:privy:") ? userId : `did:privy:${userId}`;

async function main(): Promise<void> {
  const client = new PrivyClient({
    appId: required("PRIVY_APP_ID"),
    appSecret: required("PRIVY_APP_SECRET"),
    ...(process.env["PRIVY_API_URL"]
      ? { apiUrl: process.env["PRIVY_API_URL"] }
      : {}),
    logLevel: "off",
  });
  const sdk = (await import("../dist/privy-node.js")) as PrivyNodeModule;
  const run = `live-${Date.now().toString(36)}`;
  console.log(`Run ${run}`);

  // The app's signer: a key quorum of one fresh app key (the private key stays in this process).
  const app = await generateP256KeyPair();
  const { publicKeyDer } = await sdk.privyNodeAuthorizationKey({
    keyRef: "app",
    privateKey: app.privateKey,
  });
  const signer = await sdk.createPrivyKeyQuorum({
    client,
    userIds: [],
    includeAppKey: { publicKeyDer },
    threshold: 1,
    displayName: `app signer ${run}`.slice(0, 50),
  });
  const [ada, eve] = await Promise.all(
    ["ada", "eve"].map((name) =>
      sdk.pregenerateCantonPrivyUserWallet({
        client,
        user: { email: `${name}-${run}@example.com` },
        delegatedSigner: { signerId: signer.keyQuorumId },
      }),
    ),
  );
  if (ada === undefined || eve === undefined) throw new Error("no users");

  const listed = await client
    .wallets()
    .list({ user_id: did(ada.userId), chain_type: "canton" });
  const wallet = listed.data.find((entry) => entry.address === ada.address);
  finding(
    "delegated-owner listing",
    wallet === undefined
      ? "the user's listing does NOT include their canton wallet"
      : `listed under the user; owner_id ${wallet.owner_id === null ? "null" : "set"}`,
  );
  if (wallet?.owner_id) {
    try {
      const owner = await client.keyQuorums().get(wallet.owner_id);
      const users = owner.user_ids ?? [];
      finding(
        "delegated-owner quorum",
        `threshold ${String(owner.authorization_threshold)}, ${String(users.length)} user(s), the user alone: ${String(
          users.length === 1 && did(users[0] ?? "") === did(ada.userId),
        )}, ${String(owner.authorization_keys.length)} key(s)`,
      );
    } catch (error) {
      finding("delegated-owner quorum", `lookup failed: ${failure(error)}`);
    }
  }
  const others = await client
    .wallets()
    .list({ user_id: did(eve.userId), chain_type: "canton" });
  finding(
    "delegated-owner other user",
    `another user's listing includes the wallet: ${String(
      others.data.some((entry) => entry.address === ada.address),
    )}`,
  );
  try {
    const user = await client.users()._get(did(ada.userId));
    const linked = user.linked_accounts.some(
      (account) =>
        "address" in account &&
        account.address === ada.address &&
        "chain_type" in account &&
        account.chain_type === "canton",
    );
    finding(
      "delegated-owner linked account",
      `the user's linked_accounts name the canton wallet: ${String(linked)}`,
    );
  } catch (error) {
    finding(
      "delegated-owner linked account",
      `lookup failed: ${failure(error)}`,
    );
  }
}

main().catch((error: unknown) => {
  console.error(`Failed: ${failure(error)}`);
  process.exit(1);
});
