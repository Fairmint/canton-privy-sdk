/**
 * Privy's HTTP API in memory, for a real `PrivyClient` from `@privy-io/node` whose `fetch` is this fake: the requests,
 * the authorization signatures and Privy's own error handling are the real ones. Built from the shapes Privy answered
 * live on DevNet (30 November 2026), never from its typings alone: an intent's `authorization_details` is one entry
 * `{ threshold, members, display_name }`, each user member `{ type: "user", user_id, signed_at }` with `user_id`
 * WITHOUT `did:privy:` and `signed_at` a number once signed, `null` before.
 */
import { createPublicKey, verify } from "node:crypto";

import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import { CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import {
  formatRequestForAuthorizationSignature,
  generateP256KeyPair,
  type KeyQuorum,
  type Wallet,
} from "@privy-io/node";

import { fromHex, toHex, type TestKey } from "./index.js";
import { PRIVY_TOKENS } from "./privy-tokens.js";

/** Privy answers public keys as PEM, the base64 wrapped every 64 characters (seen live), not as the SDK sent them. */
function privyWrapped(publicKey: string): string {
  const lines = publicKey.match(/.{1,64}/gu) ?? [publicKey];
  return [
    "-----BEGIN PUBLIC KEY-----",
    ...lines,
    "-----END PUBLIC KEY-----",
  ].join("\n");
}

/** A key quorum as Privy answers it: its keys wrapped (`privyWrapped`). A test's malformed quorum is answered as is. */
function privyQuorum(quorum: KeyQuorum): KeyQuorum {
  const keys: unknown = quorum.authorization_keys;
  if (!Array.isArray(keys)) return quorum;
  return {
    ...quorum,
    authorization_keys: keys.map((key: unknown) =>
      typeof key === "object" &&
      key !== null &&
      typeof (key as { public_key?: unknown }).public_key === "string"
        ? {
            ...(key as KeyQuorum["authorization_keys"][number]),
            public_key: privyWrapped(
              (key as { public_key: string }).public_key,
            ),
          }
        : key,
    ) as KeyQuorum["authorization_keys"],
  };
}

export const APP_ID = "test-app";
export const APP_SECRET = "privy-app-secret-0123456789abcdef-never-logged";
export const API_URL = "https://privy.test";
/** The private key the fake's export hands out (sealed to the recipient), so a test can find any leak of it. */
export const FAKE_EXPORTED_KEY =
  "fake-exported-ed25519-private-key-0123456789abcdef";
export const BASIC = `Basic ${btoa(`${APP_ID}:${APP_SECRET}`)}`;

export interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly path: string;
  readonly search: URLSearchParams;
  readonly headers: Headers;
  readonly body: Record<string, unknown> | undefined;
}

export type Override = (request: RecordedRequest) => Response | undefined;

export const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

/**
 * Privy's wallet API in memory. Wallets are created for `key` (the Ed25519 key Privy would generate), owned by a new
 * key quorum of the requested owner key, or by an existing key quorum (`owner_id`). Raw signing and intent approvals
 * check the requests' authorization signatures against the owner quorum's members: its keys, and its users' signing
 * keys, which `/v1/wallets/authenticate` hands out (HPKE-encrypted, as Privy does) for a user's JWT.
 */
export function createFakePrivyApi(key: TestKey) {
  const requests: RecordedRequest[] = [];
  const wallets: Wallet[] = [];
  const quorums = new Map<string, KeyQuorum>();
  const policies = new Map<string, Record<string, unknown>>();
  const intents = new Map<string, FakeIntent>();
  const users = new Map<string, FakeUser>();
  const byIdempotencyKey = new Map<string, Wallet>();
  /** The Privy user (`did:privy:<id>`) each user-owned wallet belongs to. */
  const walletUsers = new Map<string, string>();
  const policyByIdempotencyKey = new Map<string, Record<string, unknown>>();
  /** Privy's users (`/v1/users`), by `did:privy:<id>`: linked accounts in the shape `@privy-io/node` reads. */
  const accounts = new Map<string, FakeAccount>();
  const state: {
    override?: Override;
    signWith: TestKey;
    /** Rewrites every intent Privy answers with (a malformed or unexpected answer). */
    transformIntent?: (intent: Record<string, unknown>) => unknown;
    /** Replaces Privy's answer after the request took effect (a write that succeeded, then a failed response). */
    replaceResponse?: (request: RecordedRequest) => Response | undefined;
    /** How many intents one page of `GET /v1/intents` holds. */
    pageSize: number;
    /** `GET /v1/wallets` ignores its `address` filter (a Privy that does not honour it). */
    ignoreAddressFilter?: boolean;
  } = { signWith: key, pageSize: 100 };
  let ids = 0;

  /**
   * Privy honoured 72 hours and refused 7 days on DevNet, so its cap lies above 72 hours; the fake refuses anything
   * more than a minute past 72 hours from now.
   */
  const expiryBeyondCap = (expiry: string | null) =>
    expiry !== null && Number(expiry) > Date.now() + 72 * 60 * 60_000 + 60_000;
  const memberKeys = (quorum: KeyQuorum) => [
    ...quorum.authorization_keys.map(({ public_key }) => ({
      member: `key:${public_key}`,
      publicKey: public_key,
    })),
    ...(quorum.user_ids ?? []).flatMap((userId) => {
      const user = users.get(userId);
      return user ? [{ member: userId, publicKey: user.publicKey }] : [];
    }),
  ];
  /** The quorum members whose key made one of the comma-separated signatures over `payload`. */
  const signersOf = (
    quorum: KeyQuorum,
    payload: Uint8Array,
    header: string,
  ): Set<string> =>
    new Set(
      header
        .split(",")
        .filter(Boolean)
        .flatMap((signature) =>
          memberKeys(quorum)
            .filter(({ publicKey }) => verifies(publicKey, payload, signature))
            .map(({ member }) => member),
        ),
    );
  const ownerOf = (walletId: string) => {
    const wallet = wallets.find((candidate) => candidate.id === walletId);
    const quorum = wallet ? quorums.get(wallet.owner_id ?? "") : undefined;
    return wallet && quorum ? { wallet, quorum } : undefined;
  };
  /** A quorum's members now, as an intent opened now keeps them. */
  const membersOf = (quorum: KeyQuorum | undefined): FakeIntent["members"] =>
    quorum === undefined
      ? undefined
      : {
          threshold: quorum.authorization_threshold ?? 1,
          userIds: [...(quorum.user_ids ?? [])],
          keys: quorum.authorization_keys.map(({ public_key }) => public_key),
        };
  /** The quorum that must approve an intent: the wallet's owner, or the key quorum an update changes. */
  const approverOf = (intent: FakeIntent): KeyQuorum | undefined =>
    intent.kind === "KEY_QUORUM"
      ? quorums.get(intent.walletId)
      : intent.kind === "POLICY" || intent.kind === "RULE"
        ? quorums.get(String(policies.get(intent.walletId)?.["owner_id"] ?? ""))
        : ownerOf(intent.walletId)?.quorum;
  /** The HTTP method of the request an intent runs. */
  const methodOf = (intent: FakeIntent): "PATCH" | "POST" | "DELETE" =>
    intent.method ?? (intent.kind === "KEY_QUORUM" ? "PATCH" : "POST");
  const intentView = (intent: FakeIntent): unknown => {
    if (intent.status === "pending" && Date.now() >= intent.expiresAt) {
      intent.status = "expired";
    }
    const quorum = approverOf(intent);
    // Privy keeps an intent's members as they were when it was opened: a member removed since is still listed, unsigned
    // (seen live on DevNet, 30 November 2026).
    const members = intent.members ?? {
      threshold: quorum?.authorization_threshold ?? 1,
      userIds: quorum?.user_ids ?? [],
      keys: (quorum?.authorization_keys ?? []).map(
        ({ public_key }) => public_key,
      ),
    };
    const threshold = members.threshold;
    const signedAt = (member: string) =>
      intent.signers.has(member) ? 1_700_000_000_500 : null;
    const quorumUsers = members.userIds;
    // A signer the current quorum no longer names (removed after signing, or forced by a test) is still listed, verbatim.
    const formerSigners = [...intent.signers].filter(
      (member) => !member.startsWith("key:") && !quorumUsers.includes(member),
    );
    const view: Record<string, unknown> = {
      intent_id: intent.id,
      intent_type: intent.kind ?? "RAW_SIGN",
      resource_id: intent.resourceId ?? intent.walletId,
      // A rule intent names its policy in a `policy` object (seen live on DevNet, 10 December 2026).
      ...(intent.kind === "RULE"
        ? { policy: { ...policies.get(intent.walletId), id: intent.walletId } }
        : {}),
      status: intent.status,
      created_at: 1_700_000_000_000,
      created_by_display_name: "app",
      custom_expiry: intent.customExpiry,
      expires_at: intent.expiresAt,
      request_details: {
        method: methodOf(intent),
        url: intent.url,
        body: intent.body,
      },
      // As Privy answered on DevNet (30 November 2026, every executed and pending intent read): one entry for the owner
      // quorum, { threshold, members, display_name }, with no threshold_met and no key_quorum_id; each user member
      // { type, user_id, signed_at }, its user_id WITHOUT did:privy: (the quorum's user_ids carry it) and signed_at a
      // number once signed, null before. Key members (never seen live) keep the same signed_at.
      authorization_details: [
        {
          threshold,
          members: [
            ...quorumUsers.map((userId) => ({
              type: "user",
              user_id: userId.replace(/^did:privy:/u, ""),
              signed_at: signedAt(userId),
            })),
            ...formerSigners.map((userId) => ({
              type: "user",
              user_id: userId.replace(/^did:privy:/u, ""),
              signed_at: 1_700_000_000_400,
            })),
            ...members.keys.map((public_key) => ({
              type: "key",
              public_key: privyWrapped(public_key),
              signed_at: signedAt(`key:${public_key}`),
            })),
          ],
          display_name: quorum?.display_name ?? null,
        },
      ],
      // Privy's policy refused the signature: the intent failed, its action answered 400 (seen live on DevNet).
      ...(intent.status === "failed" && intent.failedStatusCode !== undefined
        ? {
            action_result: {
              status_code: intent.failedStatusCode,
              executed_at: 1_700_000_000_600,
            },
          }
        : {}),
      ...(intent.signatureHex !== undefined
        ? {
            action_result: {
              status_code: 200,
              executed_at: 1_700_000_000_600,
              authorized_by_display_name: "Acme",
              authorized_by_id: quorum?.id ?? "",
              response_body: {
                method: "raw_sign",
                data: { encoding: "hex", signature: intent.signatureHex },
              },
            },
          }
        : {}),
      ...(intent.kind !== undefined &&
      intent.kind !== "RAW_SIGN" &&
      intent.status === "executed"
        ? {
            action_result: {
              status_code: 200,
              executed_at: 1_700_000_000_600,
              authorized_by_id: quorum?.id ?? "",
            },
            current_resource_data: quorum,
          }
        : {}),
    };
    return state.transformIntent ? state.transformIntent(view) : view;
  };

  /**
   * A user-owned `canton` embedded wallet for `account` (Privy never refuses a second here: the SDK must not ask), and
   * its linked account in the shape `@privy-io/node` types (`LinkedAccountCurveSigningEmbeddedWallet`).
   */
  const pregenerate = (
    account: FakeAccount,
    input: Record<string, unknown>,
  ): Response | undefined => {
    const signers = input["additional_signers"] ?? [];
    if (input["chain_type"] !== "canton" || !Array.isArray(signers)) {
      return json(400, { error: "Invalid wallet request" });
    }
    ids += 1;
    const wallet: Wallet = {
      id: `wallet-${String(ids)}`,
      address: key.address,
      chain_type: "canton",
      created_at: 1_700_000_000_000,
      exported_at: null,
      imported_at: null,
      owner_id: null,
      policy_ids: [],
      additional_signers: (
        signers as { signer_id: string; override_policy_ids?: string[] }[]
      ).map(({ signer_id, override_policy_ids }) => ({
        signer_id,
        override_policy_ids: override_policy_ids ?? [],
      })),
      public_key: key.privyPublicKey,
    };
    wallets.push(wallet);
    walletUsers.set(wallet.id, account.id);
    account.linked_accounts.push({
      type: "wallet",
      id: wallet.id,
      address: key.address,
      chain_type: "canton",
      chain_id: "canton:devnet",
      connector_type: "embedded",
      wallet_client: "privy",
      wallet_client_type: "privy",
      public_key: key.privyPublicKey,
      delegated: false,
      imported: false,
      recovery_method: "privy",
      user_can_sign: true,
      wallet_index: 0,
      verified_at: 1_700_000_000,
      first_verified_at: null,
      latest_verified_at: null,
    });
    return undefined;
  };

  const fetch = async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const response = await respond(input, init);
    const request = requests.at(-1);
    return (request && state.replaceResponse?.(request)) ?? response;
  };

  const respond = async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = String(input instanceof Request ? input.url : input);
    const parsed = new URL(url);
    const headers = new Headers(init?.headers as HeadersInit | undefined);
    const body =
      typeof init?.body === "string"
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : undefined;
    const request: RecordedRequest = {
      method: init?.method ?? "GET",
      url,
      path: parsed.pathname,
      search: parsed.searchParams,
      headers,
      body,
    };
    requests.push(request);
    if (
      headers.get("authorization") !== BASIC ||
      headers.get("privy-app-id") !== APP_ID
    ) {
      return json(401, { error: "Invalid app credentials" });
    }
    const overridden = state.override?.(request);
    if (overridden) return overridden;

    if (request.method === "GET" && request.path === "/v1/wallets") {
      const externalId = request.search.get("external_id");
      const userId = request.search.get("user_id");
      const chainType = request.search.get("chain_type");
      const authorizationKey = request.search.get("authorization_key");
      const address = state.ignoreAddressFilter
        ? null
        : request.search.get("address");
      if (userId !== null && authorizationKey !== null) {
        return json(400, { error: "user_id and authorization_key conflict" });
      }
      // Privy's default: archived wallets are hidden unless include_archived=true.
      const includeArchived = request.search.get("include_archived") === "true";
      const matching = wallets.filter(
        (wallet) =>
          (externalId === null || wallet.external_id === externalId) &&
          // Privy names users `did:privy:<id>` here; the fake matches that form exactly.
          (userId === null || walletUsers.get(wallet.id) === userId) &&
          (chainType === null || wallet.chain_type === chainType) &&
          (address === null || wallet.address === address) &&
          (authorizationKey === null ||
            (quorums.get(wallet.owner_id ?? "")?.authorization_keys ?? []).some(
              ({ public_key }) => public_key === authorizationKey,
            )) &&
          (includeArchived || wallet.archived_at == null),
      );
      const start = Number(request.search.get("cursor") ?? "0");
      const next = start + state.pageSize;
      return json(200, {
        data: matching.slice(start, next),
        next_cursor: next < matching.length ? String(next) : null,
      });
    }
    const walletMatch = /^\/v1\/wallets\/([^/]+)(\/archive)?$/u.exec(
      request.path,
    );
    if (
      walletMatch &&
      ((request.method === "GET" && walletMatch[2] === undefined) ||
        (request.method === "POST" && walletMatch[2] === "/archive"))
    ) {
      const wallet = wallets.find(
        (candidate) =>
          candidate.id === decodeURIComponent(walletMatch[1] ?? ""),
      );
      const includeArchived = request.search.get("include_archived") === "true";
      if (
        !wallet ||
        (wallet.archived_at != null &&
          (request.method === "POST" || !includeArchived))
      ) {
        return json(404, { error: "Not found" });
      }
      // As on DevNet: an archive without a JSON body is 415 (@privy-io/node 0.42 sends none unless given one).
      if (
        request.method === "POST" &&
        (!headers.get("content-type")?.startsWith("application/json") ||
          body === undefined)
      ) {
        return json(415, { error: "Unsupported media type" });
      }
      if (request.method === "POST") wallet.archived_at = Date.now();
      return json(200, wallet);
    }
    if (request.method === "POST" && request.path === "/v1/wallets") {
      const idempotencyKey = headers.get("privy-idempotency-key") ?? "";
      const existing = byIdempotencyKey.get(idempotencyKey);
      if (existing) return json(200, existing);
      const owner = body?.owner as
        { public_key?: unknown; user_id?: unknown } | undefined;
      const ownerId = body?.owner_id;
      const signers = body?.additional_signers ?? [];
      // A user's wallet (`owner: { user_id }`), as Privy's TEE wallets are made for a user (DevNet refuses
      // `users().create` and `users().pregenerateWallets` with wallets).
      if (owner !== undefined && owner.user_id !== undefined) {
        const account =
          typeof owner.user_id === "string"
            ? accounts.get(owner.user_id)
            : undefined;
        if (
          !account ||
          ownerId !== undefined ||
          owner.public_key !== undefined ||
          !idempotencyKey
        ) {
          return json(400, { error: "Invalid wallet request" });
        }
        const refused = pregenerate(account, body as Record<string, unknown>);
        if (refused) return refused;
        // Privy replays the response it gave, not the wallet as it is now (an archived one reads unarchived).
        const created = structuredClone(wallets.at(-1) as Wallet);
        byIdempotencyKey.set(idempotencyKey, created);
        return json(200, created);
      }
      if (
        body?.chain_type !== "canton" ||
        (owner === undefined) === (ownerId === undefined) ||
        (owner !== undefined && typeof owner.public_key !== "string") ||
        (ownerId !== undefined &&
          (typeof ownerId !== "string" || !quorums.has(ownerId))) ||
        !Array.isArray(signers) ||
        !Array.isArray(body.policy_ids) ||
        typeof body.external_id !== "string" ||
        !idempotencyKey
      ) {
        return json(400, { error: "Invalid wallet request" });
      }
      ids += 1;
      let quorumId: string;
      if (typeof ownerId === "string") {
        quorumId = ownerId;
      } else {
        quorumId = `quorum-${ids}`;
        quorums.set(quorumId, {
          id: quorumId,
          authorization_keys: [
            { public_key: owner?.public_key as string, display_name: null },
          ],
          authorization_threshold: 1,
          display_name: null,
          user_ids: null,
        });
      }
      const wallet: Wallet = {
        id: `wallet-${ids}`,
        address: key.address,
        chain_type: "canton",
        created_at: 1_700_000_000_000,
        exported_at: null,
        imported_at: null,
        owner_id: quorumId,
        policy_ids: body.policy_ids as string[],
        additional_signers: (signers as { signer_id: string }[]).map(
          ({ signer_id }) => ({ signer_id, override_policy_ids: [] }),
        ),
        external_id: body.external_id,
        public_key: key.privyPublicKey,
        ...(typeof body.display_name === "string"
          ? { display_name: body.display_name }
          : {}),
      };
      wallets.push(wallet);
      byIdempotencyKey.set(idempotencyKey, wallet);
      return json(200, wallet);
    }
    if (request.method === "POST" && request.path === "/v1/key_quorums") {
      // As on DevNet: an empty user_ids array is 400; a key-only quorum omits it.
      const userIds = body?.user_ids ?? [];
      const publicKeys = body?.public_keys ?? [];
      const threshold = body?.authorization_threshold;
      const displayName = body?.display_name;
      if (
        !Array.isArray(userIds) ||
        (body?.user_ids !== undefined && userIds.length === 0) ||
        !Array.isArray(publicKeys) ||
        typeof threshold !== "number" ||
        threshold < 1 ||
        threshold > userIds.length + publicKeys.length ||
        (displayName !== undefined &&
          (typeof displayName !== "string" || displayName.length > 50))
      ) {
        return json(400, { error: "Invalid key quorum request" });
      }
      // As Privy does (observed against Privy's API): a create identical to an earlier one answers the earlier quorum.
      const sameMembers = (a: readonly string[], b: readonly string[]) =>
        a.length === b.length && a.every((entry) => b.includes(entry));
      const earlier = [...quorums.values()].find(
        (candidate) =>
          candidate.authorization_threshold === threshold &&
          candidate.display_name ===
            ((displayName as string | undefined) ?? null) &&
          sameMembers(candidate.user_ids ?? [], userIds as string[]) &&
          sameMembers(
            candidate.authorization_keys.map(({ public_key }) => public_key),
            publicKeys as string[],
          ),
      );
      if (earlier) return json(200, privyQuorum(earlier));
      ids += 1;
      const quorum: KeyQuorum = {
        id: `kq-${ids}`,
        authorization_keys: (publicKeys as string[]).map((public_key) => ({
          public_key,
          display_name: null,
        })),
        authorization_threshold: threshold,
        display_name: (displayName as string | undefined) ?? null,
        user_ids: userIds as string[],
      };
      quorums.set(quorum.id, quorum);
      return json(200, privyQuorum(quorum));
    }
    if (request.method === "POST" && request.path === "/v1/policies") {
      const idempotencyKey = headers.get("privy-idempotency-key") ?? "";
      const existing = policyByIdempotencyKey.get(idempotencyKey);
      if (existing) return json(200, existing);
      const rules = body?.rules;
      const policyOwner = body?.owner as { public_key?: unknown } | undefined;
      let keyOwnerId: string | undefined;
      if (
        body !== undefined &&
        body.owner_id === undefined &&
        policyOwner !== undefined &&
        typeof policyOwner.public_key === "string"
      ) {
        // A key owner: Privy keeps it as a key quorum of that one key.
        ids += 1;
        const ownerQuorum: KeyQuorum = {
          id: `kq-${ids}`,
          authorization_keys: [
            { public_key: policyOwner.public_key, display_name: null },
          ],
          authorization_threshold: 1,
          display_name: null,
          user_ids: null,
        };
        quorums.set(ownerQuorum.id, ownerQuorum);
        keyOwnerId = ownerQuorum.id;
      }
      const policyBody: Record<string, unknown> | undefined =
        keyOwnerId === undefined
          ? body
          : (({ owner: _owner, ...rest }) => ({
              ...rest,
              owner_id: keyOwnerId,
            }))(body as Record<string, unknown>);
      if (
        policyBody?.chain_type !== "canton" ||
        typeof policyBody.owner_id !== "string" ||
        !quorums.has(policyBody.owner_id) ||
        // Privy's limits: a policy name of at most 100 characters, a rule name of at most 50 (54 was refused live).
        typeof policyBody.name !== "string" ||
        policyBody.name.length > 100 ||
        !Array.isArray(rules) ||
        !rules.every(
          (rule: unknown) =>
            typeof (rule as { name?: unknown }).name === "string" &&
            (rule as { name: string }).name.length <= 50,
        )
      ) {
        return json(400, { error: "Invalid policy request" });
      }
      ids += 1;
      const policy = {
        ...policyBody,
        version: "1.0",
        rules: (rules as Record<string, unknown>[]).map((rule, index) => ({
          ...rule,
          id: `rule-${String(ids)}-${String(index)}`,
        })),
        id: `policy-${ids}`,
        created_at: 1_700_000_000_000,
      };
      policies.set(policy.id, policy);
      if (idempotencyKey) policyByIdempotencyKey.set(idempotencyKey, policy);
      return json(200, policy);
    }
    if (request.method === "GET" && request.path === "/v1/policies") {
      // Privy's listing: policies without their rules, a page at a time.
      const all = [...policies.values()].map(
        ({ rules: _rules, ...item }) => item,
      );
      const start = Number(request.search.get("cursor") ?? "0");
      const next = start + state.pageSize;
      return json(200, {
        data: all.slice(start, next),
        next_cursor: next < all.length ? String(next) : null,
      });
    }
    const policyMatch = /^\/v1\/policies\/([^/]+)$/u.exec(request.path);
    if (request.method === "GET" && policyMatch) {
      const policy = policies.get(decodeURIComponent(policyMatch[1] ?? ""));
      return policy ? json(200, policy) : json(404, { error: "Not found" });
    }
    if (
      request.method === "POST" &&
      request.path === "/v1/users/email/address"
    ) {
      const account = [...accounts.values()].find((candidate) =>
        candidate.linked_accounts.some(
          (linked) =>
            linked["type"] === "email" && linked["address"] === body?.address,
        ),
      );
      return account ? json(200, account) : json(404, { error: "Not found" });
    }
    if (request.method === "POST" && request.path === "/v1/users") {
      const linked = body?.linked_accounts;
      const emails = Array.isArray(linked)
        ? (linked as Record<string, unknown>[])
            .filter((entry) => entry["type"] === "email")
            .map((entry) => entry["address"])
        : [];
      if (emails.length !== 1 || typeof emails[0] !== "string") {
        return json(400, { error: "Invalid user request" });
      }
      // As on DevNet: wallets on user creation are refused (Privy's TEE migration guide); pregenerate them instead.
      if (body?.wallets !== undefined) {
        return json(400, {
          error: "Invalid parameter(s) passed: wallets.",
          code: "invalid_data",
        });
      }
      const taken = [...accounts.values()].some((account) =>
        account.linked_accounts.some(
          (entry) =>
            entry["type"] === "email" && entry["address"] === emails[0],
        ),
      );
      if (taken) return json(409, { error: "User already exists" });
      ids += 1;
      const account: FakeAccount = {
        id: `did:privy:user${String(ids)}`,
        created_at: 1_700_000_000,
        has_accepted_terms: false,
        is_guest: false,
        mfa_methods: [],
        linked_accounts: [
          {
            type: "email",
            address: emails[0],
            verified_at: 1_700_000_000,
            first_verified_at: null,
            latest_verified_at: null,
          },
        ],
      };
      accounts.set(account.id, account);
      return json(200, account);
    }
    const userMatch = /^\/v1\/users\/([^/]+)(\/wallets)?$/u.exec(request.path);
    if (userMatch) {
      const account = accounts.get(decodeURIComponent(userMatch[1] ?? ""));
      if (!account) return json(404, { error: "Not found" });
      if (request.method === "GET" && userMatch[2] === undefined) {
        return json(200, account);
      }
      if (request.method === "POST" && userMatch[2] === "/wallets") {
        // As on DevNet: a canton pregeneration is refused (Privy's TEE wallet migration guide).
        return json(400, {
          error: "Invalid parameter(s) passed: wallets.",
          code: "invalid_data",
        });
      }
    }
    const quorumMatch = /^\/v1\/key_quorums\/([^/]+)$/u.exec(request.path);
    if (request.method === "GET" && quorumMatch) {
      const quorum = quorums.get(decodeURIComponent(quorumMatch[1] ?? ""));
      return quorum
        ? json(200, privyQuorum(quorum))
        : json(404, { error: "Not found" });
    }
    if (
      request.method === "POST" &&
      request.path === "/v1/wallets/authenticate"
    ) {
      const user = [...users.values()].find(
        (candidate) => candidate.jwt === body?.user_jwt,
      );
      if (!user || typeof body?.recipient_public_key !== "string") {
        return json(401, { error: "Invalid JWT" });
      }
      const encrypted = await hpkeSeal(
        body.recipient_public_key,
        user.privateKey,
      );
      return json(200, {
        encrypted_authorization_key: {
          encryption_type: "HPKE",
          encapsulated_key: encrypted.encapsulatedKey,
          ciphertext: encrypted.ciphertext,
        },
        expires_at: Date.now() + 60 * 60_000,
        wallets: [],
      });
    }
    const exportMatch = /^\/v1\/wallets\/([^/]+)\/export$/u.exec(request.path);
    if (request.method === "POST" && exportMatch) {
      const walletId = decodeURIComponent(exportMatch[1] ?? "");
      const owned = ownerOf(walletId);
      if (!owned || owned.wallet.archived_at != null) {
        return json(404, { error: "Not found" });
      }
      const recipient = body?.recipient_public_key;
      if (body?.encryption_type !== "HPKE" || typeof recipient !== "string") {
        return json(400, { error: "Invalid export request" });
      }
      // Only the owner quorum may export (an additional signer may not), over the request as sent.
      const payload = formatRequestForAuthorizationSignature({
        version: 1,
        method: "POST",
        url,
        body,
        headers: {
          "privy-app-id": APP_ID,
          ...(headers.get("privy-request-expiry")
            ? { "privy-request-expiry": headers.get("privy-request-expiry")! }
            : {}),
        },
      });
      const header = headers.get("privy-authorization-signature") ?? "";
      if (
        signersOf(owned.quorum, payload, header).size <
        (owned.quorum.authorization_threshold ?? 1)
      ) {
        return json(401, { error: "Invalid signature" });
      }
      const denied = owned.wallet.policy_ids.some((policyId) =>
        (
          (policies.get(policyId)?.rules ?? []) as {
            method?: unknown;
            action?: unknown;
          }[]
        ).some(
          (rule) =>
            rule.method === "exportPrivateKey" && rule.action === "DENY",
        ),
      );
      if (denied) {
        return json(400, {
          code: "policy_violation",
          error: `Policy violation: export of ${FAKE_EXPORTED_KEY}`,
        });
      }
      owned.wallet.exported_at = Date.now();
      const sealed = await hpkeSeal(recipient, FAKE_EXPORTED_KEY);
      return json(200, {
        encryption_type: "HPKE",
        encapsulated_key: sealed.encapsulatedKey,
        ciphertext: sealed.ciphertext,
      });
    }
    const signMatch = /^\/v1\/wallets\/([^/]+)\/raw_sign$/u.exec(request.path);
    if (request.method === "POST" && signMatch) {
      const walletId = decodeURIComponent(signMatch[1] ?? "");
      const target = wallets.find((candidate) => candidate.id === walletId);
      if (!target) return json(404, { error: "Not found" });
      // The owner quorum (none for a user's own wallet) or any additional signer's quorum may authorize it.
      const authorizers = [
        ownerOf(walletId)?.quorum,
        ...target.additional_signers.map(({ signer_id }) =>
          quorums.get(signer_id),
        ),
      ].filter((quorum): quorum is KeyQuorum => quorum !== undefined);
      const payload = formatRequestForAuthorizationSignature({
        version: 1,
        method: "POST",
        url,
        body,
        headers: {
          "privy-app-id": APP_ID,
          ...(headers.get("privy-idempotency-key")
            ? {
                "privy-idempotency-key": headers.get("privy-idempotency-key")!,
              }
            : {}),
          ...(headers.get("privy-request-expiry")
            ? { "privy-request-expiry": headers.get("privy-request-expiry")! }
            : {}),
        },
      });
      const header = headers.get("privy-authorization-signature") ?? "";
      if (
        !authorizers.some(
          (quorum) =>
            signersOf(quorum, payload, header).size >=
            (quorum.authorization_threshold ?? 1),
        )
      ) {
        return json(401, { error: "Invalid signature" });
      }
      const hash = (body?.params as { hash?: string } | undefined)?.hash ?? "";
      const signed = await state.signWith.sign(fromHex(hash.slice(2)));
      return json(200, {
        method: "raw_sign",
        data: { encoding: "hex", signature: `0x${toHex(signed)}` },
      });
    }
    const intentSignMatch = /^\/v1\/intents\/wallets\/([^/]+)\/raw_sign$/u.exec(
      request.path,
    );
    if (request.method === "POST" && intentSignMatch) {
      const walletId = decodeURIComponent(intentSignMatch[1] ?? "");
      if (!ownerOf(walletId)) return json(404, { error: "Not found" });
      const hash = (body?.params as { hash?: unknown } | undefined)?.hash;
      if (typeof hash !== "string") {
        return json(400, { error: "Invalid raw sign request" });
      }
      const expiry = headers.get("privy-request-expiry");
      if (expiryBeyondCap(expiry)) {
        return json(400, { error: "Invalid request expiry" });
      }
      ids += 1;
      const intent: FakeIntent = {
        id: `intent-${ids}`,
        walletId,
        url: `${API_URL}/v1/wallets/${walletId}/raw_sign`,
        body: { params: { hash } },
        status: "pending",
        customExpiry: expiry !== null,
        expiresAt: expiry !== null ? Number(expiry) : Date.now() + 60 * 60_000,
        signers: new Set(),
        members: membersOf(ownerOf(walletId)?.quorum),
      };
      intents.set(intent.id, intent);
      return json(200, intentView(intent));
    }
    const quorumIntentMatch = /^\/v1\/intents\/key_quorums\/([^/]+)$/u.exec(
      request.path,
    );
    if (request.method === "PATCH" && quorumIntentMatch) {
      const quorumId = decodeURIComponent(quorumIntentMatch[1] ?? "");
      if (!quorums.has(quorumId)) return json(404, { error: "Not found" });
      const expiry = headers.get("privy-request-expiry");
      if (expiryBeyondCap(expiry)) {
        return json(400, { error: "Invalid request expiry" });
      }
      ids += 1;
      const intent: FakeIntent = {
        id: `intent-${ids}`,
        kind: "KEY_QUORUM",
        walletId: quorumId,
        url: `${API_URL}/v1/key_quorums/${quorumId}`,
        body: body ?? {},
        status: "pending",
        customExpiry: expiry !== null,
        expiresAt: expiry !== null ? Number(expiry) : Date.now() + 60 * 60_000,
        signers: new Set(),
        members: membersOf(quorums.get(quorumId)),
      };
      intents.set(intent.id, intent);
      return json(200, intentView(intent));
    }
    // Wallet, policy and rule intents: `PATCH /v1/intents/wallets/:id`, `PATCH /v1/intents/policies/:id`,
    // `POST /v1/intents/policies/:id/rules`, `PATCH|DELETE /v1/intents/policies/:id/rules/:ruleId`.
    const changeMatch =
      /^\/v1\/intents\/(wallets|policies)\/([^/]+)(\/rules(?:\/([^/]+))?)?$/u.exec(
        request.path,
      );
    if (changeMatch && request.method !== "GET") {
      const [, resource, rawId, rules, rawRuleId] = changeMatch;
      const resourceId = decodeURIComponent(rawId ?? "");
      const kind: FakeIntent["kind"] =
        resource === "wallets" ? "WALLET" : rules ? "RULE" : "POLICY";
      const exists =
        resource === "wallets"
          ? ownerOf(resourceId) !== undefined
          : policies.has(resourceId);
      if (!exists) return json(404, { error: "Not found" });
      const expiry = headers.get("privy-request-expiry");
      if (expiryBeyondCap(expiry)) {
        return json(400, { error: "Invalid request expiry" });
      }
      const {
        "privy-request-expiry": _expiry,
        policy_id: _policy,
        ...rest
      } = body ?? {};
      ids += 1;
      const intent: FakeIntent = {
        id: `intent-${ids}`,
        kind,
        method: request.method as "PATCH" | "POST" | "DELETE",
        walletId: resourceId,
        // Privy names the rule as a rule update's or delete's `resource_id`, and nothing (`""`) as a rule create's,
        // never its policy (seen live on DevNet, 10 December 2026, `live-privy-checks.ts change-intents`).
        ...(rawRuleId
          ? { resourceId: decodeURIComponent(rawRuleId) }
          : rules
            ? { resourceId: "" }
            : {}),
        url: `${API_URL}/v1/${resource ?? ""}/${resourceId}${rules ? `/rules${rawRuleId ? `/${decodeURIComponent(rawRuleId)}` : ""}` : ""}`,
        body: rest,
        status: "pending",
        customExpiry: expiry !== null,
        expiresAt: expiry !== null ? Number(expiry) : Date.now() + 60 * 60_000,
        signers: new Set(),
      };
      intent.members = membersOf(approverOf(intent));
      intents.set(intent.id, intent);
      return json(200, intentView(intent));
    }
    if (request.method === "GET" && request.path === "/v1/intents") {
      const resourceId = request.search.get("resource_id");
      const status = request.search.get("status");
      const intentType = request.search.get("intent_type");
      const matching = [...intents.values()]
        .map((intent) => {
          intentView(intent); // expires it if due
          return intent;
        })
        .filter(
          (intent) =>
            (resourceId === null ||
              (intent.resourceId ?? intent.walletId) === resourceId ||
              // Listing a policy's intents includes its rules' (seen live on DevNet, 10 December 2026).
              (intent.kind === "RULE" && intent.walletId === resourceId)) &&
            (status === null || intent.status === status) &&
            (intentType === null || (intent.kind ?? "RAW_SIGN") === intentType),
        );
      const start = Number(request.search.get("cursor") ?? "0");
      const page = matching.slice(start, start + state.pageSize);
      const next = start + state.pageSize;
      return json(200, {
        data: page.map(intentView),
        next_cursor: next < matching.length ? String(next) : null,
      });
    }
    const intentMatch = /^\/v1\/intents\/([^/]+)(\/authorize|\/reject)?$/u.exec(
      request.path,
    );
    if (intentMatch) {
      const intent = intents.get(decodeURIComponent(intentMatch[1] ?? ""));
      if (!intent) return json(404, { error: "Not found" });
      intentView(intent); // expires it if due
      if (request.method === "GET" && intentMatch[2] === undefined) {
        return json(200, intentView(intent));
      }
      if (request.method === "POST" && intentMatch[2] === "/reject") {
        // As on DevNet: a reject without a JSON body is 415 (@privy-io/node 0.42 sends none unless given one).
        if (
          !headers.get("content-type")?.startsWith("application/json") ||
          body === undefined
        ) {
          return json(415, { error: "Unsupported media type" });
        }
        if (intent.status !== "pending") {
          return json(400, { error: "Intent is not pending" });
        }
        intent.status = "rejected";
        return json(200, intentView(intent));
      }
      if (request.method === "POST" && intentMatch[2] === "/authorize") {
        if (intent.status !== "pending") {
          return json(400, { error: "Intent is not pending" });
        }
        const approver = approverOf(intent);
        if (
          !approver ||
          typeof body?.signature !== "string" ||
          typeof body.timestamp !== "number"
        ) {
          return json(400, { error: "Invalid authorization" });
        }
        const payload = formatRequestForAuthorizationSignature({
          version: 1,
          method: methodOf(intent),
          url: intent.url,
          body: intent.body,
          timestamp: body.timestamp,
          intent_id: intent.id,
          headers: {
            "privy-app-id": APP_ID,
            ...(intent.customExpiry
              ? { "privy-request-expiry": String(intent.expiresAt) }
              : {}),
          },
        });
        const signers = signersOf(approver, payload, body.signature);
        if (signers.size !== 1) {
          // As on DevNet: a known user who is not (or no longer) a member of the current quorum is refused with 400.
          const outsider = [...users.values()].some((user) =>
            verifies(user.publicKey, payload, body.signature as string),
          );
          return outsider
            ? json(400, { error: "Signer is not a member of the key quorum" })
            : json(401, { error: "Invalid signature" });
        }
        for (const signer of signers) intent.signers.add(signer);
        if (intent.signers.size >= (approver.authorization_threshold ?? 1)) {
          intent.status = "executed";
          if (intent.kind === "KEY_QUORUM") {
            // Privy's PATCH: each field the body carries replaces the quorum's.
            const update = intent.body;
            if (Array.isArray(update.user_ids)) {
              approver.user_ids = update.user_ids as string[];
            }
            if (Array.isArray(update.public_keys)) {
              approver.authorization_keys = (
                update.public_keys as string[]
              ).map((public_key) => ({ public_key, display_name: null }));
            }
            if (typeof update.authorization_threshold === "number") {
              approver.authorization_threshold = update.authorization_threshold;
            }
          } else if (intent.kind !== undefined && intent.kind !== "RAW_SIGN") {
            applyChange(intent);
          } else {
            const hash = (intent.body.params as { hash: string }).hash;
            intent.signatureHex = `0x${await state.signWith.signHex(hash.slice(2))}`;
          }
        }
        return json(200, intentView(intent));
      }
    }
    return json(404, { error: "Not found" });
  };

  /** Privy runs an approved wallet, policy or rule request. */
  function applyChange(intent: FakeIntent): void {
    const update = intent.body;
    if (intent.kind === "WALLET") {
      const wallet = wallets.find(
        (candidate) => candidate.id === intent.walletId,
      );
      if (!wallet) return;
      if (typeof update["owner_id"] === "string") {
        wallet.owner_id = update["owner_id"];
      }
      if (Array.isArray(update["additional_signers"])) {
        wallet.additional_signers = (
          update["additional_signers"] as { signer_id: string }[]
        ).map(({ signer_id }) => ({ signer_id, override_policy_ids: [] }));
      }
      return;
    }
    const policy = policies.get(intent.walletId);
    if (!policy) return;
    if (intent.kind === "POLICY") {
      if (typeof update["owner_id"] === "string") {
        policy["owner_id"] = update["owner_id"];
      }
      if (typeof update["name"] === "string") policy["name"] = update["name"];
      if (Array.isArray(update["rules"])) {
        policy["rules"] = (update["rules"] as Record<string, unknown>[]).map(
          (rule, index) => ({
            ...rule,
            id: `rule-${intent.id}-${String(index)}`,
          }),
        );
      }
      return;
    }
    const rules = (policy["rules"] ?? []) as Record<string, unknown>[];
    const ruleId = intent.url.split("/rules/")[1];
    if (intent.method === "POST") {
      policy["rules"] = [...rules, { ...update, id: `rule-${intent.id}` }];
    } else if (intent.method === "PATCH") {
      policy["rules"] = rules.map((rule) =>
        rule["id"] === ruleId ? { ...update, id: ruleId } : rule,
      );
    } else {
      policy["rules"] = rules.filter((rule) => rule["id"] !== ruleId);
    }
  }

  return {
    fetch,
    requests,
    wallets,
    walletUsers,
    quorums,
    policies,
    intents,
    users,
    accounts,
    state,
    calls: (method: string, pattern: RegExp) =>
      requests.filter(
        (request) => request.method === method && pattern.test(request.path),
      ),
    /** A Privy user with a signing key, whose `jwt` (a real access token) the authenticate route accepts. */
    addUser: async (name: string): Promise<FakeUser> => {
      const pair = await generateP256KeyPair();
      const user: FakeUser = {
        userId: `did:privy:${name}`,
        // A real access token (ES256, issuer privy.io, audience the app): verifiable with PRIVY_TOKENS.verificationKey.
        jwt: PRIVY_TOKENS.accessToken(`did:privy:${name}`),
        publicKey: pair.publicKey,
        privateKey: pair.privateKey,
      };
      users.set(user.userId, user);
      return user;
    },
  };
}

/** A Privy user as `/v1/users` answers it. */
export interface FakeAccount {
  readonly id: string;
  readonly created_at: number;
  readonly has_accepted_terms: boolean;
  readonly is_guest: boolean;
  readonly mfa_methods: unknown[];
  readonly linked_accounts: Record<string, unknown>[];
}

export interface FakeUser {
  readonly userId: string;
  readonly jwt: string;
  readonly publicKey: string;
  readonly privateKey: string;
}

export interface FakeIntent {
  readonly id: string;
  /** A raw sign (the default), a key-quorum update, or a wallet, policy or rule change. */
  readonly kind?: "RAW_SIGN" | "KEY_QUORUM" | "WALLET" | "POLICY" | "RULE";
  /** The request's method, when not the kind's default (`POST` for a raw sign, `PATCH` for a key quorum). */
  readonly method?: "PATCH" | "POST" | "DELETE";
  /** The resource: the wallet for a raw sign or wallet change, the key quorum for an update, the policy for a rule. */
  readonly walletId: string;
  /** The `resource_id` Privy answers when it is not `walletId`: the rule for a rule update or delete, `""` for a create. */
  readonly resourceId?: string;
  readonly url: string;
  readonly body: Record<string, unknown>;
  status: string;
  readonly customExpiry: boolean;
  readonly expiresAt: number;
  readonly signers: Set<string>;
  signatureHex?: string;
  /** The action's HTTP status of a failed intent (400: Privy's policy refused the signature). */
  failedStatusCode?: number;
  /** The approving quorum's members when the intent was opened, which Privy keeps listing (live fact). */
  members?:
    | {
        readonly threshold: number;
        readonly userIds: readonly string[];
        readonly keys: readonly string[];
      }
    | undefined;
}

export function verifies(
  publicKeyDer: string,
  payload: Uint8Array,
  signature: string,
): boolean {
  try {
    return verify(
      "sha256",
      payload,
      createPublicKey({
        key: Buffer.from(publicKeyDer, "base64"),
        format: "der",
        type: "spki",
      }),
      Buffer.from(signature, "base64"),
    );
  } catch {
    return false;
  }
}

/** Privy's encryption of a user's signing key to the client's HPKE recipient key (P-256, HKDF-SHA256, ChaCha20). */
export async function hpkeSeal(recipientSpkiBase64: string, plaintext: string) {
  const suite = new CipherSuite({
    kem: new DhkemP256HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Chacha20Poly1305(),
  });
  const spki = await crypto.subtle.importKey(
    "spki",
    Uint8Array.from(Buffer.from(recipientSpkiBase64, "base64")),
    { name: "ECDH", namedCurve: "P-256" },
    true,
    [],
  );
  const recipientPublicKey = await suite.kem.deserializePublicKey(
    await crypto.subtle.exportKey("raw", spki),
  );
  const sender = await suite.createSenderContext({ recipientPublicKey });
  const ciphertext = await sender.seal(
    Uint8Array.from(new TextEncoder().encode(plaintext)).buffer,
  );
  return {
    encapsulatedKey: Buffer.from(sender.enc).toString("base64"),
    ciphertext: Buffer.from(ciphertext).toString("base64"),
  };
}

export type FakePrivyApi = ReturnType<typeof createFakePrivyApi>;
