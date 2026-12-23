/**
 * The DevNet reference backend: one HTTP server (node:http) whose `/api/canton` route is the Privy SDK's server
 * (`server.handle(request)`), wired to the participant's Ledger JSON API by DA's wallet-sdk (`LEDGER_CLIENT=wallet-sdk`,
 * the default) or by canton-node-sdk (`LEDGER_CLIENT=node-sdk`). The two `createCantonPrivyServer` calls below differ
 * only in their `ledgerApi` line; scripts/check-wirings.mjs fails CI otherwise.
 *
 * Other routes: `/api/config` (what the page needs to start), `/api/build/*` (CC commands built by wallet-sdk for the
 * page to submit, and the party's active notes; nothing is signed or submitted here), and the built page (`dist/`) when
 * present.
 */
import { readFile } from "node:fs/promises";
import {
  createServer as createHttpServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { extname, join, normalize } from "node:path";
import { argv } from "node:process";
import { fileURLToPath } from "node:url";

import { AuthTokenProvider } from "@canton-network/core-wallet-auth";
import { LedgerProvider } from "@canton-network/wallet-sdk";
import {
  createCantonPrivyServer,
  type CantonLedgerApi,
  type CantonPrivyServer,
} from "@fairmint/canton-privy-sdk/server";
import { PrivyClient } from "@privy-io/node";

import { readPendingTransfers } from "./active-contracts.js";
import { createCommandBuilder, type CommandBuilder } from "./commands.js";
import { readReferenceEnv, type ReferenceEnv } from "./env.js";
import { ledgerApiFor } from "./ledger-clients.js";
import { nodeSdkLedgerApi, nodeSdkLedgerClient } from "./node-sdk-transport.js";
import { readActiveNotes } from "./notes.js";
import {
  callerOwnsParty,
  referencePolicy,
  type ReferenceCaller,
} from "./policy.js";

/** The Privy identity token header the page sends (`useIdentityToken`): it carries the user's linked wallets. */
const IDENTITY_HEADER = "privy-id-token";

/** Verifies the request's Privy identity token; null (401) when it is missing or invalid. */
function privyAuthenticate(
  env: ReferenceEnv,
): (request: Request) => Promise<ReferenceCaller | null> {
  const privy = new PrivyClient({
    appId: env.privyAppId,
    appSecret: env.privyAppSecret,
    ...(env.privyJwtVerificationKey !== undefined
      ? { jwtVerificationKey: env.privyJwtVerificationKey }
      : {}),
  });
  return async (request) => {
    const token = request.headers.get(IDENTITY_HEADER);
    if (!token) return null;
    try {
      const user = await privy.utils().auth().verifyIdentityToken(token);
      return { subject: user.id, identity: user };
    } catch {
      return null;
    }
  };
}

/** The Privy SDK's server for `env.ledgerClient`'s wiring. */
export async function createReferenceServer(
  env: ReferenceEnv,
): Promise<CantonPrivyServer<ReferenceCaller>> {
  // One token source for both wirings: the participant user's OIDC client-credentials token (or LEDGER_TOKEN).
  const accessTokenProvider = new AuthTokenProvider(env.ledgerAuth);
  const baseUrl = env.ledgerApiUrl;
  const token = () => accessTokenProvider.getAccessToken();
  const authenticate = privyAuthenticate(env);
  const policy = referencePolicy(env);
  const synchronizer =
    env.synchronizerId !== undefined
      ? { synchronizerId: env.synchronizerId }
      : {};

  if (env.ledgerClient === "wallet-sdk") {
    // wiring:wallet-sdk:start
    return createCantonPrivyServer<ReferenceCaller>({
      ledgerApi: new LedgerProvider({ baseUrl, accessTokenProvider }),
      userId: env.userId,
      identityProviderId: env.identityProviderId,
      ...synchronizer,
      audience: env.audience,
      networkId: env.networkId,
      secret: env.bindingSecret,
      authenticate,
      policy,
    });
    // wiring:wallet-sdk:end
  }
  const client = nodeSdkLedgerClient({
    network: env.nodeSdkNetwork,
    apiUrl: baseUrl,
    token,
  });
  // wiring:node-sdk:start
  return createCantonPrivyServer<ReferenceCaller>({
    ledgerApi: nodeSdkLedgerApi(client),
    userId: env.userId,
    identityProviderId: env.identityProviderId,
    ...synchronizer,
    audience: env.audience,
    networkId: env.networkId,
    secret: env.bindingSecret,
    authenticate,
    policy,
  });
  // wiring:node-sdk:end
}

const MAX_BUILD_BODY_BYTES = 16 * 1024;

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function readBody(
  message: IncomingMessage,
  limit: number,
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of message) {
    const buffer = chunk as Buffer;
    size += buffer.length;
    if (size > limit) throw new HttpError(413, "Body too large.");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks);
}

/** The node request as a WHATWG `Request` (what `server.handle` takes). */
async function toRequest(
  message: IncomingMessage,
  origin: string,
): Promise<Request> {
  const headers = new Headers();
  for (const [name, value] of Object.entries(message.headers)) {
    if (typeof value === "string") headers.set(name, value);
    else if (Array.isArray(value))
      for (const item of value) headers.append(name, item);
  }
  const method = message.method ?? "GET";
  const body =
    method === "GET" || method === "HEAD"
      ? undefined
      : new Uint8Array(await readBody(message, 16 * 1024 * 1024));
  return new Request(new URL(message.url ?? "/", origin), {
    method,
    headers,
    ...(body !== undefined ? { body } : {}),
  });
}

async function sendResponse(
  response: Response,
  out: ServerResponse,
): Promise<void> {
  out.statusCode = response.status;
  response.headers.forEach((value, name) => out.setHeader(name, value));
  out.end(Buffer.from(await response.arrayBuffer()));
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
    },
  });
}

function stringField(body: unknown, name: string): string {
  const value =
    typeof body === "object" && body !== null
      ? (body as Record<string, unknown>)[name]
      : undefined;
  if (typeof value !== "string" || value.length === 0 || value.length > 512) {
    throw new HttpError(400, `${name} is required.`);
  }
  return value;
}

/**
 * `/api/build/*`: CC commands for the page to submit, built by wallet-sdk, the party's pending transfers, and its
 * active notes (the Note the page's `Note_Edit` names). Authenticated like `/api/canton`, and only for the caller's own
 * parties (a party of one of the user's linked Privy `canton` wallets).
 */
async function handleBuild(
  request: Request,
  route: string,
  authenticate: (request: Request) => Promise<ReferenceCaller | null>,
  builder: CommandBuilder,
  ledgerApi: CantonLedgerApi,
): Promise<Response> {
  if (request.method !== "POST") return json(405, { error: "POST only." });
  const caller = await authenticate(request);
  if (caller === null) return json(401, { error: "Sign in with Privy." });
  const raw = new TextDecoder().decode(await request.arrayBuffer());
  if (raw.length > MAX_BUILD_BODY_BYTES)
    throw new HttpError(413, "Body too large.");
  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    throw new HttpError(400, "The body must be JSON.");
  }
  const own = (name: string) => {
    const partyId = stringField(body, name);
    if (!callerOwnsParty(caller, partyId)) {
      throw new HttpError(403, `${name} is not one of your parties.`);
    }
    return partyId;
  };
  switch (route) {
    case "tap":
      return json(
        200,
        await builder.tap(own("partyId"), stringField(body, "amount")),
      );
    case "transfer":
      return json(
        200,
        await builder.transfer({
          sender: own("sender"),
          recipient: stringField(body, "recipient"),
          amount: stringField(body, "amount"),
        }),
      );
    case "pending":
      return json(200, {
        pending: await readPendingTransfers(ledgerApi, own("partyId")),
      });
    case "accept":
      own("partyId");
      return json(
        200,
        await builder.accept(stringField(body, "transferInstructionCid")),
      );
    case "notes":
      return json(200, await readActiveNotes(ledgerApi, own("partyId")));
    default:
      return json(404, { error: "Unknown route." });
  }
}

const STATIC_TYPES: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript",
  ".css": "text/css",
  ".svg": "image/svg+xml",
  ".json": "application/json",
};

/** The built page (`npm run build:page`), when there is one; the Vite dev server serves it otherwise. */
async function serveStatic(pathname: string): Promise<Response> {
  const root = fileURLToPath(new URL("./dist/", import.meta.url));
  const relative = normalize(
    pathname === "/" ? "/index.html" : pathname,
  ).replace(/^(\.\.[/\\])+/u, "");
  const file = join(root, relative);
  if (!file.startsWith(root)) return json(404, { error: "Not found." });
  try {
    return new Response(await readFile(file), {
      headers: {
        "content-type":
          STATIC_TYPES[extname(file)] ?? "application/octet-stream",
      },
    });
  } catch {
    return json(404, {
      error: "Not found. Run npm run dev:page (or npm run build:page).",
    });
  }
}

/** Starts the HTTP server on `env.port`. */
export async function startReferenceServer(
  env: ReferenceEnv,
): Promise<() => Promise<void>> {
  const server = await createReferenceServer(env);
  const builder = createCommandBuilder(env);
  const ledgerApi = ledgerApiFor(env, env.ledgerClient);
  const authenticate = privyAuthenticate(env);
  const origin = `http://localhost:${String(env.port)}`;
  const config = {
    networkId: env.networkId,
    audience: env.audience,
    privyAppId: env.privyAppId,
    wiring: env.ledgerClient,
  };

  const http = createHttpServer((message, out) => {
    void (async () => {
      try {
        const request = await toRequest(message, origin);
        const { pathname } = new URL(request.url);
        let response: Response;
        if (pathname === "/api/canton") {
          response = await server.handle(request);
        } else if (pathname === "/api/config") {
          response = json(200, config);
        } else if (pathname.startsWith("/api/build/")) {
          response = await handleBuild(
            request,
            pathname.slice("/api/build/".length),
            authenticate,
            builder,
            ledgerApi,
          );
        } else if (request.method === "GET") {
          response = await serveStatic(pathname);
        } else {
          response = json(404, { error: "Not found." });
        }
        await sendResponse(response, out);
      } catch (error) {
        // Never echo the cause: it may name parties, contracts or URLs.
        const status = error instanceof HttpError ? error.status : 500;
        const message =
          error instanceof HttpError ? error.message : "The request failed.";
        if (!(error instanceof HttpError))
          console.error(
            "request failed:",
            error instanceof Error ? error.name : "error",
          );
        await sendResponse(json(status, { error: message }), out).catch(() =>
          out.destroy(),
        );
      }
    })();
  });
  await new Promise<void>((resolve) => http.listen(env.port, resolve));
  console.log(`devnet-reference (${env.ledgerClient} wiring) on ${origin}`);
  return () =>
    new Promise<void>((resolve, reject) =>
      http.close((error) => (error ? reject(error) : resolve())),
    );
}

if (argv[1] !== undefined && fileURLToPath(import.meta.url) === argv[1]) {
  await startReferenceServer(readReferenceEnv());
}
