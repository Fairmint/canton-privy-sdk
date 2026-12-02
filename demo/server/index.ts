import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { extname, resolve, sep } from "node:path";

import {
  isCantonPrivyError,
  toSafeCantonPrivyError,
} from "@fairmint/canton-privy-sdk";
import { createServer as createViteServer, type ViteDevServer } from "vite";

import { createLocalApi } from "./api.js";
import { SimulationRuntime } from "./runtime.js";
import { installSimulatedNetwork } from "./simulatedNetwork.js";
import {
  SimulationHttpError,
  decodeSimulationPathname,
} from "./simulationService.js";

const root = process.cwd();
const production = process.argv.includes("--production");
const port = Number.parseInt(process.env.PORT ?? "5173", 10);
const runtime = new SimulationRuntime();
// The simulated participant and registry answer at their fixed URLs (a real app installs nothing).
installSimulatedNetwork(() => runtime.ledger);
const api = createLocalApi(runtime);
let vite: ViteDevServer | null = null;

if (!production) {
  vite = await createViteServer({
    root,
    configFile: resolve(root, "vite.config.ts"),
    server: { middlewareMode: true },
    appType: "spa",
  });
}

const server = createServer(async (request, response) => {
  try {
    if (request.url?.startsWith("/api/")) {
      await handleApi(request, response);
      return;
    }
    if (vite) {
      vite.middlewares(request, response, (error: unknown) => {
        if (error) sendError(response, error);
      });
      return;
    }
    await serveBuiltApp(request, response);
  } catch (error) {
    sendError(response, error);
  }
});

server.listen(port, "127.0.0.1", () => {
  process.stdout.write(
    `Local-only Canton + Privy simulation: http://127.0.0.1:${String(port)}\n`,
  );
});

/** Node's request to the Fetch API and back: `createLocalApi` answers it. */
async function handleApi(
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  const method = request.method ?? "GET";
  const headers = new Headers();
  for (let i = 0; i < request.rawHeaders.length; i += 2) {
    headers.append(request.rawHeaders[i]!, request.rawHeaders[i + 1]!);
  }
  const body =
    method === "GET" || method === "HEAD" ? undefined : await readBody(request);
  const answer = await api(
    new Request(
      new URL(
        request.url ?? "/",
        `http://${request.headers.host ?? "127.0.0.1"}`,
      ),
      { method, headers, ...(body ? { body: body.toString("utf8") } : {}) },
    ),
  );
  response.writeHead(answer.status, Object.fromEntries(answer.headers));
  response.end(Buffer.from(await answer.arrayBuffer()));
}

async function readBody(request: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += buffer.length;
    if (length > 64 * 1024) {
      throw new SimulationHttpError(413, "The request body is too large.");
    }
    chunks.push(buffer);
  }
  return Buffer.concat(chunks);
}

function sendJson(
  response: ServerResponse,
  status: number,
  value: unknown,
): void {
  if (response.headersSent) return;
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  response.end(JSON.stringify(value));
}

function sendError(response: ServerResponse, error: unknown): void {
  if (response.headersSent) {
    response.end();
    return;
  }
  if (error instanceof SimulationHttpError) {
    sendJson(response, error.status, { error: error.message });
    return;
  }
  if (isCantonPrivyError(error)) {
    sendJson(response, error.retryable ? 503 : 400, {
      error: error.message,
      details: toSafeCantonPrivyError(error),
    });
    return;
  }
  console.error(error);
  sendJson(response, 500, {
    error: "The local simulation server failed unexpectedly.",
  });
}

async function serveBuiltApp(
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  const dist = resolve(root, "dist");
  const pathname = decodeSimulationPathname(request.url);
  const requested = pathname === "/" ? "index.html" : pathname.slice(1);
  let file = resolve(dist, requested);
  if (file !== dist && !file.startsWith(`${dist}${sep}`)) {
    throw new SimulationHttpError(404, "File not found.");
  }
  try {
    const details = await stat(file);
    if (!details.isFile()) throw new Error("Not a file.");
  } catch {
    file = resolve(dist, "index.html");
  }
  response.writeHead(200, {
    "content-type": contentType(extname(file)),
    "cache-control": file.endsWith("index.html")
      ? "no-store"
      : "public, max-age=31536000, immutable",
  });
  createReadStream(file).pipe(response);
}

function contentType(extension: string): string {
  return (
    {
      ".css": "text/css; charset=utf-8",
      ".html": "text/html; charset=utf-8",
      ".js": "text/javascript; charset=utf-8",
      ".json": "application/json; charset=utf-8",
      ".svg": "image/svg+xml",
    }[extension] ?? "application/octet-stream"
  );
}
