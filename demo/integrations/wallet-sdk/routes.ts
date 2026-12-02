/**
 * The wallet-sdk path's HTTP routes over its app server (`server.ts`): what the local server mounts, and what the
 * static build answers in the page. Fetch API in and out. Every body is checked here: the page is not trusted. A real
 * app also authenticates the caller and checks that each action's parties are the signed-in user's.
 */
import type {
  WalletSdkAction,
  WalletSdkAppApi,
  WalletSdkOwnershipProof,
} from "./server.js";

export const WALLET_SDK_ROUTES = "/api/wallet-sdk";

export function createWalletSdkRoutes(
  app: WalletSdkAppApi,
): (request: Request) => Promise<Response | null> {
  return async (request) => {
    const { pathname } = new URL(request.url);
    if (
      request.method !== "POST" ||
      !pathname.startsWith(`${WALLET_SDK_ROUTES}/`)
    ) {
      return null;
    }
    const body: unknown = await request.json().catch(() => null);
    if (!isRecord(body)) return badRequest("The body must be a JSON object.");
    switch (pathname.slice(WALLET_SDK_ROUTES.length)) {
      case "/state":
        return typeof body["partyId"] === "string"
          ? Response.json(await app.state(body["partyId"]))
          : badRequest("partyId must be a string.");
      case "/build": {
        const action = readAction(body["action"]);
        return action
          ? Response.json(await app.build(action))
          : badRequest(
              "action is not a transfer, accept, withdraw, reject or acceptMint.",
            );
      }
      case "/ownership/challenge":
        return typeof body["partyId"] === "string"
          ? Response.json({
              challenge: await app.ownershipChallenge(body["partyId"]),
            })
          : badRequest("partyId must be a string.");
      case "/ownership/verify": {
        const proof = readProof(body["proof"]);
        return typeof body["nonce"] === "string" && proof
          ? Response.json(await app.verifyOwnership(body["nonce"], proof))
          : badRequest(
              "nonce must be a string and proof an object of strings.",
            );
      }
      default:
        return null;
    }
  };
}

function readAction(value: unknown): WalletSdkAction | null {
  if (!isRecord(value)) return null;
  const text = (key: string) =>
    typeof value[key] === "string" ? value[key] : null;
  switch (value["kind"]) {
    case "transfer": {
      const [sender, receiver, amount, memo] = [
        text("sender"),
        text("receiver"),
        text("amount"),
        text("memo"),
      ];
      return sender !== null &&
        receiver !== null &&
        amount !== null &&
        memo !== null
        ? { kind: "transfer", sender, receiver, amount, memo }
        : null;
    }
    case "accept":
    case "withdraw":
    case "reject": {
      const cid = text("transferInstructionCid");
      return cid !== null
        ? { kind: value["kind"], transferInstructionCid: cid }
        : null;
    }
    case "acceptMint": {
      const cid = text("cid");
      return cid !== null ? { kind: "acceptMint", cid } : null;
    }
    default:
      return null;
  }
}

function readProof(value: unknown): WalletSdkOwnershipProof | null {
  if (!isRecord(value)) return null;
  const { partyId, message, signature, publicKey } = value;
  return typeof partyId === "string" &&
    typeof message === "string" &&
    typeof signature === "string" &&
    typeof publicKey === "string"
    ? { partyId, message, signature, publicKey }
    : null;
}

function badRequest(error: string): Response {
  return Response.json({ error }, { status: 400 });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
