/**
 * The simulated participant's Ledger JSON API, at a fixed URL, for clients that talk HTTP to a participant (DA
 * wallet-sdk's `LedgerProvider` on the wallet-sdk path's app server). It serves only what those reads need, over the
 * same `SimulationLedger` the CIP-0103 backend uses: the version, the authenticated user, the connected synchronizer,
 * the ledger end and the unpaged active contracts. Like Canton 3.5 and later, a POST to the paged ACS is 405. There is
 * no command submission here: every write goes through the user's CIP-0103 provider. Plain Fetch API; browser-safe,
 * and imports neither SDK.
 */
import { SIM_SYNCHRONIZER_ID } from "./simulatedRegistry.js";
import type { SimulationLedger } from "./simulationService.js";

/** The simulated participant's Ledger JSON API origin: the participant's own URL, in a real app. */
export const SIM_PARTICIPANT_URL = "https://participant.simulated.invalid";
/** The participant user the app server reads as; the simulated participant accepts any bearer token. */
export const SIM_PARTICIPANT_USER = "simulation-app-user";
/**
 * The static token the app server sends: an unsigned JWT for `SIM_PARTICIPANT_USER` with no expiry (DA's
 * `AuthTokenProvider` refuses anything that does not decode as a JWT). A real app gets a token from its identity
 * provider.
 */
export const SIM_PARTICIPANT_TOKEN = [
  { alg: "none", typ: "JWT" },
  { sub: SIM_PARTICIPANT_USER, aud: "simulated-participant" },
]
  .map((part) =>
    btoa(JSON.stringify(part))
      .replace(/=+$/u, "")
      .replace(/\+/gu, "-")
      .replace(/\//gu, "_"),
  )
  .concat("")
  .join(".");

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export async function handleSimulatedParticipant(
  ledger: SimulationLedger,
  request: Request,
): Promise<Response> {
  const url = new URL(request.url);
  if (url.origin !== SIM_PARTICIPANT_URL) {
    return json(404, { code: "NOT_FOUND", cause: "not the participant" });
  }
  const route = `${request.method} ${url.pathname}`;
  switch (route) {
    case "GET /v2/version":
      return json(200, { version: "3.6.4", features: {} });
    case "GET /v2/authenticated-user":
      return json(200, {
        user: {
          id: SIM_PARTICIPANT_USER,
          primaryParty: "",
          isDeactivated: false,
          identityProviderId: "",
        },
      });
    case "GET /v2/state/connected-synchronizers":
      return json(200, {
        connectedSynchronizers: [
          {
            synchronizerAlias: "simulation",
            synchronizerId: SIM_SYNCHRONIZER_ID,
            permission: "PARTICIPANT_PERMISSION_SUBMISSION",
          },
        ],
      });
    case "GET /v2/state/ledger-end":
      return json(
        200,
        await ledger.transactions.read({
          requestMethod: "get",
          resource: "/v2/state/ledger-end",
        }),
      );
    case "POST /v2/state/active-contracts": {
      const body: unknown = await request.json().catch(() => null);
      if (!isRecord(body)) {
        return json(400, { code: "INVALID_ARGUMENT", cause: "no body" });
      }
      return json(
        200,
        await ledger.transactions.read({
          requestMethod: "post",
          resource: "/v2/state/active-contracts",
          body,
        }),
      );
    }
    case "POST /v2/state/active-contracts-page":
      return json(405, { code: "METHOD_NOT_ALLOWED", cause: "GET only" });
    default:
      return json(404, {
        code: "NOT_FOUND",
        cause: `${route} is not simulated`,
      });
  }
}
