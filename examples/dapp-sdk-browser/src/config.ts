/** The page's settings, from `.env` (see `.env.example`). All public: no secret belongs in a Vite page. */
function required(name: string, value: string | undefined): string {
  if (!value) throw new Error(`Set ${name} in .env (see .env.example).`);
  return value;
}

export const config = {
  privyAppId: required("VITE_PRIVY_APP_ID", import.meta.env.VITE_PRIVY_APP_ID),
} as const;

/** The backend's binding audience and network, as examples/devnet-reference answers them on `GET /api/config`. */
export async function loadBackendContext(signal?: AbortSignal): Promise<{
  readonly audience: string;
  readonly networkId: string;
}> {
  const response = await fetch("/api/config", signal ? { signal } : {});
  if (!response.ok) {
    throw new Error(`/api/config answered ${String(response.status)}.`);
  }
  const answer: unknown = await response.json();
  if (
    typeof answer !== "object" ||
    answer === null ||
    !("audience" in answer) ||
    !("networkId" in answer) ||
    typeof answer.audience !== "string" ||
    typeof answer.networkId !== "string"
  ) {
    throw new Error("/api/config answered no audience and networkId.");
  }
  return { audience: answer.audience, networkId: answer.networkId };
}
