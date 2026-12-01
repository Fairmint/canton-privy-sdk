/** The page's calls to server.ts besides `/api/canton` (which the SDK's fetch transport makes). */

export interface ReferenceConfig {
  readonly networkId: string;
  readonly audience: string;
  readonly privyAppId: string;
  readonly wiring: "wallet-sdk" | "node-sdk";
  /** TODO(H2): H2's Note choice; until then the template and choice the server's NOTE_* variables name, or null. */
  readonly noteChoice: {
    readonly templateId: string;
    readonly choice: string;
  } | null;
}

/** A command built by the server (wallet-sdk), as CIP-0103 `prepareExecuteAndWait` takes it. */
export interface BuiltCommand {
  readonly commands: readonly [Record<string, unknown>];
  readonly disclosedContracts: readonly Record<string, unknown>[];
}

export async function loadConfig(): Promise<ReferenceConfig> {
  const response = await fetch("/api/config");
  if (!response.ok)
    throw new Error(`/api/config answered ${String(response.status)}.`);
  return (await response.json()) as ReferenceConfig;
}

/** POSTs to `/api/build/<route>` with the Privy identity token. */
export async function build<T>(
  route: "tap" | "transfer" | "pending" | "accept",
  body: Readonly<Record<string, string>>,
  headers: Readonly<Record<string, string>>,
): Promise<T> {
  const response = await fetch(`/api/build/${route}`, {
    method: "POST",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const answer = (await response.json().catch(() => ({}))) as {
    error?: unknown;
  };
  if (!response.ok) {
    throw new Error(
      typeof answer.error === "string"
        ? answer.error
        : `/api/build/${route} answered ${String(response.status)}.`,
    );
  }
  return answer as T;
}
