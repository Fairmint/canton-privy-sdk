import { useEffect, useState } from "react";

import type { CantonPrivyCip103Provider } from "@fairmint/canton-privy-sdk/browser";

import { noteCommand } from "../server/simulationService.js";

export type RunAction = <T>(
  label: string,
  action: () => Promise<T>,
  detail?: (value: T) => string,
) => Promise<T | undefined>;

interface Call {
  readonly request: string;
  readonly result: unknown;
}

/**
 * The CIP-0103 provider on its own: each button is one `provider.request` call, shown with its JSON result. This is
 * the whole surface a CIP-0103 dApp (and node-sdk's `createWallet`) uses.
 */
export function ProviderPanel({
  busy,
  connecting,
  partyId,
  provider,
  run,
}: {
  readonly busy: boolean;
  /** The party exists and the provider is being (re)built, e.g. after an approval-mode change. */
  readonly connecting: boolean;
  readonly partyId: string | null;
  readonly provider: CantonPrivyCip103Provider | null;
  readonly run: RunAction;
}) {
  const [note, setNote] = useState("This note was signed through the SDK.");
  const [last, setLast] = useState<Call | null>(null);
  const ready = provider !== null && partyId !== null && !busy;

  // A new provider (party, approval mode, key or reset) starts with no call shown.
  useEffect(() => setLast(null), [provider]);

  const call = async (
    label: string,
    request: { readonly method: string; readonly params?: unknown },
  ) => {
    if (!provider) return;
    const text = `provider.request(${JSON.stringify(request, null, 2)})`;
    const result = await run(
      label,
      () => provider.request(request as Parameters<typeof provider.request>[0]),
      () => request.method,
    );
    if (result !== undefined) setLast({ request: text, result });
  };

  const ledgerEnd = { requestMethod: "get", resource: "/v2/state/ledger-end" };

  return (
    <section className={`panel action-panel ${ready ? "" : "panel-muted"}`}>
      <div className="panel-heading">
        <span className="section-number">02</span>
        <div>
          <h2>The CIP-0103 provider</h2>
          <p>
            <code>createCantonPrivyCip103Provider</code> with the user-signed
            wallet: the standard Canton dApp API. Reads go through the backend,
            pinned to your party; a write is prepare, your approval, the
            verified signature, execute.
          </p>
        </div>
      </div>
      {!provider ? (
        <div className="empty-callout">
          {connecting
            ? "Connecting the CIP-0103 provider for your party…"
            : "Create a party first: the provider is connected to it."}
        </div>
      ) : null}
      <div className="call-grid">
        <button
          className="button button-secondary"
          disabled={!ready}
          onClick={() => void call("status", { method: "status" })}
          type="button"
        >
          status
        </button>
        <button
          className="button button-secondary"
          disabled={!ready}
          onClick={() =>
            void call("getPrimaryAccount", { method: "getPrimaryAccount" })
          }
          type="button"
        >
          getPrimaryAccount
        </button>
        <button
          className="button button-secondary"
          disabled={!ready}
          onClick={() =>
            void call("ledgerApi ledger-end", {
              method: "ledgerApi",
              params: ledgerEnd,
            })
          }
          type="button"
        >
          ledgerApi: ledger end
        </button>
        <button
          className="button button-secondary"
          disabled={!ready}
          onClick={() => {
            if (!provider || !partyId) return;
            void run(
              "ledgerApi active contracts",
              async () => {
                const end = (await provider.request({
                  method: "ledgerApi",
                  params: ledgerEnd,
                })) as { offset: number };
                const request = {
                  method: "ledgerApi",
                  params: {
                    requestMethod: "post",
                    resource: "/v2/state/active-contracts",
                    body: {
                      activeAtOffset: end.offset,
                      eventFormat: {
                        filtersByParty: {
                          [partyId]: {
                            cumulative: [
                              {
                                identifierFilter: {
                                  WildcardFilter: {
                                    value: { includeCreatedEventBlob: false },
                                  },
                                },
                              },
                            ],
                          },
                        },
                      },
                    },
                  },
                };
                const result = await provider.request(request);
                setLast({
                  request: `provider.request(${JSON.stringify(request, null, 2)})`,
                  result,
                });
                return result;
              },
              (result) =>
                `${String(Array.isArray(result) ? result.length : 0)} active contracts`,
            );
          }}
          type="button"
        >
          ledgerApi: active contracts
        </button>
      </div>

      <label className="field">
        <span>Custom template: record a note (prepareExecuteAndWait)</span>
        <textarea
          disabled={!ready}
          maxLength={280}
          onChange={(event) => setNote(event.target.value)}
          rows={2}
          value={note}
        />
        <small>
          {note.length}/280 characters. The backend&apos;s rules allow this
          template next to the token-wallet rules.
        </small>
      </label>
      <button
        className="button button-primary"
        disabled={!ready || !note.trim()}
        onClick={() => {
          if (!partyId) return;
          void call("Record a note", {
            method: "prepareExecuteAndWait",
            params: {
              commands: [noteCommand(partyId, note)],
              commandId: crypto.randomUUID(),
            },
          });
        }}
        type="button"
      >
        Prepare note
      </button>

      {last ? (
        <div className="call-output">
          <span>Last call</span>
          <pre>{last.request}</pre>
          <span>Result</span>
          <pre>{JSON.stringify(last.result, null, 2)}</pre>
        </div>
      ) : null}
    </section>
  );
}
