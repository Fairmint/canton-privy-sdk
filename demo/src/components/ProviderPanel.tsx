import {
  Button,
  Card,
  Code,
  Group,
  ScrollArea,
  Stack,
  Text,
  Textarea,
} from "@mantine/core";
import { useEffect, useState } from "react";

import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";

import { noteCommand } from "../../server/simulationService.js";
import { CardTitle } from "./CardTitle";

export type RunAction = <T>(
  label: string,
  action: () => Promise<T>,
  detail?: (value: T) => string,
) => Promise<T | undefined>;

interface Call {
  readonly request: string;
  readonly result: unknown;
}

const LEDGER_END = { requestMethod: "get", resource: "/v2/state/ledger-end" };

/**
 * The CIP-0103 provider on its own: each button is one `provider.request` call, shown with its JSON result. This is
 * the whole surface a CIP-0103 dApp (and node-sdk's `createWallet`) uses.
 */
export function ProviderPanel({
  busy,
  connectError,
  error,
  onReconnect,
  partyId,
  provider,
  run,
}: {
  readonly busy: boolean;
  /** The provider could not connect: why. */
  readonly connectError: string | null;
  /** This card's last call failed: why. */
  readonly error: string | null;
  /** Connects again after a failed connection. */
  readonly onReconnect: () => void;
  readonly partyId: string | null;
  readonly provider: Cip103Provider | null;
  readonly run: RunAction;
}) {
  const [note, setNote] = useState("This note was signed through the SDK.");
  const [last, setLast] = useState<Call | null>(null);
  const ready = provider !== null && partyId !== null && !busy;

  // A new provider (party, approval mode, key or reset) starts with no call shown.
  useEffect(() => setLast(null), [provider]);

  /** One `provider.request`, shown with its result. */
  const call = async (
    label: string,
    request: { readonly method: string; readonly params?: unknown },
  ) => {
    if (!provider) return;
    const text = `provider.request(${JSON.stringify(request, null, 2)})`;
    const result = await run(
      label,
      () => provider.request(request as Parameters<typeof provider.request>[0]),
      () => "",
    );
    if (result !== undefined) setLast({ request: text, result });
  };

  /** Reads the ledger end, then every active contract of the party at that offset. */
  const activeContracts = () => {
    if (!provider || !partyId) return;
    void run(
      "ledgerApi active contracts",
      async () => {
        const end = (await provider.request({
          method: "ledgerApi",
          params: LEDGER_END,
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
  };

  return (
    <Card padding="lg" withBorder>
      <Stack>
        <CardTitle
          info={
            <>
              <code>createCantonPrivyProvider</code> over the user wallet: the
              standard Canton dApp API. Reads go through the backend, pinned to
              your party. A write (Sign note: a custom template the
              backend&apos;s rules allow) is prepare, your approval,
              Privy&apos;s signature, execute.
            </>
          }
          title="CIP-0103 provider"
        />
        {!provider ? (
          connectError ? (
            <Group gap="xs">
              <Text c="red" role="alert" size="sm">
                Could not connect: {connectError}
              </Text>
              <Button onClick={onReconnect} size="xs" variant="default">
                Try again
              </Button>
            </Group>
          ) : (
            <Text c="dimmed" size="sm">
              Connecting…
            </Text>
          )
        ) : (
          <>
            <Group gap="xs">
              <Button
                disabled={!ready}
                onClick={() => void call("status", { method: "status" })}
                size="xs"
                variant="default"
              >
                status
              </Button>
              <Button
                disabled={!ready}
                onClick={() =>
                  void call("getPrimaryAccount", {
                    method: "getPrimaryAccount",
                  })
                }
                size="xs"
                variant="default"
              >
                getPrimaryAccount
              </Button>
              <Button
                disabled={!ready}
                onClick={() =>
                  void call("ledgerApi ledger-end", {
                    method: "ledgerApi",
                    params: LEDGER_END,
                  })
                }
                size="xs"
                variant="default"
              >
                Ledger end
              </Button>
              <Button
                disabled={!ready}
                onClick={activeContracts}
                size="xs"
                variant="default"
              >
                Active contracts
              </Button>
            </Group>
            <Textarea
              description={`${String(note.length)}/280`}
              disabled={!ready}
              inputWrapperOrder={["label", "input", "description"]}
              label="Note"
              maxLength={280}
              onChange={(event) => setNote(event.currentTarget.value)}
              rows={2}
              value={note}
            />
            <Group>
              <Button
                disabled={!ready || !note.trim()}
                onClick={() => {
                  if (!partyId) return;
                  void call("Sign note", {
                    method: "prepareExecuteAndWait",
                    params: {
                      commands: [noteCommand(partyId, note)],
                      commandId: crypto.randomUUID(),
                    },
                  });
                }}
                variant="default"
              >
                Sign note
              </Button>
            </Group>
            {error ? (
              <Text c="red" role="alert" size="sm">
                {error}
              </Text>
            ) : null}
            {last ? (
              <>
                <JsonBlock label="Request" text={last.request} />
                <JsonBlock
                  label="Result"
                  text={JSON.stringify(last.result, null, 2)}
                />
              </>
            ) : null}
          </>
        )}
      </Stack>
    </Card>
  );
}

function JsonBlock({
  label,
  text,
}: {
  readonly label: string;
  readonly text: string;
}) {
  return (
    <div>
      <Text c="dimmed" mb={4} size="xs">
        {label}
      </Text>
      <ScrollArea.Autosize mah={220}>
        <Code block>{text}</Code>
      </ScrollArea.Autosize>
    </div>
  );
}
