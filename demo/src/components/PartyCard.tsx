import { Button, Card, Group, Stack, Text, TextInput } from "@mantine/core";
import type { ReactNode } from "react";

import { short } from "../format";
import type { PrivyAccount } from "../privyWallet";
import type { SimulationParty } from "../types";
import { CardTitle } from "./CardTitle";

/** The signer, its party, and the form that creates one: the same card for the user and the server wallet. */
export function PartyCard({
  account,
  busy,
  disabled,
  hint,
  info,
  onCreate,
  onHint,
  onReplay,
  party,
  signer,
  title,
  working,
}: {
  /** Live Privy's sign-in, or null when there is none to show. */
  readonly account: PrivyAccount | null;
  readonly busy: boolean;
  /** Creating is not possible (no wallet yet, or no server). */
  readonly disabled: boolean;
  readonly hint: string;
  readonly info: ReactNode;
  readonly onCreate: () => void;
  readonly onHint: (hint: string) => void;
  /** Replays the last create request, when there is one. */
  readonly onReplay: (() => void) | null;
  readonly party: SimulationParty | undefined;
  /** The signer's address and kind, or what to show while there is none. */
  readonly signer: string;
  readonly title: string;
  /** This card's request is running (and no dialog is waiting for the user). */
  readonly working: boolean;
}) {
  return (
    <Card padding="lg" withBorder>
      <Stack>
        <CardTitle info={info} title={title}>
          {account ? <AccountControl account={account} busy={busy} /> : null}
        </CardTitle>
        <div>
          {party ? (
            <Text ff="monospace" size="md" style={{ overflowWrap: "anywhere" }}>
              {shortParty(party.partyId)}
            </Text>
          ) : (
            <Text size="md">No party yet</Text>
          )}
          <Text c="dimmed" size="sm">
            {signer}
          </Text>
        </div>
        <form
          noValidate
          onSubmit={(event) => {
            event.preventDefault();
            onCreate();
          }}
        >
          <Group align="flex-end" gap="xs">
            <TextInput
              autoComplete="off"
              disabled={busy}
              label="Party hint"
              maxLength={32}
              onChange={(event) => onHint(event.currentTarget.value)}
              pattern="[a-z][a-z0-9-]{1,31}"
              value={hint}
              w={200}
            />
            <Button
              disabled={busy || disabled}
              loading={working}
              type="submit"
              variant={party ? "default" : "filled"}
            >
              Create party
            </Button>
            {onReplay ? (
              <Button
                disabled={busy}
                onClick={onReplay}
                type="button"
                variant="subtle"
              >
                Replay request
              </Button>
            ) : null}
          </Group>
        </form>
      </Stack>
    </Card>
  );
}

/** Live Privy's sign-in: Privy's own login modal (email), and sign-out. */
function AccountControl({
  account,
  busy,
}: {
  readonly account: PrivyAccount;
  readonly busy: boolean;
}) {
  if (!account.signedIn) {
    return (
      <Button
        disabled={busy || !account.ready}
        onClick={account.login}
        size="xs"
      >
        Sign in (Privy)
      </Button>
    );
  }
  return (
    <Group gap="xs" wrap="nowrap">
      <Text c="dimmed" size="sm" truncate maw={180}>
        {account.label}
      </Text>
      <Button
        disabled={busy}
        onClick={() => void account.logout()}
        size="xs"
        variant="subtle"
      >
        Sign out
      </Button>
    </Group>
  );
}

/** `hint::1220ab…cdef`: the hint in full, the namespace fingerprint shortened. */
function shortParty(partyId: string): string {
  const [hint, fingerprint] = partyId.split("::");
  return fingerprint
    ? `${hint}::${short(fingerprint, 15)}`
    : short(partyId, 30);
}
