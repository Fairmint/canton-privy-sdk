import { Button, Card, Group, Stack, Text, TextInput } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { useEffect, type ReactNode } from "react";

import { short } from "../format";
import type { PrivyAccount } from "../privyWallet";
import type { SimulationParty } from "../types";
import { CardTitle } from "./CardTitle";

/**
 * The hint rule of the playground's backends, also the input's `pattern`. The `-` is escaped: browsers compile
 * `pattern` with the `v` flag, which refuses an unescaped `-` at the end of a class.
 */
const HINT_PATTERN = "[a-z][a-z0-9\\-]{1,31}";

/** The party, and the form that creates one: the same card for the user and the server wallet. */
export function PartyCard({
  account,
  busy,
  disabled,
  error,
  hint,
  info,
  onCreate,
  onHint,
  onReplay,
  party,
  status,
  title,
  working,
}: {
  /** Live Privy's sign-in, or null when there is none to show. */
  readonly account: PrivyAccount | null;
  readonly busy: boolean;
  /** Creating is not possible (no wallet yet, or no server). */
  readonly disabled: boolean;
  /** This card's last request failed: why. */
  readonly error: string | null;
  readonly hint: string;
  readonly info: ReactNode;
  readonly onCreate: () => void;
  readonly onHint: (hint: string) => void;
  /** Replays the last create request, when there is one. */
  readonly onReplay: (() => void) | null;
  readonly party: SimulationParty | undefined;
  /** Why there is no wallet yet (loading, a Privy failure), or null. */
  readonly status: string | null;
  readonly title: string;
  /** This card's request is running (and no dialog is waiting for the user). */
  readonly working: boolean;
}) {
  const [formOpened, form] = useDisclosure(false);
  // A new party closes the form again.
  const { close } = form;
  useEffect(close, [close, party?.partyId]);
  // The sign-in button says what to do when signed out: no status line under it.
  const shownStatus = account && !account.signedIn ? null : status;
  // After a failure, a hint that breaks the rule also says how to fix it.
  const hintProblem =
    error && !new RegExp(`^${HINT_PATTERN}$`, "u").test(hint.trim())
      ? "Use 2 to 32 lowercase letters, digits or hyphens, starting with a letter."
      : null;
  return (
    <Card padding="lg" withBorder>
      <Stack>
        <CardTitle info={info} title={title}>
          {account ? <AccountControl account={account} busy={busy} /> : null}
        </CardTitle>
        {party ? (
          <Group gap="xs" justify="space-between">
            <Text ff="monospace" size="md" style={{ overflowWrap: "anywhere" }}>
              {shortParty(party.partyId)}
            </Text>
            {formOpened ? null : (
              <Button onClick={form.open} size="xs" variant="subtle">
                Create another
              </Button>
            )}
          </Group>
        ) : (
          <div>
            <Text size="md">No party yet</Text>
            {shownStatus ? (
              <Text c="dimmed" size="sm">
                {shownStatus}
              </Text>
            ) : null}
          </div>
        )}
        {!party || formOpened ? (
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
                error={hintProblem}
                label="Party hint"
                maxLength={32}
                onChange={(event) => onHint(event.currentTarget.value)}
                pattern={HINT_PATTERN}
                value={hint}
                w={200}
              />
              <Button
                disabled={busy || disabled}
                loading={working}
                type="submit"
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
                  Replay
                </Button>
              ) : null}
            </Group>
          </form>
        ) : null}
        {error ? (
          <Text c="red" role="alert" size="sm">
            {error}
          </Text>
        ) : null}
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
