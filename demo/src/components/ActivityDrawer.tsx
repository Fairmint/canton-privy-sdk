import {
  Box,
  Button,
  DataList,
  Divider,
  Drawer,
  Group,
  Stack,
  Text,
} from "@mantine/core";
import type { ReactNode } from "react";

import { formatTime, modeLabel } from "../format";
import type { ActivityItem, OperationSummary, SimulationState } from "../types";
import { InfoTip } from "./InfoTip";

const TONE_COLOR: Readonly<Record<ActivityItem["tone"], string>> = {
  success: "teal",
  warning: "yellow",
  neutral: "red",
};

/** Everything behind the status button: the latest operation, what just happened, the simulated ledger, and Reset. */
export function ActivityDrawer({
  activity,
  busy,
  latest,
  loading,
  onClose,
  onReset,
  opened,
  simulated,
  state,
}: {
  readonly activity: readonly ActivityItem[];
  readonly busy: boolean;
  /** The latest party or note operation of the selected wallet. */
  readonly latest: OperationSummary | null;
  readonly loading: boolean;
  readonly onClose: () => void;
  readonly onReset: () => void;
  readonly opened: boolean;
  /** The simulation runs in the page (static build) rather than on the local server. */
  readonly simulated: boolean;
  readonly state: SimulationState;
}) {
  return (
    <Drawer
      onClose={onClose}
      opened={opened}
      position="right"
      title={<Text fw={600}>Activity</Text>}
    >
      <Stack gap="lg">
        {latest ? (
          <Section title="Latest operation">
            <DataList labelWidth={90} size="sm">
              <Row
                label="Kind"
                value={
                  latest.kind === "party"
                    ? "Party (topology)"
                    : "Transaction (CIP-0103)"
                }
              />
              <Row
                label={latest.kind === "party" ? "Operation" : "Command"}
                mono
                value={latest.reference}
              />
              <Row label="Party" mono value={latest.partyId} />
              <Row label="Outcome" value={latest.outcome} />
              {latest.updateId ? (
                <Row label="Update" mono value={latest.updateId} />
              ) : null}
            </DataList>
          </Section>
        ) : null}

        <Section title="Recent">
          {activity.length === 0 ? (
            <Text c="dimmed" size="sm">
              Nothing yet.
            </Text>
          ) : (
            activity.map((item) => (
              <Group align="flex-start" gap="sm" key={item.id} wrap="nowrap">
                <Box
                  bg={TONE_COLOR[item.tone]}
                  h={8}
                  mt={6}
                  style={{ borderRadius: "50%", flexShrink: 0 }}
                  w={8}
                />
                <div style={{ minWidth: 0 }}>
                  <Text size="sm">{item.title}</Text>
                  <Text
                    c="dimmed"
                    size="xs"
                    style={{ overflowWrap: "anywhere" }}
                  >
                    {item.detail}
                  </Text>
                </div>
              </Group>
            ))
          )}
        </Section>

        <Section
          info={`Only what the ${simulated ? "in-browser simulation" : "local server"} accepted after Ed25519 verification. ${simulated ? "Reloading" : "Restarting the server"} or Reset clears it.`}
          title="Simulated ledger"
        >
          <DataList labelWidth={120} size="sm">
            <Row label="Operations" value={String(state.operationCount)} />
            <Row label="Holdings" value={String(state.tokens.holdings)} />
            <Row label="Mint offers" value={String(state.tokens.mintOffers)} />
            <Row
              label="Transfer offers"
              value={String(state.tokens.transferOffers)}
            />
          </DataList>
          <Text fw={500} mt="xs" size="sm">
            Parties
          </Text>
          <List empty={loading ? "Loading…" : "None yet."}>
            {state.parties.map((party) => (
              <div key={party.partyId}>
                <Text size="sm">{party.partyHint}</Text>
                <Text
                  ff="monospace"
                  size="xs"
                  style={{ overflowWrap: "anywhere" }}
                >
                  {party.partyId}
                </Text>
                <Text c="dimmed" size="xs">
                  {formatTime(party.createdAt)} · {modeLabel(party.controlMode)}
                </Text>
              </div>
            ))}
          </List>
          <Text fw={500} mt="xs" size="sm">
            Notes
          </Text>
          <List empty={loading ? "Loading…" : "None yet."}>
            {state.notes.map((note) => (
              <div key={note.noteId}>
                <Text size="sm">{note.text}</Text>
                <Text c="dimmed" size="xs">
                  {formatTime(note.recordedAt)} · {modeLabel(note.controlMode)}
                </Text>
              </div>
            ))}
          </List>
        </Section>

        <Divider />
        <Group>
          <Button disabled={busy} onClick={onReset} variant="default">
            Reset all
          </Button>
          <InfoTip label="About Reset all">
            Clears every party, contract, signer, challenge and idempotency
            record, and starts a new simulated key. A live Privy wallet stays.
          </InfoTip>
        </Group>
      </Stack>
    </Drawer>
  );
}

function Section({
  children,
  info,
  title,
}: {
  readonly children: ReactNode;
  readonly info?: string;
  readonly title: string;
}) {
  return (
    <Stack gap="xs">
      <Group gap={4}>
        <Text c="dimmed" fw={500} size="xs" tt="uppercase">
          {title}
        </Text>
        {info ? <InfoTip label={`About ${title}`}>{info}</InfoTip> : null}
      </Group>
      {children}
    </Stack>
  );
}

function Row({
  label,
  mono = false,
  value,
}: {
  readonly label: string;
  readonly mono?: boolean;
  readonly value: string;
}) {
  return (
    <DataList.Item>
      <DataList.ItemLabel>{label}</DataList.ItemLabel>
      <DataList.ItemValue
        ff={mono ? "monospace" : "text"}
        miw={0}
        style={{ overflowWrap: "anywhere" }}
      >
        {value}
      </DataList.ItemValue>
    </DataList.Item>
  );
}

function List({
  children,
  empty,
}: {
  readonly children: readonly ReactNode[];
  readonly empty: string;
}) {
  if (children.length === 0) {
    return (
      <Text c="dimmed" size="sm">
        {empty}
      </Text>
    );
  }
  return <Stack gap="xs">{children}</Stack>;
}
