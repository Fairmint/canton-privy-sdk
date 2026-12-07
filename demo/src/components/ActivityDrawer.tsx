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
import type { ActivityItem, SimulationState } from "../types";
import { InfoTip } from "./InfoTip";

const TONE_COLOR: Readonly<Record<ActivityItem["tone"], string>> = {
  success: "teal",
  failure: "red",
  neutral: "gray",
};

/** The key that signs for the selected wallet. */
export interface Signer {
  readonly address: string;
  readonly kind: string;
}

/** Everything behind the status button: what just happened, the signer, the simulated ledger, and Reset. */
export function ActivityDrawer({
  activity,
  busy,
  loading,
  onClose,
  onReset,
  opened,
  resetError,
  signer,
  simulated,
  state,
}: {
  readonly activity: readonly ActivityItem[];
  readonly busy: boolean;
  readonly loading: boolean;
  readonly onClose: () => void;
  readonly onReset: () => void;
  readonly opened: boolean;
  /** The last Reset all failed: why. */
  readonly resetError: string | null;
  /** The selected wallet's signer, once there is one. */
  readonly signer: Signer | null;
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
                  {item.detail ? (
                    <Text
                      c="dimmed"
                      size="xs"
                      style={{ overflowWrap: "anywhere" }}
                    >
                      {item.detail}
                    </Text>
                  ) : null}
                </div>
              </Group>
            ))
          )}
        </Section>

        <Section title="Signer">
          {signer ? (
            <DataList labelWidth={90} size="sm">
              <Row label="Address" mono value={signer.address} />
              <Row label="Kind" value={signer.kind} />
            </DataList>
          ) : (
            <Text c="dimmed" size="sm">
              None yet.
            </Text>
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
        </Section>

        <Section title="Parties">
          <List empty={loading ? "Loading…" : "None yet."}>
            {state.parties.map((party) => (
              <div key={party.partyId}>
                <Text size="sm">{party.partyHint}</Text>
                <Text
                  ff="monospace"
                  size="xs"
                  style={{ wordBreak: "break-all" }}
                >
                  {party.partyId}
                </Text>
                <Text c="dimmed" size="xs">
                  {formatTime(party.createdAt)} · {modeLabel(party.controlMode)}
                </Text>
              </div>
            ))}
          </List>
        </Section>

        <Section title="Notes">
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
        {resetError ? (
          <Text c="red" role="alert" size="sm">
            {resetError}
          </Text>
        ) : null}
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
        style={mono ? { wordBreak: "break-all" } : undefined}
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
