import {
  Alert,
  Anchor,
  Badge,
  Button,
  Card,
  Code,
  Container,
  Group,
  Loader,
  SegmentedControl,
  Stack,
  Tabs,
  Text,
  Textarea,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import { useCallback, useEffect, useMemo, useState } from "react";

import { encodeCantonPublicKey } from "@fairmint/canton-protocol/party";
import {
  createCantonPrivyProvider,
  onboardCantonPrivyParty,
  type Cip103Provider,
} from "@fairmint/canton-privy-sdk/browser";

import { SIMULATION_NETWORK_ID } from "../server/simulationService.js";
import { SIMULATION_AUDIENCE } from "./api";
import { createDemoBackend } from "./backend";
import { ActivityDrawer } from "./components/ActivityDrawer";
import { AppConfirmDialog } from "./components/AppConfirmDialog";
import { CardTitle } from "./components/CardTitle";
import { CodePanel } from "./components/CodePanel";
import { InfoTip } from "./components/InfoTip";
import { PartyCard } from "./components/PartyCard";
import { ProviderPanel, type RunAction } from "./components/ProviderPanel";
import { TokenWalletPanel } from "./components/TokenWalletPanel";
import { describeError } from "./errors";
import { modeLabel, plural, short } from "./format";
import { useSdkChoice } from "./sdkChoice";
import {
  SDK_IDS,
  SDK_LABELS,
  type SdkId,
} from "../integrations/tokenWallet.js";
import type {
  ActivityItem,
  ControlMode,
  ManagedOperationResult,
  OperationSummary,
  SimulationState,
} from "./types";
import { privyModeHref, type PrivyMode } from "./privyMode";
import type { UsePrivyWallet } from "./privyWallet";

type ReplayAction =
  | {
      readonly action: "create-party";
      readonly mode: ControlMode;
      readonly requestId: string;
      readonly partyHint: string;
    }
  | {
      readonly action: "record-note";
      readonly mode: "managed";
      readonly requestId: string;
      readonly partyId: string;
      readonly note: string;
    };

interface LatestResult {
  readonly mode: ControlMode;
  readonly operation: OperationSummary;
}

/** The CIP-0103 provider for one party, key and simulation generation. */
interface Connection {
  readonly partyId: string;
  readonly provider: Cip103Provider;
}

const REPO_URL = "https://github.com/Fairmint/canton-privy-sdk";

const emptyState: SimulationState = {
  simulationOnly: true,
  parties: [],
  notes: [],
  operationCount: 0,
  tokens: { holdings: 0, mintOffers: 0, transferOffers: 0 },
};

export function App({
  liveAvailable,
  privyMode,
  usePrivyWallet,
}: {
  /** Whether this build has a Privy app ID, so the page can switch to live Privy. */
  readonly liveAvailable: boolean;
  readonly privyMode: PrivyMode;
  /** `useLivePrivyWallet` or `useSimulatedPrivyWallet`: the only part that differs between the modes. */
  readonly usePrivyWallet: UsePrivyWallet;
}) {
  const live = privyMode === "live";
  const backend = useMemo(() => createDemoBackend(), []);
  const [mode, setMode] = useState<ControlMode>("browser");
  const [activity, setActivity] = useState<readonly ActivityItem[]>([]);

  const addActivity = useCallback(
    (title: string, detail: string, tone: ActivityItem["tone"] = "success") => {
      setActivity((items) =>
        [{ id: crypto.randomUUID(), title, detail, tone }, ...items].slice(
          0,
          10,
        ),
      );
    },
    [],
  );

  const wallet = usePrivyWallet({
    onSilentSign: () =>
      addActivity(
        "Privy signed the hash",
        "Privy raw-signed the hash with no UI of its own — the only consent was your app's dialog.",
        "warning",
      ),
  });
  const [browserHint, setBrowserHint] = useState("browser-party");
  const [managedHint, setManagedHint] = useState("managed-party");
  const [note, setNote] = useState("This note was signed through the SDK.");
  const [state, setState] = useState<SimulationState>(emptyState);
  const [busy, setBusy] = useState(false);
  const [loadingState, setLoadingState] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [latest, setLatest] = useState<LatestResult | null>(null);
  const [lastAction, setLastAction] = useState<ReplayAction | null>(null);
  const [managedSigner, setManagedSigner] = useState<
    ManagedOperationResult["signer"] | null
  >(null);
  const [generation, setGeneration] = useState(backend.generation);
  const [connection, setConnection] = useState<Connection | null>(null);
  const [sdk, setSdk] = useSdkChoice();
  const [drawerOpened, drawer] = useDisclosure(false);

  const refreshState = useCallback(async () => {
    setState(await backend.getSimulationState());
  }, [backend]);

  useEffect(() => {
    void refreshState()
      .catch((cause: unknown) => setError(describeError(cause)))
      .finally(() => setLoadingState(false));
  }, [refreshState]);

  // The browser party is the one whose key is the current wallet's (a rotated key has no party yet).
  const browserParty = useMemo(() => {
    if (!wallet.publicKeyDer) return undefined;
    const key = encodeCantonPublicKey(wallet.publicKeyDer);
    return [...state.parties]
      .reverse()
      .find(
        (party) =>
          party.controlMode === "browser" && party.publicKeyDer === key,
      );
  }, [state.parties, wallet.publicKeyDer]);
  const managedParty = useMemo(
    () =>
      [...state.parties]
        .reverse()
        .find((party) => party.controlMode === "managed"),
    [state.parties],
  );
  const activeParty = mode === "browser" ? browserParty : managedParty;
  const browserPartyId = browserParty?.partyId ?? null;

  // The CIP-0103 provider, rebuilt for each party, key and reset.
  useEffect(() => {
    setConnection(null);
    const userWallet = wallet.wallet;
    if (!userWallet || !browserPartyId) return;
    let live = true;
    void createCantonPrivyProvider({
      wallet: userWallet,
      audience: SIMULATION_AUDIENCE,
      partyId: browserPartyId,
      networkId: SIMULATION_NETWORK_ID,
      transport: backend.client,
    }).then(
      (provider) => {
        if (!live) return;
        setConnection({
          partyId: browserPartyId,
          provider,
        });
      },
      (cause: unknown) => {
        if (live) setError(describeError(cause));
      },
    );
    return () => {
      live = false;
    };
  }, [backend, browserPartyId, generation, wallet.wallet]);

  /** Runs one page action: busy while it runs, its outcome in the activity list, the server state refreshed. */
  const run: RunAction = useCallback(
    async (label, action, detail) => {
      setBusy(true);
      setError(null);
      try {
        const value = await action();
        addActivity(label, detail ? detail(value) : "Done.");
        return value;
      } catch (cause) {
        const message = describeError(cause);
        setError(message);
        addActivity(label, message, "neutral");
        return undefined;
      } finally {
        // Still busy while the state refreshes, so a Reset or another action cannot start and then be overwritten
        // by this older snapshot.
        await refreshState().catch(() => undefined);
        setBusy(false);
      }
    },
    [addActivity, refreshState],
  );

  const runAction = useCallback(
    async (action: ReplayAction, replay: boolean) => {
      setBusy(true);
      setError(null);
      try {
        let result: LatestResult;
        if (action.mode === "browser") {
          const userWallet = wallet.wallet;
          if (!userWallet) {
            throw new Error(
              wallet.status ?? "The Privy canton wallet is not ready.",
            );
          }
          // The one call outside CIP-0103: the backend prepares the topology, the user approves it in the app's dialog,
          // Privy raw-signs its multi-hash.
          const party = await onboardCantonPrivyParty({
            wallet: userWallet,
            audience: SIMULATION_AUDIENCE,
            transport: backend.client,
            requestId: action.requestId,
            partyHint: action.partyHint,
          });
          result = {
            mode: "browser",
            operation: {
              kind: "party",
              partyId: party.partyId,
              // A recovered party was found on the ledger: nothing was signed, so there is no receipt.
              reference: party.recovered
                ? party.partyId
                : party.receipt.operationId,
              outcome: party.outcome,
            },
          };
        } else {
          if (!backend.managed) {
            throw new Error(
              "Managed wallets are server-only: run the local server (npm --prefix demo run dev) to try them.",
            );
          }
          const managed =
            action.action === "create-party"
              ? await backend.managed.createManagedParty({
                  requestId: action.requestId,
                  partyHint: action.partyHint,
                })
              : await backend.managed.recordManagedNote({
                  requestId: action.requestId,
                  partyId: action.partyId,
                  note: action.note,
                });
          setManagedSigner(managed.signer);
          result = { mode: "managed", operation: managed.operation };
        }
        setLatest(result);
        setLastAction(action);
        await refreshState();
        addActivity(
          replay ? "Replay answered" : labelFor(action.action),
          replay
            ? `${short(result.operation.reference)} · ${result.operation.outcome}${result.operation.updateId ? ` (${result.operation.updateId})` : ""}`
            : `${modeLabel(action.mode)} · ${result.operation.outcome}`,
        );
      } catch (cause) {
        const message = describeError(cause);
        setError(message);
        addActivity(
          action.action === "create-party" ? "Create party" : "Sign note",
          message,
          "neutral",
        );
      } finally {
        setBusy(false);
      }
    },
    [addActivity, backend, refreshState, wallet.wallet],
  );

  const handleCreateParty = () => {
    // The SDK refuses a hint with surrounding whitespace rather than trimming it: the form trims what the user typed.
    const partyHint = (mode === "browser" ? browserHint : managedHint).trim();
    void runAction(
      {
        action: "create-party",
        mode,
        requestId: crypto.randomUUID(),
        partyHint,
      },
      false,
    );
  };

  const handleRecordManagedNote = () => {
    if (!managedParty) return;
    void runAction(
      {
        action: "record-note",
        mode: "managed",
        requestId: crypto.randomUUID(),
        partyId: managedParty.partyId,
        note,
      },
      false,
    );
  };

  const handleReset = async () => {
    setBusy(true);
    setError(null);
    try {
      // Bumps the generation first, so the provider is rebuilt for the new simulation.
      const next = await backend.resetSimulation();
      await wallet.rotate();
      setState(next);
      setLatest(null);
      setLastAction(null);
      setManagedSigner(null);
      setActivity([]);
      addActivity(
        "Simulation reset",
        "Local parties, contracts, signers, challenges and idempotency records were cleared.",
        "neutral",
      );
    } catch (cause) {
      setError(describeError(cause));
    } finally {
      // Sync even when the reset failed: the provider is rebuilt for the bumped generation.
      setGeneration(backend.generation);
      setBusy(false);
    }
  };

  const latestForMode = latest?.mode === mode ? latest : null;
  const replayAvailable =
    lastAction?.mode === mode && lastAction.action === "create-party";
  const replay = replayAvailable
    ? () => lastAction && void runAction(lastAction, true)
    : null;
  const connecting = browserPartyId !== null && connection === null;
  // The page's one status element, coloured by state only; it opens the activity drawer.
  const status = busy
    ? { color: "gray", label: "Working…" }
    : error
      ? { color: "red", label: "Last action failed" }
      : state.operationCount > 0
        ? {
            color: "teal",
            label: `${plural(state.operationCount, "operation")} verified`,
          }
        : { color: "gray", label: "Activity" };

  return (
    <Container py="xl" size="md">
      <header>
        <Group justify="space-between" mb="xl">
          <Group gap="xs">
            <Text fw={600}>
              Canton + Privy{" "}
              <Text c="dimmed" fw={400} span visibleFrom="sm">
                Privy wallets on Canton
              </Text>
            </Text>
            <Badge color="gray" variant="light">
              Simulated
            </Badge>
            <InfoTip label="What is simulated">
              {simulationCopy(live, backend.simulated)}{" "}
              {liveAvailable ? (
                <Anchor
                  href={privyModeHref(
                    live ? "simulated" : "live",
                    window.location.href,
                  )}
                  size="sm"
                >
                  {live ? "Use simulated Privy" : "Use live Privy"}
                </Anchor>
              ) : null}
            </InfoTip>
          </Group>
          <SegmentedControl
            aria-label="Token wallet SDK"
            data={SDK_IDS.map((id) => ({ value: id, label: SDK_LABELS[id] }))}
            disabled={busy}
            onChange={(value) => setSdk(value as SdkId)}
            size="xs"
            value={sdk}
          />
        </Group>
      </header>

      <main>
        <Tabs defaultValue="wallet">
          <Group justify="space-between" mb="lg">
            <Tabs.List>
              <Tabs.Tab value="wallet">Wallet</Tabs.Tab>
              <Tabs.Tab value="code">Code</Tabs.Tab>
            </Tabs.List>
            <Button
              color={status.color}
              leftSection={busy ? <Loader color="gray" size={14} /> : null}
              onClick={drawer.open}
              variant="light"
            >
              {status.label}
            </Button>
          </Group>

          <Tabs.Panel value="wallet">
            <Stack>
              <Group gap={4}>
                <SegmentedControl
                  aria-label="Wallet kind"
                  data={[
                    { value: "browser", label: modeLabel("browser") },
                    { value: "managed", label: modeLabel("managed") },
                  ]}
                  onChange={(value) => {
                    setMode(value as ControlMode);
                    setError(null);
                  }}
                  value={mode}
                />
                <InfoTip label="About wallet kinds">
                  User wallet: your app&apos;s dialog approves every signature,
                  then Privy signs. Server wallet: a server policy approves and
                  Privy signs, with no dialog.
                </InfoTip>
              </Group>

              {error ? (
                <Alert
                  color="red"
                  onClose={() => setError(null)}
                  title="Operation stopped"
                  withCloseButton
                >
                  {error}
                </Alert>
              ) : null}

              {mode === "browser" ? (
                <>
                  <PartyCard
                    account={wallet.account}
                    busy={busy}
                    disabled={!wallet.wallet}
                    hint={browserHint}
                    info={
                      <>
                        <code>onboardCantonPrivyParty</code>, the one call
                        outside CIP-0103: the backend prepares the party
                        topology, you approve it in the app&apos;s dialog, and
                        Privy signs its hash. Hint: 2 to 32 lowercase letters,
                        digits or hyphens.
                      </>
                    }
                    onCreate={handleCreateParty}
                    onHint={setBrowserHint}
                    onReplay={replay}
                    party={browserParty}
                    signer={
                      wallet.address
                        ? `Signer ${short(wallet.address, 22)} · ${live ? "Privy embedded" : "Ephemeral"}`
                        : (wallet.status ?? "No signer")
                    }
                    title="Party"
                    working={busy && !wallet.pendingConfirm}
                  />
                  <TokenWalletPanel
                    backend={backend}
                    busy={busy}
                    connecting={connecting}
                    partyId={connection?.partyId ?? null}
                    provider={connection?.provider ?? null}
                    run={run}
                    sdk={sdk}
                  />
                  {browserPartyId !== null ? (
                    <ProviderPanel
                      busy={busy}
                      connecting={connecting}
                      partyId={connection?.partyId ?? null}
                      provider={connection?.provider ?? null}
                      run={run}
                    />
                  ) : null}
                </>
              ) : backend.managed ? (
                <>
                  <PartyCard
                    account={null}
                    busy={busy}
                    disabled={false}
                    hint={managedHint}
                    info="The server finds or creates an in-memory managed wallet. Its policy approves the prepared topology before Privy signs: no dialog."
                    onCreate={handleCreateParty}
                    onHint={setManagedHint}
                    onReplay={replay}
                    party={managedParty}
                    signer={
                      managedSigner
                        ? `Signer ${short(managedSigner.address, 22)} · ${managedSigner.policyId}`
                        : "Signer created on first request"
                    }
                    title="Server party"
                    working={busy}
                  />
                  <ManagedNoteCard
                    busy={busy}
                    note={note}
                    onNote={setNote}
                    onSign={handleRecordManagedNote}
                    ready={managedParty !== undefined}
                  />
                </>
              ) : (
                <Card padding="lg" withBorder>
                  <Text c="dimmed" size="sm">
                    Server wallets need the app secret, so they run on the local
                    server only: <Code>npm --prefix demo run dev</Code>
                  </Text>
                </Card>
              )}
            </Stack>
          </Tabs.Panel>

          <Tabs.Panel value="code">
            <CodePanel sdk={sdk} />
          </Tabs.Panel>
        </Tabs>
      </main>

      <footer>
        <Stack align="center" gap={4} mt={64}>
          <Text c="dimmed" size="xs" ta="center">
            The Canton side runs in memory: nothing reaches a Canton network.
          </Text>
          <Group gap="md" justify="center">
            <Anchor
              href={`${REPO_URL}/blob/main/docs/devnet-evidence.md`}
              size="xs"
            >
              DevNet evidence
            </Anchor>
            <Anchor href={`${REPO_URL}/tree/main/demo#readme`} size="xs">
              Run locally
            </Anchor>
            <Anchor href={REPO_URL} size="xs">
              Source
            </Anchor>
          </Group>
        </Stack>
      </footer>

      <ActivityDrawer
        activity={activity}
        busy={busy}
        latest={latestForMode?.operation ?? null}
        loading={loadingState}
        onClose={drawer.close}
        onReset={() => void handleReset()}
        opened={drawerOpened}
        simulated={backend.simulated}
        state={state}
      />
      <AppConfirmDialog
        answerConfirm={wallet.answerConfirm}
        request={wallet.pendingConfirm}
      />
    </Container>
  );
}

/** A note signed by the server wallet: the same CIP-0103 path, on the server. */
function ManagedNoteCard({
  busy,
  note,
  onNote,
  onSign,
  ready,
}: {
  readonly busy: boolean;
  readonly note: string;
  readonly onNote: (note: string) => void;
  readonly onSign: () => void;
  /** The server party exists. */
  readonly ready: boolean;
}) {
  return (
    <Card padding="lg" withBorder>
      <Stack>
        <CardTitle
          info="The same CIP-0103 path on the server: the policy approves the prepared note, Privy signs it, the backend executes it. The Privy policy and your command policy are the consent."
          title="Note"
        />
        {ready ? null : (
          <Text c="dimmed" size="sm">
            Create a server party first.
          </Text>
        )}
        <Textarea
          aria-label="Note"
          description={`${String(note.length)}/280`}
          disabled={busy || !ready}
          inputWrapperOrder={["input", "description"]}
          maxLength={280}
          onChange={(event) => onNote(event.currentTarget.value)}
          rows={3}
          value={note}
        />
        <Group>
          <Button disabled={busy || !ready || !note.trim()} onClick={onSign}>
            Sign note
          </Button>
        </Group>
      </Stack>
    </Card>
  );
}

/** What the "Simulated" balloon says is real and what is not. */
function simulationCopy(live: boolean, inPage: boolean): string {
  const canton = inPage ? "in your browser" : "on the local server";
  if (live) {
    return `Privy is live: your own Privy wallet signs. The Canton participant, registry and app backend are simulated ${canton}, and the backend does not verify your Privy token.`;
  }
  return `Privy is simulated in your browser, and the Canton participant, registry and app backend ${canton}: no Privy account, Canton node or registry is contacted.`;
}

function labelFor(action: ReplayAction["action"]): string {
  return action === "create-party"
    ? "Party signature verified"
    : "Note signature verified";
}
