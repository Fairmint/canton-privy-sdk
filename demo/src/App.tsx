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
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { encodeCantonPublicKey } from "@fairmint/canton-protocol/party";
import {
  createCantonPrivyProvider,
  onboardCantonPrivyParty,
  type Cip103Provider,
} from "@fairmint/canton-privy-sdk/browser";

import { SIMULATION_NETWORK_ID } from "../server/simulationService.js";
import { SIMULATION_AUDIENCE } from "./api";
import { createDemoBackend } from "./backend";
import { ActivityDrawer, type Signer } from "./components/ActivityDrawer";
import { AppConfirmDialog } from "./components/AppConfirmDialog";
import { CardTitle } from "./components/CardTitle";
import { CodePanel } from "./components/CodePanel";
import { InfoTip } from "./components/InfoTip";
import { PartyCard } from "./components/PartyCard";
import { ProviderPanel, type RunAction } from "./components/ProviderPanel";
import { TokenWalletPanel } from "./components/TokenWalletPanel";
import { describeError } from "./errors";
import { modeLabel, plural } from "./format";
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

/** Where a failure is shown: next to the control that failed, or (page) in the one Alert. */
type ErrorPlace = "page" | "party" | "note" | "token" | "provider" | "reset";

/** The CIP-0103 provider for one party, key and simulation generation. */
interface Connection {
  readonly partyId: string;
  readonly provider: Cip103Provider;
}

const REPO_URL = "https://github.com/Fairmint/canton-privy-sdk";

const REPLAY_INFO =
  "Replay sends the last request again with the same request ID: nothing new is created or signed.";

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

  // Set when Privy signs during an action, so that action's entry can say so.
  const privySigned = useRef(false);

  const addActivity = useCallback(
    (title: string, detail: string, tone: ActivityItem["tone"] = "success") => {
      // Said on a failure too: Privy may sign and the execution still fail.
      const signed = privySigned.current;
      privySigned.current = false;
      const text = signed
        ? [detail, "Privy signed after your approval"]
            .filter(Boolean)
            .join(" · ")
        : detail;
      setActivity((items) =>
        [
          { id: crypto.randomUUID(), title, detail: text, tone },
          ...items,
        ].slice(0, 10),
      );
    },
    [],
  );

  const wallet = usePrivyWallet({
    onSilentSign: () => {
      privySigned.current = true;
    },
  });
  const [browserHint, setBrowserHint] = useState("browser-party");
  const [managedHint, setManagedHint] = useState("managed-party");
  const [note, setNote] = useState("This note was signed through the SDK.");
  const [state, setState] = useState<SimulationState>(emptyState);
  const [busy, setBusy] = useState(false);
  const [loadingState, setLoadingState] = useState(true);
  const [error, setError] = useState<{
    readonly place: ErrorPlace;
    readonly message: string;
  } | null>(null);
  const fail = (place: ErrorPlace, cause: unknown) =>
    setError({ place, message: describeError(cause) });
  const errorIn = (place: ErrorPlace) =>
    error?.place === place ? error.message : null;
  const [lastAction, setLastAction] = useState<ReplayAction | null>(null);
  const [managedSigner, setManagedSigner] = useState<
    ManagedOperationResult["signer"] | null
  >(null);
  const [generation, setGeneration] = useState(backend.generation);
  const [connection, setConnection] = useState<Connection | null>(null);
  const [sdk, setSdk] = useSdkChoice();
  // Why the provider could not connect (kept apart from the cards' errors, which other actions clear), and a
  // counter that Try again bumps to connect again.
  const [connectError, setConnectError] = useState<string | null>(null);
  const [connectAttempt, setConnectAttempt] = useState(0);
  const [drawerOpened, drawer] = useDisclosure(false);

  const refreshState = useCallback(async () => {
    setState(await backend.getSimulationState());
  }, [backend]);

  useEffect(() => {
    void refreshState()
      .catch((cause: unknown) => fail("page", cause))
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
  const browserPartyId = browserParty?.partyId ?? null;

  // The CIP-0103 provider, rebuilt for each party, key and reset.
  useEffect(() => {
    setConnection(null);
    setConnectError(null);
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
      // Shown in the provider card: the page itself started.
      (cause: unknown) => {
        if (live) setConnectError(describeError(cause));
      },
    );
    return () => {
      live = false;
    };
  }, [backend, browserPartyId, connectAttempt, generation, wallet.wallet]);

  /**
   * Runs one action of a card: busy while it runs, its outcome in the activity list, a failure shown in that card, the
   * server state refreshed.
   */
  const runIn = useCallback(
    (place: ErrorPlace): RunAction =>
      async (label, action, detail) => {
        setBusy(true);
        setError(null);
        privySigned.current = false;
        try {
          const value = await action();
          addActivity(label, detail ? detail(value) : "");
          return value;
        } catch (cause) {
          const message = describeError(cause);
          setError({ place, message });
          addActivity(label, message, "failure");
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
  const runToken = useMemo(() => runIn("token"), [runIn]);
  const runProvider = useMemo(() => runIn("provider"), [runIn]);

  const runAction = useCallback(
    async (action: ReplayAction, replay: boolean) => {
      setBusy(true);
      setError(null);
      privySigned.current = false;
      try {
        let operation: ManagedOperationResult["operation"];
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
          operation = {
            kind: "party",
            partyId: party.partyId,
            // A recovered party was found on the ledger: nothing was signed, so there is no receipt.
            reference: party.recovered
              ? party.partyId
              : party.receipt.operationId,
            outcome: party.outcome,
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
          operation = managed.operation;
        }
        setLastAction(action);
        await refreshState();
        addActivity(
          replay ? "Replay answered" : labelFor(action.action),
          [
            replay ? "Same request ID" : modeLabel(action.mode),
            operation.outcome,
            ...operationIds(operation),
          ].join(" · "),
        );
      } catch (cause) {
        const message = describeError(cause);
        const place = action.action === "create-party" ? "party" : "note";
        setError({ place, message });
        addActivity(
          replay ? "Replay" : place === "party" ? "Create party" : "Sign note",
          message,
          "failure",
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
      setLastAction(null);
      setManagedSigner(null);
      setActivity([]);
      addActivity(
        "Simulation reset",
        "Local parties, contracts, signers, challenges and idempotency records were cleared.",
        "neutral",
      );
    } catch (cause) {
      fail("reset", cause);
    } finally {
      // Sync even when the reset failed: the provider is rebuilt for the bumped generation.
      setGeneration(backend.generation);
      setBusy(false);
    }
  };

  const replayAvailable =
    lastAction?.mode === mode && lastAction.action === "create-party";
  const replay = replayAvailable
    ? () => lastAction && void runAction(lastAction, true)
    : null;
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
  const signer: Signer | null =
    mode === "browser"
      ? wallet.address
        ? {
            address: wallet.address,
            kind: live ? "Privy embedded wallet" : "Simulated key (in memory)",
          }
        : null
      : managedSigner
        ? {
            address: managedSigner.address,
            kind: `Server wallet, policy ${managedSigner.policyId}`,
          }
        : null;

  return (
    <Container py="xl" size="lg">
      <header>
        <Group justify="space-between" mb="xl">
          <Group gap="xs">
            <Text component="h1" fw={600}>
              Canton + Privy{" "}
              <Text c="dimmed" fw={400} span visibleFrom="sm">
                Wallet SDK playground
              </Text>
            </Text>
            <Badge color="gray" tt="none" variant="light">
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

              {error?.place === "page" ? (
                <Alert color="red" title="The playground could not start">
                  {error.message} Reload the page to try again.
                </Alert>
              ) : null}

              {mode === "browser" ? (
                <>
                  <PartyCard
                    account={wallet.account}
                    busy={busy}
                    disabled={!wallet.wallet}
                    error={errorIn("party")}
                    hint={browserHint}
                    info={
                      <>
                        <code>onboardCantonPrivyParty</code>, the one call
                        outside CIP-0103: the backend prepares the party
                        topology, you approve it in the app&apos;s dialog, and
                        Privy signs its hash. {REPLAY_INFO}
                      </>
                    }
                    onCreate={handleCreateParty}
                    onHint={setBrowserHint}
                    onReplay={replay}
                    party={browserParty}
                    status={wallet.status}
                    title="Party"
                    working={busy && !wallet.pendingConfirm}
                  />
                  {browserPartyId !== null ? (
                    <>
                      <TokenWalletPanel
                        backend={backend}
                        busy={busy}
                        error={errorIn("token")}
                        partyId={connection?.partyId ?? null}
                        provider={connection?.provider ?? null}
                        run={runToken}
                        sdk={sdk}
                      />
                      <ProviderPanel
                        busy={busy}
                        connectError={connectError}
                        error={errorIn("provider")}
                        onReconnect={() => setConnectAttempt((n) => n + 1)}
                        partyId={connection?.partyId ?? null}
                        provider={connection?.provider ?? null}
                        run={runProvider}
                      />
                    </>
                  ) : null}
                </>
              ) : backend.managed ? (
                <>
                  <PartyCard
                    account={null}
                    busy={busy}
                    disabled={false}
                    error={errorIn("party")}
                    hint={managedHint}
                    info={`The server finds or creates an in-memory managed wallet. Its policy approves the prepared topology before Privy signs: no dialog. ${REPLAY_INFO}`}
                    onCreate={handleCreateParty}
                    onHint={setManagedHint}
                    onReplay={replay}
                    party={managedParty}
                    status={null}
                    title="Server party"
                    working={busy}
                  />
                  {managedParty ? (
                    <ManagedNoteCard
                      busy={busy}
                      error={errorIn("note")}
                      note={note}
                      onNote={setNote}
                      onSign={handleRecordManagedNote}
                    />
                  ) : null}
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
            An example app for canton-privy-sdk.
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
        loading={loadingState}
        onClose={drawer.close}
        onReset={() => void handleReset()}
        opened={drawerOpened}
        resetError={errorIn("reset")}
        signer={signer}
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
  error,
  note,
  onNote,
  onSign,
}: {
  readonly busy: boolean;
  readonly error: string | null;
  readonly note: string;
  readonly onNote: (note: string) => void;
  readonly onSign: () => void;
}) {
  return (
    <Card padding="lg" withBorder>
      <Stack>
        <CardTitle
          info="The same CIP-0103 path on the server: the policy approves the prepared note, Privy signs it, the backend executes it. The Privy policy and your command policy are the consent."
          title="Note"
        />
        <Textarea
          aria-label="Note"
          description={`${String(note.length)}/280`}
          disabled={busy}
          inputWrapperOrder={["input", "description"]}
          maxLength={280}
          onChange={(event) => onNote(event.currentTarget.value)}
          rows={3}
          value={note}
        />
        <Group>
          <Button disabled={busy || !note.trim()} onClick={onSign}>
            Sign note
          </Button>
        </Group>
        {error ? (
          <Text c="red" role="alert" size="sm">
            {error}
          </Text>
        ) : null}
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

/** The operation's IDs, in full, for the activity drawer. */
function operationIds(operation: OperationSummary): string[] {
  // A recovered party was found, not created: its reference is the party ID.
  const label =
    operation.kind !== "party"
      ? "command"
      : operation.outcome === "recovered"
        ? "party"
        : "operation";
  const reference = `${label} ${operation.reference}`;
  return operation.updateId
    ? [reference, `update ${operation.updateId}`]
    : [reference];
}

function labelFor(action: ReplayAction["action"]): string {
  return action === "create-party"
    ? "Party signature verified"
    : "Note signature verified";
}
