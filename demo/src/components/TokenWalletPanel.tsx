import {
  Button,
  Card,
  Group,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useCallback, useEffect, useState } from "react";

import type { Cip103Provider } from "@fairmint/canton-privy-sdk/browser";

import {
  SDK_LABELS,
  type DemoTokenWallet,
  type OwnershipVerdict,
  type SdkId,
  type TokenWalletSnapshot,
} from "../../integrations/tokenWallet.js";
import { SIM_ALICE } from "../../server/simulatedRegistry.js";
import type { DemoBackend } from "../backend";
import { describeError } from "../errors";
import { plural, trimAmount } from "../format";
import { loadTokenWallet } from "../integrations";
import { CardTitle } from "./CardTitle";
import { InfoTip } from "./InfoTip";
import type { RunAction } from "./ProviderPanel";

const SDK_SUMMARY: Readonly<Record<SdkId, string>> = {
  "node-sdk":
    "canton-node-sdk's createWallet runs in the page: it reads and submits through the provider.",
  "wallet-sdk":
    "The app server reads the ledger and builds each command with DA's wallet-sdk; the page submits it through the provider.",
};

/**
 * The token wallet of the selected SDK path over the CIP-0103 provider, against the simulated registry. Pure UI: the
 * path's code is in `integrations/<sdk>/`. Every write goes through the provider, so through the approval dialog.
 */
export function TokenWalletPanel({
  backend,
  busy,
  error,
  partyId,
  provider,
  run,
  sdk,
}: {
  readonly backend: DemoBackend;
  readonly busy: boolean;
  /** This card's last action failed: why. */
  readonly error: string | null;
  readonly partyId: string | null;
  readonly provider: Cip103Provider | null;
  readonly run: RunAction;
  readonly sdk: SdkId;
}) {
  const [wallet, setWallet] = useState<DemoTokenWallet | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [state, setState] = useState<TokenWalletSnapshot | null>(null);
  const [verdict, setVerdict] = useState<OwnershipVerdict | null>(null);
  /** The static build runs each path's app server in the page: say who checked the proof. */
  const checkedBy = backend.simulated ? "page" : "server";
  const [amount, setAmount] = useState("10");
  const ready = wallet !== null && partyId !== null && !busy;
  const { generation } = backend;

  // The path's wallet, rebuilt for each SDK, provider, party and reset. A rebuild or reset ends the old wallet:
  // `isActive` refuses its in-flight writes.
  useEffect(() => {
    setWallet(null);
    setState(null);
    setVerdict(null);
    setLoadError(null);
    if (!provider || !partyId) return;
    let live = true;
    void (async () => {
      try {
        const built = await loadTokenWallet(sdk, {
          backend,
          provider,
          partyId,
          isActive: () => live && generation === backend.generation,
        });
        if (!live) return;
        setWallet(built);
        const loaded = await built.load();
        // A faucet or refresh may already have installed a newer snapshot: never overwrite it with this one.
        if (live) setState((current) => current ?? loaded);
      } catch (cause) {
        if (live) setLoadError(describeError(cause));
      }
    })();
    return () => {
      live = false;
    };
  }, [sdk, provider, partyId, backend, generation]);

  /** Run an action, then read one fresh snapshot whatever its outcome, while still busy. */
  const act = useCallback(
    async <T,>(
      label: string,
      action: () => Promise<T>,
      detail?: (value: T) => string,
    ) => {
      if (!wallet) return undefined;
      return run(
        label,
        async () => {
          try {
            return await action();
          } finally {
            try {
              setState(await wallet.load());
            } catch {
              // A failed refresh keeps the last snapshot; the action's own error is shown.
            }
          }
        },
        detail,
      );
    },
    [run, wallet],
  );

  const label = SDK_LABELS[sdk];
  const updated = (result: { readonly updateId: string }) => result.updateId;
  const offers: readonly Offer[] = [
    ...(state?.mintOffers ?? []).map((offer) => ({
      id: offer.contractId,
      text: `${trimAmount(offer.amount)} DEMO from the registrar`,
      actions: [
        {
          label: "Accept",
          onClick: () =>
            void act(
              "Accept mint offer",
              () => wallet!.acceptMintOffer(offer.contractId),
              updated,
            ),
        },
      ],
    })),
    ...(state?.incoming ?? []).map((offer) => ({
      id: offer.contractId,
      text: `${trimAmount(offer.amount)} DEMO from alice`,
      actions: [
        {
          label: "Accept",
          onClick: () =>
            void act(
              "Accept transfer",
              () => wallet!.acceptTransfer(offer.contractId),
              updated,
            ),
        },
        {
          label: "Reject",
          onClick: () =>
            void act(
              "Reject transfer",
              () => wallet!.rejectTransfer(offer.contractId),
              updated,
            ),
        },
      ],
    })),
    ...(state?.outgoing ?? []).map((offer) => ({
      id: offer.contractId,
      text: `${trimAmount(offer.amount)} DEMO to alice${offer.memo ? ` (“${offer.memo}”)` : ""}`,
      actions: [
        {
          label: "Withdraw",
          onClick: () =>
            void act(
              "Withdraw transfer",
              () => wallet!.withdrawTransfer(offer.contractId),
              updated,
            ),
        },
      ],
    })),
  ];

  return (
    <Card padding="lg" withBorder>
      <Stack>
        <CardTitle
          info={
            <>
              {SDK_SUMMARY[sdk]} The registry (a stand-in for DA&apos;s Utility
              Registry), its registrar and alice are simulated, and act outside
              CIP-0103, not through your wallet.
            </>
          }
          title="Token wallet"
        >
          {wallet ? (
            <Button
              disabled={!ready}
              onClick={() =>
                void run(
                  "Refresh",
                  async () => {
                    try {
                      const loaded = await wallet!.load();
                      setState(loaded);
                      // A wallet whose first load failed shows its controls again.
                      setLoadError(null);
                      return loaded;
                    } catch (cause) {
                      // While only the load failure shows, it says why this retry failed.
                      setLoadError((shown) =>
                        shown === null ? null : describeError(cause),
                      );
                      throw cause;
                    }
                  },
                  (loaded) => `${String(loaded.holdings)} holdings`,
                )
              }
              size="xs"
              variant="subtle"
            >
              Refresh
            </Button>
          ) : null}
        </CardTitle>

        {loadError ? (
          <Text c="red" role="alert" size="sm">
            The {label} wallet failed to load: {loadError}
          </Text>
        ) : !wallet ? (
          <Text c="dimmed" size="sm">
            Connecting…
          </Text>
        ) : (
          <>
            <div>
              <Text
                fz="h2"
                fw={700}
                lh="h2"
              >{`${trimAmount(state?.unlocked ?? "0")} DEMO`}</Text>
              <Text c="dimmed" size="sm">
                {plural(state?.holdings ?? 0, "holding")}
              </Text>
            </div>

            <Group gap="xs">
              <TextInput
                aria-label="Amount"
                disabled={!ready}
                inputMode="decimal"
                onChange={(event) => setAmount(event.currentTarget.value)}
                rightSection={
                  <Text c="dimmed" size="xs">
                    DEMO
                  </Text>
                }
                rightSectionWidth={52}
                value={amount}
                w={130}
              />
              <Button
                disabled={!ready}
                onClick={() =>
                  void act(
                    "Transfer",
                    () =>
                      wallet!.sendTransfer({
                        receiver: SIM_ALICE,
                        amount,
                        memo: "Sent from the Canton + Privy playground",
                      }),
                    (result) => `${result.detail}: ${result.updateId}`,
                  )
                }
              >
                Send to alice
              </Button>
              <InfoTip label="About sending">
                Alice has no preapproval, so the tokens wait in a transfer offer
                until she accepts, or you withdraw it.
              </InfoTip>
            </Group>

            <Group gap="xs">
              <Button
                disabled={!ready}
                onClick={() => {
                  if (!partyId) return;
                  void act(
                    "Faucet: mint offer",
                    () => backend.faucetMintOffer(partyId, 100),
                    () => "the simulated registrar offered 100 DEMO",
                  );
                }}
                variant="default"
              >
                Get 100 DEMO
              </Button>
              <Button
                disabled={!ready}
                onClick={() => {
                  if (!partyId) return;
                  void act(
                    "Faucet: incoming transfer",
                    () => backend.faucetIncomingTransfer(partyId, 5),
                    () => "simulated alice offered 5 DEMO",
                  );
                }}
                variant="default"
              >
                Get 5 from alice
              </Button>
              <Button
                disabled={!ready}
                onClick={() =>
                  void run(
                    "Ownership proof",
                    async () => {
                      const result = await wallet!.proveOwnership();
                      setVerdict(result);
                      return result;
                    },
                    (result) =>
                      result.verified
                        ? `verified by the ${checkedBy}`
                        : `not verified: ${result.reason}`,
                  )
                }
                variant="default"
              >
                Prove ownership
              </Button>
              <InfoTip label="About ownership proofs">
                The wallet signs the app server&apos;s single-use challenge (a{" "}
                <code>signMessage</code>, through the approval dialog), and{" "}
                {sdk === "node-sdk"
                  ? backend.simulated
                    ? "a stand-in in the page checks it: node-sdk's challenger is Node-only, so a real app verifies on its server."
                    : "the server verifies it with node-sdk's createWalletOwnershipChallenger."
                  : "the app server verifies it by hand: wallet-sdk has no ownership proof."}
                {sdk === "node-sdk"
                  ? " Its Network line reads canton:devnet (node-sdk takes a DA network): a label, not a sign that this party is on DevNet."
                  : null}
              </InfoTip>
            </Group>
            {verdict ? (
              <Text c={verdict.verified ? "bright" : "red"} size="sm">
                {verdict.verified
                  ? `Ownership verified by the ${checkedBy}.`
                  : `Not verified (${verdict.reason}, checked by the ${checkedBy}): ${verdict.message}`}
              </Text>
            ) : null}

            {error ? (
              <Text c="red" role="alert" size="sm">
                {error}
              </Text>
            ) : null}
            <OfferList disabled={!ready} offers={offers} />
          </>
        )}
      </Stack>
    </Card>
  );
}

interface Offer {
  readonly id: string;
  readonly text: string;
  readonly actions: readonly {
    readonly label: string;
    readonly onClick: () => void;
  }[];
}

/** Open offers to and from the party, each with the choices the party has. */
function OfferList({
  disabled,
  offers,
}: {
  readonly disabled: boolean;
  readonly offers: readonly Offer[];
}) {
  if (offers.length === 0) {
    return (
      <Text c="dimmed" size="sm">
        No open offers.
      </Text>
    );
  }
  return (
    <Stack gap={0}>
      {offers.map((offer) => (
        <Group
          justify="space-between"
          key={offer.id}
          py="xs"
          style={{ borderTop: "1px solid var(--mantine-color-default-border)" }}
          wrap="nowrap"
        >
          <Text size="sm">{offer.text}</Text>
          <Group gap="xs" wrap="nowrap">
            {offer.actions.map((action) => (
              <Button
                disabled={disabled}
                key={action.label}
                onClick={action.onClick}
                size="xs"
                variant="default"
              >
                {action.label}
              </Button>
            ))}
          </Group>
        </Group>
      ))}
    </Stack>
  );
}
