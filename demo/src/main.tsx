import { ed25519 } from "@noble/curves/ed25519.js";
import { PrivyProvider, useLogin, usePrivy } from "@privy-io/react-auth";
import {
  toSolanaWalletConnectors,
  useCreateWallet,
  useSignMessage,
  useWallets,
  type ConnectedStandardSolanaWallet,
} from "@privy-io/react-auth/solana";
import {
  StrictMode,
  useCallback,
  useMemo,
  useState,
  type ReactElement,
} from "react";
import { createRoot } from "react-dom/client";

import {
  base58ToBytes,
  base64ToBytes,
  buildCantonPartyId,
  bytesToBase58,
  bytesToBase64,
  createSolanaPrivyCantonWalletCandidateForMode,
  deriveCantonEd25519PublicKeyFingerprint,
  getCantonPrivySigningStatus,
  hashCantonAuthorizationPayload,
  hexToBytes,
  type CantonPrivySigningMode,
  type CantonPrivySigningUiOptionsOverride,
  type CantonPrivyWalletCandidate,
  type SolanaPrivySignMessage,
} from "@fairmint/canton-privy-sdk";

import "./styles.css";

type DemoStep = "connect" | "party" | "transfer";

interface PreparedOperation {
  readonly operationTitle: string;
  readonly partyId: string;
  readonly payload: Record<string, unknown>;
  readonly preparedAt: string;
  readonly preparedHashHex: string;
}

interface SubmittedOperation {
  readonly acceptedAt: string;
  readonly checks: readonly {
    readonly label: string;
    readonly value: string;
  }[];
  readonly updateId: string;
  readonly verified: boolean;
}

interface CreatedParty {
  readonly createdAt: string;
  readonly partyId: string;
  readonly providerPartyId: string;
  readonly publicKeyFingerprint: string;
  readonly signerAddress: string;
  readonly synchronizerId: string;
  readonly updateId: string;
}

interface MockTransferInstruction {
  readonly amount: string;
  readonly contractId: string;
  readonly instrumentId: string;
  readonly memo: string;
  readonly receiverPartyId: string;
  readonly senderPartyId?: string;
  readonly templateId: string;
}

interface LocalWalletState {
  readonly candidate: CantonPrivyWalletCandidate;
  readonly publicKey: Uint8Array;
  readonly publicKeyBase64: string;
}

const app = document.querySelector<HTMLDivElement>("#app");
if (!app) throw new Error("Missing app root.");

const privyAppId = import.meta.env.VITE_PRIVY_APP_ID?.trim() || null;

const demoConfig = {
  cantonNetwork: "demo-devnet",
  cantonCoinInstrumentId: "CantonCoin",
  providerPartyId: "FairmintProvider::1220demo-provider",
  provider: "demo-validator",
  synchronizerId: "global-domain::1220demo-synchronizer",
} as const;

const transferDefaults = {
  amount: "25.00 CC",
  contractId: "preapproval-001::mock-canton-coin-transfer",
  memo: "Demo pre-approved Canton Coin transfer",
  receiverPartyId: "demo-recipient::1220demo-recipient",
  templateId: "CantonCoin.TransferPreapproval:TransferInstruction",
} as const;

const stepOrder: readonly DemoStep[] = ["connect", "party", "transfer"];
const stepLabels: Record<DemoStep, string> = {
  connect: "Privy session",
  party: "Create party",
  transfer: "Approve transfer",
};

createRoot(app).render(
  <StrictMode>
    {privyAppId ? (
      <PrivyProvider
        appId={privyAppId}
        config={{
          appearance: {
            accentColor: "#4f46e5",
            showWalletLoginFirst: false,
            theme: "light",
            walletChainType: "solana-only",
          },
          embeddedWallets: {
            showWalletUIs: true,
            solana: {
              createOnLogin: "all-users",
            },
          },
          externalWallets: {
            solana: {
              connectors: toSolanaWalletConnectors(),
            },
          },
          loginMethods: ["email", "wallet"],
        }}
      >
        <PrivyDemo appId={privyAppId} />
      </PrivyProvider>
    ) : (
      <UnconfiguredDemo />
    )}
  </StrictMode>,
);

function PrivyDemo({ appId }: { readonly appId: string }): ReactElement {
  const [createdParty, setCreatedParty] = useState<CreatedParty | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [partyPrefix, setPartyPrefix] = useState("demo-party");
  const [partyPrepared, setPartyPrepared] = useState<PreparedOperation | null>(
    null,
  );
  const [partySignatureBase64, setPartySignatureBase64] = useState<
    string | null
  >(null);
  const [partySubmitted, setPartySubmitted] =
    useState<SubmittedOperation | null>(null);
  const [signingStep, setSigningStep] = useState<Exclude<
    DemoStep,
    "connect"
  > | null>(null);
  const [signingMode, setSigningMode] =
    useState<CantonPrivySigningMode>("prompt");
  const [step, setStep] = useState<DemoStep>("connect");
  const [transferPrepared, setTransferPrepared] =
    useState<PreparedOperation | null>(null);
  const [transferSignatureBase64, setTransferSignatureBase64] = useState<
    string | null
  >(null);
  const [transferSubmitted, setTransferSubmitted] =
    useState<SubmittedOperation | null>(null);
  const [creatingWallet, setCreatingWallet] = useState(false);

  const { authenticated, logout, ready, user } = usePrivy();
  const { login } = useLogin({
    onComplete: () => {
      setError(null);
      setStep("party");
    },
    onError: (loginError) => {
      setError(readErrorMessage(loginError, "Privy login failed."));
    },
  });
  const { ready: walletsReady, wallets } = useWallets();
  const { createWallet } = useCreateWallet();
  const { signMessage } = useSignMessage();

  const activeWallet = useMemo(
    () =>
      wallets.find((wallet) => wallet.standardWallet.name === "Privy") ??
      wallets[0] ??
      null,
    [wallets],
  );

  const signMessageAdapter = useCallback<
    SolanaPrivySignMessage<ConnectedStandardSolanaWallet>
  >(
    async ({ message, options, wallet }) => {
      const privySignMessage = signMessage as unknown as (input: {
        readonly message: Uint8Array;
        readonly options?: {
          readonly uiOptions?: CantonPrivySigningUiOptionsOverride;
        };
        readonly wallet: ConnectedStandardSolanaWallet;
      }) => Promise<unknown>;
      const result = await privySignMessage(
        options === undefined
          ? { message, wallet }
          : {
              message,
              options,
              wallet,
            },
      );

      return { signature: normalizeSignatureResult(result) };
    },
    [signMessage],
  );

  const candidate = useMemo(
    () =>
      activeWallet
        ? createSolanaPrivyCantonWalletCandidateForMode(
            activeWallet,
            signMessageAdapter,
            {
              defaultUiOptions: demoSigningUiOptions(
                signingMode,
                "the prepared Canton hash",
              ),
              label: activeWallet.standardWallet.name,
              signingMode,
            },
          )
        : null,
    [activeWallet, signMessageAdapter, signingMode],
  );

  const publicKeyFingerprint = candidate?.publicKeyBase64
    ? deriveCantonEd25519PublicKeyFingerprint(candidate.publicKeyBase64)
    : null;

  const handleCreateWallet = async (): Promise<boolean> => {
    setCreatingWallet(true);
    setError(null);
    try {
      await createWallet({ createAdditional: false });
      setStep("party");
      return true;
    } catch (walletError) {
      setError(
        readErrorMessage(walletError, "Could not create a Privy wallet."),
      );
      return false;
    } finally {
      setCreatingWallet(false);
    }
  };

  const handleLogout = async (): Promise<void> => {
    await logout();
    setCreatedParty(null);
    setPartyPrepared(null);
    setPartySignatureBase64(null);
    setPartySubmitted(null);
    setTransferPrepared(null);
    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setStep("connect");
  };

  const requireSigningWallet = async (): Promise<{
    readonly activeWallet: ConnectedStandardSolanaWallet;
    readonly candidate: CantonPrivyWalletCandidate;
  } | null> => {
    if (!authenticated) {
      setError("Log in with Privy in Step 1 before signing Canton work.");
      setStep("connect");
      return null;
    }

    if (!candidate || !activeWallet) {
      if (!walletsReady) {
        setError("Privy wallet state is still loading. Try again in a moment.");
        return null;
      }
      await handleCreateWallet();
      return null;
    }

    return { activeWallet, candidate };
  };

  const createParty = async (): Promise<void> => {
    const signingWallet = await requireSigningWallet();
    if (!signingWallet) return;

    setPartySignatureBase64(null);
    setPartySubmitted(null);
    setCreatedParty(null);
    setTransferPrepared(null);
    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setSigningStep("party");
    setError(null);

    try {
      const nextPrepared = buildPartyPreparedOperation(
        partyPrefix,
        signingWallet.candidate,
      );
      setPartyPrefix(extractPartyPrefix(nextPrepared));
      setPartyPrepared(nextPrepared);

      const nextSignatureBase64 = await signingWallet.candidate.signHashHex?.(
        nextPrepared.preparedHashHex,
        demoSigningUiOptions(
          signingMode,
          `the Canton party creation for ${nextPrepared.partyId}`,
        ),
      );
      if (!nextSignatureBase64) {
        throw new Error("Privy did not return a signature.");
      }

      const nextSubmitted = verifySubmittedOperation({
        prepared: nextPrepared,
        publicKey: base58ToBytes(signingWallet.activeWallet.address),
        publicKeyBase64: signingWallet.candidate.publicKeyBase64 ?? "",
        signatureBase64: nextSignatureBase64,
      });

      setPartySignatureBase64(nextSignatureBase64);
      setPartySubmitted(nextSubmitted);
      setCreatedParty(
        mockCreatedParty({
          candidate: signingWallet.candidate,
          prepared: nextPrepared,
          submitted: nextSubmitted,
        }),
      );
    } catch (signError) {
      setError(readErrorMessage(signError, "Party creation failed."));
    } finally {
      setSigningStep(null);
    }
  };

  const approveTransfer = async (): Promise<void> => {
    if (!createdParty) {
      setError("Create a Canton party in Step 2 before approving transfers.");
      setStep("party");
      return;
    }

    const signingWallet = await requireSigningWallet();
    if (!signingWallet) return;

    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setSigningStep("transfer");
    setError(null);

    try {
      const nextPrepared = buildTransferPreparedOperation(
        createdParty,
        signingWallet.candidate,
      );
      setTransferPrepared(nextPrepared);

      const nextSignatureBase64 = await signingWallet.candidate.signHashHex?.(
        nextPrepared.preparedHashHex,
        demoSigningUiOptions(
          signingMode,
          `the pre-approved Canton Coin transfer from ${createdParty.partyId}`,
        ),
      );
      if (!nextSignatureBase64) {
        throw new Error("Privy did not return a signature.");
      }

      setTransferSignatureBase64(nextSignatureBase64);
      setTransferSubmitted(
        verifySubmittedOperation({
          prepared: nextPrepared,
          publicKey: base58ToBytes(signingWallet.activeWallet.address),
          publicKeyBase64: signingWallet.candidate.publicKeyBase64 ?? "",
          signatureBase64: nextSignatureBase64,
        }),
      );
    } catch (signError) {
      setError(readErrorMessage(signError, "Transfer approval failed."));
    } finally {
      setSigningStep(null);
    }
  };

  return (
    <DemoShell
      error={error}
      step={step}
      onStepChange={setStep}
      boundary={
        <BoundaryPanel
          appId={maskAppId(appId)}
          mode={`Real Privy, ${formatSigningMode(signingMode)}`}
          partyState={createdParty ? "Created" : "Missing"}
          transferState={transferSubmitted ? "Submitted" : "Missing"}
          walletAddress={activeWallet?.address ?? null}
        />
      }
    >
      {step === "connect" ? (
        <ConnectPanel
          authenticated={authenticated}
          creatingWallet={creatingWallet}
          onCreateWallet={handleCreateWallet}
          onLogin={login}
          onLogout={handleLogout}
          publicKeyFingerprint={publicKeyFingerprint}
          ready={ready}
          userLabel={user?.id ?? null}
          walletAddress={activeWallet?.address ?? null}
          walletLabel={activeWallet?.standardWallet.name ?? null}
          walletsReady={walletsReady}
        />
      ) : step === "party" ? (
        <PartyPanel
          authenticated={authenticated}
          canRun={
            authenticated &&
            walletsReady &&
            signingStep === null &&
            !creatingWallet
          }
          creatingWallet={creatingWallet}
          createdParty={createdParty}
          onPartyPrefixChange={setPartyPrefix}
          onRun={createParty}
          onSigningModeChange={setSigningMode}
          onStepChange={setStep}
          partyPrefix={partyPrefix}
          prepared={partyPrepared}
          signatureBase64={partySignatureBase64}
          signing={signingStep === "party"}
          signingMode={signingMode}
          submitted={partySubmitted}
          walletAddress={activeWallet?.address ?? null}
          walletsReady={walletsReady}
        />
      ) : (
        <TransferPanel
          authenticated={authenticated}
          canRun={
            authenticated &&
            Boolean(createdParty) &&
            walletsReady &&
            signingStep === null &&
            !creatingWallet
          }
          createdParty={createdParty}
          onRun={approveTransfer}
          onSigningModeChange={setSigningMode}
          prepared={transferPrepared}
          signatureBase64={transferSignatureBase64}
          signing={signingStep === "transfer"}
          signingMode={signingMode}
          submitted={transferSubmitted}
          walletAddress={activeWallet?.address ?? null}
          walletsReady={walletsReady}
        />
      )}
    </DemoShell>
  );
}

function UnconfiguredDemo(): ReactElement {
  const [createdParty, setCreatedParty] = useState<CreatedParty | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [partyPrefix, setPartyPrefix] = useState("demo-party");
  const [partyPrepared, setPartyPrepared] = useState<PreparedOperation | null>(
    null,
  );
  const [partySignatureBase64, setPartySignatureBase64] = useState<
    string | null
  >(null);
  const [partySubmitted, setPartySubmitted] =
    useState<SubmittedOperation | null>(null);
  const [signingMode, setSigningMode] =
    useState<CantonPrivySigningMode>("prompt");
  const [step, setStep] = useState<DemoStep>("connect");
  const [transferPrepared, setTransferPrepared] =
    useState<PreparedOperation | null>(null);
  const [transferSignatureBase64, setTransferSignatureBase64] = useState<
    string | null
  >(null);
  const [transferSubmitted, setTransferSubmitted] =
    useState<SubmittedOperation | null>(null);
  const [wallet, setWallet] = useState<LocalWalletState | null>(null);

  const createLocalWallet = (): void => {
    const secretKey = ed25519.utils.randomSecretKey();
    const publicKey = ed25519.getPublicKey(secretKey);
    const publicKeyBase64 = bytesToBase64(publicKey);
    const solanaAddress = bytesToBase58(publicKey);
    const candidate: CantonPrivyWalletCandidate = {
      address: solanaAddress,
      chainType: "solana",
      label: "Local smoke-test wallet",
      publicKeyBase64,
      signHashHex: async (hashHex) =>
        bytesToBase64(ed25519.sign(hexToBytes(hashHex), secretKey)),
    };

    setWallet({
      candidate,
      publicKey,
      publicKeyBase64,
    });
    setCreatedParty(null);
    setPartyPrepared(null);
    setPartySignatureBase64(null);
    setPartySubmitted(null);
    setTransferPrepared(null);
    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setError(null);
    setStep("party");
  };

  const createLocalParty = async (): Promise<void> => {
    if (!wallet) {
      setError("Create the local smoke-test wallet first.");
      return;
    }

    setPartySignatureBase64(null);
    setPartySubmitted(null);
    setCreatedParty(null);
    setTransferPrepared(null);
    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setError(null);

    try {
      const preparedHash = buildPartyPreparedOperation(
        partyPrefix,
        wallet.candidate,
      );
      setPartyPrefix(extractPartyPrefix(preparedHash));
      setPartyPrepared(preparedHash);

      const nextSignatureBase64 = await wallet.candidate.signHashHex?.(
        preparedHash.preparedHashHex,
      );
      if (!nextSignatureBase64) {
        throw new Error("Local smoke-test wallet did not return a signature.");
      }

      const nextSubmitted = verifySubmittedOperation({
        prepared: preparedHash,
        publicKey: wallet.publicKey,
        publicKeyBase64: wallet.publicKeyBase64,
        signatureBase64: nextSignatureBase64,
      });

      setPartySignatureBase64(nextSignatureBase64);
      setPartySubmitted(nextSubmitted);
      setCreatedParty(
        mockCreatedParty({
          candidate: wallet.candidate,
          prepared: preparedHash,
          submitted: nextSubmitted,
        }),
      );
    } catch (partyError) {
      setError(readErrorMessage(partyError, "Party creation failed."));
    }
  };

  const approveLocalTransfer = async (): Promise<void> => {
    if (!wallet) {
      setError("Create the local smoke-test wallet first.");
      return;
    }
    if (!createdParty) {
      setError("Create a Canton party in Step 2 before approving transfers.");
      setStep("party");
      return;
    }

    setTransferSignatureBase64(null);
    setTransferSubmitted(null);
    setError(null);

    const preparedHash = buildTransferPreparedOperation(
      createdParty,
      wallet.candidate,
    );
    setTransferPrepared(preparedHash);

    const nextSignatureBase64 = await wallet.candidate.signHashHex?.(
      preparedHash.preparedHashHex,
    );
    if (!nextSignatureBase64) {
      setError("Local smoke-test wallet did not return a signature.");
      return;
    }

    setTransferSignatureBase64(nextSignatureBase64);
    setTransferSubmitted(
      verifySubmittedOperation({
        prepared: preparedHash,
        publicKey: wallet.publicKey,
        publicKeyBase64: wallet.publicKeyBase64,
        signatureBase64: nextSignatureBase64,
      }),
    );
  };

  return (
    <DemoShell
      error={error}
      step={step}
      onStepChange={setStep}
      boundary={
        <BoundaryPanel
          appId="not configured"
          mode={`Local smoke test, ${formatSigningMode(signingMode)}`}
          partyState={createdParty ? "Created" : "Missing"}
          transferState={transferSubmitted ? "Submitted" : "Missing"}
          walletAddress={wallet?.candidate.address ?? null}
        />
      }
    >
      {step === "connect" ? (
        <section>
          <div className="panel-header">
            <span className="eyebrow">Configuration required</span>
            <h2>Set VITE_PRIVY_APP_ID for the Privy demo</h2>
          </div>
          <p className="panel-copy">
            The real demo uses Privy login, Solana embedded wallets, and Privy
            confirmation modals. This build is missing the public Privy App ID,
            so it cannot open Privy.
          </p>
          <div className="action-row">
            <button
              className="button primary"
              onClick={createLocalWallet}
              type="button"
            >
              Use local smoke test
            </button>
          </div>
          <div className="note">
            Add <code>VITE_PRIVY_APP_ID</code> to the Vercel project and to
            local <code>demo/.env.local</code> when testing the real overlay.
          </div>
        </section>
      ) : step === "party" ? (
        <PartyPanel
          authenticated={Boolean(wallet)}
          canRun={Boolean(wallet)}
          creatingWallet={false}
          createdParty={createdParty}
          onPartyPrefixChange={setPartyPrefix}
          onRun={createLocalParty}
          onSigningModeChange={setSigningMode}
          onStepChange={setStep}
          partyPrefix={partyPrefix}
          prepared={partyPrepared}
          signatureBase64={partySignatureBase64}
          signing={false}
          signingMode={signingMode}
          submitted={partySubmitted}
          walletAddress={wallet?.candidate.address ?? null}
          walletsReady={true}
        />
      ) : (
        <TransferPanel
          authenticated={Boolean(wallet)}
          canRun={Boolean(wallet) && Boolean(createdParty)}
          createdParty={createdParty}
          onRun={approveLocalTransfer}
          onSigningModeChange={setSigningMode}
          prepared={transferPrepared}
          signatureBase64={transferSignatureBase64}
          signing={false}
          signingMode={signingMode}
          submitted={transferSubmitted}
          walletAddress={wallet?.candidate.address ?? null}
          walletsReady={true}
        />
      )}
    </DemoShell>
  );
}

function DemoShell({
  boundary,
  children,
  error,
  onStepChange,
  step,
}: {
  readonly boundary: ReactElement;
  readonly children: ReactElement;
  readonly error: string | null;
  readonly onStepChange: (step: DemoStep) => void;
  readonly step: DemoStep;
}): ReactElement {
  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <h1>@fairmint/canton-privy-sdk demo</h1>
          <p>
            Create a Canton party, then approve a mocked Canton Coin transfer
            with Privy.
          </p>
        </div>
        <a
          className="text-link"
          href="https://github.com/Fairmint/canton-privy-sdk/wiki"
          rel="noreferrer"
          target="_blank"
        >
          Wiki
        </a>
      </header>

      <section className="workspace">
        <aside aria-label="Demo steps" className="stepper">
          {stepOrder.map((demoStep, index) => (
            <button
              aria-current={step === demoStep ? "step" : "false"}
              className={`step ${step === demoStep ? "active" : ""}`}
              data-step={demoStep}
              key={demoStep}
              onClick={() => onStepChange(demoStep)}
              type="button"
            >
              <span className="step-index">{String(index + 1)}</span>
              <span>
                <strong>{stepLabels[demoStep]}</strong>
                <small>{stepDescription(demoStep)}</small>
              </span>
            </button>
          ))}
        </aside>

        <section className="panel primary-panel">{children}</section>
        <aside className="panel boundary-panel">{boundary}</aside>
      </section>

      {error ? (
        <div className="toast error" role="alert">
          {error}
        </div>
      ) : null}
    </main>
  );
}

function ConnectPanel({
  authenticated,
  creatingWallet,
  onCreateWallet,
  onLogin,
  onLogout,
  publicKeyFingerprint,
  ready,
  userLabel,
  walletAddress,
  walletLabel,
  walletsReady,
}: {
  readonly authenticated: boolean;
  readonly creatingWallet: boolean;
  readonly onCreateWallet: () => void;
  readonly onLogin: () => void;
  readonly onLogout: () => void;
  readonly publicKeyFingerprint: string | null;
  readonly ready: boolean;
  readonly userLabel: string | null;
  readonly walletAddress: string | null;
  readonly walletLabel: string | null;
  readonly walletsReady: boolean;
}): ReactElement {
  return (
    <section>
      <div className="panel-header">
        <span className="eyebrow">Step 1</span>
        <h2>Connect through Privy</h2>
      </div>
      <div className="action-row">
        {!authenticated ? (
          <button
            className="button primary"
            disabled={!ready}
            onClick={onLogin}
            type="button"
          >
            Log in with Privy
          </button>
        ) : null}
        {authenticated && !walletAddress ? (
          <button
            className="button primary"
            disabled={!walletsReady || creatingWallet}
            onClick={onCreateWallet}
            type="button"
          >
            {creatingWallet ? "Creating wallet" : "Create Solana wallet"}
          </button>
        ) : null}
        {authenticated ? (
          <button className="button secondary" onClick={onLogout} type="button">
            Log out
          </button>
        ) : null}
      </div>

      <div className="grid two">
        {renderValueCard(
          "Privy session",
          authenticated ? "Signed in" : "Not signed in",
        )}
        {renderValueCard("Wallet", walletLabel ?? "Not connected")}
      </div>
      <div className="grid two">
        {renderValueCard("Privy user", userLabel ?? "Not signed in")}
        {renderValueCard(
          "Canton fingerprint",
          publicKeyFingerprint ?? "Not registered",
        )}
      </div>
      {renderWideValue("Solana address", walletAddress ?? "Not connected")}
    </section>
  );
}

function PartyPanel({
  authenticated,
  canRun,
  creatingWallet,
  createdParty,
  onPartyPrefixChange,
  onRun,
  onSigningModeChange,
  onStepChange,
  partyPrefix,
  prepared,
  signatureBase64,
  signing,
  signingMode,
  submitted,
  walletAddress,
  walletsReady,
}: {
  readonly authenticated: boolean;
  readonly canRun: boolean;
  readonly creatingWallet: boolean;
  readonly createdParty: CreatedParty | null;
  readonly onPartyPrefixChange: (value: string) => void;
  readonly onRun: () => void;
  readonly onSigningModeChange: (value: CantonPrivySigningMode) => void;
  readonly onStepChange: (step: DemoStep) => void;
  readonly partyPrefix: string;
  readonly prepared: PreparedOperation | null;
  readonly signatureBase64: string | null;
  readonly signing: boolean;
  readonly signingMode: CantonPrivySigningMode;
  readonly submitted: SubmittedOperation | null;
  readonly walletAddress: string | null;
  readonly walletsReady: boolean;
}): ReactElement {
  const actionLabel = signing
    ? signingMode === "auto"
      ? "Signing with Privy"
      : "Waiting for Privy prompt"
    : !authenticated
      ? "Log in on Step 1"
      : !walletAddress
        ? creatingWallet
          ? "Creating Solana wallet"
          : "Create Solana wallet"
        : submitted
          ? signingMode === "auto"
            ? "Create another party"
            : "Open Privy prompt again"
          : signingMode === "auto"
            ? "Auto-sign party creation"
            : "Open Privy prompt";
  const emptyState = !authenticated
    ? "Log in with Privy in Step 1 before creating a Canton party."
    : !walletAddress
      ? walletsReady
        ? "Create a Privy Solana wallet from this step, then create the Canton party."
        : "Privy wallet state is still loading."
      : getCantonPrivySigningStatus(
          "the prepared Canton party creation hash",
          signingMode,
        );

  return (
    <section>
      <div className="panel-header">
        <span className="eyebrow">Step 2</span>
        <h2>Create the Canton party</h2>
      </div>
      <p className="panel-copy">
        The mocked backend prepares the party creation work with defaults that
        would normally come from Canton configuration.
      </p>
      <div className="grid two">
        {renderValueCard("Network", demoConfig.cantonNetwork)}
        {renderValueCard("Provider", demoConfig.provider)}
      </div>
      {renderWideValue("Synchronizer ID", demoConfig.synchronizerId)}
      <SigningModeControl
        disabled={signing || creatingWallet}
        onChange={onSigningModeChange}
        signingMode={signingMode}
      />
      <label className="field">
        <span>Party ID prefix</span>
        <input
          disabled={!authenticated || signing || creatingWallet}
          onChange={(event) => onPartyPrefixChange(event.target.value)}
          value={partyPrefix}
        />
      </label>
      <div className="action-row">
        <button
          className="button primary"
          disabled={!canRun}
          onClick={onRun}
          type="button"
        >
          {actionLabel}
        </button>
        {createdParty ? (
          <button
            className="button secondary"
            onClick={() => onStepChange("transfer")}
            type="button"
          >
            Continue to transfer
          </button>
        ) : null}
      </div>
      {prepared ? (
        <PreparedDetails prepared={prepared} />
      ) : (
        <div className="empty-state">{emptyState}</div>
      )}
      {signatureBase64
        ? renderWideValue("Signature base64", signatureBase64)
        : null}
      {createdParty ? <CreatedPartyDetails party={createdParty} /> : null}
      {submitted ? <SubmittedDetails submitted={submitted} /> : null}
    </section>
  );
}

function TransferPanel({
  authenticated,
  canRun,
  createdParty,
  onRun,
  onSigningModeChange,
  prepared,
  signatureBase64,
  signing,
  signingMode,
  submitted,
  walletAddress,
  walletsReady,
}: {
  readonly authenticated: boolean;
  readonly canRun: boolean;
  readonly createdParty: CreatedParty | null;
  readonly onRun: () => void;
  readonly onSigningModeChange: (value: CantonPrivySigningMode) => void;
  readonly prepared: PreparedOperation | null;
  readonly signatureBase64: string | null;
  readonly signing: boolean;
  readonly signingMode: CantonPrivySigningMode;
  readonly submitted: SubmittedOperation | null;
  readonly walletAddress: string | null;
  readonly walletsReady: boolean;
}): ReactElement {
  const transfer = buildMockTransferInstruction(createdParty);
  const actionLabel = signing
    ? signingMode === "auto"
      ? "Signing with Privy"
      : "Waiting for Privy prompt"
    : !authenticated
      ? "Log in on Step 1"
      : !createdParty
        ? "Create party first"
        : !walletAddress
          ? "Create Solana wallet"
          : submitted
            ? signingMode === "auto"
              ? "Auto-sign another transfer"
              : "Open Privy prompt again"
            : signingMode === "auto"
              ? "Auto-sign transfer"
              : "Open Privy prompt";
  const emptyState = !authenticated
    ? "Log in with Privy in Step 1 before approving a transfer."
    : !createdParty
      ? "Create the Canton party in Step 2 before submitting transfer work."
      : !walletAddress
        ? walletsReady
          ? "Create a Privy Solana wallet before approving the transfer."
          : "Privy wallet state is still loading."
        : getCantonPrivySigningStatus(
            "the pre-approved Canton Coin transfer hash",
            signingMode,
          );

  return (
    <section>
      <div className="panel-header">
        <span className="eyebrow">Step 3</span>
        <h2>Approve a Canton Coin transfer</h2>
      </div>
      <p className="panel-copy">
        This mocks a standard transfer-preapproval contract returned by the
        backend, then signs the prepared submit hash with Privy.
      </p>
      <SigningModeControl
        disabled={signing}
        onChange={onSigningModeChange}
        signingMode={signingMode}
      />
      <div className="grid two">
        {renderValueCard("Contract", transfer.templateId)}
        {renderValueCard("Amount", transfer.amount)}
      </div>
      <div className="grid two">
        {renderValueCard("Sender party", createdParty?.partyId ?? "Missing")}
        {renderValueCard("Receiver party", transfer.receiverPartyId)}
      </div>
      {renderWideValue("Contract ID", transfer.contractId)}
      <div className="action-row">
        <button
          className="button primary"
          disabled={!canRun}
          onClick={onRun}
          type="button"
        >
          {actionLabel}
        </button>
      </div>
      {prepared ? (
        <PreparedDetails prepared={prepared} />
      ) : (
        <div className="empty-state">{emptyState}</div>
      )}
      {signatureBase64
        ? renderWideValue("Signature base64", signatureBase64)
        : null}
      {submitted ? <SubmittedDetails submitted={submitted} /> : null}
    </section>
  );
}

function SigningModeControl({
  disabled,
  onChange,
  signingMode,
}: {
  readonly disabled: boolean;
  readonly onChange: (value: CantonPrivySigningMode) => void;
  readonly signingMode: CantonPrivySigningMode;
}): ReactElement {
  const modes: readonly {
    readonly description: string;
    readonly label: string;
    readonly mode: CantonPrivySigningMode;
  }[] = [
    {
      description: "Open Privy's confirmation UI",
      label: "Standard Privy prompt",
      mode: "prompt",
    },
    {
      description: "Sign with no wallet popup",
      label: "Auto-sign",
      mode: "auto",
    },
  ];

  return (
    <div className="mode-control" role="group" aria-label="Signing mode">
      {modes.map((option) => (
        <button
          aria-pressed={signingMode === option.mode}
          className={`mode-button ${
            signingMode === option.mode ? "active" : ""
          }`}
          disabled={disabled}
          key={option.mode}
          onClick={() => onChange(option.mode)}
          type="button"
        >
          <strong>{option.label}</strong>
          <span>{option.description}</span>
        </button>
      ))}
    </div>
  );
}

function demoSigningUiOptions(
  signingMode: CantonPrivySigningMode,
  action: string,
): CantonPrivySigningUiOptionsOverride {
  return signingMode === "auto"
    ? {
        buttonText: "Sign",
        description: `Sign ${action} with the logged-in Privy wallet, without opening the wallet confirmation UI.`,
        showWalletUIs: false,
        title: "Auto-sign Canton action",
      }
    : {
        buttonText: "Approve",
        description: `Approve ${action} in Privy's wallet confirmation UI.`,
        showWalletUIs: true,
        title: "Approve Canton action",
      };
}

function formatSigningMode(signingMode: CantonPrivySigningMode): string {
  return signingMode === "auto" ? "auto-sign" : "standard prompt";
}

function BoundaryPanel({
  appId,
  mode,
  partyState,
  transferState,
  walletAddress,
}: {
  readonly appId: string;
  readonly mode: string;
  readonly partyState: string;
  readonly transferState: string;
  readonly walletAddress: string | null;
}): ReactElement {
  return (
    <>
      <div className="panel-header compact">
        <span className="eyebrow">Approval boundary</span>
        <h2>What crosses the boundary</h2>
      </div>
      <div aria-hidden="true" className="boundary-map">
        <div>Privy wallet</div>
        <svg role="img" viewBox="0 0 120 24">
          <path d="M4 12h102" />
          <path d="m96 4 12 8-12 8" />
        </svg>
        <div>Canton backend</div>
      </div>
      <ul className="check-list">
        <li>Privy owns login and wallet confirmation UI.</li>
        <li>The browser signs prepared party and transfer hash bytes.</li>
        <li>The backend receives public keys and user-approved signatures.</li>
      </ul>
      <div className="config-block">
        <h3>Demo state</h3>
        <div className="data-list">
          {renderDataRow("Mode", mode)}
          {renderDataRow("Privy app", appId)}
          {renderDataRow("Wallet", walletAddress ?? "Not connected")}
          {renderDataRow("Party", partyState)}
          {renderDataRow("Transfer", transferState)}
          {renderDataRow("Network", demoConfig.cantonNetwork)}
          {renderDataRow("Provider", demoConfig.provider)}
          {renderDataRow("Synchronizer", demoConfig.synchronizerId)}
        </div>
      </div>
    </>
  );
}

function PreparedDetails({
  prepared,
}: {
  readonly prepared: PreparedOperation;
}): ReactElement {
  return (
    <div className="config-block">
      <h3>{prepared.operationTitle}</h3>
      <div className="data-list">
        {renderDataRow("Target party", prepared.partyId)}
        {renderDataRow("Prepared", prepared.preparedAt)}
      </div>
      {renderWideValue("Prepared hash hex", prepared.preparedHashHex)}
      <pre>{JSON.stringify(prepared.payload, null, 2)}</pre>
    </div>
  );
}

function CreatedPartyDetails({
  party,
}: {
  readonly party: CreatedParty;
}): ReactElement {
  return (
    <div className="config-block">
      <h3>Mock party record</h3>
      <div className="data-list">
        {renderDataRow("Party", party.partyId)}
        {renderDataRow("Synchronizer", party.synchronizerId)}
        {renderDataRow("Provider", party.providerPartyId)}
        {renderDataRow("Fingerprint", party.publicKeyFingerprint)}
        {renderDataRow("Created", party.createdAt)}
        {renderDataRow("Update", party.updateId)}
      </div>
    </div>
  );
}

function SubmittedDetails({
  submitted,
}: {
  readonly submitted: SubmittedOperation;
}): ReactElement {
  return (
    <>
      <div className={`result ${submitted.verified ? "success" : "error"}`}>
        <div>
          <strong>
            {submitted.verified ? "Signature verified" : "Signature failed"}
          </strong>
          <small>
            {submitted.verified
              ? "The demo backend accepted the user-approved signature."
              : "The signature did not verify against the connected public key."}
          </small>
        </div>
        <code>{submitted.updateId}</code>
      </div>
      <div className="data-list">
        {submitted.checks.map((check) =>
          renderDataRow(check.label, check.value),
        )}
      </div>
    </>
  );
}

function buildPartyPreparedOperation(
  partyPrefix: string,
  candidate: CantonPrivyWalletCandidate,
): PreparedOperation {
  const normalizedPartyPrefix = sanitizePartyPrefix(partyPrefix);
  const publicKeyBase64 = candidate.publicKeyBase64 ?? "";
  const partyId = buildCantonPartyId(
    normalizedPartyPrefix,
    deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
  );
  const payload = {
    action: "external-party-create",
    network: demoConfig.cantonNetwork,
    partyHint: normalizedPartyPrefix,
    partyId,
    provider: demoConfig.provider,
    providerPartyId: demoConfig.providerPartyId,
    publicKeyBase64,
    publicKeyFingerprint:
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    solanaAddress: candidate.address,
    synchronizerId: demoConfig.synchronizerId,
  };

  return {
    operationTitle: "Prepared party creation",
    partyId,
    payload,
    preparedAt: new Date().toISOString(),
    preparedHashHex: hashCantonAuthorizationPayload({
      payload,
      purpose: "canton-external-party-create-demo",
    }),
  };
}

function extractPartyPrefix(prepared: PreparedOperation): string {
  const partyHint = prepared.payload.partyHint;
  return typeof partyHint === "string" ? partyHint : "demo-party";
}

function buildTransferPreparedOperation(
  party: CreatedParty,
  candidate: CantonPrivyWalletCandidate,
): PreparedOperation {
  const publicKeyBase64 = candidate.publicKeyBase64 ?? "";
  const transfer = buildMockTransferInstruction(party);
  const payload = {
    action: "canton-coin-transfer-submit",
    network: demoConfig.cantonNetwork,
    partyId: party.partyId,
    provider: demoConfig.provider,
    publicKeyBase64,
    publicKeyFingerprint:
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    signerAddress: candidate.address,
    synchronizerId: demoConfig.synchronizerId,
    transfer,
  };

  return {
    operationTitle: "Prepared transfer submit",
    partyId: party.partyId,
    payload,
    preparedAt: new Date().toISOString(),
    preparedHashHex: hashCantonAuthorizationPayload({
      payload,
      purpose: "canton-coin-transfer-submit-demo",
    }),
  };
}

function buildMockTransferInstruction(
  party: CreatedParty | null,
): MockTransferInstruction {
  return {
    amount: transferDefaults.amount,
    contractId: transferDefaults.contractId,
    instrumentId: demoConfig.cantonCoinInstrumentId,
    memo: transferDefaults.memo,
    receiverPartyId: transferDefaults.receiverPartyId,
    templateId: transferDefaults.templateId,
    ...(party ? { senderPartyId: party.partyId } : {}),
  };
}

function mockCreatedParty({
  candidate,
  prepared,
  submitted,
}: {
  readonly candidate: CantonPrivyWalletCandidate;
  readonly prepared: PreparedOperation;
  readonly submitted: SubmittedOperation;
}): CreatedParty {
  return {
    createdAt: submitted.acceptedAt,
    partyId: prepared.partyId,
    providerPartyId: demoConfig.providerPartyId,
    publicKeyFingerprint: deriveCantonEd25519PublicKeyFingerprint(
      candidate.publicKeyBase64 ?? "",
    ),
    signerAddress: candidate.address,
    synchronizerId: demoConfig.synchronizerId,
    updateId: submitted.updateId,
  };
}

function verifySubmittedOperation({
  prepared,
  publicKey,
  publicKeyBase64,
  signatureBase64,
}: {
  readonly prepared: PreparedOperation;
  readonly publicKey: Uint8Array;
  readonly publicKeyBase64: string;
  readonly signatureBase64: string;
}): SubmittedOperation {
  const signature = base64ToBytes(signatureBase64);
  const message = hexToBytes(prepared.preparedHashHex);
  const verified = ed25519.verify(signature, message, publicKey);
  return {
    acceptedAt: new Date().toISOString(),
    checks: [
      { label: "Prepared hash", value: "Received" },
      { label: "Signature", value: signatureBase64 },
      { label: "Public key", value: publicKeyBase64 },
      { label: "Verification", value: verified ? "Passed" : "Failed" },
    ],
    updateId: `demo-update-${prepared.preparedHashHex.slice(0, 16)}`,
    verified,
  };
}

function normalizeSignatureResult(result: unknown): Uint8Array {
  const directBytes = bytesFromUnknown(result);
  if (directBytes) return directBytes;
  if (result && typeof result === "object" && "signature" in result) {
    const signature = (result as { readonly signature: unknown }).signature;
    const signatureBytes = bytesFromUnknown(signature);
    if (signatureBytes) return signatureBytes;
  }

  throw new Error("Privy returned an unsupported signature format.");
}

function bytesFromUnknown(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (Array.isArray(value) && value.every((item) => Number.isInteger(item))) {
    return new Uint8Array(value as number[]);
  }
  if (typeof value === "string") {
    try {
      return base64ToBytes(value);
    } catch {
      return null;
    }
  }
  return null;
}

function renderValueCard(label: string, value: string): ReactElement {
  return (
    <div className="value-card">
      <span>{label}</span>
      <code>{value}</code>
    </div>
  );
}

function renderWideValue(label: string, value: string): ReactElement {
  return (
    <div className="code-row">
      <div>
        <span>{label}</span>
        <code>{value}</code>
      </div>
      <button
        className="copy"
        onClick={() => void navigator.clipboard.writeText(value)}
        type="button"
      >
        Copy
      </button>
    </div>
  );
}

function renderDataRow(label: string, value: string): ReactElement {
  return (
    <div className="data-row" key={`${label}-${value.slice(0, 16)}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function readErrorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message.trim()
    ? error.message
    : fallback;
}

function sanitizePartyPrefix(value: string): string {
  const normalized = value.trim().replace(/\s+/g, "-");
  if (normalized.includes("::")) {
    throw new Error(
      'Party ID prefix cannot include the reserved "::" separator.',
    );
  }
  return normalized || "demo-party";
}

function maskAppId(appId: string): string {
  if (appId.length <= 8) return appId;
  return `${appId.slice(0, 4)}...${appId.slice(-4)}`;
}

function stepDescription(step: DemoStep): string {
  if (step === "connect") return "Login and select the Solana signer.";
  if (step === "party") return "Sign the mocked party creation request.";
  return "Sign the mocked transfer submit request.";
}
