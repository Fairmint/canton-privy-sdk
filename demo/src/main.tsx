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
  createSolanaPrivyCantonWalletCandidate,
  deriveCantonEd25519PublicKeyFingerprint,
  hashCantonAuthorizationPayload,
  hexToBytes,
  type CantonPrivySigningUiOptionsOverride,
  type CantonPrivyWalletCandidate,
  type SolanaPrivySignMessage,
} from "@fairmint/canton-privy-sdk";

import "./styles.css";

type DemoStep = "connect" | "approve";

interface PreparedOperation {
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
  provider: "demo-validator",
} as const;

const stepOrder: readonly DemoStep[] = ["connect", "approve"];
const stepLabels: Record<DemoStep, string> = {
  approve: "Approve Canton action",
  connect: "Privy session",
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
  const [error, setError] = useState<string | null>(null);
  const [partyPrefix, setPartyPrefix] = useState("demo-party");
  const [prepared, setPrepared] = useState<PreparedOperation | null>(null);
  const [signatureBase64, setSignatureBase64] = useState<string | null>(null);
  const [signing, setSigning] = useState(false);
  const [step, setStep] = useState<DemoStep>("connect");
  const [submitted, setSubmitted] = useState<SubmittedOperation | null>(null);
  const [creatingWallet, setCreatingWallet] = useState(false);

  const { authenticated, logout, ready, user } = usePrivy();
  const { login } = useLogin({
    onComplete: () => {
      setError(null);
      setStep("approve");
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
        ? createSolanaPrivyCantonWalletCandidate(
            activeWallet,
            signMessageAdapter,
            {
              defaultUiOptions: {
                buttonText: "Approve",
                description: "Sign the prepared Canton hash with Privy.",
                showWalletUIs: true,
                title: "Approve Canton action",
              },
              label: activeWallet.standardWallet.name,
            },
          )
        : null,
    [activeWallet, signMessageAdapter],
  );

  const publicKeyFingerprint = candidate?.publicKeyBase64
    ? deriveCantonEd25519PublicKeyFingerprint(candidate.publicKeyBase64)
    : null;

  const handleCreateWallet = async (): Promise<void> => {
    setCreatingWallet(true);
    setError(null);
    try {
      await createWallet({ createAdditional: false });
      setStep("approve");
    } catch (walletError) {
      setError(
        readErrorMessage(walletError, "Could not create a Privy wallet."),
      );
    } finally {
      setCreatingWallet(false);
    }
  };

  const handleLogout = async (): Promise<void> => {
    await logout();
    setPrepared(null);
    setSignatureBase64(null);
    setSubmitted(null);
    setStep("connect");
  };

  const runOperation = async (): Promise<void> => {
    if (!candidate || !activeWallet) {
      setError("Connect or create a Privy Solana wallet first.");
      return;
    }

    const nextPrepared = buildPreparedOperation(candidate);
    setPrepared(nextPrepared);
    setSignatureBase64(null);
    setSubmitted(null);
    setSigning(true);
    setError(null);

    try {
      const nextSignatureBase64 = await candidate.signHashHex?.(
        nextPrepared.preparedHashHex,
        {
          buttonText: "Approve",
          description: `Approve the prepared Canton hash for ${nextPrepared.partyId}.`,
          showWalletUIs: true,
          title: "Approve Canton action",
        },
      );
      if (!nextSignatureBase64) {
        throw new Error("Privy did not return a signature.");
      }

      setSignatureBase64(nextSignatureBase64);
      setSubmitted(
        verifySubmittedOperation({
          prepared: nextPrepared,
          publicKey: base58ToBytes(activeWallet.address),
          publicKeyBase64: candidate.publicKeyBase64 ?? "",
          signatureBase64: nextSignatureBase64,
        }),
      );
    } catch (signError) {
      setError(readErrorMessage(signError, "Signature approval failed."));
    } finally {
      setSigning(false);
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
          mode="Real Privy"
          walletAddress={activeWallet?.address ?? null}
          signatureState={signatureBase64 ? "Privy approved" : "Missing"}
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
      ) : (
        <ApprovePanel
          authenticated={authenticated}
          canSign={Boolean(candidate) && !signing}
          onPartyPrefixChange={setPartyPrefix}
          onRun={runOperation}
          partyPrefix={partyPrefix}
          prepared={prepared}
          signatureBase64={signatureBase64}
          signing={signing}
          submitted={submitted}
          walletAddress={activeWallet?.address ?? null}
        />
      )}
    </DemoShell>
  );

  function buildPreparedOperation(
    walletCandidate: CantonPrivyWalletCandidate,
  ): PreparedOperation {
    const normalizedPartyPrefix = sanitizePartyPrefix(partyPrefix);
    setPartyPrefix(normalizedPartyPrefix);
    const publicKeyBase64 = walletCandidate.publicKeyBase64 ?? "";
    const partyId = buildCantonPartyId(
      normalizedPartyPrefix,
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    );
    const payload = {
      network: demoConfig.cantonNetwork,
      partyHint: normalizedPartyPrefix,
      partyId,
      provider: demoConfig.provider,
      publicKeyBase64,
      publicKeyFingerprint:
        deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
      solanaAddress: walletCandidate.address,
    };

    return {
      partyId,
      payload,
      preparedAt: new Date().toISOString(),
      preparedHashHex: hashCantonAuthorizationPayload({
        payload,
        purpose: "canton-external-party-demo",
      }),
    };
  }
}

function UnconfiguredDemo(): ReactElement {
  const [error, setError] = useState<string | null>(null);
  const [partyPrefix, setPartyPrefix] = useState("demo-party");
  const [prepared, setPrepared] = useState<PreparedOperation | null>(null);
  const [signatureBase64, setSignatureBase64] = useState<string | null>(null);
  const [step, setStep] = useState<DemoStep>("connect");
  const [submitted, setSubmitted] = useState<SubmittedOperation | null>(null);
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
    setPrepared(null);
    setSignatureBase64(null);
    setSubmitted(null);
    setError(null);
    setStep("approve");
  };

  const runLocalOperation = async (): Promise<void> => {
    if (!wallet) {
      setError("Create the local smoke-test wallet first.");
      return;
    }

    const normalizedPartyPrefix = sanitizePartyPrefix(partyPrefix);
    setPartyPrefix(normalizedPartyPrefix);
    const preparedHash = buildLocalPreparedOperation(
      normalizedPartyPrefix,
      wallet.candidate,
    );
    setPrepared(preparedHash);
    setSignatureBase64(null);
    setSubmitted(null);
    setError(null);

    const nextSignatureBase64 = await wallet.candidate.signHashHex?.(
      preparedHash.preparedHashHex,
    );
    if (!nextSignatureBase64) {
      setError("Local smoke-test wallet did not return a signature.");
      return;
    }

    setSignatureBase64(nextSignatureBase64);
    setSubmitted(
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
          mode="Local smoke test"
          walletAddress={wallet?.candidate.address ?? null}
          signatureState={signatureBase64 ? "Locally signed" : "Missing"}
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
      ) : (
        <ApprovePanel
          authenticated={Boolean(wallet)}
          canSign={Boolean(wallet)}
          onPartyPrefixChange={setPartyPrefix}
          onRun={runLocalOperation}
          partyPrefix={partyPrefix}
          prepared={prepared}
          signatureBase64={signatureBase64}
          signing={false}
          submitted={submitted}
          walletAddress={wallet?.candidate.address ?? null}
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
          <p>Sign a prepared Canton hash with a Privy Solana wallet.</p>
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

function ApprovePanel({
  authenticated,
  canSign,
  onPartyPrefixChange,
  onRun,
  partyPrefix,
  prepared,
  signatureBase64,
  signing,
  submitted,
  walletAddress,
}: {
  readonly authenticated: boolean;
  readonly canSign: boolean;
  readonly onPartyPrefixChange: (value: string) => void;
  readonly onRun: () => void;
  readonly partyPrefix: string;
  readonly prepared: PreparedOperation | null;
  readonly signatureBase64: string | null;
  readonly signing: boolean;
  readonly submitted: SubmittedOperation | null;
  readonly walletAddress: string | null;
}): ReactElement {
  const actionLabel = signing
    ? "Waiting for Privy"
    : submitted
      ? "Approve another action"
      : "Approve Canton action";

  return (
    <section>
      <div className="panel-header">
        <span className="eyebrow">Step 2</span>
        <h2>Approve one Canton action</h2>
      </div>
      <p className="panel-copy">
        The backend prepares the hash; Privy displays the wallet approval; the
        returned signature is verified against the selected Solana public key.
      </p>
      <label className="field">
        <span>Party ID prefix</span>
        <input
          disabled={!authenticated || signing}
          onChange={(event) => onPartyPrefixChange(event.target.value)}
          value={partyPrefix}
        />
      </label>
      <div className="action-row">
        <button
          className="button primary"
          disabled={!canSign}
          onClick={onRun}
          type="button"
        >
          {actionLabel}
        </button>
      </div>
      {prepared ? (
        <PreparedDetails prepared={prepared} />
      ) : (
        <div className="empty-state">
          {walletAddress
            ? "Choose a prefix, then approve the prepared hash."
            : "Connect a Privy Solana wallet first."}
        </div>
      )}
      {signatureBase64
        ? renderWideValue("Signature base64", signatureBase64)
        : null}
      {submitted ? <SubmittedDetails submitted={submitted} /> : null}
    </section>
  );
}

function BoundaryPanel({
  appId,
  mode,
  signatureState,
  walletAddress,
}: {
  readonly appId: string;
  readonly mode: string;
  readonly signatureState: string;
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
        <li>The browser signs prepared Canton hash bytes.</li>
        <li>The backend receives public keys and user-approved signatures.</li>
      </ul>
      <div className="config-block">
        <h3>Demo state</h3>
        <div className="data-list">
          {renderDataRow("Mode", mode)}
          {renderDataRow("Privy app", appId)}
          {renderDataRow("Wallet", walletAddress ?? "Not connected")}
          {renderDataRow("Signature", signatureState)}
          {renderDataRow("Network", demoConfig.cantonNetwork)}
          {renderDataRow("Provider", demoConfig.provider)}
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
      <h3>Prepared Canton work</h3>
      <div className="data-list">
        {renderDataRow("Party", prepared.partyId)}
        {renderDataRow("Prepared", prepared.preparedAt)}
      </div>
      {renderWideValue("Prepared hash hex", prepared.preparedHashHex)}
      <pre>{JSON.stringify(prepared.payload, null, 2)}</pre>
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

function buildLocalPreparedOperation(
  partyPrefix: string,
  candidate: CantonPrivyWalletCandidate,
): PreparedOperation {
  const publicKeyBase64 = candidate.publicKeyBase64 ?? "";
  const partyId = buildCantonPartyId(
    partyPrefix,
    deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
  );
  const payload = {
    network: demoConfig.cantonNetwork,
    partyHint: partyPrefix,
    partyId,
    provider: demoConfig.provider,
    publicKeyBase64,
    publicKeyFingerprint:
      deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64),
    solanaAddress: candidate.address,
  };

  return {
    partyId,
    payload,
    preparedAt: new Date().toISOString(),
    preparedHashHex: hashCantonAuthorizationPayload({
      payload,
      purpose: "canton-external-party-demo",
    }),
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
  return "Open Privy and sign the prepared hash.";
}
