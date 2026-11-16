import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const compatibilityDir = mkdtempSync(
  join(tmpdir(), "canton-privy-node-sdk-compatibility-"),
);
const requestedNodeSdkVersion =
  process.env.CANTON_NODE_SDK_VERSION?.trim() || "0.0.278";
let tarballPath;

/**
 * The provider in the real node-sdk wallets: an ownership proof the root `verifyWalletOwnership` accepts, a holdings
 * read, a transfer-offer accept, and `createTokenWallet(...).acceptMintOffer` (the drop-in path) through the in-process
 * backend and its token-wallet command rules.
 */
const RUNTIME_SMOKE = `
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import {
  bytesToBase64,
  ed25519PublicKeyBase64ToSolanaAddress,
  deriveCantonEd25519PublicKeyFingerprint,
} from "@fairmint/canton-privy-sdk";
import {
  createCantonPrivyCip103FetchClient,
  createCantonPrivyCip103Provider,
  describeCantonPrivyCip103Request,
} from "@fairmint/canton-privy-sdk/browser";
import {
  CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES,
  allowCantonPrivyCip103Choices,
  createCantonPrivyCip103Backend,
  createCantonPrivyOperationIssuer,
  createInMemoryCantonPrivyReplayStore,
} from "@fairmint/canton-privy-sdk/server";

const require = createRequire(import.meta.url);
const Wallets = require("@fairmint/canton-node-sdk/build/src/wallets/index.js");
const { verifyWalletOwnership } = require("@fairmint/canton-node-sdk");

const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const publicKeyBase64 = bytesToBase64(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
const partyId = "alice::" + deriveCantonEd25519PublicKeyFingerprint(publicKeyBase64);
const wallet = { address: ed25519PublicKeyBase64ToSolanaAddress(publicKeyBase64), standardWallet: { name: "Privy" } };
const signMessage = async ({ message }) => ({
  signature: new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, message)),
});

let hashes = 0;
let failNextPrepare = false;
const submitted = [];
const ledger = {
  async prepareSubmission(input) {
    if (failNextPrepare) {
      failNextPrepare = false;
      throw { status: 500 };
    }
    submitted.push(input.command);
    hashes += 1;
    return {
      preparedTransaction: "dHg=",
      preparedTransactionHashHex: hashes.toString(16).padStart(64, "0"),
      hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    };
  },
  async executeSubmissionAndWait() {
    return { updateId: "update-1", completionOffset: 6 };
  },
  async read(input) {
    if (input.resource === "/v2/state/ledger-end") return { offset: 5 };
    // The one mint offer, to a read whose filter names the MintOffer template.
    const entries = JSON.stringify(input.body).includes("MintOffer") ? [mintOfferEntry()] : [];
    if (input.resource === "/v2/state/active-contracts-page") {
      return { activeContracts: entries, activeAtOffset: input.body.activeAtOffset, nextPageToken: null };
    }
    return entries;
  },
};
const operator = "operator::1220" + "2".repeat(64);
const registryProvider = "provider::1220" + "3".repeat(64);
const registrar = "registrar::1220" + "1".repeat(64);
function mintOfferEntry() {
  return {
    contractEntry: {
      JsActiveContract: {
        synchronizerId: "global-domain::1220abcd",
        createdEvent: {
          contractId: "00mint",
          templateId: "0123abcd:Utility.Registry.App.V0.Model.Mint:MintOffer",
          packageName: "utility-registry-app-v0",
          signatories: [registryProvider],
          createArgument: {
            operator,
            provider: registryProvider,
            mint: {
              instrumentId: { admin: registrar, id: "TOKEN" },
              amount: "1.0",
              holder: partyId,
              reference: "",
              requestedAt: new Date().toISOString(),
              executeBefore: new Date(Date.now() + 60_000).toISOString(),
            },
          },
        },
      },
    },
  };
}
const issuer = await createCantonPrivyOperationIssuer({
  audience: "compat",
  secret: "compatibility-binding-secret-32-bytes!",
  replayStore: createInMemoryCantonPrivyReplayStore(),
});
const backend = createCantonPrivyCip103Backend({
  issuer,
  ledger,
  resolveAccount: async (auth, claimed) => (auth === "session" ? claimed : null),
  authorizeCommand: allowCantonPrivyCip103Choices(CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES),
  synchronizerId: "global-domain::1220abcd",
});
const provider = createCantonPrivyCip103Provider({
  audience: "compat",
  wallet,
  signMessage,
  partyId,
  networkId: "canton:devnet",
  backend: createCantonPrivyCip103FetchClient({
    url: "/api/canton",
    fetch: async (_url, init) => {
      const response = await backend.handle(JSON.parse(init.body), "session");
      return new Response(JSON.stringify(response.body), { status: response.status });
    },
  }),
  approval: { mode: "privy-prompt", prompt: describeCantonPrivyCip103Request },
});

const issuedAt = new Date();
const challenge = {
  domain: "app.example.com",
  nonce: "nonce-0123456789abcdef",
  issuedAt: issuedAt.toISOString(),
  expiresAt: new Date(issuedAt.getTime() + 5 * 60_000).toISOString(),
  network: "canton:devnet",
};
const proof = await Wallets.proveWalletOwnership(provider, { challenge });
const verification = verifyWalletOwnership(proof, {
  expectedNonce: challenge.nonce,
  expectedDomain: challenge.domain,
  expectedPartyId: partyId,
});
assert.equal(verification.verified, true, JSON.stringify(verification));

const offer = {
  contractId: "00offer",
  sender: "bob::1220" + "0".repeat(64),
  receiver: partyId,
  instrumentId: { admin: registrar, id: "TOKEN" },
  amount: "1.0",
  memo: null,
  requestedAt: issuedAt.toISOString(),
  executeBefore: challenge.expiresAt,
  operator,
  provider: registryProvider,
};
const registry = {
  servesHolding: () => true,
  pendingTransfers: async () => [offer],
  expectedTransferFactoryTemplates: [],
  transferFactory: async () => {
    throw new Error("unused");
  },
  transferInstructionContext: async () => ({ choiceContextData: { values: {} }, disclosedContracts: [] }),
};
const tokenWallet = Wallets.createTokenStandardWallet({ provider, registry });
assert.deepEqual(await tokenWallet.listHoldings(), []);
const accepted = await tokenWallet.acceptTransferOffer("00offer");
assert.equal(accepted.updateId, "update-1");
assert.equal(submitted.at(-1).ExerciseCommand.choice, "TransferInstruction_Accept");

// The drop-in path: a DA token wallet over the provider, its MintOffer_Accept allowed by the token-wallet rules.
const daWallet = Wallets.createTokenWallet({
  provider,
  registry: {
    ...registry,
    trustedProvidersOf: (admin) => (admin === registrar ? [registryProvider] : []),
    operatorParty: async () => operator,
    mintOfferAcceptContext: async () => ({ choiceContextData: { values: {} }, disclosedContracts: [] }),
  },
});
const before = submitted.length;
const minted = await daWallet.acceptMintOffer("00mint");
assert.equal(minted.updateId, "update-1");
assert.equal(submitted.length, before + 1, "the backend prepared the MintOffer_Accept");
assert.equal(submitted.at(-1).ExerciseCommand.choice, "MintOffer_Accept");
assert.equal(submitted.at(-1).ExerciseCommand.contractId, "00mint");

// A prepare failure: nothing was submitted, so node-sdk must report "failed", never "unknown".
failNextPrepare = true;
await assert.rejects(daWallet.acceptMintOffer("00mint"), (error) => {
  assert.equal(error.outcome, "failed", String(error));
  return true;
});
console.log("CIP-0103 provider runtime smoke passed.");
`;

try {
  const packOutput = execFileSync("npm", ["pack", "--json", "--silent"], {
    cwd: packageRoot,
    encoding: "utf8",
  });
  const jsonStart = packOutput.indexOf("[");
  if (jsonStart === -1) {
    throw new Error("npm pack did not return JSON output.");
  }
  const [{ filename }] = JSON.parse(packOutput.slice(jsonStart));
  tarballPath = join(packageRoot, filename);

  execFileSync("npm", ["init", "-y"], {
    cwd: compatibilityDir,
    stdio: "ignore",
  });
  execFileSync(
    "npm",
    [
      "install",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "--package-lock=false",
      tarballPath,
      `@fairmint/canton-node-sdk@${requestedNodeSdkVersion}`,
    ],
    { cwd: compatibilityDir, stdio: "inherit" },
  );

  const nodeSdkDir = join(
    compatibilityDir,
    "node_modules/@fairmint/canton-node-sdk",
  );
  // The CIP-0103 wallets module ships from @fairmint/canton-node-sdk 0.0.278.
  // Without it the drop-in claim is untested, so fail rather than skip; an older version is checked only on request.
  const hasWallets = existsSync(join(nodeSdkDir, "build/src/wallets"));
  if (!hasWallets) {
    if (process.env.CANTON_NODE_SDK_ALLOW_NO_WALLETS !== "1") {
      throw new Error(
        `@fairmint/canton-node-sdk ${requestedNodeSdkVersion} has no build/src/wallets module (needs >= 0.0.278), so the CIP-0103 provider cannot be checked. Set CANTON_NODE_SDK_ALLOW_NO_WALLETS=1 to check only the signer types.`,
      );
    }
    console.log(
      "Skipping the CIP-0103 provider checks (CANTON_NODE_SDK_ALLOW_NO_WALLETS=1).",
    );
  }

  writeFileSync(
    join(compatibilityDir, "compatibility.ts"),
    `import type {
  CantonEd25519Signer as NodeSdkSigner,
  CantonEd25519SigningRequest as NodeSdkSigningRequest,
} from "@fairmint/canton-node-sdk";
import type {
  CantonEd25519Signer,
  CantonEd25519SigningRequest,
} from "@fairmint/canton-privy-sdk";
import type { PrivyBrowserCantonSigner } from "@fairmint/canton-privy-sdk/browser";
import type { PrivyServerCantonSigner } from "@fairmint/canton-privy-sdk/server";

type Assert<T extends true> = T;
type IsAssignable<From, To> = [From] extends [To] ? true : false;

type SdkSignerImplementsNodeSdkSigner = Assert<
  IsAssignable<CantonEd25519Signer, NodeSdkSigner>
>;
type BrowserSignerImplementsNodeSdkSigner = Assert<
  IsAssignable<PrivyBrowserCantonSigner, NodeSdkSigner>
>;
type ServerSignerImplementsNodeSdkSigner = Assert<
  IsAssignable<PrivyServerCantonSigner, NodeSdkSigner>
>;
type NodeRequestImplementsSdkRequest = Assert<
  IsAssignable<NodeSdkSigningRequest, CantonEd25519SigningRequest>
>;
type SdkRequestImplementsNodeRequest = Assert<
  IsAssignable<CantonEd25519SigningRequest, NodeSdkSigningRequest>
>;
${
  hasWallets
    ? `
import type { Cip103Provider } from "@fairmint/canton-node-sdk/build/src/wallets/index.js";
import type { CantonPrivyCip103Provider } from "@fairmint/canton-privy-sdk/browser";

type PrivyProviderImplementsNodeSdkProvider = Assert<
  IsAssignable<CantonPrivyCip103Provider, Cip103Provider>
>;
`
    : ""
}
export {};
`,
  );
  writeFileSync(
    join(compatibilityDir, "tsconfig.json"),
    JSON.stringify(
      {
        compilerOptions: {
          exactOptionalPropertyTypes: true,
          lib: ["ES2022", "DOM"],
          module: "ES2022",
          moduleResolution: "Bundler",
          noEmit: true,
          skipLibCheck: true,
          strict: true,
          target: "ES2022",
        },
        include: ["compatibility.ts"],
      },
      null,
      2,
    ),
  );

  execFileSync(
    process.execPath,
    [join(packageRoot, "node_modules/typescript/bin/tsc"), "-p", "."],
    { cwd: compatibilityDir, stdio: "inherit" },
  );
  if (hasWallets) {
    writeFileSync(join(compatibilityDir, "smoke.mjs"), RUNTIME_SMOKE);
    execFileSync(process.execPath, ["smoke.mjs"], {
      cwd: compatibilityDir,
      stdio: "inherit",
    });
  }
  const installedNodeSdk = JSON.parse(
    readFileSync(
      join(
        compatibilityDir,
        "node_modules/@fairmint/canton-node-sdk/package.json",
      ),
      "utf8",
    ),
  );
  console.log(
    `Canton node SDK compatibility passed for ${installedNodeSdk.version}.`,
  );
} finally {
  rmSync(compatibilityDir, { force: true, recursive: true });
  if (tarballPath) rmSync(tarballPath, { force: true });
}
