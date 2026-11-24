import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const packOutput = execFileSync("npm", ["pack", "--json", "--silent"], {
  cwd: packageRoot,
  encoding: "utf8",
});
const jsonStart = packOutput.indexOf("[");
if (jsonStart === -1) {
  throw new Error("npm pack did not return JSON output.");
}
const [{ filename }] = JSON.parse(packOutput.slice(jsonStart));
const tarballPath = join(packageRoot, filename);
const smokeDir = mkdtempSync(join(tmpdir(), "canton-privy-sdk-smoke-"));

try {
  execFileSync("npm", ["init", "-y"], { cwd: smokeDir, stdio: "ignore" });
  execFileSync("npm", ["install", "--package-lock=false", tarballPath], {
    cwd: smokeDir,
    stdio: "inherit",
  });
  writeFileSync(
    join(smokeDir, "smoke.mjs"),
    [
      'import * as root from "@fairmint/canton-privy-sdk";',
      'import * as browser from "@fairmint/canton-privy-sdk/browser";',
      'import * as server from "@fairmint/canton-privy-sdk/server";',
      "",
      "const expected = {",
      "  root: [",
      '    "CANTON_PRIVY_SDK_VERSION",',
      '    "CantonPrivyCip103Error",',
      '    "CantonPrivyError",',
      '    "deriveCantonEd25519PublicKeyFingerprint",',
      '    "describeCantonPrivySigningIntent",',
      '    "parseCantonPrivyTokenWalletCommand",',
      '    "CANTON_PRIVY_TOKEN_WALLET_ACTIONS",',
      '    "verifyCantonEd25519Signature",',
      '    "isCantonPrivyProvider",',
      '    "deriveCantonPrivyPartyHint",',
      '    "deriveCantonPrivyPartyId",',
      '    "validateCantonPrivyPartyHint",',
      '    "cantonPrivyPartyChoices",',
      '    "preferredCantonPrivyParty",',
      '    "cantonPrivyCreatePartyBlocker",',
      '    "isCantonPrivyUserRejection",',
      '    "CANTON_PRIVY_CIP103_MAX_REASON_LENGTH",',
      '    "privyCantonPublicKeyToBase64",',
      '    "privyCantonWalletPublicKeyBase64",',
      "  ],",
      "  browser: [",
      '    "createCantonPrivyCip103Provider",',
      '    "createCantonPrivyFetchClient",',
      '    "onboardCantonPrivyParty",',
      '    "isPrivyCantonEmbeddedWallet",',
      '    "pickPrivyCantonWallet",',
      '    "privyCantonEmbeddedWallets",',
      '    "hasLinkedCantonEmbeddedWallet",',
      '    "createCantonPrivyUserSignedWallet",',
      '    "createCantonPrivySession",',
      '    "createCantonPrivyConfirmQueue",',
      '    "createPrivyIdentityTokenReader",',
      "  ],",
      "  server: [",
      '    "CANTON_PRIVY_CIP103_DEDUPLICATION_MARGIN_MS",',
      '    "CANTON_PRIVY_CIP103_TOKEN_WALLET_ACTION_RULES",',
      '    "CANTON_PRIVY_CIP103_TOKEN_WALLET_RULES",',
      '    "allowCantonPrivyCip103Choices",',
      '    "cantonPrivyTokenWalletPolicy",',
      '    "createNodeSdkCip103Ledger",',
      '    "assertPrivyIdentityLinkedCantonKey",',
      '    "cantonPrivyCip103HttpStatus",',
      '    "createCantonPrivyCip103Backend",',
      '    "createCantonPrivyCip103Provider",',
      '    "createInMemoryCantonPrivyReplayStore",',
      '    "findPrivyIdentityLinkedCantonKey",',
      '    "onboardCantonPrivyParty",',
      '    "createCantonPrivyServer",',
      '    "createInMemoryCantonPrivyRateLimiter",',
      '    "createNodeSdkPartyLedger",',
      "  ],",
      "};",
      "const removed = {",
      "  root: [",
      '    "cantonEd25519SigningRequestSchema",',
      '    "validateCantonSigningRequest",',
      '    "describeCantonPrivyCip103Request",',
      '    "cantonPrivyOperationReceiptSchema",',
      '    "cantonPrivyPreparedOperationSchema",',
      '    "parseCantonPrivyOperationReceipt",',
      '    "parseCantonPrivyPreparedOperation",',
      '    "solanaAddressToEd25519PublicKeyBase64",',
      '    "ed25519PublicKeyBase64ToSolanaAddress",',
      '    "ed25519PublicKeyBase64ToStellarAddress",',
      "  ],",
      "  browser: [",
      '    "createPrivyBrowserCantonSigner",',
      '    "createCantonPrivyBrowserClient",',
      '    "createCantonPrivyFetchTransport",',
      '    "createCantonPrivyCip103FetchClient",',
      '    "describeCantonPrivyCip103Request",',
      '    "CantonPrivyCip103Error",',
      '    "isPrivyEmbeddedWallet",',
      '    "pickPrivySolanaWallet",',
      '    "hasLinkedSolanaEmbeddedWallet",',
      '    "cantonPrivyApprovalState",',
      "  ],",
      "  server: [",
      '    "ensurePrivyManagedCantonSigner",',
      '    "createCantonPrivyOperationIssuer",',
      '    "assertPrivyIdentityLinkedSolanaKey",',
      '    "findPrivyIdentityLinkedSolanaKey",',
      "  ],",
      "};",
      "const modules = { root, browser, server };",
      "for (const [entry, names] of Object.entries(expected)) {",
      "  for (const name of names) {",
      "    if (modules[entry][name] === undefined) throw new Error(`Missing ${entry} export ${name}.`);",
      "  }",
      "}",
      "for (const [entry, names] of Object.entries(removed)) {",
      "  for (const name of names) {",
      "    if (name in modules[entry]) throw new Error(`Removed ${entry} export ${name} is still exported.`);",
      "  }",
      "}",
      'const { readFileSync } = await import("node:fs");',
      'const installed = JSON.parse(readFileSync("node_modules/@fairmint/canton-privy-sdk/package.json", "utf8"));',
      'if (root.CANTON_PRIVY_SDK_VERSION !== installed.version) throw new Error("CANTON_PRIVY_SDK_VERSION does not match package.json.");',
      "",
      "// The browser entry refuses a privy-managed wallet: it is server-only.",
      "const refused = await browser",
      '  .createCantonPrivyCip103Provider({ wallet: { kind: "privy-managed" } })',
      "  .then(",
      "    () => null,",
      "    (error) => error,",
      "  );",
      'if (refused?.code !== "WALLET_KIND_UNSUPPORTED") throw new Error(`Expected WALLET_KIND_UNSUPPORTED, got ${String(refused?.code)}.`);',
      "",
    ].join("\n"),
  );
  execFileSync("node", ["smoke.mjs"], { cwd: smokeDir, stdio: "inherit" });
  console.log(`Package smoke passed for ${filename}`);
} finally {
  rmSync(smokeDir, { force: true, recursive: true });
  rmSync(tarballPath, { force: true });
}
