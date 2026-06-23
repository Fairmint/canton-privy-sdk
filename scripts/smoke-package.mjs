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
      'import * as client from "@fairmint/canton-privy-sdk/client";',
      'import * as contracts from "@fairmint/canton-privy-sdk/contracts";',
      'import * as server from "@fairmint/canton-privy-sdk/server";',
      "",
      'if (typeof root.createSolanaPrivyCantonWalletCandidate !== "function") throw new Error("Missing root export.");',
      'if (typeof client.createCantonWalletClient !== "function") throw new Error("Missing client export.");',
      'if (typeof contracts.createCantonWalletRouteSchemas !== "function") throw new Error("Missing contracts export.");',
      'if (typeof server.assertPrivyLinkedSolanaPublicKey !== "function") throw new Error("Missing server export.");',
      "",
    ].join("\n"),
  );
  execFileSync("node", ["smoke.mjs"], { cwd: smokeDir, stdio: "inherit" });
  console.log(`Package smoke passed for ${filename}`);
} finally {
  rmSync(smokeDir, { force: true, recursive: true });
  rmSync(tarballPath, { force: true });
}
