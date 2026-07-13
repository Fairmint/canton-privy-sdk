import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const compatibilityDir = mkdtempSync(
  join(tmpdir(), "canton-privy-node-sdk-compatibility-"),
);
const requestedNodeSdkVersion =
  process.env.CANTON_NODE_SDK_VERSION?.trim() || "latest";
let tarballPath;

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
