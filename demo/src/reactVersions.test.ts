import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

describe("react dependency alignment", () => {
  it("keeps react and react-dom on the same exact version", () => {
    const packageJsonPath = join(
      dirname(fileURLToPath(import.meta.url)),
      "../package.json",
    );
    const pkg = JSON.parse(readFileSync(packageJsonPath, "utf8")) as {
      dependencies: {
        react: string;
        "react-dom": string;
      };
    };

    expect(pkg.dependencies.react).toBe(pkg.dependencies["react-dom"]);
  });
});
