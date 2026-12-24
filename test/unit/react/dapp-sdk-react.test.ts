/**
 * Canton's `dapp-sdk-react` over `useCantonPrivy`, wired as examples/dapp-sdk-react wires it: the hooks connect the Privy
 * wallet, submit through it, and report a user who declines. Privy's hooks are faked; the backend is real, in memory.
 */
import {
  act,
  createElement,
  useState,
  version as reactVersion,
  type ReactNode,
} from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  createCantonPrivyProviderAdapter,
  type CantonPrivyAppConfirm,
} from "../../../src/browser.js";
import { useCantonPrivy } from "../../../src/react.js";
import {
  createEd25519Key,
  createTestBackend,
  createTestPartyLedger,
  privyCantonWallet,
  signRawHashWith,
} from "../../support/index.js";
import { mount } from "../../support/render.js";

const privy = vi.hoisted(() => ({
  user: null as { id: string; linkedAccounts: unknown[] } | null,
  signRawHash: async (_input: never): Promise<unknown> => {
    throw new Error("no key");
  },
}));

vi.mock("@privy-io/react-auth", () => ({
  usePrivy: () => ({
    ready: true,
    authenticated: privy.user !== null,
    user: privy.user,
    getAccessToken: async () => "access",
  }),
  useIdentityToken: () => ({ identityToken: "identity" }),
  useLogin: () => ({ login: () => {} }),
  getIdentityToken: async () => "identity",
}));
vi.mock("@privy-io/react-auth/extended-chains", () => ({
  useCreateWallet: () => ({ createWallet: async () => {} }),
  useSignRawHash: () => ({
    signRawHash: (input: never) => privy.signRawHash(input),
  }),
}));

/** The browser globals `dapp-sdk` reads when it is imported and when it starts. */
function stubBrowser() {
  const data = new Map<string, string>();
  const storage = {
    getItem: (name: string) => data.get(name) ?? null,
    setItem: (name: string, value: string) => void data.set(name, value),
    removeItem: (name: string) => void data.delete(name),
  };
  vi.stubGlobal("window", globalThis);
  const events = new EventTarget();
  for (const name of [
    "addEventListener",
    "removeEventListener",
    "dispatchEvent",
  ] as const) {
    vi.stubGlobal(name, events[name].bind(events));
  }
  vi.stubGlobal("HTMLElement", class {});
  vi.stubGlobal("customElements", { define: () => {}, get: () => undefined });
  vi.stubGlobal("localStorage", storage);
  vi.stubGlobal("location", new URL("https://app.example/"));
}

afterEach(() => {
  privy.user = null;
});

// dapp-sdk-react needs React 19: the compatibility workflow's React 18 job skips this file.
const describeOnReact19 = describe.skipIf(reactVersion.startsWith("18."));

describeOnReact19.each([false, true])(
  "dapp-sdk-react (StrictMode: %s)",
  (strict) => {
    it("connects, submits, reports a decline and disconnects", async () => {
      stubBrowser();
      const { DappSDK } = await import("@canton-network/dapp-sdk");
      const {
        DappProvider,
        useAccounts,
        useConnection,
        usePrepareExecuteAndWait,
      } = await import("@canton-network/dapp-sdk-react");
      const key = await createEd25519Key();
      privy.user = {
        id: "did:privy:alice",
        linkedAccounts: [privyCantonWallet(key)],
      };
      privy.signRawHash = signRawHashWith(key) as typeof privy.signRawHash;
      const { server } = await createTestBackend({
        partyLedger: createTestPartyLedger(),
        policy: { commands: { check: async () => ({ allow: true }) } },
      });
      const fetch = async (input: string | URL | Request, init?: RequestInit) =>
        server.handle(new Request(input, init), {
          caller: { type: "session", subject: "alice" } as never,
        });
      const confirm = vi.fn<CantonPrivyAppConfirm>(async () => true);

      function CantonWallet({ children }: { readonly children?: ReactNode }) {
        const { session } = useCantonPrivy({
          url: "https://app.example/api/canton",
          fetch,
          confirm,
        });
        const [sdk] = useState(() => new DappSDK());
        const [options] = useState(() => ({
          defaultAdapters: [createCantonPrivyProviderAdapter({ session })],
          skipPicker: true,
        }));
        return createElement(DappProvider, { sdk, options, children });
      }
      const seen: {
        connection?: ReturnType<typeof useConnection>;
        accounts?: ReturnType<typeof useAccounts>;
        submit?: ReturnType<typeof usePrepareExecuteAndWait>;
      } = {};
      function App() {
        seen.connection = useConnection();
        seen.accounts = useAccounts();
        seen.submit = usePrepareExecuteAndWait();
        return null;
      }
      const until = (check: () => boolean) =>
        vi.waitFor(async () => {
          await act(async () => {});
          expect(check()).toBe(true);
        });

      const root = await mount(
        () => createElement(CantonWallet, null, createElement(App)),
        {},
        { strict },
      );
      await until(() => seen.connection!.isInitialized);
      expect(seen.connection!.isConnected).toBe(false);

      await act(async () => seen.connection!.connect());
      await until(() => seen.accounts!.primaryAccount !== undefined);
      expect(seen.connection!.error).toBeUndefined();
      expect(seen.connection!.isConnected).toBe(true);
      const partyId = `wallet::${key.fingerprint}`;
      expect(seen.accounts!.primaryAccount).toMatchObject({ partyId });

      const params = {
        commands: [
          {
            CreateCommand: {
              templateId: "#app:Main:Thing",
              createArguments: { owner: partyId },
            },
          },
        ],
      };
      await act(async () => {
        await expect(seen.submit!.mutateAsync(params)).resolves.toMatchObject({
          tx: { status: "executed" },
        });
      });

      confirm.mockResolvedValueOnce(false);
      await act(async () => {
        await expect(seen.submit!.mutateAsync(params)).rejects.toMatchObject({
          code: 4001,
        });
      });

      await act(async () => seen.connection!.disconnect());
      expect(seen.connection!.isConnected).toBe(false);
      await root.unmount();
    });
  },
);
