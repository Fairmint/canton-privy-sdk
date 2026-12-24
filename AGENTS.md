# canton-privy-sdk for coding agents

`@fairmint/canton-privy-sdk` lets Canton parties sign with Privy `canton` wallets. This file is for an agent that adds the
SDK to an app. Changing the SDK itself? Read [CONTRIBUTING.md](CONTRIBUTING.md).

## Integrate it

1. Pick the wallet: [which wallet do I need?](docs/concepts.md#which-wallet-do-i-need) The common case is a **user wallet**.
2. Copy the [Quickstart](README.md#quickstart). It is a whole Next.js app: install command, server route, page. For another
   framework, change only the route ([mounting the route](docs/integration-guide.md#mounting-the-route)).
3. Use Canton's official SDKs around it: `@canton-network/dapp-sdk` in the page ([or its React hooks](docs/cip-0103.md#with-dapp-sdk-react))
   and `@canton-network/wallet-sdk` on the server.
4. Ask your user for what you cannot create: a Privy app (ID and secret, with **"Return user data in an identity token"**
   on), a participant's Ledger JSON API URL, and a participant user with its credentials. Never invent one.
5. Check it: typecheck, build, then sign one transaction on LocalNet or DevNet.

## Which entry to import

| Code runs in                  | Import from                                                                     |
| ----------------------------- | ------------------------------------------------------------------------------- |
| A React page                  | `@fairmint/canton-privy-sdk/react`                                              |
| React Native                  | `@fairmint/canton-privy-sdk/expo`                                               |
| Any other browser code        | `@fairmint/canton-privy-sdk/browser`                                            |
| The server                    | `@fairmint/canton-privy-sdk/server`, and `/privy-node` for Privy's server calls |
| Shared types, errors, prompts | `@fairmint/canton-privy-sdk`                                                    |

The package is ESM only and needs Node 22.12 or later. Types and their comments ship in it: read
`node_modules/@fairmint/canton-privy-sdk/dist/*.d.ts` for exact signatures, never guess an option name.

## Rules that prevent real losses

- **Never resend after an unknown outcome** (`outcome: "unknown"`, code `-32002`). The payment may have gone through. Look
  it up first: [Outcomes](docs/outcomes.md).
- **Never trust the browser** for who the caller is or which party is theirs. `authenticate` reads the request's headers
  and `policy.account` checks the key ([Signing boundary](docs/signing-boundary.md)).
- **Keep on the server only:** the Privy app secret, the authorization key, the binding `secret` and the ledger token.
- **Always show the approval dialog.** Privy shows none for a Canton signature, so yours is the user's only consent.
- **Commands are refused unless a rule allows them.** Token transfers are allowed by default. Your own Daml choices need
  [a rule](docs/token-standard.md#app-rules). Never replace the policy with one that allows everything.
- **Name templates by package name** (`#my-package:Module:Template`), never by package ID.
- **Several server instances need a shared replay store**: [Replay stores](docs/replay-stores.md).

## When something fails

| Symptom                                              | Usual cause                                                                                                     |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| Every request answers 401                            | "Return user data in an identity token" is off in Privy, or the page does not send the token                    |
| `next build` fails with "HTMLElement is not defined" | `@canton-network/dapp-sdk` is imported at the top of a file. Load it with `await import(...)` when it is needed |
| npm stops with `ERESOLVE` over `@solana/kit`         | Both Privy SDKs in one `package.json`. Add the `overrides` entry from the [Quickstart](README.md#1-install)     |
| `POLICY_DENIED`                                      | No rule allows the command ([App rules](docs/token-standard.md#app-rules))                                      |
| `DISCLOSED_CONTRACT_REFUSED`                         | The token's registry is not known to the policy ([Other registries](docs/token-standard.md#other-registries))   |

Every other code: [Errors](docs/errors.md). Every page: [`llms.txt`](llms.txt).
