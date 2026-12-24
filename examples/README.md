# Examples

Each folder runs on its own and has a README with the steps. They build the SDK from this repository's source; in your
own app, install the published package.

## Start with one of these

| I am building                                        | Example                                                          | Uses                                       |
| ---------------------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------ |
| A page where users pick a wallet, Privy among them   | [`dapp-sdk-browser`](dapp-sdk-browser/README.md)                 | `@canton-network/dapp-sdk`                 |
| A page where Privy is the only wallet                | [`react-user-wallet`](react-user-wallet/README.md)               | `useCantonPrivy`, React                    |
| A React page on Canton's own hooks                   | [`dapp-sdk-react`](dapp-sdk-react/README.md)                     | `@canton-network/dapp-sdk-react`           |
| The backend for these pages                          | [`devnet-reference`](devnet-reference/README.md)                 | `@canton-network/wallet-sdk` (or node-sdk) |
| A script or job that signs with the app's own wallet | [`wallet-sdk-server-wallet`](wallet-sdk-server-wallet/README.md) | `@canton-network/wallet-sdk`               |

```mermaid
flowchart LR
    A["dapp-sdk-browser"] -->|/api/canton| C["devnet-reference<br/>(backend)"]
    B["react-user-wallet"] -->|/api/canton| C
    F["dapp-sdk-react"] -->|/api/canton| C
    C --> D["Your participant:<br/>LocalNet or DevNet"]
    E["wallet-sdk-server-wallet"] --> D
```

## Then add what you need

| Example                                                      | What it adds                                                                    |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------- |
| [`daml`](daml/README.md)                                     | A small Daml package, and the rules and prompts that let a wallet sign for it   |
| [`daml/bindings`](daml/bindings/README.md)                   | Commands typed by Canton's TypeScript or Java code generator                    |
| [`outcome-lookup`](outcome-lookup/README.md)                 | Payments that are never made twice: two files to copy into your server          |
| [`organization-approvals`](organization-approvals/README.md) | A wallet owned by several people: the backend, and the member's page            |
| [`wallet-gateway-privy`](wallet-gateway-privy/README.md)     | A Wallet Gateway that keeps its keys in Privy, and a dapp-sdk page that uses it |
| [`conformance-python`](conformance-python/README.md)         | The server side in Python, written from the wire spec                           |

## What has been run

CI typechecks every TypeScript example, builds the commands of `daml/bindings`, and runs the Python example against the
conformance runner. On request it also runs `devnet-reference`, `outcome-lookup` and `daml/bindings` against a LocalNet
participant. `dapp-sdk-browser`, `dapp-sdk-react`, `react-user-wallet` and `devnet-reference` were run by hand on a
LocalNet with a real Privy login, and `devnet-reference` on DevNet too. `wallet-gateway-privy` was run with stand-ins
for Privy and the ledger.

No participant yet? The [playground](../demo/README.md) simulates one in the browser.
