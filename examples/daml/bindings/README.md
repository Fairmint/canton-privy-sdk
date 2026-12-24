# Commands typed by Canton's code generators

The [`Note`](../README.md) commands, built with the TypeScript and Java code that Canton's official generators make from
the DAR. A wrong field or choice name does not compile, and the wallet signs the result like any other command.

| File                             | What it is                                                                    |
| -------------------------------- | ----------------------------------------------------------------------------- |
| [`commands.ts`](commands.ts)     | TypeScript: `createNote` and `editNote` for the page                          |
| [`Commands.java`](Commands.java) | Java: the same two, as the JSON a Java backend answers and the page signs     |
| `generate.sh`                    | Builds the DAR, runs `dpm codegen-js` and `dpm codegen-java`, compiles both   |
| `check.mjs`                      | Checks that both build the commands that [the Note rules](../README.md) allow |

## Run

You need [`dpm`](../README.md#build), a JDK 17 or later, and Maven. From the repository root:

```sh
npm install --package-lock=false
examples/daml/bindings/generate.sh
npm --prefix examples/daml/bindings run check
```

To sign and execute them on LocalNet, run the
[`devnet-reference` smoke test](../../devnet-reference/README.md#localnet) with `TYPED_COMMANDS=1`.

A Java backend does not need the generated code to talk to this SDK's server: it only answers commands. To write the
server side itself in another language, follow the [wire spec](../../../docs/wire-spec.md).
