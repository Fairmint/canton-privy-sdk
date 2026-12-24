# Non-Canton-Coin example: `canton-privy-note`

A tiny public Daml package and the backend rules that let a Privy wallet sign its commands. It shows how an app
allows its own choices (deny by default) and writes the approval prompt for them in its own words. Nothing here moves
tokens. Concepts: [`docs/token-standard.md`](../../docs/token-standard.md#describing-app-choices).

| File             | What it is                                                                                                                                |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `daml/Note.daml` | Template `Note` (signatory `owner`, `text` of 1 to 280 code points), consuming choice `Note_Edit` (controller `owner`, bounded `newText`) |
| `daml.yaml`      | Package `canton-privy-note` 0.1.0, SDK 3.4.11, LF target 2.1 (as Splice's own packages)                                                   |
| `note-policy.ts` | The `allowChoices` rules, with `allows`, `describe` and `disclosed: []`                                                                   |
| `package-id`     | The DAR's main package id, `133bc832cb285d7bb32abf867caa692a77b4bb98bdd16da178895d8720aef550`                                             |
| `build.sh`       | Builds the DAR with `dpm`, prints its path and package id, and fails if the id differs from `package-id`                                  |
| `bindings/`      | The same commands, typed by Canton's TypeScript and Java code generators ([README](bindings/README.md))                                   |
| `upload.mjs`     | Uploads the DAR to a participant's Ledger JSON API                                                                                        |

The rules are tested in `test/unit/examples/note.test.ts` (part of `npm test`). This directory is not published with
the package.

## The rules

`note-policy.ts` imports types only, so the same file loads on the server and in the browser:

```ts
import { describeCantonPrivySigningIntent } from "@fairmint/canton-privy-sdk";
import { allowChoices } from "@fairmint/canton-privy-sdk/server";
import { NOTE_RULES } from "./note-policy.js";

// The server's command policy (`policy.commands`): only these Note commands.
const commands = allowChoices(NOTE_RULES);
// The app's approval dialog: "Create note" for a create, "Edit note" for a Note_Edit.
describeCantonPrivySigningIntent(intent, { describers: NOTE_RULES });
```

- `CreateCommand` of `#canton-privy-note:Note:Note`: allowed only when `owner` is the party the command acts as and
  `text` is 1 to 280 code points, with no other field. `describe` gives the prompt "Create note" / "Create a note
  with the text: …" / "Create note" with the owner and text, and the SDK adds the template line.
- `ExerciseCommand` `Note_Edit`: allowed only with `{ newText }`, 1 to 280 code points. The command does not carry the
  note's owner, so the controller is checked by the ledger: a submission acting as another party fails there.
  `describe` gives the prompt "Edit note" / "Replace your note's text with: …" / "Save note", and the SDK adds the
  template, choice and contract lines.
- `disclosed: []`: a submission that carries any disclosed contract is refused (`DISCLOSED_CONTRACT_REFUSED`) before
  the ledger.
- Anything else (another choice, the package-id form of the template, a package-id selection preference) is refused.

## Build

The DAR is not committed. CI builds it on every pull request and push (job "Example DAR", artifact
`canton-privy-note-dar`), and each release attaches it to the GitHub release as `canton-privy-note-0.1.0.dar`. To build
it yourself, install `dpm` (Daml Package Manager) with SDK 3.4.11:

```bash
curl -sSL https://get.digitalasset.com/install/install.sh | sh -s 3.4.11
examples/daml/build.sh   # writes examples/daml/.daml/dist/canton-privy-note-0.1.0.dar
```

The build is reproducible: the same source gives the same package id, and `build.sh` (in CI too) fails when it differs
from `package-id`. Changing `daml/Note.daml` (comments included) changes the package id, so update `package-id` in the
same change. CI keeps the DAR as an artifact, and counterparties can rebuild it from source and compare its package id.

## Upload

The participant's Ledger JSON API and a participant-admin bearer token, from the environment only (never commit a
token):

```bash
CANTON_LEDGER_API_URL=http://localhost:3975 \
CANTON_LEDGER_TOKEN="$(your-token-command)" \
node examples/daml/upload.mjs path/to/canton-privy-note-0.1.0.dar
```

- LocalNet (`@fairmint/canton-dev-tools`): the Ledger JSON API is `http://localhost:3975`; get a participant-admin token
  from LocalNet's Keycloak (`http://localhost:8082/realms/AppProvider/protocol/openid-connect/token`) with
  cn-quickstart's LocalNet app-provider user.
- DevNet: the validator operator's Ledger JSON API URL (`https://`) and a token from its identity provider with
  participant-admin rights.

Pass the release asset or `build.sh`'s output. The script:

1. Checks that the DAR's main package is the id in `package-id`, and refuses any other file.
2. Uploads and vets it with `POST /v2/packages`.
3. Checks that `GET /v2/packages` lists that id.

It sends the token only over `https://` or to `localhost`.
