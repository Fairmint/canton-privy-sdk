# Public API map

The package has three public entrypoints. Their source files and generated declarations are the
complete reference for the installed version.

## Package root

[`src/index.ts`](../src/index.ts) exports:

- signing request, prepared-operation, receipt, signer, prompt, context, and error types;
- strict Zod schemas and parse/validation functions for operation envelopes;
- Canton Ed25519 fingerprint, Solana/Stellar address, base64, hex, and signature helpers;
- `CantonPrivyError`, its stable code/phase metadata, and safe error serialization;
- stable identifier derivation for idempotent integration state.

## Browser entrypoint

[`src/browser.ts`](../src/browser.ts) exports the Privy Solana wallet adapter,
`createPrivyBrowserCantonSigner`, the prepared-operation client, and a fetch transport. It is the
only entrypoint that should depend on browser approval behavior.

## Server entrypoint

[`src/server.ts`](../src/server.ts) exports linked-wallet lookup/assertion and the policy-managed
signer. It requires application-provided Privy and policy adapters and should be imported only in a
trusted backend.

## Errors

Catch `CantonPrivyError` when code needs to decide whether an operation is retryable or should be
shown as rejected. External responses should expose only the object returned by
`toSafeCantonPrivyError`; retain the original cause only in appropriately protected diagnostics.

See the [integration](integration.md) and [security](security.md) guides before wiring these APIs.
