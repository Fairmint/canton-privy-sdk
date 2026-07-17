# Integration flow

`@fairmint/canton-privy-sdk` binds a Privy-controlled Ed25519 key to a short-lived Canton operation
prepared by an application backend. It does not replace a Canton client or own persistence.

## Browser-approved signer

Import `createPrivyBrowserCantonSigner` from `@fairmint/canton-privy-sdk/browser`. Supply the linked
Privy Solana wallet and the application's `signMessage` adapter. The resulting signer exposes the
canonical Canton public key and signs only a validated `CantonEd25519SigningRequest`.

For the standard request/receipt exchange, create a browser client with
`createCantonPrivyBrowserClient`. Its transport sends prepared-operation requests and signatures to
the application backend. `createCantonPrivyFetchTransport` is the provided fetch adapter; the
application still owns session authentication, CSRF controls, host selection, retries, and user
feedback.

## Backend flow

1. Authenticate the Privy user and identify the intended operation.
2. Verify that the submitted Ed25519 public key belongs to a linked Privy Solana wallet with
   `assertPrivyIdentityLinkedSolanaKey`.
3. Prepare the exact Canton topology or interactive-submission payload with a Canton SDK.
4. Return a short-lived `CantonPrivyPreparedOperation` bound to audience, operation ID, request ID,
   party, public key, synchronizer, payload, expiry, and a backend-controlled binding token.
5. Accept the signature only for that stored prepared operation, verify it, submit once, and return
   a `CantonPrivyOperationReceipt`.

The browser must display action-specific approval context. The backend must independently compare
all business fields with its stored operation; client-supplied context is not authorization.

## Managed signing

Server-managed signing is a different policy boundary. Import `ensurePrivyManagedCantonSigner` from
`@fairmint/canton-privy-sdk/server` and provide adapters for Privy wallet lookup, raw signing, and a
policy that explicitly allows or denies the request. The helper fails closed for missing recovery,
key, wallet, or policy matches.

The [demo](../demo/) is an in-memory simulation of browser approval and managed signing. It is
useful for understanding the protocol, not as production identity, storage, persistence, replay, or
policy infrastructure.
