/**
 * `@canton-network/core-signing-lib` for the local check. The published package has no `SigningProvider.PRIVY`: the
 * upstream pull request adds it (`wallet-gateway-wiring.patch`). This adds it here, and the interface that names it,
 * so `core/signing-privy` compiles and tests unchanged. Everything else is the published package.
 */
import type {
  ClaimName,
  ClaimsFor,
  Methods,
  PartyMode,
} from "../node_modules/@canton-network/core-signing-lib/dist/index.js";

export * from "../node_modules/@canton-network/core-signing-lib/dist/index.js";

export enum SigningProvider {
  WALLET_KERNEL = "wallet-kernel",
  PARTICIPANT = "participant",
  FIREBLOCKS = "fireblocks",
  BLOCKDAEMON = "blockdaemon",
  DFNS = "dfns",
  SECUROSYS = "securosys",
  BITGO = "bitgo",
  DSRV = "dsrv",
  PRIVY = "privy",
}

export interface SigningDriverInterface<C extends ClaimName = ClaimName> {
  partyMode: PartyMode;
  signingProvider: SigningProvider;
  label: string;
  requiredClaims: ReadonlyArray<C>;
  controller: (claims: ClaimsFor<C>) => Methods;
}
