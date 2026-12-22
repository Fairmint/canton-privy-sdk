/**
 * `@canton-network/core-signing-lib` plus the `SigningProvider.PRIVY` the upstream pull request adds
 * (`wallet-gateway-wiring.patch`), so `core/signing-privy` compiles and tests unchanged here.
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
