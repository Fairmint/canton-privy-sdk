/** The backend's party topology check; it lives in `src/internal/party-topology.ts`, which the browser entry reaches too. */
export {
  MAX_TOPOLOGY_TRANSACTION_BASE64_LENGTH,
  checkPartyTopology,
  type ExpectedPartyTopology,
  type PartyTopologyCheck,
  type PartyTopologyRefusal,
} from "../internal/party-topology.js";
