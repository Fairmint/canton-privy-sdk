/**
 * The member's page: sign in with Privy, load the proposal, verify it, show what it does, sign the approval, send
 * only the signature back. The server never gets the member's session or key.
 *
 * Open `/?proposal=<id>`. Run it with the README next to this file.
 */
import {
  PrivyProvider,
  useAuthorizationSignature,
  usePrivy,
} from "@privy-io/react-auth";
import { signCantonPrivyOrganizationApproval } from "@fairmint/canton-privy-sdk/browser"; // TODO(H3): helper not in src yet
import { useState } from "react";
import { createRoot } from "react-dom/client";

import { loadProposal, verifyProposal, type ProposalView } from "./verify";

const API = import.meta.env.VITE_ORG_API ?? "/api/organization";
const proposalId = new URLSearchParams(location.search).get("proposal") ?? "";

function Approval() {
  const { ready, authenticated, login, getAccessToken } = usePrivy();
  const { generateAuthorizationSignature } = useAuthorizationSignature();
  const [lines, setLines] = useState<readonly (readonly [string, string])[]>(
    [],
  );
  const [proposal, setProposal] = useState<ProposalView | null>(null);
  const [status, setStatus] = useState("Not loaded");

  async function review() {
    try {
      const token = await getAccessToken();
      const loaded = await loadProposal(API, proposalId, token ?? "");
      // Throws when the ticket is not what the intent signs. Nothing is shown then.
      const check = await verifyProposal(loaded);
      setProposal(loaded);
      setLines(check.description.lines);
      setStatus("Verified. Read every line, then approve.");
    } catch (error) {
      setProposal(null);
      setStatus(
        `Refused: ${error instanceof Error ? error.message : "unknown"}`,
      );
    }
  }

  async function approve() {
    if (!proposal) return;
    // Signs Privy's approval request with the member's own key. The server relays only { signature, timestamp }.
    const { signature, timestamp } = await signCantonPrivyOrganizationApproval({
      request: proposal.approvalRequest,
      generateAuthorizationSignature,
    });
    const response = await fetch(
      `${API}/proposals/${encodeURIComponent(proposalId)}/approve`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${(await getAccessToken()) ?? ""}`,
        },
        body: JSON.stringify({ signature, timestamp }),
      },
    ); // TODO(H3): confirm this route and body against server.ts
    setStatus(
      response.ok ? "Approved." : `Server answered ${response.status}.`,
    );
  }

  if (!ready) return <p>Loading</p>;
  if (!authenticated) return <button onClick={login}>Sign in</button>;
  return (
    <main>
      <h1>Approve proposal {proposalId}</h1>
      <p>{status}</p>
      <dl>
        {lines.map(([label, value], i) => (
          <div key={i}>
            <dt>{label}</dt>
            <dd style={{ overflowWrap: "anywhere" }}>{value}</dd>
          </div>
        ))}
      </dl>
      <button onClick={review}>Load and verify</button>
      <button onClick={approve} disabled={!proposal}>
        Approve
      </button>
    </main>
  );
}

createRoot(document.getElementById("root")!).render(
  <PrivyProvider appId={import.meta.env.VITE_PRIVY_APP_ID ?? ""}>
    <Approval />
  </PrivyProvider>,
);
