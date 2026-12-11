/**
 * The member's page: sign in with Privy, load the proposal, read its intent from Privy, verify the ticket and the
 * approval request against that intent, show what it does, sign the approval, send only the signature back. The server
 * never gets the member's session or key, and cannot pair a harmless ticket with a request for another intent.
 *
 * Open `/?proposal=<id>`. Run it with the README next to this file.
 */
import {
  PrivyProvider,
  useAuthorizationSignature,
  useIdentityToken,
  usePrivy,
} from "@privy-io/react-auth";
import { signCantonPrivyOrganizationApproval } from "@fairmint/canton-privy-sdk/browser";
import { useState } from "react";
import { createRoot } from "react-dom/client";

import { loadProposal, verifyProposal, type VerifiedProposal } from "./verify";

const API =
  import.meta.env.VITE_ORG_API ?? "http://localhost:8787/api/organization";
const APP_ID = import.meta.env.VITE_PRIVY_APP_ID ?? "";
const PARTICIPANT_UID = import.meta.env.VITE_PARTICIPANT_UID;
// The organization this page approves for, from the page's own configuration: the server's word is never trusted.
const ORG_WALLET_ID = import.meta.env.VITE_ORG_WALLET_ID ?? "";
const ORG_PARTY_ID = import.meta.env.VITE_ORG_PARTY_ID ?? "";
const proposalId = new URLSearchParams(location.search).get("proposal") ?? "";

function Approval() {
  const { ready, authenticated, login, getAccessToken, user } = usePrivy();
  const { identityToken } = useIdentityToken();
  const { generateAuthorizationSignature } = useAuthorizationSignature();

  /** The server's `verifyPrivyRequest` reads both of Privy's tokens. */
  async function headers(token: string): Promise<Record<string, string>> {
    return {
      authorization: `Bearer ${token}`,
      ...(identityToken ? { "privy-id-token": identityToken } : {}),
    };
  }
  const [lines, setLines] = useState<readonly (readonly [string, string])[]>(
    [],
  );
  const [proposal, setProposal] = useState<VerifiedProposal | null>(null);
  const [status, setStatus] = useState("Not loaded");

  async function review() {
    try {
      const token = (await getAccessToken()) ?? "";
      const loaded = await loadProposal(API, proposalId, await headers(token));
      // Reads the intent from Privy with the member's own token, then throws when the ticket is not what that intent
      // signs or the approval request is not that intent's. Nothing is shown then, and nothing can be signed.
      if (ORG_WALLET_ID === "" || ORG_PARTY_ID === "") {
        throw new Error("Set VITE_ORG_WALLET_ID and VITE_ORG_PARTY_ID.");
      }
      const verified = await verifyProposal(loaded, {
        appId: APP_ID,
        accessToken: token,
        organization: { walletId: ORG_WALLET_ID, partyId: ORG_PARTY_ID },
        ...(PARTICIPANT_UID ? { participantUid: PARTICIPANT_UID } : {}),
      });
      setProposal(verified);
      setLines(verified.check.description.lines);
      setStatus("Verified. Read every line, then approve.");
    } catch (error) {
      setProposal(null);
      setStatus(
        `Refused: ${error instanceof Error ? error.message : "unknown"}`,
      );
    }
  }

  async function approve() {
    if (!proposal || !user) return;
    // One attempt per verified request: whatever happens next, it is not signed again without loading it again.
    const verified = proposal;
    setProposal(null);
    try {
      // Signs only the request verifyProposal accepted (the intent read from Privy, over the verified hash), with the
      // member's own key. The helper checks it against `verified` again, and throws once the request no longer
      // matches it or Privy's 5-minute window (`signBeforeMs`) has passed. The server takes the member from the
      // verified session, never the body, and the SDK checks Privy counted exactly that member, so only
      // { signature, timestamp } is sent.
      const { signature, timestamp } =
        await signCantonPrivyOrganizationApproval({
          request: verified.approvalRequest,
          verified: verified.check,
          intentRequest: verified.intentRequest,
          appId: APP_ID,
          userId: user.id,
          generateAuthorizationSignature,
        });
      const response = await fetch(
        `${API}/proposals/${encodeURIComponent(proposalId)}/approve`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            ...(await headers((await getAccessToken()) ?? "")),
          },
          body: JSON.stringify({ signature, timestamp }),
        },
      );
      setStatus(
        response.ok ? "Approved." : `Server answered ${response.status}.`,
      );
    } catch (error) {
      // An expired or changed request, a cancelled Privy prompt or a failed request: load and verify again.
      setLines([]);
      setStatus(
        `Not approved: ${error instanceof Error ? error.message : "unknown"}. Load and verify again.`,
      );
    }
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
  <PrivyProvider appId={APP_ID}>
    <Approval />
  </PrivyProvider>,
);
