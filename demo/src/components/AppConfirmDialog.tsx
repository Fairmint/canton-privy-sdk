import {
  Accordion,
  Button,
  Code,
  DataList,
  Group,
  Modal,
  ScrollArea,
  Text,
} from "@mantine/core";
import { useEffect, useState } from "react";

import { intentSummary, type IntentSummary } from "../approval";
import { trimAmount } from "../format";
import type { PendingConfirm } from "../useAppConfirm";

/** Confirm stays disabled this long after the dialog opens, so a click or key aimed at what was there before misses. */
const ARM_DELAY_MS = 500;

/** Protocol rows: one click away under Details, after the plain ones. So is the signing party, except when creating it. */
const DETAIL_ROWS = new Set([
  "Action",
  "Arguments",
  "Command ID",
  "Commands",
  "Contract",
  "Disclosed contracts",
  "Expires",
  "Hash",
  "Instrument",
  "Sender",
  "Template",
]);

/** Rows whose value is JSON: shown in full, in a code block. */
const JSON_ROWS = new Set(["Arguments", "Commands"]);

/** Plain titles for the token-standard choices the playground signs. */
const CHOICE_TITLES: Readonly<Record<string, string>> = {
  MintOffer_Accept: "Accept a mint offer",
  TransferInstruction_Accept: "Accept a transfer",
  TransferInstruction_Reject: "Reject a transfer",
  TransferInstruction_Withdraw: "Withdraw a transfer",
};

/**
 * The app's own confirmation, the only consent to every signature: what the user agrees to before Privy signs with no
 * UI of its own. Escape cancels; clicking outside does nothing.
 */
export function AppConfirmDialog({
  answerConfirm,
  request,
}: {
  readonly answerConfirm: (id: number, confirmed: boolean) => void;
  readonly request: PendingConfirm | null;
}) {
  return (
    <Modal
      closeOnClickOutside={false}
      onClose={() => request && answerConfirm(request.id, false)}
      opened={request !== null}
      size="lg"
      title={request ? plainTitle(intentSummary(request.intent)) : null}
      transitionProps={{ exitDuration: 0 }}
      withCloseButton={false}
    >
      {request ? (
        // Keyed by the confirmation: a new request remounts the body (Confirm starts disarmed), and both buttons answer
        // only the request this body rendered.
        <ConfirmBody
          answerConfirm={answerConfirm}
          key={request.id}
          request={request}
        />
      ) : null}
    </Modal>
  );
}

function ConfirmBody({
  answerConfirm,
  request,
}: {
  readonly answerConfirm: (id: number, confirmed: boolean) => void;
  readonly request: PendingConfirm;
}) {
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    const timer = setTimeout(() => setArmed(true), ARM_DELAY_MS);
    return () => clearTimeout(timer);
  }, []);
  const { rows } = intentSummary(request.intent);
  const isDetail = (label: string) =>
    DETAIL_ROWS.has(label) ||
    (label === "Party" && request.intent.kind !== "party");
  const details = rows.filter(([label]) => isDetail(label));
  return (
    <>
      <Rows rows={rows.filter(([label]) => !isDetail(label))} />
      {details.length > 0 ? (
        <Accordion mt="sm" variant="contained">
          <Accordion.Item value="details">
            <Accordion.Control>Details</Accordion.Control>
            <Accordion.Panel>
              {/* Bounded, so Cancel and Confirm stay on screen. */}
              <ScrollArea.Autosize mah={280} scrollbars="y">
                <Rows rows={details} />
              </ScrollArea.Autosize>
            </Accordion.Panel>
          </Accordion.Item>
        </Accordion>
      ) : null}
      <Text c="dimmed" mt="md" size="sm">
        Privy signs without showing anything: this dialog is the only consent.
      </Text>
      <Group justify="flex-end" mt="lg">
        {/* Focus starts on Cancel, the safe default. */}
        <Button
          data-autofocus
          onClick={() => answerConfirm(request.id, false)}
          variant="default"
        >
          Cancel
        </Button>
        <Button
          disabled={!armed}
          onClick={() => answerConfirm(request.id, true)}
        >
          Confirm
        </Button>
      </Group>
    </>
  );
}

function Rows({ rows }: { readonly rows: IntentSummary["rows"] }) {
  return (
    <DataList labelWidth={120} orientation="horizontal">
      {rows.map(([label, value]) => (
        <DataList.Item key={label}>
          <DataList.ItemLabel>{label}</DataList.ItemLabel>
          <DataList.ItemValue
            miw={0}
            style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}
          >
            {JSON_ROWS.has(label) ? (
              <Code block style={{ whiteSpace: "pre-wrap" }}>
                {value}
              </Code>
            ) : label === "Message" || label === "Memo" ? (
              value
            ) : (
              <Text ff="monospace" size="sm" style={{ wordBreak: "break-all" }}>
                {value}
              </Text>
            )}
          </DataList.ItemValue>
        </DataList.Item>
      ))}
    </DataList>
  );
}

/** `Send 10 DEMO to alice` for a transfer, a plain verb for the other choices, else the summary's own title. */
function plainTitle({ rows, title }: IntentSummary): string {
  const row = new Map(rows);
  const amount = row.get("Amount");
  const receiver = row.get("Receiver");
  if (amount && receiver) {
    const instrument = row.get("Instrument")?.split(" ")[0] ?? "";
    return `Send ${trimAmount(amount)} ${instrument} to ${receiver.split("::")[0]}`;
  }
  return CHOICE_TITLES[row.get("Action") ?? ""] ?? title;
}
