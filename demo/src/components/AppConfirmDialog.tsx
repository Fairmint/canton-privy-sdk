import {
  Button,
  Code,
  DataList,
  Group,
  Modal,
  ScrollArea,
  Text,
} from "@mantine/core";
import { useEffect, useState } from "react";

import { intentSummary } from "../approval";
import type { PendingConfirm } from "../useAppConfirm";

/** Confirm stays disabled this long after the dialog opens, so a click or key aimed at what was there before misses. */
const ARM_DELAY_MS = 500;

/** Rows whose value is JSON: shown in full, in a scrollable block. */
const JSON_ROWS = new Set(["Arguments", "Commands"]);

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
      title={request ? intentSummary(request.intent).title : null}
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
  return (
    <>
      <DataList labelWidth={140} mb="md" orientation="horizontal">
        {intentSummary(request.intent).rows.map(([label, value]) => (
          <DataList.Item key={label}>
            <DataList.ItemLabel>{label}</DataList.ItemLabel>
            <DataList.ItemValue miw={0} style={{ overflowWrap: "anywhere" }}>
              {JSON_ROWS.has(label) ? (
                <ScrollArea.Autosize mah={220}>
                  <Code block>{value}</Code>
                </ScrollArea.Autosize>
              ) : label === "Message" ? (
                value
              ) : (
                <Text ff="monospace" size="sm">
                  {value}
                </Text>
              )}
            </DataList.ItemValue>
          </DataList.Item>
        ))}
      </DataList>
      <Text c="dimmed" size="sm">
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
