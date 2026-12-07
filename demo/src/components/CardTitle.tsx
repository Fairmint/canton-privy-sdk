import { Group, Text } from "@mantine/core";
import type { ReactNode } from "react";

import { InfoTip } from "./InfoTip";

/** A card's title, its info balloon, and an optional control on the right. */
export function CardTitle({
  children,
  info,
  title,
}: {
  readonly children?: ReactNode;
  readonly info: ReactNode;
  readonly title: string;
}) {
  return (
    <Group gap="xs" justify="space-between" wrap="nowrap">
      <Group gap={4} wrap="nowrap">
        <Text component="h2" fw={600}>
          {title}
        </Text>
        <InfoTip label={`About ${title}`}>{info}</InfoTip>
      </Group>
      {children}
    </Group>
  );
}
