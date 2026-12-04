import type { ControlMode } from "./types";

/** `abcdefgh…uvwxyz`: the start and end of a long ID. */
export function short(value: string, length = 18): string {
  if (value.length <= length) return value;
  const side = Math.floor((length - 1) / 2);
  return `${value.slice(0, side)}…${value.slice(-side)}`;
}

export function formatTime(value: string): string {
  return new Intl.DateTimeFormat(undefined, {
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
  }).format(new Date(value));
}

/** `100.0000000000` → `100`. */
export function trimAmount(amount: string): string {
  return amount.includes(".")
    ? amount.replace(/0+$/u, "").replace(/\.$/u, "")
    : amount;
}

export function modeLabel(mode: ControlMode): string {
  return mode === "browser" ? "User wallet" : "Server wallet";
}

/** `1 operation`, `2 operations`. */
export function plural(count: number, noun: string): string {
  return `${String(count)} ${noun}${count === 1 ? "" : "s"}`;
}
