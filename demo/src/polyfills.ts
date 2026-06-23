import { Buffer } from "buffer";

const globalWithBuffer = globalThis as typeof globalThis & {
  Buffer?: typeof Buffer;
};

globalWithBuffer.Buffer ??= Buffer;

if (typeof window !== "undefined") {
  const windowWithBuffer = window as Window & { Buffer?: typeof Buffer };
  windowWithBuffer.Buffer ??= Buffer;
}
