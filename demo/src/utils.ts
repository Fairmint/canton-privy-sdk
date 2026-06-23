function readErrorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message.trim()
    ? error.message
    : fallback;
}

function maskAppId(appId: string): string {
  if (appId.length <= 8) return appId;
  return `${appId.slice(0, 4)}...${appId.slice(-4)}`;
}

export { maskAppId, readErrorMessage };
