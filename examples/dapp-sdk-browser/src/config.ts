/** The page's settings, from `.env`. All public: no secret belongs in a Vite page. */
function required(name: string, value: string | undefined): string {
  if (!value) throw new Error(`Set ${name} in .env (see .env.example).`);
  return value;
}

export const config = {
  privyAppId: required("VITE_PRIVY_APP_ID", import.meta.env.VITE_PRIVY_APP_ID),
} as const;
