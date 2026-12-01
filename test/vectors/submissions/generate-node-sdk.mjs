// Regenerates node-sdk.json: every CNTN action's command, as @fairmint/canton-node-sdk 0.0.301's own builders write it
// (the builders its wallet runs), with the action the organization proposes it as. Run from the repository root:
//   node test/vectors/submissions/generate-node-sdk.mjs
// The organization's party is ORGANIZATION (the suite substitutes its own); times are relative to the suites' NOW.
import { createRequire } from "node:module";
import { writeFileSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const root = new URL("../../../", import.meta.url);
const pkg = JSON.parse(
  readFileSync(
    new URL("node_modules/@fairmint/canton-node-sdk/package.json", root),
    "utf8",
  ),
);
if (pkg.version !== "0.0.301") {
  throw new Error(
    `expected @fairmint/canton-node-sdk 0.0.301, found ${pkg.version}`,
  );
}
const builders = require(
  fileURLToPath(
    new URL(
      "node_modules/@fairmint/canton-node-sdk/build/src/wallets/commands.js",
      root,
    ),
  ),
);

const NOW = Date.parse("2026-11-24T12:00:00.000Z");
const HOUR = 60 * 60_000;
const ORGANIZATION = `organization::1220${"aa".repeat(32)}`;
const RECEIVER = `receiver::1220${"bb".repeat(32)}`;
const ADMIN = `cntn-admin::1220${"cc".repeat(32)}`;
const OPERATOR = `da-operator::1220${"dd".repeat(32)}`;
const instrumentId = { admin: ADMIN, id: "CNTN" };
const context = {
  values: {
    "utility.digitalasset.com/instrument-configuration": {
      tag: "AV_ContractId",
      value: `00${"11".repeat(33)}`,
    },
  },
};
const disclosed = [
  {
    templateId:
      "#utility-registry-app-v0:Utility.Registry.App.V0.Configuration.Instrument:InstrumentConfiguration",
    contractId: `00${"11".repeat(33)}`,
    createdEventBlob: "CgMyLjESBnJlZ2lzdHJ5",
    synchronizerId: "global-domain::1220" + "ee".repeat(32),
  },
];
const cid = (byte) => `00${byte.repeat(33)}`;
// org.deadline({ type: "transfer" }) at NOW: the approval window (24 h less Splice's 5-minute margin) plus 24 hours.
const transferDeadline = new Date(NOW + (24 * HOUR - 5 * 60_000) + 24 * HOUR);
// org.deadline({ type: "burn.request" }) at NOW: 24 hours of approval plus 7 days.
const burnDeadline = new Date(NOW + 24 * HOUR + 7 * 24 * HOUR);
const requestedAt = new Date(NOW - 60_000).toISOString();

const fixtures = [
  {
    name: "transfer",
    action: {
      type: "transfer",
      receiver: RECEIVER,
      amount: "10",
      instrumentId,
      executeBefore: transferDeadline.toISOString(),
    },
    command: builders.transferCommand({
      factoryId: cid("21"),
      expectedAdmin: ADMIN,
      transfer: {
        sender: ORGANIZATION,
        receiver: RECEIVER,
        amount: "10",
        instrumentId,
        requestedAt,
        executeBefore: transferDeadline.toISOString(),
        inputHoldingCids: [cid("31")],
        meta: { values: {} },
      },
      context,
    }),
  },
  ...["accept", "reject", "withdraw"].map((verb) => ({
    name: `transfer.${verb}`,
    action: { type: `transfer.${verb}`, contractId: cid("41") },
    command: builders.transferInstructionCommand(cid("41"), verb, context),
  })),
  {
    name: "mintOffer.accept",
    action: { type: "mintOffer.accept", contractId: cid("51") },
    command: builders.acceptMintOfferCommand(cid("51"), context),
  },
  {
    name: "mintOffer.reject",
    action: {
      type: "mintOffer.reject",
      contractId: cid("51"),
      reason: "Not expected",
    },
    command: builders.rejectMintOfferCommand(cid("51"), "Not expected"),
  },
  {
    name: "burn.request",
    action: {
      type: "burn.request",
      amount: "2.5",
      instrumentId,
      executeBefore: burnDeadline.toISOString(),
      reference: "burn-2026-11-24",
    },
    command: builders.requestBurnCommand({
      allocationFactoryCid: cid("61"),
      expectedAdmin: ADMIN,
      burn: {
        instrumentId,
        amount: "2.5",
        holder: ORGANIZATION,
        reference: "burn-2026-11-24",
        requestedAt,
        executeBefore: burnDeadline.toISOString(),
      },
      holdingCids: [cid("32")],
      context,
    }),
  },
  {
    name: "burn.cancel",
    action: { type: "burn.cancel", contractId: cid("71") },
    command: builders.cancelBurnRequestCommand(cid("71")),
  },
  {
    name: "preapproval.create",
    action: {
      type: "preapproval.create",
      instrumentAdmin: ADMIN,
      instrumentIds: ["CNTN"],
    },
    command: builders.createDaTransferPreapprovalCommand({
      operator: OPERATOR,
      receiver: ORGANIZATION,
      instrumentAdmin: ADMIN,
      instrumentIds: ["CNTN"],
    }),
  },
  {
    name: "preapproval.remove",
    action: { type: "preapproval.remove", contractId: cid("81") },
    command: builders.withdrawTransferPreapprovalCommand(
      cid("81"),
      ORGANIZATION,
    ),
  },
].map(({ name, action, command }) => ({
  name,
  action,
  submission: {
    commands: [command],
    ...(name === "preapproval.create" ||
    name === "burn.cancel" ||
    name === "preapproval.remove" ||
    name === "mintOffer.reject"
      ? {}
      : { disclosedContracts: disclosed }),
  },
}));

writeFileSync(
  new URL("node-sdk.json", import.meta.url),
  `${JSON.stringify(
    {
      source: "@fairmint/canton-node-sdk@0.0.301 build/src/wallets/commands.js",
      organization: ORGANIZATION,
      now: new Date(NOW).toISOString(),
      fixtures,
    },
    null,
    2,
  )}\n`,
);
