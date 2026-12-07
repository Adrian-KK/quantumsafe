import { parseArgs } from "node:util";
import { PQCSignerClient } from "../../packages/sdk/signer/index.ts";
import { Actions } from "./actions.ts";
import { Chain, networkError } from "./chain.ts";
import { address, CliError, handle, profileName, reportError, storageMode, wei } from "./local.ts";

const common = {
  json: { type: "boolean" }, help: { type: "boolean", short: "h" }, rpc: { type: "string" },
  bundler: { type: "string" }, "signer-endpoint": { type: "string" }, "token-file": { type: "string" },
} as const;
const profileOption = { profile: { type: "string" } } as const;
const sourceOptions = { "ecdsa-stdin": { type: "boolean" }, "ecdsa-file": { type: "string" } } as const;
const factoryOption = { factory: { type: "string" } } as const;
const handleOption = { "mldsa-handle": { type: "string" } } as const;
const replacementOptions = { ...handleOption, algorithm: { type: "string" }, "new-ecdsa-file": { type: "string" } } as const;
const commands = {
  "account create": {
    syntax: "--mode A|B [--profile NAME] [--deploy] [--factory ADDRESS]",
    description: "Create a disposable local account and ML-DSA handle. Add --deploy to deploy and fund the predicted address.",
    options: { ...profileOption, ...sourceOptions, ...factoryOption, mode: { type: "string" }, deploy: { type: "boolean" } },
  },
  "account import": {
    syntax: "--address ADDRESS [--mldsa-handle HANDLE] [--profile NAME] [--factory ADDRESS]",
    description: "Read a deployed local account, match its signing sources to chain state and save a public profile.",
    options: { ...profileOption, ...sourceOptions, ...factoryOption, ...handleOption, address: { type: "string" } },
  },
  status: {
    syntax: "--profile NAME",
    description: "Read fresh on-chain policy, key, guardian, nonce, deposit and ETH balance.",
    options: profileOption,
  },
  send: {
    syntax: "--profile NAME --to ADDRESS --value WEI",
    description: "Sign and submit an EXECUTE UserOperation using the on-chain policy.",
    options: { ...profileOption, ...sourceOptions, to: { type: "string" }, value: { type: "string" } },
  },
  register: {
    syntax: "--profile NAME [--mldsa-handle HANDLE]",
    description: "Prepare A/T data and register a candidate ML-DSA key with an independent proof of possession.",
    options: { ...profileOption, ...sourceOptions, ...handleOption },
  },
  migrate: {
    syntax: "--profile NAME",
    description: "Advance LEGACY to HYBRID, or HYBRID to POST_QUANTUM once three ML-DSA guardians are ready.",
    options: { ...profileOption, ...sourceOptions },
  },
  rotate: {
    syntax: "--profile NAME [--algorithm ml-dsa-44|ecdsa] [--mldsa-handle HANDLE]",
    description: "Rotate the selected signing key. With no replacement source, generate a new local test key.",
    options: { ...profileOption, ...sourceOptions, ...replacementOptions },
  },
  guardian: {
    syntax: "--profile NAME --index 0|1|2 [--algorithm ml-dsa-44|ecdsa] [--mldsa-handle HANDLE]",
    description: "Configure a guardian and prove possession. With no replacement source, generate a new local test key.",
    options: { ...profileOption, ...sourceOptions, ...replacementOptions, index: { type: "string" } },
  },
  demo: {
    syntax: "--bundler URL --rpc URL [--mode A|B] [--profile NAME] [--canonical-bundler URL]",
    description: "Run the full LEGACY, HYBRID and POST_QUANTUM journey and four rejection controls. Prints JSON.",
    options: { ...profileOption, mode: { type: "string" }, "canonical-bundler": { type: "string" } },
  },
} as const;

type Command = keyof typeof commands;

function help(command?: Command | "account") {
  const shared = [
    "  --json                         Output JSON with integer amounts as decimal strings",
    "  --rpc URL                      Anvil (QS_RPC_URL or http://127.0.0.1:8545)",
    "  --bundler URL                  Bundler (QS_BUNDLER_URL or http://127.0.0.1:3000)",
    "  --signer-endpoint HOST:PORT    Signer (QS_SIGNER_ENDPOINT, requires 127.0.0.1)",
    "  --token-file PATH              Signer token file (QS_SIGNER_TOKEN_FILE)",
    "  -h, --help                     Show help",
  ];
  if (!command || command === "account") {
    const names = (Object.keys(commands) as Command[]).filter((name) => !command || name.startsWith("account "));
    return ["Usage: npm run cli -- " + (command ? "account <create|import>" : "<command>") + " [options]",
      "", "Commands", ...names.map((name) => `  ${name} ${commands[name].syntax}`), "", "Common options", ...shared].join("\n");
  }
  const item = commands[command];
  const lines = [`Usage: npm run cli -- ${command} ${item.syntax}`, "", item.description, "", "Common options", ...shared];
  if ("ecdsa-file" in item.options) lines.push("", "Test ECDSA source",
    "  --ecdsa-stdin          Read a piped test key",
    "  --ecdsa-file PATH      Read a private local text file containing a single test key",
    "  QS_ECDSA_KEY           Read a test key from the environment",
    "  Without these options, use the local account keystore or generate a key for creation.");
  if ("new-ecdsa-file" in item.options) lines.push(
    "  --new-ecdsa-file PATH  Read an ECDSA replacement key (alternatively QS_NEW_ECDSA_KEY).");
  if (command === "account create" || command === "account import") lines.push("", "The default profile name is default.");
  if (command === "demo") lines.push("", "The default storage mode is B.",
    "Use --canonical-bundler to also check a Bundler that enforces a 500,000 verification gas cap.");
  return lines.join("\n");
}

function required(value: string | undefined, label: string) {
  if (!value) throw new CliError("MISSING_OPTION", `Required option: --${label}.`);
  return value;
}

function json(value: unknown, indent = 2) {
  return JSON.stringify(value, (_key, field: unknown) => typeof field === "bigint" ? field.toString() : field, indent);
}

function human(value: object, indent = ""): string {
  return Object.entries(value).map(([key, field]) => field !== null && typeof field === "object"
    ? `${indent}${key}\n${human(field, indent + "  ")}`
    : `${indent}${key.padEnd(23)} ${String(field)}`).join("\n");
}

async function main(args: string[]) {
  const command = args[0] === "account" ? args.slice(0, 2).join(" ") : args[0];
  if (!command || args.length === 1 && ["--help", "-h", "account"].includes(command) ||
      ["account --help", "account -h"].includes(command)) {
    console.log(help(command?.startsWith("account") ? "account" : undefined));
    return;
  }
  if (!Object.hasOwn(commands, command)) throw new CliError("UNKNOWN_COMMAND", "Unknown command. Run cli --help.");
  const name = command as Command;
  let values: Record<string, unknown>;
  try {
    const parsed = parseArgs({ args: args.slice(name.startsWith("account ") ? 2 : 1),
      options: { ...common, ...commands[name].options }, strict: true, tokens: true,
    });
    values = parsed.values;
    const names = parsed.tokens.flatMap((item) => item.kind === "option" ? [item.name] : []);
    if (new Set(names).size !== names.length) throw new Error("Repeated option");
  } catch {
    throw new CliError("INVALID_OPTIONS", "Malformed or unsupported options. Run the subcommand with --help.");
  }
  if (values.help) {
    console.log(help(name));
    return;
  }
  const text = (key: string) => {
    const value = values[key];
    return typeof value === "string" ? value : undefined;
  };
  const source = { stdin: values["ecdsa-stdin"] === true, file: text("ecdsa-file") };
  const profile = profileName(text("profile") ?? (name.startsWith("account ") ? "default" :
    name === "demo" ? "unused" : required(undefined, "profile")));
  const addressOption = text("address");
  const account = name === "account import" ? address(required(addressOption, "address")) : undefined;
  const target = name === "send" ? address(required(text("to"), "to")) : undefined;
  const amount = name === "send" ? wei(required(text("value"), "value")) : undefined;
  const factory = text("factory") === undefined ? undefined : address(text("factory"));
  const mode = name === "account create" ? storageMode(required(text("mode"), "mode")) :
    name === "demo" ? storageMode(text("mode") ?? "B") : undefined;
  const keyHandle = text("mldsa-handle") === undefined ? undefined : handle(text("mldsa-handle"));
  const algorithm = text("algorithm");
  if (algorithm !== undefined && algorithm !== "ml-dsa-44" && algorithm !== "ecdsa") {
    throw new CliError("INVALID_ALGORITHM", "Select ml-dsa-44 or ecdsa.");
  }
  const index = name === "guardian" ? required(text("index"), "index") : undefined;
  if (index !== undefined && !/^[0-2]$/u.test(index)) throw new CliError("INVALID_GUARDIAN", "Guardian index must be 0, 1 or 2.");
  const newFile = text("new-ecdsa-file");
  if ((keyHandle !== undefined && algorithm === "ecdsa") || (newFile !== undefined && algorithm !== "ecdsa")) {
    throw new CliError("INVALID_OPTIONS", "Replacement options must match the selected algorithm.");
  }
  const signerEndpoint = text("signer-endpoint") ?? process.env.QS_SIGNER_ENDPOINT;
  const tokenFile = text("token-file") ?? process.env.QS_SIGNER_TOKEN_FILE;
  // Construct first so unsafe signer input fails before any RPC call or file access.
  const signer = signerEndpoint === undefined ? undefined : new PQCSignerClient(signerEndpoint, tokenFile ?? "");
  if (Boolean(signerEndpoint) !== Boolean(tokenFile)) throw new CliError("SIGNER_CONFIG", "Provide both signer endpoint and token file.");
  const rpc = text("rpc") ?? process.env.QS_RPC_URL ?? "http://127.0.0.1:8545";
  const bundler = text("bundler") ?? process.env.QS_BUNDLER_URL ?? "http://127.0.0.1:3000";
  const chain = new Chain(rpc, bundler);
  const actions = new Actions(chain, signer);
  await chain.assertLocal();
  if (!name.startsWith("account ") && name !== "status") await chain.assertBundler();
  let result;
  switch (name) {
    case "account create": result = await actions.create(profile, mode!, values.deploy === true, source, factory); break;
    case "account import": result = await actions.import(profile, account!, keyHandle, source, factory); break;
    case "status": result = await actions.status(profile); break;
    case "send": result = await actions.send(profile, target!, amount!, source); break;
    case "demo": result = await actions.demo(mode!, text("canonical-bundler"), text("profile")); break;
    default: result = await actions.manage(name, profile, {
      ...source, ...(keyHandle && { keyHandle }), ...(index !== undefined && { index: Number(index) }),
      ...(algorithm && { algorithm }), ...(newFile && { newFile }),
    });
  }
  console.log(values.json || name === "demo" ? json(result) : human(result));
}

const args = process.argv.slice(2);
try {
  await main(args);
} catch (error) {
  const failure = reportError(networkError(error));
  console.error(args.includes("--json") || args[0] === "demo" ? json(failure) : human(failure));
  process.exitCode = 1;
}
