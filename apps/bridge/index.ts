import { once } from "node:events";
import { join } from "node:path";
import { PQCSignerClient } from "../../packages/sdk/signer/index.ts";
import { Actions } from "../cli/actions.ts";
import { Chain } from "../cli/chain.ts";
import { createBridge } from "./bridge.ts";
import { createRecovery } from "./recovery.ts";
import { configuration, host, root, shutdownSignal, TokenOverrideError } from "./config.ts";

export async function startBridge({ token, port }: ReturnType<typeof configuration>, env = process.env) {
  if (process.cwd() !== root) throw new Error("Run from the repository root");
  const { QS_SIGNER_ENDPOINT: endpoint, QS_SIGNER_TOKEN_FILE: file } = env;
  if ((endpoint !== undefined || file !== undefined) && (!endpoint || !file)) {
    throw new Error("Incomplete signer configuration");
  }
  const signer = endpoint ? new PQCSignerClient(endpoint, file!) : undefined;
  const chain = new Chain(env.QS_RPC_URL ?? "http://127.0.0.1:8545", env.QS_BUNDLER_URL ?? "http://127.0.0.1:3000");
  await chain.assertLocal();
  const actions = new Actions(chain, signer);
  const bridge = createBridge({
    token, actions, recovery: createRecovery(actions), assertBundler: () => chain.assertBundler(),
    webRoot: join(root, "apps/web"),
  });
  bridge.server.listen(port, host);
  await once(bridge.server, "listening");
  return bridge;
}

if (import.meta.main) {
  try {
    const config = configuration();
    const done = shutdownSignal();
    const bridge = await startBridge(config);
    console.log("QuantumSafe bridge: " + config.url + "  x-qs-token: " + config.token);
    await done;
    await bridge.stop();
  } catch (error) {
    console.error(error instanceof TokenOverrideError ? error.message :
      "Bridge failed. Check repo root, bridge port, signer settings and local Anvil 31337 with EntryPoint v0.7.");
    process.exitCode = 1;
  }
}
