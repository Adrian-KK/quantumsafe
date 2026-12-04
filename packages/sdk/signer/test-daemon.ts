import { spawn } from "node:child_process";
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdir, mkdtemp, rm, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";

export const signerBinary = resolve(process.env.QS_SIGNER_BIN ??
  (process.platform === "win32" ? "target/debug/quantumsafe-mldsa.exe" : "target/debug/quantumsafe-mldsa"));

async function within<T>(value: Promise<T>, milliseconds: number): Promise<T> {
  const controller = new AbortController();
  try {
    return await Promise.race([
      value,
      delay(milliseconds, undefined, { signal: controller.signal }).then(() => {
        throw new Error("Signer did not respond before the deadline");
      }),
    ]);
  } finally {
    controller.abort();
  }
}

function exitOf(child: ChildProcessWithoutNullStreams): Promise<number | null> {
  return new Promise((resolve, reject) => {
    child.once("error", () => reject(new Error("Failed to start signer")));
    child.once("close", resolve);
  });
}

export async function startDaemon(options: {
  password?: Buffer;
  ttl?: number;
  trace?: boolean;
  root?: string;
} = {}) {
  await mkdir("target", { recursive: true });
  const temporary = options.root ? undefined : await mkdtemp(resolve("target/phase3-daemon-"));
  const root = options.root ?? join(temporary!, "keys");
  const tokenFile = join(root, "session.token");
  const password = options.password ?? Buffer.from(randomBytes(32).toString("hex"), "ascii");
  const child = spawn(signerBinary, ["serve", root, "0", String(options.ttl ?? 120)], {
    windowsHide: true,
    env: { ...process.env, QS_PHASE3_LOG: options.trace ? "trace" : "" },
  });
  const exited = exitOf(child);
  const lines = createInterface({ input: child.stdout });
  const acknowledgments: string[] = [];
  const stdout: Buffer[] = [];
  const stderr: Buffer[] = [];
  child.stdout.on("data", (chunk: Buffer) => stdout.push(chunk));
  child.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
  child.stdin.on("error", () => {});
  let wake: (() => void) | undefined;
  lines.on("line", (line) => {
    acknowledgments.push(line);
    wake?.();
    wake = undefined;
  });

  async function readAcknowledgment(): Promise<Record<string, unknown>> {
    const read = async () => {
      while (acknowledgments.length === 0) {
        await new Promise<void>((resolve) => { wake = resolve; });
      }
      return JSON.parse(acknowledgments.shift()!) as Record<string, unknown>;
    };
    return within(Promise.race([read(), exited.then(() => {
      throw new Error("Signer exited before acknowledging the request");
    })]), 15000);
  }

  async function stop(): Promise<void> {
    try {
      if (child.exitCode === null) child.stdin.end("shutdown\n");
      if (await within(exited, 20000) !== 0) throw new Error("Signer exited with an error");
      const exists = await stat(tokenFile).then(() => true, () => false);
      if (exists) throw new Error("Signer left its token file behind");
    } catch (error) {
      if (child.exitCode === null) child.kill();
      await exited.catch(() => {});
      throw error;
    } finally {
      lines.close();
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  }

  try {
    child.stdin.write(password);
    child.stdin.write("\n");
    const ready = await readAcknowledgment();
    if (typeof ready.listening !== "string") throw new Error("Invalid signing service readiness event");
    return {
      host: ready.listening, root, tokenFile, stop, exited,
      stdout: () => Buffer.concat(stdout), stderr: () => Buffer.concat(stderr),
      rotate: async () => {
        child.stdin.write("rotate\n");
        if ((await readAcknowledgment()).rotated !== true) throw new Error("Token rotation failed");
      },
    };
  } catch (error) {
    if (child.exitCode === null) child.kill();
    await exited.catch(() => {});
    lines.close();
    if (temporary) await rm(temporary, { recursive: true, force: true });
    throw error;
  } finally {
    if (!options.password) password.fill(0);
  }
}

export async function independentVerify(input: object): Promise<unknown> {
  const child = spawn(signerBinary, ["verify"], { windowsHide: true });
  const exited = exitOf(child);
  const chunks: Buffer[] = [];
  child.stdout.on("data", (chunk: Buffer) => chunks.push(chunk));
  child.stderr.resume();
  child.stdin.on("error", () => {});
  child.stdin.end(JSON.stringify(input));
  try {
    if (await within(exited, 15000) !== 0) throw new Error("Independent verification failed to run");
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch (error) {
    if (child.exitCode === null) child.kill();
    await exited.catch(() => {});
    throw error;
  }
}
