import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { BundlerClient, LoopbackRpcClient } from "./index.ts";
import { EMPTY, hex } from "../userop/abi.ts";
import { fromRpcUserOperation } from "../userop/index.ts";

async function serve(t: TestContext, handler: (request: IncomingMessage, response: ServerResponse) => void) {
  const server = createServer(handler);
  await new Promise<void>((resolve) => { server.listen(0, "127.0.0.1", resolve); });
  t.after(() => new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
    server.closeAllConnections();
  }));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  return `http://127.0.0.1:${address.port}`;
}

const point = hex(Buffer.alloc(20, 3));
const hash = hex(Buffer.alloc(32, 4));
const op = {
  sender: hex(Buffer.alloc(20, 2)), nonce: "0x1", callData: EMPTY, callGasLimit: "0x11", verificationGasLimit: "0x12",
  preVerificationGas: "0x13", maxFeePerGas: "0x14", maxPriorityFeePerGas: "0x15", signature: EMPTY,
} as const;

test("Bundler client uses all five v0.7 RPC methods and expanded UserOperations", async (t) => {
  const receipt = {
    userOpHash: hash, entryPoint: point, sender: op.sender, nonce: op.nonce,
    actualGasUsed: "0x11", actualGasCost: "0x12", success: true, logs: [], receipt: { transactionHash: hash },
  };
  const estimate = { preVerificationGas: "0x1", verificationGasLimit: "0x2", callGasLimit: "0x3" };
  const responses = new Map<string, unknown>([
    ["eth_supportedEntryPoints", [point]], ["eth_estimateUserOperationGas", estimate],
    ["eth_sendUserOperation", hash], ["eth_getUserOperationByHash", { userOperation: op, entryPoint: point }],
    ["eth_getUserOperationReceipt", receipt],
  ]);
  const requests: unknown[] = [];
  const endpoint = await serve(t, (req, res) => {
    req.setEncoding("utf8");
    let body = "";
    req.on("data", (chunk: string) => { body += chunk; });
    req.on("end", () => {
      const input = JSON.parse(body) as { jsonrpc: string; id: number; method: string; params: unknown[] };
      requests.push({ method: input.method, params: input.params, version: input.jsonrpc });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: input.id, result: responses.get(input.method) }));
    });
  });
  const client = new BundlerClient(endpoint);
  const packed = fromRpcUserOperation(op);
  assert.deepEqual(await client.supportedEntryPoints(), [point]);
  assert.deepEqual(await client.estimateUserOperationGas(packed, point), {
    preVerificationGas: 1n, verificationGasLimit: 2n, callGasLimit: 3n,
  });
  const partialOp = { sender: op.sender, nonce: op.nonce, callData: op.callData, signature: op.signature };
  assert.deepEqual(await client.estimateUserOperationGas(partialOp, point), {
    preVerificationGas: 1n, verificationGasLimit: 2n, callGasLimit: 3n,
  });
  assert.equal(await client.sendUserOperation(packed, point), hash);
  assert.deepEqual(await client.getUserOperationByHash(hash), {
    userOperation: op, entryPoint: point, blockNumber: null, blockHash: null, transactionHash: null,
  });
  assert.deepEqual(await client.getUserOperationReceipt(hash), {
    ...receipt, nonce: 1n, actualGasUsed: 17n, actualGasCost: 18n,
  });
  assert.deepEqual(requests, [
    { method: "eth_supportedEntryPoints", params: [], version: "2.0" },
    { method: "eth_estimateUserOperationGas", params: [op, point], version: "2.0" },
    { method: "eth_estimateUserOperationGas", params: [partialOp, point], version: "2.0" },
    { method: "eth_sendUserOperation", params: [op, point], version: "2.0" },
    { method: "eth_getUserOperationByHash", params: [hash], version: "2.0" },
    { method: "eth_getUserOperationReceipt", params: [hash], version: "2.0" },
  ]);
  responses.set("eth_getUserOperationReceipt", null);
  assert.equal(await client.getUserOperationReceipt(hash), null);
});

test("Bundler client accepts Rundler gas estimates with null paymaster limits", async (t) => {
  const result = {
    preVerificationGas: "0x1", verificationGasLimit: "0x2", callGasLimit: "0x3",
    paymasterVerificationGasLimit: null, paymasterPostOpGasLimit: null,
  };
  const endpoint = await serve(t, (_, res) => {
    res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
  });
  const client = new BundlerClient(endpoint);
  assert.deepEqual(await client.estimateUserOperationGas(op, point), {
    preVerificationGas: 1n, verificationGasLimit: 2n, callGasLimit: 3n,
  });
});

test("Bundler client accepts mined Rundler receipts with an empty reason", async (t) => {
  const paymaster = "0x0000000000000000000000000000000000000000";
  const receipt = { transactionHash: hash, status: "0x1" };
  const result = {
    userOpHash: hash, entryPoint: point, sender: op.sender, nonce: op.nonce, paymaster,
    actualGasUsed: "0x11", actualGasCost: "0x12", success: true, reason: "", status: "mined", logs: [], receipt,
  };
  const endpoint = await serve(t, (_, res) => {
    res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
  });
  const client = new BundlerClient(endpoint);
  assert.deepEqual(await client.getUserOperationReceipt(hash), {
    userOpHash: hash, entryPoint: point, sender: op.sender, nonce: 1n, paymaster,
    actualGasUsed: 17n, actualGasCost: 18n, success: true, logs: [], receipt,
  });
});

test("loopback RPC rejects external endpoints and reports timeouts, HTTP, JSON and RPC errors", async (t) => {
  for (const endpoint of ["http://localhost:3000", "http://127.1:3000", "https://127.0.0.1:3000", "http://127.0.0.1@elsewhere.test"]) {
    assert.throws(() => new LoopbackRpcClient(endpoint), /127\.0\.0\.1/u);
  }
  const stuck = await serve(t, () => {});
  await assert.rejects(new LoopbackRpcClient(stuck, 50).call("method", []), { code: "timeout", method: "method" });
  const http = await serve(t, (_, res) => { res.writeHead(302, { Location: "http://elsewhere.test" }).end(); });
  await assert.rejects(new LoopbackRpcClient(http).call("method", []), { code: "http_status", status: 302 });
  const malformed = await serve(t, (_, res) => { res.end("bad JSON"); });
  await assert.rejects(new LoopbackRpcClient(malformed).call("method", []), { code: "invalid_response" });
  const rejected = await serve(t, (_, res) => {
    res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32500, message: "AA25 invalid account nonce" } }));
  });
  await assert.rejects(new LoopbackRpcClient(rejected).call("method", []), { code: -32500, name: "RpcError" });
});
