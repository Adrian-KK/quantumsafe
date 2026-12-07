import type { PackedUserOperation, RpcHex, RpcUserOperation } from "../types/index.ts";
import { bytes, hex, quantity } from "../userop/abi.ts";
import { fromRpcUserOperation, toRpcUserOperation } from "../userop/index.ts";
import { object } from "./errors.ts";
import { LoopbackRpcClient, RpcTransportError } from "./transport.ts";

export { decodeBundlerError, decodeRevert } from "./errors.ts";
export { LoopbackRpcClient, RpcError, RpcTransportError } from "./transport.ts";
export type { RpcClient } from "./transport.ts";

export interface GasEstimate {
  preVerificationGas: bigint;
  verificationGasLimit: bigint;
  callGasLimit: bigint;
  paymasterVerificationGasLimit?: bigint;
  paymasterPostOpGasLimit?: bigint;
}

const estimateFields = ["callGasLimit", "verificationGasLimit", "preVerificationGas",
  "maxFeePerGas", "maxPriorityFeePerGas"] as const;
type EstimateField = (typeof estimateFields)[number];
export type EstimateUserOperation = Omit<RpcUserOperation, EstimateField> &
  Partial<Pick<RpcUserOperation, EstimateField>>;

function estimateParams(op: PackedUserOperation | EstimateUserOperation): EstimateUserOperation {
  if ("accountGasLimits" in op) return toRpcUserOperation(op);
  const normalized: EstimateUserOperation = toRpcUserOperation(fromRpcUserOperation({
    callGasLimit: "0x0", verificationGasLimit: "0x0", preVerificationGas: "0x0",
    maxFeePerGas: "0x0", maxPriorityFeePerGas: "0x0", ...op,
  }));
  for (const key of estimateFields) if (!Object.hasOwn(op, key)) delete normalized[key];
  return normalized;
}

export interface OperationByHash {
  userOperation: RpcUserOperation;
  entryPoint: RpcHex;
  blockNumber: bigint | null;
  blockHash: RpcHex | null;
  transactionHash: RpcHex | null;
}

export interface OperationReceipt {
  userOpHash: RpcHex;
  entryPoint: RpcHex;
  sender: RpcHex;
  nonce: bigint;
  paymaster?: RpcHex;
  actualGasCost: bigint;
  actualGasUsed: bigint;
  success: boolean;
  reason?: RpcHex;
  logs: readonly unknown[];
  receipt: Record<string, unknown>;
}

function nullable<T>(value: unknown, parse: (value: unknown) => T): T | null {
  return value == null ? null : parse(value);
}

function requiredObject(value: unknown): Record<string, unknown> {
  const result = object(value);
  if (!result) throw new TypeError("Expected an RPC object");
  return result;
}

export class BundlerClient {
  readonly #rpc: LoopbackRpcClient;

  /**
   * Set `timeoutMs` to 150_000 for Rundler with the JS tracer enabled.
   * Dual ML-DSA validation reached 52.844 seconds in Phase 7 T2, beyond the 15-second default.
   */
  constructor(endpoint: string, timeoutMs?: number) {
    this.#rpc = new LoopbackRpcClient(endpoint, timeoutMs);
  }

  async #call<T>(method: string, params: readonly unknown[], parse: (value: unknown) => T): Promise<T> {
    const result = await this.#rpc.call(method, params);
    try {
      return parse(result);
    } catch {
      throw new RpcTransportError(method, "invalid_response");
    }
  }

  supportedEntryPoints(): Promise<RpcHex[]> {
    return this.#call("eth_supportedEntryPoints", [], (result) => {
      if (!Array.isArray(result)) throw new TypeError("Expected an EntryPoint list");
      return result.map((point: unknown) => hex(bytes(point, 20)));
    });
  }

  estimateUserOperationGas(op: PackedUserOperation | EstimateUserOperation, entryPoint: RpcHex): Promise<GasEstimate> {
    return this.#call("eth_estimateUserOperationGas", [estimateParams(op), hex(bytes(entryPoint, 20))], (value) => {
      const gas = requiredObject(value);
      return {
        preVerificationGas: quantity(gas.preVerificationGas),
        verificationGasLimit: quantity(gas.verificationGasLimit, 128),
        callGasLimit: quantity(gas.callGasLimit, 128),
        ...(gas.paymasterVerificationGasLimit != null && {
          paymasterVerificationGasLimit: quantity(gas.paymasterVerificationGasLimit, 128),
        }),
        ...(gas.paymasterPostOpGasLimit != null && {
          paymasterPostOpGasLimit: quantity(gas.paymasterPostOpGasLimit, 128),
        }),
      };
    });
  }

  sendUserOperation(op: PackedUserOperation, entryPoint: RpcHex): Promise<RpcHex> {
    return this.#call("eth_sendUserOperation", [toRpcUserOperation(op), hex(bytes(entryPoint, 20))],
      (value) => hex(bytes(value, 32)));
  }

  getUserOperationByHash(hash: RpcHex): Promise<OperationByHash | null> {
    return this.#call("eth_getUserOperationByHash", [hex(bytes(hash, 32))], (value) => nullable(value, (op) => {
      const { userOperation, entryPoint, blockNumber, blockHash, transactionHash, ...flatOperation } = requiredObject(op);
      return {
        userOperation: toRpcUserOperation(fromRpcUserOperation((userOperation ?? flatOperation) as RpcUserOperation)),
        entryPoint: hex(bytes(entryPoint, 20)),
        blockNumber: nullable(blockNumber, quantity),
        blockHash: nullable(blockHash, (hash) => hex(bytes(hash, 32))),
        transactionHash: nullable(transactionHash, (hash) => hex(bytes(hash, 32))),
      };
    }));
  }

  getUserOperationReceipt(hash: RpcHex): Promise<OperationReceipt | null> {
    return this.#call("eth_getUserOperationReceipt", [hex(bytes(hash, 32))], (value) => nullable(value, (receipt) => {
      const r = requiredObject(receipt);
      if (typeof r.success !== "boolean" || !Array.isArray(r.logs)) throw new TypeError("Invalid operation receipt");
      return {
        userOpHash: hex(bytes(r.userOpHash, 32)), entryPoint: hex(bytes(r.entryPoint, 20)),
        sender: hex(bytes(r.sender, 20)), nonce: quantity(r.nonce),
        actualGasCost: quantity(r.actualGasCost), actualGasUsed: quantity(r.actualGasUsed),
        success: r.success, logs: r.logs, receipt: requiredObject(r.receipt),
        ...(r.paymaster != null && r.paymaster !== "0x" && { paymaster: hex(bytes(r.paymaster, 20)) }),
        ...(r.reason != null && r.reason !== "" && { reason: hex(bytes(r.reason)) }),
      };
    }));
  }
}
