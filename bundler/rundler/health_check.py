"""Check the local Rundler HTTP endpoint and its only EntryPoint."""

import argparse
from http.client import HTTPConnection, HTTPException
import json


HOST = "127.0.0.1"
ENTRY_POINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"


def request(port, path, payload=None):
    connection = HTTPConnection(HOST, port, timeout=2)
    try:
        if payload is None:
            connection.request("GET", path)
        else:
            connection.request(
                "POST", path, json.dumps(payload), {"Content-Type": "application/json"}
            )
        response = connection.getresponse()
        body = response.read().decode("utf-8")
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status} from port {port}{path}")
        return body
    finally:
        connection.close()


def rpc(port, method, *params):
    body = request(port, "/", {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    reply = json.loads(body)
    if (
        not isinstance(reply, dict)
        or reply.get("jsonrpc") != "2.0"
        or reply.get("id") != 1
        or "result" not in reply
        or "error" in reply
    ):
        raise RuntimeError(f"{method} failed: {body}")
    return body, reply["result"]


def check(port):
    health = request(port, "/health")
    if json.loads(health) != "ok":
        raise RuntimeError(f"Rundler is not healthy: {health}")

    body, points = rpc(port, "eth_supportedEntryPoints")
    if points != [ENTRY_POINT]:
        raise RuntimeError(f"Expected only EntryPoint v0.7 at {ENTRY_POINT}, received: {body}")

    print(f"GET http://{HOST}:{port}/health → {health}", flush=True)
    print(f"eth_supportedEntryPoints → {body}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=3000)
    args = parser.parse_args()
    try:
        check(args.port)
    except (OSError, HTTPException, RuntimeError, ValueError) as error:
        parser.exit(1, f"{error}\n")
