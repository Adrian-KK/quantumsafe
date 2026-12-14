"""WSL side of the T5 launcher. Override only per-process experiment settings."""
import json
import os
import signal
import subprocess
import sys
import threading

sys.path.insert(0, "bundler/rundler")
import start_local as stack

lane, ratio, kind = sys.argv[1:]
offset = int(lane)
assert 0 <= offset < 100 and ratio in ("0.5", "0.55", "0.6", "0.75")
stack.ANVIL_PORT += offset
stack.METRICS_PORT += offset
load = stack.load_profile


def experiment(name):
    settings = load(name)
    settings.update(RPC_PORT=str(int(settings["RPC_PORT"]) + offset),
                    METRICS_PORT=str(stack.METRICS_PORT),
                    TARGET_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO=ratio)
    if kind == "mixed":
        settings["RPC_API"] = "eth,rundler,debug"
    print("Experiment " + json.dumps(dict(profile=settings, anvilPort=stack.ANVIL_PORT,
          anvilSha256=stack.file_sha256(stack.DEFAULT_ANVIL),
          fixtureSha256=stack.file_sha256(stack.FIXTURE))), flush=True)
    return settings


stack.load_profile = experiment
wallet = json.loads(subprocess.check_output(["/root/.foundry/bin/cast", "wallet", "new", "--json"]))[0]
os.environ.clear()
os.environ.update(SIGNER_PRIVATE_KEYS=wallet["private_key"], DEV_SIGNER_ADDRESS=wallet["address"],
                  RUST_LOG="info,rundler_builder=debug")


def shutdown():
    os.read(0, 1)
    os.kill(os.getpid(), signal.SIGTERM)


signal.signal(signal.SIGTERM, stack.interrupt)
signal.signal(signal.SIGHUP, stack.interrupt)
threading.Thread(target=shutdown, daemon=True).start()
try:
    stack.run("env.adr009.example", False)
except KeyboardInterrupt:
    pass
