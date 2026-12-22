"""Verify the printed invitation using the source-only launcher on both sides."""
import json
import subprocess

amount = "99994000"
receiver = subprocess.Popen(
    ["bash", "run-demo.sh", "receive", amount], stderr=subprocess.PIPE, text=True
)
try:
    for line in receiver.stderr:
        if line.startswith("bash run-demo.sh send "):
            args = line.split()
            assert len(args) == 5 and args[3] == amount
            result = subprocess.run(args, capture_output=True, text=True, timeout=180)
            assert result.returncode == 0 and receiver.wait(timeout=30) == 0
            data = json.loads(result.stdout)
            assert data["net_received"] == int(amount)
            assert data["fee_grains"] == data["bytes"] == 602
            assert data["confirmed_height"] == 4 and data["replay_rejected"]
            print("PASS source launcher manual round-trip, 99994000 grains")
            break
    else:
        raise RuntimeError("missing invitation")
finally:
    if receiver.poll() is None:
        receiver.kill()
        receiver.wait()
