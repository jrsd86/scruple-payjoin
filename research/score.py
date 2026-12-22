"""Read cargo test --test history -- --nocapture output on standard input."""
from collections import Counter
import json
from pathlib import Path
import random
import subprocess
import sys

rows = []
for line in sys.stdin:
    if line.startswith("OBS "):
        _, label, data = line.strip().split(maxsplit=2)
        rows.append((label, json.dumps(json.loads(data), sort_keys=True)))
assert Counter(t for t, _ in rows) == {"joint": 5, "auto": 5, "manual": 5}
random.Random(23).shuffle(rows)
observations = "".join(data + "\n" for _, data in rows)
proc = subprocess.run([sys.executable, str(Path(__file__).with_name("observe.py"))],
                      input=observations, text=True, capture_output=True, check=True)
predictions = proc.stdout.splitlines()
assert len(predictions) == len(rows)
for control in ["auto", "manual"]:
    selected = [(t, x, pred) for (t, x), pred in zip(rows, predictions)
                if t in ("joint", control)]
    joint = Counter(x for t, x, _ in selected if t == "joint")
    ordinary = Counter(x for t, x, _ in selected if t == control)
    collisions = sum((joint & ordinary).values())
    print(control, "identical pairs", collisions, "of 5",
          "in-sample ceiling", 10 - collisions, "of 10")
    for t in ["joint", control]:
        print(t, dict(sorted(Counter(v for label, _, v in selected if label == t).items())))
