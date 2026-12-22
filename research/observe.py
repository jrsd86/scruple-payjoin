"""Label-free, deterministic rule. Input rows contain only visible features."""
import json
import sys


def predict(row):
    assert set(row) == {"inputs", "outputs", "signers", "fee", "bytes"}
    ins, outs = row["inputs"], row["outputs"]
    assert sum(ins) - sum(outs) == row["fee"]
    if len(ins) != 2 or len(outs) != 2 or row["signers"] != 2:
        return "ordinary"
    if row["fee"] - row["bytes"] not in (0, 1):
        return "ordinary"
    if not any(out >= coin + 5000 for coin in ins for out in outs):
        return "ordinary"
    # If one coin covers either output even at the full observed fee,
    # automatic largest-first selection is unlikely to use both coins.
    if max(ins) >= max(outs) + row["fee"]:
        return "joint"
    return "unresolved"


if __name__ == "__main__":
    for line in sys.stdin:
        print(predict(json.loads(line)))
