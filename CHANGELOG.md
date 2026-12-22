# Changelog

## 0.2.3 — 2026-12-22

- The pj3 offer commits to the fee and rate. Both participants calculate the fee from the expected serialized size. Both peers must upgrade together.
- Added checks against ordinary wallet transactions, including fee rounding, automatic and explicit input selection, and later spending links.
- Kept the experiment on local devnet with disposable wallets. No Scruple consensus or upstream node changes.

## 0.2.2 — 2026-12-22

- Required sender possession verification at the receiver signing boundary.
- Bounded offer exchanges and tested unequal funding and lost confirmation acknowledgments.
- Switched to a source-only launcher.

## 0.2.1 — 2026-12-22

- Read loopback HTTP messages by declared length and reported transport failures by phase.
