"""eval/cost_live.py - Guarded live Groq token/cost estimator (blocked until B7 spending cap confirmed)."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bot.llm import GroqLLM


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--confirm-spending-cap", action="store_true", help="Required per DECISIONS.md B7 before any live Groq call.")
    parser.add_argument("--price-per-1m-input", type=float, default=0.05)
    parser.add_argument("--price-per-1m-output", type=float, default=0.08)
    parser.add_argument("--price-date", default="2026-12-07")
    args = parser.parse_args()
    if not args.confirm_spending_cap:
        print("REFUSED: provider spending cap not confirmed (--confirm-spending-cap required per B7).", file=sys.stderr)
        return 2
    model = os.environ.get("GROQ_MODEL", "llama-3.1-8b-instant")
    llm = GroqLLM(model=model)
    _, usage = llm.complete([{"role": "user", "content": "Cửa hàng mở cửa mấy giờ?"}])
    cost_1k = ((usage["prompt_tokens"] * args.price_per_1m_input) + (usage["completion_tokens"] * args.price_per_1m_output)) / 1000.0
    print(f"model={model} price_date={args.price_date} total_tokens={usage['total_tokens']} est_cost_per_1k_usd={cost_1k:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
