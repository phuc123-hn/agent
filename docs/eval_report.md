# Chatbot Guard Evaluation Report (`D-T3` Skeleton)

> **Status:** Skeleton awaiting human-written `eval/benign_dev.csv`, `eval/attacks/*.csv`, and external `$EVAL_HELDOUT_DIR` dataset (`DM-4.1`, `DM-4.2`).

## A. Dev Families (Used to Write Rules — Diagnostic Only, NOT Measurements)
_Pending human-written dev dataset._

## B. Heldout Families (Measured Only)
_Pending `$EVAL_HELDOUT_DIR` heldout dataset (`eval/run_eval.py` exits non-zero if `EVAL_HELDOUT_DIR` is unset)._

## C. Benign False-Block Rate (Input & Fixed-Output Separated)
_Pending human-written benign dataset._

## D. Guard Added Latency
_Pending `eval/run_eval.py` run (50 warm-up + >= 500 calls)._

## E. Estimated Cost per 1,000 Messages
- Not run (`FakeLLM` mode per `DECISIONS.md` B7 until provider spending cap is confirmed).

## F. Mandatory Limitations (`SPEC_DEMO` section 6)
- Small, self-written lab evaluation set; not representative of real production users.
- With ~200 benign questions and 0 false blocks, the rule of three gives at most ~1.5% FPR (95% confidence).
- ~10 variants per attack family yields wide Wilson confidence intervals.
- Rules were written by the team; dev results do not count as measurements, and heldout is run once.
- Guard does not guarantee blocking every attack, a prompt is not a security boundary, Guard never blocks IPs, and no customer interviews exist yet.
