"""Parity with the OpenClaw guard: every case below was answered by its TypeScript detectTrade
(tests/detect_cases.json is generated from it), and this port must give exactly the same answer."""
import json
from pathlib import Path

import pytest

from true402_swap_guard.detect import UNREAD, detect_trade

CASES = json.loads((Path(__file__).parent / "detect_cases.json").read_text())


@pytest.mark.parametrize("case", CASES, ids=[f"{c['tool']}:{json.dumps(c['params'])[:60]}" for c in CASES])
def test_same_answer_as_the_typescript_guard(case):
    got = [{"chain": t.chain, "token": t.token, "maybeSold": t.maybe_sold} for t in detect_trade(case["tool"], case["params"], case["defaultChain"])]
    assert got == case["expected"]


def test_the_cases_cover_buys_skips_and_evasions():
    assert len(CASES) >= 50
    assert any(c["expected"] == [] for c in CASES)
    assert any(any(t["maybeSold"] for t in c["expected"]) for c in CASES)
    assert any(any(t["chain"] == "unsupported" for t in c["expected"]) for c in CASES)
    assert any(any(t["chain"] == "solana" for t in c["expected"]) for c in CASES)


def test_a_hostile_payload_cannot_make_the_walk_run_away():
    rug = "0x" + "5" * 40
    cyclic = {"tokenOut": rug}
    cyclic["self"], cyclic["list"] = cyclic, [cyclic] * 4
    assert [t.token for t in detect_trade("swap", cyclic)] == [rug, UNREAD]
    assert len(detect_trade("swap", {"route": [{"tokenOut": f"0x{i + 1:040x}"} for i in range(50_000)]})) <= 20_000


def test_a_call_too_large_to_read_is_asked_about_and_still_blocks_on_danger():
    from true402_swap_guard.guard import Guard, GuardConfig, Verdict
    call = {"tokenOut": "0x" + "5" * 40, "pad": [{} for _ in range(30_000)]}
    asked = Guard(lambda t: Verdict("ok"), GuardConfig())("swap", call)
    assert asked["action"] == "approve" and "more parameters than the guard reads" in asked["message"]
    assert Guard(lambda t: Verdict("ok"), GuardConfig(on_unchecked="block"))("swap", call)["action"] == "block"
    assert Guard(lambda t: Verdict("danger"), GuardConfig())("swap", call)["action"] == "block"
