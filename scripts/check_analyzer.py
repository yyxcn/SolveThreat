#!/usr/bin/env python3
"""Assert the analyzer's JSON contract against samples/. Run: python3 scripts/check_analyzer.py"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "analyzer/target/release/tf-analyzer"


def run(sample: str) -> dict:
    out = subprocess.run(
        [str(BIN), "--path", str(ROOT / "samples" / sample)],
        capture_output=True, text=True, check=True,
    )
    return json.loads(out.stdout)


def accounts(d: dict, struct: str) -> dict:
    s = next(a for a in d["accounts_structs"] if a["name"] == struct)
    return {e["name"]: e for e in s["accounts"]}


def keys(entry: dict) -> set:
    return {c["key"] for c in entry["constraints"]}


def main() -> int:
    if not BIN.exists():
        print(f"build first: cd analyzer && cargo build --release", file=sys.stderr)
        return 2

    v = run("vault-vulnerable")
    s = run("vault-safe")

    for name, d in (("vulnerable", v), ("safe", s)):
        assert d["parse_errors"] == [], f"{name}: parse errors {d['parse_errors']}"
        assert d["is_anchor_workspace"], f"{name}: Anchor.toml not detected"
        assert [c["name"] for c in d["crates"]] == ["vault"], f"{name}: crates {d['crates']}"

    # programs and instructions
    prog = v["programs"][0]
    assert prog["name"] == "vault"
    assert prog["program_id"] == "Vau1t11111111111111111111111111111111111111", prog["program_id"]
    assert prog["instructions"] == [
        "initialize", "deposit", "withdraw", "update_config", "emergency_drain", "close_vault",
    ], prog["instructions"]

    # on-chain state structs
    assert {x["name"] for x in v["state_accounts"]} == {"Vault", "Config"}

    # account kinds: the raw signal every signer/owner rule depends on
    wd = accounts(v, "Withdraw")
    assert wd["vault_signer"]["kind"] == "UncheckedAccount"
    assert wd["destination"]["kind"] == "AccountInfo"
    assert wd["token_program"]["kind"] == "Program" and wd["token_program"]["inner_ty"] == "Token"
    assert accounts(v, "Deposit")["user"]["is_signer_type"] is True
    assert keys(wd["vault"]) == {"mut"}, "vulnerable Withdraw.vault must have no seeds"

    # constraint parsing: commas inside seeds = [...] must not split
    init = accounts(v, "Initialize")["vault"]
    assert keys(init) == {"init", "payer", "space", "seeds", "bump"}, keys(init)
    seeds = next(c for c in init["constraints"] if c["key"] == "seeds")["value"]
    assert "authority" in seeds and seeds.strip().startswith("["), seeds

    # safe variant keeps the constraints that make it safe
    swd = accounts(s, "Withdraw")
    assert keys(swd["vault"]) == {"mut", "seeds", "bump", "has_one"}, keys(swd["vault"])
    assert keys(swd["vault_token"]) == {"mut", "token::authority"}, keys(swd["vault_token"])
    assert swd["authority"]["kind"] == "Signer"
    assert keys(accounts(s, "UpdateConfig")["config"]) == {"mut", "has_one"}

    # call graph + manual validation
    fns = {f["name"]: f for f in v["functions"]}
    assert fns["withdraw"]["ctx_type"] == "Withdraw"
    assert fns["withdraw"]["is_instruction"] and fns["validate_amount"]["is_instruction"] is False
    assert "validate_amount" in [c["callee"] for c in fns["withdraw"]["calls"]]
    assert any(c["is_cpi"] for c in fns["emergency_drain"]["calls"]), "invoke() must be flagged as CPI"
    assert [m["name"] for m in fns["validate_amount"]["macros"]] == ["require", "require"]
    assert set(fns["withdraw"]["account_reads"]) >= {"vault", "vault_token", "destination", "vault_signer"}

    check_findings(v, s)

    print("check_analyzer: all assertions passed")
    return 0


def check_findings(v: dict, s: dict) -> None:
    """The rule engine must fire on the vulnerable sample and stay silent on the safe one.
    The second half is the harder and more important half."""
    assert s["findings"] == [], (
        "FALSE POSITIVES on samples/vault-safe: "
        + ", ".join(f"{f['rule_id']} {f['account']}" for f in s["findings"])
    )

    got = {(f["rule_id"], f["account"]) for f in v["findings"]}
    expected = {
        ("TF-001", "Withdraw"),                      # no signer anywhere in the context
        ("TF-001", "UpdateConfig"),
        ("TF-002", "Withdraw.destination"),          # AccountInfo, touched by the instruction
        ("TF-002", "Withdraw.vault_signer"),
        ("TF-003", "Withdraw.vault"),                # Initialize/Deposit derive Vault with seeds
        ("TF-003", "EmergencyDrain.vault"),
        ("TF-004", "Withdraw.vault"),                # vault.authority <-> authority unlinked
        ("TF-004", "UpdateConfig.config"),
        ("TF-005", "EmergencyDrain.target_program"), # invoke() on an AccountInfo program
        ("TF-006", "CloseVault.vault"),              # close = rent_destination, caller-named
    }
    assert expected <= got, f"MISSED: {expected - got}"
    assert got <= expected, f"UNEXPECTED: {got - expected}"

    by_id = {f["id"]: f for f in v["findings"]}
    assert len(by_id) == len(v["findings"]), "finding ids must be unique"
    for f in v["findings"]:
        assert f["origin"] == "static", f
        assert f["severity"] in ("critical", "high", "medium", "low", "info"), f
        assert f["confidence"] in ("confirmed", "likely", "needs_review"), f
        # Critical Rule 2: no finding without real code behind it.
        assert f["code_evidence"].strip(), f"{f['id']} has no code evidence"
        assert f["file"] and not f["file"].startswith("/"), f"{f['id']} file must be repo-relative"
        assert f["line"] > 0 and f["detection_method"] and f["node_ids"], f
        assert f["impact"] and f["recommendation"], f

    # Severity ordering drives the report and the UI.
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sev = [rank[f["severity"]] for f in v["findings"]]
    assert sev == sorted(sev), "findings must be sorted most severe first"

    # The PDA finding must cite the struct that proves the inconsistency.
    pda = next(f for f in v["findings"] if f["rule_id"] == "TF-003" and f["account"] == "Withdraw.vault")
    assert "Initialize" in pda["description"] and "seeds" in pda["description"], pda["description"]


if __name__ == "__main__":
    sys.exit(main())
