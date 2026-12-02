import os
import subprocess
import sys
import textwrap

import pandas as pd
import pytest

from omnilgce import transforms as T
from omnilgce import measure as M
from omnilgce.policy import Budget, Recipient, lint, load

HERE = os.path.dirname(__file__)


def test_transforms_basic():
    s = pd.Series(["98004", "98052", "10001"])
    assert list(T.apply(s, "prefix:3")) == ["980", "980", "100"]
    assert list(T.apply(pd.Series([37, 42]), "bin:5")) == ["35-39", "40-44"]
    assert list(T.apply(pd.Series(["2065550187"]), "mask:4")) == ["******0187"]
    assert set(T.apply(s, "suppress")) == {"*"}


def test_hmac_depends_on_key_and_keeps_equality():
    s = pd.Series(["a", "a", "b"])
    k1, k2 = T.apply(s, "hmac", key=b"k1"), T.apply(s, "hmac", key=b"k2")
    assert k1[0] == k1[1] != k1[2]
    assert k1[0] != k2[0]


def test_plain_hash_is_reversible_by_enumeration():
    phones = pd.Series([f"+1206555{n:04d}" for n in (17, 4242, 9999)])
    hashed = set(T.apply(phones, "hash"))
    space = pd.Series([f"+1206555{n:04d}" for n in range(10000)])
    recovered = set(T.apply(space, "hash")) & hashed
    assert len(recovered) == 3          # every phone recovered


def _rec(has_key, knows):
    return Recipient(name="r", has_key=has_key, knows=knows, budget=Budget())


def test_tokens_protect_only_without_key():
    df = pd.DataFrame({"id": [str(i) for i in range(100)]})
    cfg = {"id": "hmac"}
    enc = pd.DataFrame({"id": T.apply(df["id"], "hmac", key=b"k")})
    no_key = M.linkage_risk(enc, cfg, _rec(False, ["id"]), 0.33)
    key = M.linkage_risk(enc, cfg, _rec(True, ["id"]), 0.33)
    assert no_key["avg_risk"] == pytest.approx(0.01)   # 1 / 100: nothing to link on
    assert key["avg_risk"] == pytest.approx(1.0)       # every record unique


def test_max_risk_flags_small_groups():
    enc = pd.DataFrame({"z": ["a"] * 12 + ["b"] * 2})
    r = M.linkage_risk(enc, {"z": "raw"}, _rec(False, ["z"]), 0.09)
    assert r["over_share"] == pytest.approx(2 / 14)
    assert r["max_risk"] == pytest.approx(0.5)


def test_lint_catches_plain_hash_raw_direct_and_shared_key(tmp_path):
    pd.DataFrame({"phone": ["1"], "age": ["30"]}).to_csv(tmp_path / "d.csv", index=False)
    (tmp_path / "p.yaml").write_text(textwrap.dedent("""
        data: d.csv
        fields:
          phone: {role: direct, ladder: [raw, hash, suppress]}
          age: {role: quasi, ladder: [raw, suppress]}
        recipients:
          a: {has_key: false, key_env: K, knows: all}
          b: {has_key: false, key_env: K, knows: all}
    """))
    msgs = " ".join(m for _, m in lint(load(str(tmp_path / "p.yaml"))))
    assert "plain hash" in msgs and "released raw" in msgs and "one key per recipient" in msgs


def test_cli_assess_gate(tmp_path):
    rows = [{"cid": f"c{i}", "age": str(20 + i % 50), "zip": f"98{i % 7:03d}", "y": str(i % 2)} for i in range(600)]
    pd.DataFrame(rows).to_csv(tmp_path / "d.csv", index=False)
    (tmp_path / "p.yaml").write_text(textwrap.dedent("""
        data: d.csv
        fields:
          cid: {role: direct, ladder: [hmac, suppress]}
          age: {role: quasi, ladder: [raw, "bin:10", suppress]}
          zip: {role: quasi, ladder: [raw, "prefix:2", suppress]}
        recipients:
          vendor:
            has_key: false
            key_env: K_VENDOR
            knows: all
            budget: {avg_risk: 0.05, max_risk: 0.33, max_suppression: 0.05, mia_auc: null}
    """))
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, "-m", "omnilgce", "assess", str(tmp_path / "p.yaml"), "--out", str(out)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (out / "evidence.json").exists() and (out / "evidence.md").exists()
    # an impossible budget must fail the gate with exit code 2
    txt = (tmp_path / "p.yaml").read_text().replace("max_suppression: 0.05", "max_suppression: 0.0").replace(
        "avg_risk: 0.05", "avg_risk: 0.0001")
    (tmp_path / "p.yaml").write_text(txt)
    r = subprocess.run([sys.executable, "-m", "omnilgce", "assess", str(tmp_path / "p.yaml"), "--out", str(out)],
                       capture_output=True, text=True)
    assert r.returncode == 2
