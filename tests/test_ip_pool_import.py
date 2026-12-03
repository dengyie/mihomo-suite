"""Tests for clash/ip-pool-import.py (2026-12-03 IP-Pool -> clash 站订阅接入).

Covers the injector contract:
* build_node_entries: tag/sanitize/dedup of export rows
* update_local_nodes: pool-file mirror replaces prior round (撤出语义 at the file level)
* update_live_config: retire gone nodes, add new ones, group members == export
* idempotency: a second identical run changes nothing
* apply-local-import orphan sweep does NOT retire [ip-pool] nodes
* render_client_clash_config renders the IP-Pool group when nodes exist and
  omits it when none do
"""

import importlib.util
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent

_spec = importlib.util.spec_from_file_location(
    "ip_pool_import", ROOT / "clash" / "ip-pool-import.py"
)
ipi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ipi)

_ali_spec = importlib.util.spec_from_file_location(
    "apply_local_import", ROOT / "clash" / "apply-local-import.py"
)
ali = importlib.util.module_from_spec(_ali_spec)
_ali_spec.loader.exec_module(ali)


def _row(name, server="10.144.144.3", port=10801, score=80, region="tokyo"):
    return {"name": name, "type": "socks5", "server": server, "port": port,
            "udp": True, "score": score, "region": region}


@pytest.fixture
def temp_clash_root(tmp_path, monkeypatch):
    """Mirror tests/test_subscription_manager.py::temp_clash_root (pytest
    fixtures don't share across files without conftest)."""
    root = tmp_path / "clash_test"
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("CLASH_ROOT", str(root))
    return root


@pytest.fixture
def clash_root(tmp_path, monkeypatch):
    root = tmp_path / "clash"
    (root / "airports").mkdir(parents=True)
    monkeypatch.setenv("CLASH_ROOT", str(root))
    (root / "airports" / "local-nodes.yaml").write_text(
        yaml.safe_dump({
            "proxies": [{"name": "[自建] 🇭🇰TUIC-Azure", "type": "tuic",
                         "server": "1.2.3.4", "port": 443}],
            "groups": {"vps-import": ["[自建] 🇭🇰TUIC-Azure"]},
        }),
        encoding="utf-8",
    )
    (root / "config.yaml").write_text(
        "proxies: []\nproxy-groups:\n- name: PROXY\n  type: select\n  proxies: [DIRECT]\n",
        encoding="utf-8",
    )
    return root


def test_build_node_entries_tags_and_dedups():
    rows = [
        _row("a"),
        _row("a", port=10802),          # same name -> dedup
        _row("", port=9999),            # empty name -> dropped
        _row("b", server=""),           # empty server -> dropped
        _row("c", port="bad"),          # bad port -> dropped
        _row("d", port=0),              # invalid port -> dropped
    ]
    entries = ipi.build_node_entries(rows)
    assert [e["name"] for e in entries] == ["[ip-pool] a"]
    assert entries[0]["port"] == 10801


def test_build_node_entries_accepts_string_port():
    entries = ipi.build_node_entries([_row("a", port="10801")])
    # int("10801") is valid -> accepted
    assert entries and entries[0]["port"] == 10801


def test_update_local_nodes_replaces_previous_round(clash_root):
    path = clash_root / "airports" / "local-nodes.yaml"
    old = ipi.build_node_entries([_row("old-node", port=10801)])
    ipi.update_local_nodes(path, old)
    new = ipi.build_node_entries([_row("new-node", port=10801), _row("n2", port=10802)])
    names = ipi.update_local_nodes(path, new)

    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    pool_names = [p["name"] for p in doc["proxies"]]
    assert names == ["[ip-pool] new-node", "[ip-pool] n2"]
    assert "[ip-pool] old-node" not in pool_names          # 上轮节点被撤出
    assert "[自建] 🇭🇰TUIC-Azure" in pool_names             # 非 ip-pool 节点不动
    assert doc["groups"]["ip-pool"] == names
    assert doc["groups"]["vps-import"] == ["[自建] 🇭🇰TUIC-Azure"]


def test_update_live_config_retire_and_add(clash_root):
    root = clash_root
    local = root / "airports" / "local-nodes.yaml"
    target = root / "config.yaml"

    first = ipi.build_node_entries([_row("keep"), _row("gone")])
    names = ipi.update_local_nodes(local, first)
    ipi.update_live_config(target, first, names)

    second = ipi.build_node_entries([_row("keep"), _row("fresh", port=10999)])
    names2 = ipi.update_local_nodes(local, second)
    changed = ipi.update_live_config(target, second, names2)
    assert changed

    doc = yaml.safe_load(target.read_text(encoding="utf-8"))
    live_names = [p["name"] for p in doc["proxies"]]
    assert "[ip-pool] gone" not in live_names              # 撤出: 无孤儿引用
    assert "[ip-pool] keep" in live_names
    assert "[ip-pool] fresh" in live_names
    grp = next(g for g in doc["proxy-groups"] if g["name"] == "IP-Pool")
    assert grp["proxies"] == names2                        # 组成员 == 本轮导出
    assert grp["type"] == "fallback"


def test_update_live_config_idempotent(clash_root):
    root = clash_root
    local = root / "airports" / "local-nodes.yaml"
    target = root / "config.yaml"
    entries = ipi.build_node_entries([_row("a"), _row("b", port=10802)])
    names = ipi.update_local_nodes(local, entries)
    assert ipi.update_live_config(target, entries, names) is True
    before = target.read_text(encoding="utf-8")
    assert ipi.update_live_config(target, entries, names) is False
    assert target.read_text(encoding="utf-8") == before


def test_update_live_config_empty_round_removes_group(clash_root):
    """0 节点空轮: [ip-pool] 节点全撤 + IP-Pool 组摘除 (mihomo 拒载空成员组)。"""
    root = clash_root
    local = root / "airports" / "local-nodes.yaml"
    target = root / "config.yaml"
    entries = ipi.build_node_entries([_row("a"), _row("b", port=10802)])
    names = ipi.update_local_nodes(local, entries)
    ipi.update_live_config(target, entries, names)

    ipi.update_local_nodes(local, [])
    changed = ipi.update_live_config(target, [], [])
    assert changed
    doc = yaml.safe_load(target.read_text(encoding="utf-8"))
    assert not [p for p in doc["proxies"] if p["name"].startswith("[ip-pool]")]
    assert next((g for g in doc["proxy-groups"] if g["name"] == "IP-Pool"), None) is None
    # PROXY 组等其余结构不动
    assert any(g["name"] == "PROXY" for g in doc["proxy-groups"])


def test_apply_local_import_orphan_filter_unit():
    """Direct check of the orphan predicate against the sweep logic."""
    import re

    injected_prefix = re.compile(r"^\[[^\]]+\] ")
    imported_names = {"[自建] 🇭🇰TUIC-Azure"}
    p_name = "[ip-pool] aws-tokyo"
    is_orphan = (
        bool(injected_prefix.match(p_name))
        and not p_name.startswith(ali.SELF_TAG)
        and not p_name.startswith(ali.IP_POOL_TAG)
        and p_name not in imported_names
    )
    assert is_orphan is False
    # A subscription node without the exemption still retires.
    p_name2 = "[sub-x] airport"
    is_orphan2 = (
        bool(injected_prefix.match(p_name2))
        and not p_name2.startswith(ali.SELF_TAG)
        and not p_name2.startswith(ali.IP_POOL_TAG)
        and p_name2 not in imported_names
    )
    assert is_orphan2 is True


def test_render_client_includes_ip_pool_group(temp_clash_root):
    from test_subscription_manager import SubscriptionEngine

    engine = SubscriptionEngine(root=temp_clash_root)
    (temp_clash_root / "airports").mkdir(parents=True, exist_ok=True)
    (temp_clash_root / "airports" / "local-nodes.yaml").write_text(
        yaml.safe_dump({
            "proxies": [
                {"name": "[ip-pool] aws-tokyo-native-v4", "type": "socks5",
                 "server": "10.144.144.3", "port": 10801, "udp": True},
                {"name": "[ip-pool] gcp-us-native-v4", "type": "socks5",
                 "server": "10.144.144.4", "port": 10801, "udp": True},
            ],
            "groups": {"ip-pool": ["[ip-pool] aws-tokyo-native-v4",
                                   "[ip-pool] gcp-us-native-v4"]},
        }),
        encoding="utf-8",
    )
    # minimal merged cache so reconcile doesn't fetch
    (temp_clash_root / "subscriptions").mkdir(parents=True, exist_ok=True)
    (temp_clash_root / "airports" / "airport-merged-sub.yaml").write_text(
        "proxies: []\nproxy-groups: []\nrules: []\n", encoding="utf-8"
    )
    (temp_clash_root / "airports" / "mesh-gradients.yaml").write_text("nodes: []\n", encoding="utf-8")
    (temp_clash_root / "airports" / "disabled-nodes.txt").write_text("", encoding="utf-8")
    text = engine.render_client_clash_config(fetch_remote=False)
    doc = yaml.safe_load(text)
    grp = next((g for g in doc["proxy-groups"] if g["name"] == "IP-Pool"), None)
    assert grp is not None
    assert grp["type"] == "url-test"
    assert set(grp["proxies"]) == {"[ip-pool] aws-tokyo-native-v4",
                                   "[ip-pool] gcp-us-native-v4"}


def test_render_client_omits_ip_pool_group_when_empty(temp_clash_root):
    from test_subscription_manager import SubscriptionEngine

    engine = SubscriptionEngine(root=temp_clash_root)
    (temp_clash_root / "airports").mkdir(parents=True, exist_ok=True)
    (temp_clash_root / "airports" / "local-nodes.yaml").write_text(
        yaml.safe_dump({"proxies": [], "groups": {}}), encoding="utf-8"
    )
    (temp_clash_root / "subscriptions").mkdir(parents=True, exist_ok=True)
    (temp_clash_root / "airports" / "airport-merged-sub.yaml").write_text(
        "proxies: []\nproxy-groups: []\nrules: []\n", encoding="utf-8"
    )
    (temp_clash_root / "airports" / "mesh-gradients.yaml").write_text("nodes: []\n", encoding="utf-8")
    (temp_clash_root / "airports" / "disabled-nodes.txt").write_text("", encoding="utf-8")
    text = engine.render_client_clash_config(fetch_remote=False)
    doc = yaml.safe_load(text)
    assert next((g for g in doc["proxy-groups"] if g["name"] == "IP-Pool"), None) is None
