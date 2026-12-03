#!/usr/bin/env python3
"""ip-pool-import.py — Pull top healthy nodes from the IP-Pool control plane.

Pipeline (2026-12-03, IP-Pool -> clash 站订阅接入):
  1. GET <IP_POOL_URL>/v1/export/clash?limit&min_score (Bearer clash-service-token)
  2. Mirror the returned nodes into airports/local-nodes.yaml as ``[ip-pool] ``
     prefixed socks5 proxies + ``groups.ip-pool`` whitelist (pool 文件仍是 SSOT;
     本前缀节点全量由本脚本接管, 上轮残留先清再写 = 撤出语义)。
  3. Inject the nodes + an ``IP-Pool`` (fallback) proxy group into live configs
     (config.mac-merged.yaml / config.yaml), under ClashConfigLock like the
     other writers, keeping .pre-ip-pool-best-<ts> backups.
  4. Re-publish the client export (mango-clash.yaml) without refetching
     subscriptions — the render fingerprint changes because local-nodes.yaml
     changed, so the next client poll of /sub/clash picks up the new group.

Usage:
  ip-pool-import.py --once                 # keeper 每轮调起 / 手动单跑
  ip-pool-import.py --once --dry-run       # 只打印将注入的节点, 不落盘
Env:
  IP_POOL_URL           default http://127.0.0.1:9100 (tebi 本机)
  IP_POOL_CLASH_TOKEN   clash service token (secrets env; 缺失时靠 mesh 内网放行)
  IP_POOL_EXPORT_LIMIT  default 30
  IP_POOL_MIN_SCORE     default 70

退出码: 0 成功 (含 0 节点空轮)  1 fetch 失败 / 注入失败
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import urllib.request
from datetime import datetime
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    from clash_lock import ClashConfigLock, atomic_write_text
except ImportError:  # script loaded by path (tests) without its dir on sys.path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from clash_lock import ClashConfigLock, atomic_write_text

ROOT = Path(os.environ.get('CLASH_ROOT', '/personal/clash')).resolve()
GROUP_NAME = 'IP-Pool'
VPS_GROUP = 'ip-pool'
NODE_TAG = '[ip-pool] '
GROUP_TEST_URL = 'http://www.gstatic.com/generate_204'


def fetch_pool_nodes(base_url: str, token: str, limit: int, min_score: int) -> list[dict]:
    """GET /v1/export/clash; return the proxies list ([] on empty pool)."""
    url = (
        base_url.rstrip('/')
        + f'/v1/export/clash?limit={int(limit)}&min_score={int(min_score)}'
    )
    headers = {'Accept': 'application/json'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    req = urllib.request.Request(url, headers=headers, method='GET')
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode('utf-8'))
    proxies = data.get('proxies')
    return proxies if isinstance(proxies, list) else []


def build_node_entries(proxies: list[dict]) -> list[dict]:
    """Map export rows to Clash socks5 proxy dicts with the [ip-pool] tag."""
    entries: list[dict] = []
    seen: set[str] = set()
    for p in proxies:
        if not isinstance(p, dict):
            continue
        server = str(p.get('server') or '').strip()
        try:
            port = int(p.get('port'))
        except (TypeError, ValueError):
            continue
        raw_name = str(p.get('name') or '').strip()
        if not server or not raw_name or not (0 < port < 65536):
            continue
        name = NODE_TAG + raw_name
        if not name or name in seen:
            continue
        seen.add(name)
        entries.append({
            'name': name,
            'type': 'socks5',
            'server': server,
            'port': port,
            'udp': True,
        })
    return entries


def update_local_nodes(path: Path, entries: list[dict]) -> list[str]:
    """Replace groups.ip-pool + [ip-pool] nodes in the pool file; return names."""
    doc: dict = {}
    if path.exists():
        try:
            loaded = yaml.safe_load(path.read_text(encoding='utf-8'))
            doc = loaded if isinstance(loaded, dict) else {}
        except Exception:
            doc = {}

    kept: list[dict] = [
        p for p in (doc.get('proxies') or [])
        if isinstance(p, dict) and not str(p.get('name') or '').startswith(NODE_TAG)
    ]
    names: list[str] = []
    seen: set[str] = set()
    for e in entries:
        if e['name'] in seen:
            continue
        seen.add(e['name'])
        kept.append(e)
        names.append(e['name'])

    groups = doc.get('groups')
    groups = groups if isinstance(groups, dict) else {}
    groups[VPS_GROUP] = names
    doc['proxies'] = kept
    doc['groups'] = groups
    atomic_write_text(path, yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=120))
    return names


def update_live_config(target: Path, entries: list[dict], names: list[str]) -> bool:
    """Ensure proxies + IP-Pool group match the export exactly (撤出即移除)."""
    data = yaml.safe_load(target.read_text(encoding='utf-8')) or {}
    if not isinstance(data, dict):
        return False
    proxies = data.get('proxies')
    proxies = proxies if isinstance(proxies, list) else []
    # Retire every live [ip-pool] node that is not in this round's export.
    wanted = {e['name']: e for e in entries}
    kept: list[dict] = []
    retired = 0
    for p in proxies:
        name = p.get('name') if isinstance(p, dict) else None
        if isinstance(name, str) and name.startswith(NODE_TAG) and name not in wanted:
            retired += 1
            continue
        kept.append(p)
    existing = {p.get('name') for p in kept if isinstance(p, dict)}
    added = [e for e in entries if e['name'] not in existing]
    if added:
        kept.extend(added)
    data['proxies'] = kept

    groups = data.get('proxy-groups')
    groups = groups if isinstance(groups, list) else []
    data['proxy-groups'] = groups
    members = [n for n in names if n in {e['name'] for e in entries}]
    group = next(
        (g for g in groups if isinstance(g, dict) and g.get('name') == GROUP_NAME), None
    )
    if not members:
        # 空成员组 mihomo 拒载: 0 节点轮次直接把组从 live config 摘除
        # (与客户端渲染层"空则不渲染"语义一致)。空轮不写 local-nodes 之外的引用。
        if group is not None:
            groups.remove(group)
    elif group is None:
        group = {
            'name': GROUP_NAME,
            'type': 'fallback',
            'url': GROUP_TEST_URL,
            'interval': 60,
            'proxies': members,
        }
        idx = next(
            (i for i, g in enumerate(groups) if isinstance(g, dict) and g.get('name') == 'PROXY'),
            -1,
        )
        if idx >= 0:
            groups.insert(idx + 1, group)
        else:
            groups.append(group)
    elif list(group.get('proxies') or []) != members:
        group['proxies'] = members

    rendered = yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=120)
    changed = rendered != target.read_text(encoding='utf-8')
    if changed:
        atomic_write_text(target, rendered)
    print(f'{target.name}: retired={retired} added={len(added)} members={len(members)} changed={changed}')
    return changed


def republish_client_export() -> bool:
    """Re-render mango-clash.yaml (no upstream fetch); fingerprint-driven."""
    try:
        from importlib.util import spec_from_file_location, module_from_spec

        sm_path = Path(__file__).resolve().parent / 'subscription-manager.py'
        spec = spec_from_file_location('subscription_manager', sm_path)
        sm = module_from_spec(spec)
        spec.loader.exec_module(sm)
        engine = sm.SubscriptionEngine(root=ROOT)
        res = engine.publish_client_clash_config(fetch_remote=False)
        ok = bool(res.get('success'))
        print(
            f"mango-clash: published={res.get('published')} "
            f"served_last_good={res.get('served_last_good')} ok={ok}"
        )
        if not ok:
            print(f"mango-clash errors: {res.get('errors')}", file=sys.stderr)
        return ok
    except Exception as e:
        print(f'mango-clash republish failed: {e}', file=sys.stderr)
        return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description='Pull top healthy IP-Pool nodes into local-nodes + live Clash configs'
    )
    parser.add_argument('--once', action='store_true', help='Run one fetch+inject cycle')
    parser.add_argument('--url', default=os.environ.get('IP_POOL_URL', 'http://127.0.0.1:9100'))
    parser.add_argument('--token', default=(os.environ.get('IP_POOL_CLASH_TOKEN') or '').strip())
    parser.add_argument('--limit', type=int, default=int(os.environ.get('IP_POOL_EXPORT_LIMIT', '30')))
    parser.add_argument('--min-score', type=int, default=int(os.environ.get('IP_POOL_MIN_SCORE', '70')))
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument(
        '--no-publish', action='store_true',
        help='Skip the mango-clash re-render (keeper sub-auto-refresh also republishes)',
    )
    args = parser.parse_args()
    if not args.once:
        parser.print_help()
        return 2

    try:
        proxies = fetch_pool_nodes(args.url, args.token, args.limit, args.min_score)
    except Exception as e:
        print(f'[-] fetch {args.url} failed: {e}', file=sys.stderr)
        return 1

    entries = build_node_entries(proxies)
    print(f'[*] export returned {len(entries)} nodes (limit={args.limit}, min_score={args.min_score})')
    if args.dry_run:
        for e in entries:
            print(f'    {e["name"]} -> {e["server"]}:{e["port"]}')
        return 0

    local_nodes = ROOT / 'airports' / 'local-nodes.yaml'
    if not local_nodes.exists():
        print(f'[-] missing {local_nodes}', file=sys.stderr)
        return 1
    names = update_local_nodes(local_nodes, entries)

    targets = [
        p for p in (ROOT / 'config.mac-merged.yaml', ROOT / 'config.yaml')
        if p.exists()
    ]
    if not targets:
        print('[-] no clash config targets; skip', file=sys.stderr)
        return 1
    timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    changed_live = False
    with ClashConfigLock():
        for target in targets:
            backup = Path(str(target) + f'.pre-ip-pool-best-{timestamp}')
            try:
                shutil.copy2(target, backup)
            except OSError as e:
                print(f'{target.name}: backup failed ({e}); refusing to write', file=sys.stderr)
                continue
            if update_live_config(target, entries, names) and target.name == 'config.yaml':
                changed_live = True
    if not args.no_publish:
        republish_client_export()
    print(f'[+] ip-pool import done: {len(names)} nodes (live reload handled by keeper/gateway)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
