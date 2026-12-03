#!/usr/bin/env bash
# tebi clash 常驻守护 (supervisord 托管, 见 /etc/supervisor/conf.d/clash-keeper.conf)
#
# 为什么需要: start-clash.sh 只在启动那一刻自检一次。mihomo 被 OOM/误杀后没人拉起,
# listener.proxy 指向的美国节点中途挂掉后没人换, 日志和 health 备份会无界增长。
# 本脚本把这三件事变成周期性的。
#
# 注意 /personal 是 pxed+tebi 共享 NFS, 本脚本只应由 host 本地的 supervisor conf 启动,
# 不要写进共享的 bootstrap 里, 否则两台机会同时改同一份 config。
set -u

DIR=/personal/clash
BIN="$DIR/mihomo"
LOG="$DIR/mihomo.log"
GUARD="$DIR/hutao-bridge-guard.py"
AUTO_REFRESH="$DIR/sub-auto-refresh.py"
START="$DIR/start-clash.sh"

INTERVAL=${INTERVAL:-120}      # 自检间隔秒
LOG_MAX_MB=${LOG_MAX_MB:-50}   # mihomo.log 超过就瘦身
LOG_KEEP_MB=${LOG_KEEP_MB:-10} # 瘦身后保留末尾
BAK_RETAIN=${BAK_RETAIN:-10}   # 每族自动备份保留份数
GUARD_LOG_MAX_MB=${GUARD_LOG_MAX_MB:-5}
# 控制面 (9090) 连续挂 N 轮才重启: 单轮抖动 (reload 瞬断) 不值得动内核
CTRL_FAIL_RESTART=${CTRL_FAIL_RESTART:-2}
ctrl_fail=0

# mihomo 自身出站不能走容器坏代理
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY

say() { echo "$(date '+%F %T') $*"; }

# 单实例: 两份同时跑会同时改同一份 config, 互相覆盖。
# 用 flock 而不是 pidfile: 锁由内核绑在 fd 上, 进程无论怎么死(含 SIGKILL)锁都自动释放,
# 不存在"陈旧 pidfile"。曾用 pidfile + kill -0, 被 SIGKILL 后 pidfile 残留, 一旦那个
# pid 被别的进程复用, keeper 每次启动都秒退 0; 而 startsecs=5 会把秒退判成启动失败,
# 重试 3 次后 supervisor 标 FATAL —— 守护进程永久躺平, 且没人会注意到。
# 阻塞式 flock: 拿不到锁就等着(进程活着, 能过 startsecs), 对方退出后自然接班。
#
# 注意子进程会继承 fd 9, 也就跟着持锁。父进程被 SIGKILL 后, 孤儿 sleep 会把锁
# 一直攥到自己睡醒 (最长 INTERVAL 秒), 接班者只能干等, 这段时间没人守护。
# 所以所有长跑子命令都显式 9>&- 关掉这个 fd。
LOCK=/tmp/clash-keeper.lock
exec 9>"$LOCK" || { say "无法打开锁文件 $LOCK"; exit 1; }
if ! flock -n 9; then
  say "另一个 keeper 持锁, 阻塞等待接班 (不秒退, 避免被判启动失败)"
  flock 9
fi
say "已持锁 pid=$$"

trap 'say "keeper 收到信号, 退出"; exit 0' TERM INT

# 原地截断保 inode。NFS 上 cp+mv 会让 mihomo 继续写被改名的旧 inode,
# 生成 .nfsXXXX 幽灵文件, 磁盘一直涨而 tail 看不到新日志 (踩过)。
shrink_in_place() {
  local f=$1 max=$2 keep=$3 mb
  [ -f "$f" ] || return 0
  mb=$(( $(stat -c %s "$f") / 1048576 ))
  [ "$mb" -gt "$max" ] || return 0
  local tmp="/tmp/$(basename "$f").shrink.$$"
  if tail -c "$(( keep * 1048576 ))" "$f" > "$tmp" 2>/dev/null; then
    cat "$tmp" > "$f" && say "瘦身 $(basename "$f"): ${mb}MB -> ${keep}MB"
  fi
  rm -f "$tmp"
}

# 备份轮转。写备份的不只 health-filter:
#   probe_clash_nodes.py -> .pre-health-*      (每轮 2 份, 曾累积 1300+ 份 / 343MB)
#   hutao-bridge-guard.py -> .pre-guard-*      (每次自愈 2 份, 节点抖动时会持续涨)
#   还有历史的 .pre-subimport- / .pre-listener- 等
# 所以按"族"通配, 而不是只清 health 一族。族 = 去掉尾部时间戳后的前缀。
prune_backups() {
  local base fam n
  for base in config.yaml config.mac-merged.yaml; do
    # 列出该 base 下自动备份族前缀 (.pre-health- / .pre-guard- / 纯时间戳 .bak-[0-9]*)
    # 纯数字时间戳的 .bak-YYYYMMDD-HHMMSS 归入自动轮转, 带语义的命名人工快照(.bak-fixscope等)保留
    for fam in $(ls -1 "$DIR/$base".pre-* "$DIR/$base".bak-[0-9]* 2>/dev/null \
                 | sed -E 's/[-_][0-9]{8}[-_T]?[0-9]{6}Z?$//' | sort -u); do
      n=$(ls -1dt "$fam"* 2>/dev/null | wc -l)
      [ "$n" -gt "$BAK_RETAIN" ] || continue
      ls -1dt "$fam"* 2>/dev/null | tail -n +$((BAK_RETAIN + 1)) | while read -r f; do
        # 二次确认: 只删带 .pre-<族>-<时间戳> 或 .bak-[0-9]* 纯时间戳备份, 绝不碰活配置与具名人工快照
        case "$f" in
          "$DIR/config.yaml"|"$DIR/config.mac-merged.yaml") ;;
          *.pre-*|*.bak-[0-9]*) rm -f "$f" ;;
        esac
      done
      say "prune $(basename "$fam") $n -> $BAK_RETAIN"
    done
  done
}

# 跑子命令并把输出缩进转发; 关键是拿到子命令自己的 rc。
# 曾写成 "$GUARD" | sed ... || say WARN, 但管道的 rc 是 sed 的(永远 0),
# guard 失败被静默吞掉, 日志里只看到正常输出。
run_logged() {
  local label=$1; shift
  local out rc
  # 9>&- : 不让子进程继承锁 fd, 否则父进程被 SIGKILL 后子进程仍攥着锁
  out=$("$@" 2>&1 9>&-); rc=$?
  [ -n "$out" ] && printf '%s\n' "$out" | sed 's/^/  /'
  [ "$rc" -eq 0 ] || say "WARN $label rc=$rc"
  # 本轮关键子命令输出留档 keeper-status.json (healthz/metrics 可观测)。
  # sub-auto-refresh 本身就是单行 JSON, 取末行即可;
  # rules-reconcile 打的是多行美化 JSON, tail -1 只会拿到孤零零的 "}" ——
  # 先把空白压成单个空格再存, 让该字段真正携带 reconcile 结果。
  case "$label" in
    sub-auto-refresh) last_out[$label]="$(printf '%s' "$out" | tail -1)" ;;
    rules-reconcile)  last_out[$label]="$(printf '%s' "$out" | tr -s '[:space:]' ' ' | sed -e 's/^ //' -e 's/ $//')" ;;
  esac
  return "$rc"
}

declare -A last_out

say "=== clash-keeper 启动 interval=${INTERVAL}s ==="

# 每轮结束写 keeper-status.json (mtime 是 /healthz 的 keeper_status_fresh 判据,
# >10min 不更新即视为 keeper 躺平)。原子写: NFS 读者 (gateway) 不能见到半 JSON。
# json_escape: 子命令末行输出可能含引号/反斜杠, 直接拼 JSON 会产出半文件。
json_escape() { printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' 2>/dev/null || printf '"??"'; }

write_status() {
  local tmp="$DIR/.keeper-status.json.$$"
  local sar_out rec_out
  sar_out=$(json_escape "${last_out[sub-auto-refresh]:-}")
  rec_out=$(json_escape "${last_out[rules-reconcile]:-}")
  {
    printf '{\n'
    printf '  "ts": "%s",\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf '  "epoch": %s,\n' "$(date +%s)"
    printf '  "pid": %s,\n' "$$"
    printf '  "interval_seconds": %s,\n' "$INTERVAL"
    printf '  "mihomo_7897": %s,\n' "$1"
    printf '  "mihomo_9090": %s,\n' "$2"
    printf '  "ctrl_failures": %s,\n' "$3"
    printf '  "sub_auto_refresh_last": %s,\n' "$sar_out"
    printf '  "rules_reconcile_last": %s\n' "$rec_out"
    printf '}\n'
  } > "$tmp" && mv -f "$tmp" "$DIR/keeper-status.json"
}

while true; do
  status_7897=false status_9090=false
  # 精准检测主 Mihomo (7897/9090) 是否存活，不能用 pgrep -x 误判
  if ! netstat -ltn 2>/dev/null | grep -q ':7897 '; then
    say "mihomo 不在, 拉起"
    run_logged start-clash bash "$START" || true
  else
    status_7897=true
    # 控制面自检: 7897 活而 9090 死时, guard/reconcile/面板的 API 全部静默失效
    # (guard 失败只打一行 WARN, keeper 表面"正常")。连续 N 轮不通就重启内核。
    ctrl_ok=1
    curl -m5 -s -o /dev/null http://127.0.0.1:9090/version || ctrl_ok=0
    if [ "$ctrl_ok" -eq 0 ]; then
      ctrl_fail=$((ctrl_fail + 1))
      say "控制面 9090 不通 ($ctrl_fail/$CTRL_FAIL_RESTART)"
      if [ "$ctrl_fail" -ge "$CTRL_FAIL_RESTART" ]; then
        say "控制面连续 $ctrl_fail 轮不通, 重启 mihomo"
        run_logged start-clash bash "$START" || true
        ctrl_fail=0
      fi
    else
      status_9090=true
      ctrl_fail=0
    fi
  fi

  if netstat -ltn 2>/dev/null | grep -q ':7897 ' && [ -x "$GUARD" ]; then
    # 单次自检: listener.proxy 悬空 / 桥不通 时换个活的美国节点并 reload
    run_logged guard "$GUARD" || true
  fi

  # PROXY Selector 自检: pin 死节点连续 2 轮失败自动切回 AUTO (2026-10-22 EOF 事故根修)
  if [ -x "$DIR/proxy-selector-guard.py" ]; then
    run_logged proxy-selector "$DIR/proxy-selector-guard.py" || true
  fi

  if [ -x "$DIR/apply-local-import.py" ]; then
    run_logged local-import "$DIR/apply-local-import.py" || true
  fi

  # IP-Pool 优选节点导入 (2026-12-03): 拉 /v1/export/clash 最优批注入
  # local-nodes + live configs, 失败不影响后续步骤 (下轮重试)。
  if [ -x "$DIR/ip-pool-import.py" ]; then
    run_logged ip-pool-import "$DIR/ip-pool-import.py" --once || true
  fi

  # 订阅自动刷新 (服务端兜底): 机场上游轮换入口端点后, 缓存节点会静默死亡。
  # 每轮只刷新到期的订阅 (默认 6h), 失败退避 (默认 1h), self_published/raw 跳过。
  # 刷新成功后按输入指纹重渲染客户端导出 (指纹不变则不落盘)。
  if [ -x "$AUTO_REFRESH" ]; then
    run_logged sub-auto-refresh "$AUTO_REFRESH" || true
  fi

  if [ -x "$DIR/rules-reconciler.py" ]; then
    run_logged rules-reconcile "$DIR/rules-reconciler.py" --reconcile || true
  fi

  if [ -x "$DIR/native-recovery-monitor.sh" ] && ! pgrep -f "[n]ative-recovery-monitor.sh" >/dev/null 2>&1; then
    run_logged native-monitor setsid "$DIR/native-recovery-monitor.sh" || true
  fi

  shrink_in_place "$LOG" "$LOG_MAX_MB" "$LOG_KEEP_MB"
  shrink_in_place "$DIR/hutao-bridge-guard.log" "$GUARD_LOG_MAX_MB" 1
  for gw_log in /personal/zashboard/gateway*.log; do
    shrink_in_place "$gw_log" 20 5
  done
  # sub-share stdout 日志: supervisor 侧已停轮转 (4.2.1 doRollover 崩溃丢日志窗口,
  # 2026-11-28~29 mango-share 丢了 ~29h), 大小由 keeper 原地截断接管
  shrink_in_place "/personal/sub-share/logs/mango-share.log" 20 5
  shrink_in_place "/personal/sub-share/logs/relay-meter.log" 20 5
  # keeper 自身日志 (tmpfs, supervisor 轮转同样停用)
  shrink_in_place /tmp/mnt/clash/keeper.log 20 5
  prune_backups

  write_status "$status_7897" "$status_9090" "$ctrl_fail"

  # 同理关掉 fd 9: sleep 是这里最长命的子进程, 孤儿化后最能拖延接班
  sleep "$INTERVAL" 9>&-
done
