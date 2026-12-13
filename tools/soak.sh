#!/bin/sh
# CrashCore-Rs 长跑（soak）采样：定期记录内核进程的 RSS/线程/fd/CPU，结束时给汇总。
#
# 用法（在设备上直接跑，或从工作站 ssh 过去跑）：
#   tools/soak.sh                              # 默认每 60s 采一次，跑 24h
#   tools/soak.sh --duration 30m --interval 10 # 短跑验证
#   tools/soak.sh --pid 1234 --out /tmp/x.csv
#
# 只读：只读 /proc 和日志，不改配置、不发流量。正常家庭使用即可作为负载。
# 输出 CSV：ts,rss_kb,hwm_kb,threads,fds,utime,stime,warn_total
# 结束（或 Ctrl-C）时打印汇总：RSS 首/末/峰、fd、线程、WARN/ERROR 增量。
set -u

PID=""
INTERVAL=60
DURATION=24h
OUT=/tmp/crashcore-soak.csv
LOG=/tmp/ShellCrash/CrashCore.log

while [ $# -gt 0 ]; do
    case "$1" in
    --pid) PID=$2; shift 2 ;;
    --interval) INTERVAL=$2; shift 2 ;;
    --duration) DURATION=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --log) LOG=$2; shift 2 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "未知参数：$1" >&2; exit 1 ;;
    esac
done

# 时长：24h / 90m / 45s / 纯数字（秒）
case "$DURATION" in
*h) SECONDS_TOTAL=$(( ${DURATION%h} * 3600 )) ;;
*m) SECONDS_TOTAL=$(( ${DURATION%m} * 60 )) ;;
*s) SECONDS_TOTAL=${DURATION%s} ;;
*) SECONDS_TOTAL=$DURATION ;;
esac

if [ -z "$PID" ]; then
    if [ -f /tmp/ShellCrash/shellcrash.pid ]; then
        PID=$(cat /tmp/ShellCrash/shellcrash.pid)
    else
        PID=$(pgrep -f 'CrashCore run' | head -1)
    fi
fi
[ -n "$PID" ] && [ -d "/proc/$PID" ] || { echo "找不到 CrashCore 进程（用 --pid 指定）" >&2; exit 1; }

warn_count() {
    if [ -f "$LOG" ]; then
        # grep -c 无匹配时也打印 0，但退出码是 1；不能再用 || echo 0（会输出两行）
        grep -cE 'WARN|ERROR|FATAL' "$LOG" 2>/dev/null || true
    else
        echo 0
    fi
}

: > "$OUT"
echo "soak: pid=$PID interval=${INTERVAL}s duration=${DURATION} out=$OUT" >&2

FIRST_RSS=""
LAST_RSS=""
MAX_RSS=0
FIRST_FD=""
LAST_FD=""
MAX_THR=0
WARN_START=$(warn_count)
N=0
START=$(date +%s)
LAST_CPU=""

summarize() {
    NOW=$(date +%s)
    ELAPSED=$((NOW - START))
    echo "" >&2
    echo "== soak 汇总 ==" >&2
    echo "样本数：$N，时长：${ELAPSED}s" >&2
    echo "RSS：first=${FIRST_RSS:-?}kB last=${LAST_RSS:-?}kB peak=${MAX_RSS}kB" >&2
    echo "fd：first=${FIRST_FD:-?} last=${LAST_FD:-?}" >&2
    echo "线程峰值：$MAX_THR" >&2
    echo "WARN/ERROR 增量：$(( $(warn_count) - WARN_START ))" >&2
    if [ -n "$FIRST_RSS" ] && [ -n "$LAST_RSS" ] && [ "$N" -ge 3 ]; then
        GROWTH=$((LAST_RSS - FIRST_RSS))
        echo "RSS 增长：${GROWTH}kB（${ELAPSED}s 内）" >&2
        if [ "$GROWTH" -gt 4096 ]; then
            echo "结论：RSS 增长超过 4MB，建议查是否泄漏（对照 /tmp/crashcore-soak.csv 的趋势）" >&2
        else
            echo "结论：RSS 平稳（<4MB 波动），未见泄漏迹象" >&2
        fi
    fi
    echo "CSV：$OUT" >&2
}

trap 'summarize; exit 0' INT TERM

TICK=0
while [ "$TICK" -lt "$SECONDS_TOTAL" ]; do
    [ -d "/proc/$PID" ] || { echo "进程已退出（pid=$PID），停止采样" >&2; summarize; exit 1; }
    TS=$(date +%s)
    RSS=$(awk '/^VmRSS/{print $2}' "/proc/$PID/status" 2>/dev/null)
    HWM=$(awk '/^VmHWM/{print $2}' "/proc/$PID/status" 2>/dev/null)
    THR=$(awk '/^Threads/{print $2}' "/proc/$PID/status" 2>/dev/null)
    FDS=$(ls "/proc/$PID/fd" 2>/dev/null | wc -l)
    CPU=$(awk '{print $14, $15}' "/proc/$PID/stat" 2>/dev/null)
    WARN=$(warn_count)

    [ -n "$RSS" ] || break
    echo "$TS,$RSS,$HWM,$THR,$FDS,${CPU% *},${CPU#* },$WARN" >> "$OUT"
    N=$((N + 1))
    [ -z "$FIRST_RSS" ] && FIRST_RSS=$RSS && FIRST_FD=$FDS
    LAST_RSS=$RSS
    LAST_FD=$FDS
    [ "$RSS" -gt "$MAX_RSS" ] && MAX_RSS=$RSS
    [ "$THR" -gt "$MAX_THR" ] && MAX_THR=$THR

    # 每 10 个样本打一行进展，便于 tail -f 观察
    if [ $((N % 10)) -eq 0 ]; then
        echo "soak: n=$N rss=${RSS}kB fd=$FDS thr=$THR warn=$WARN" >&2
    fi

    sleep "$INTERVAL"
    TICK=$((TICK + INTERVAL))
done

summarize
