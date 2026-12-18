#!/usr/bin/env bash
# Foreground supervisor; affects only children started by this invocation.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ "${1:-start}" != start ]]; then
  echo "Run bash integration/start-all.sh; press Ctrl+C to stop its children." >&2
  exit 2
fi
# Resolve the same private dotenv settings as the Node API without sourcing a shell script.
settings="$(node scripts/config-check.js --supervisor)"
mapfile -t config <<< "$settings"
[[ "${config[5]:-}" == END ]] || { echo "Invalid supervisor configuration." >&2; exit 1; }
health_url="${config[0]}"
collectors="${config[1]}"
python_bin="${config[2]}"
agent_file="${config[3]}"
aggregator_file="${config[4]}"
umask 077
pids=()
cleanup(){
  trap - EXIT INT TERM
  while read -r pid; do [[ -z "$pid" ]] || kill "$pid" 2>/dev/null || true; done < <(jobs -pr)
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p logs
chmod 700 logs
start(){
  local label="$1"; shift
  "$@" >"logs/$label.log" 2>&1 &
  pids+=("$!")
}
start api node backend/server.js
# Explicitly require a healthy API before workers start.
ready=0
for _ in {1..20}; do
  if ! kill -0 "${pids[0]}" 2>/dev/null; then break; fi
  if curl --fail --silent --max-time 1 --noproxy '*' "$health_url" >/dev/null; then ready=1;break; fi
  sleep 1
done
[[ "$ready" == 1 ]] || { echo "API startup failed; see logs/api.log" >&2;exit 1; }
start rules node detection/rule_engine.js
start profiler node behavioral-profiling/behavioralProfiler.js
start scorer node risk-scoring/riskScorer.js
start mitigation node mitigation/mitigationEngine.js
# Collectors need explicit authorization and a private exported environment.
if [[ "$collectors" == 1 ]]; then
  if [[ -n "$agent_file" ]]; then
    start auth env AIMMS_ENV_FILE="$agent_file" node agent/log_monitor.js
  else
    start auth node agent/log_monitor.js
  fi
  if [[ -n "$aggregator_file" ]]; then
    start aggregator env AIMMS_ENV_FILE="$aggregator_file" "$python_bin" -m aggregation.aggregator
  else
    start aggregator "$python_bin" -m aggregation.aggregator
  fi
else
  echo "Authentication monitor and aggregator not started. Opt in with AIMMS_START_COLLECTORS=1 after setup."
fi
echo "AIMMS engines started; mitigation dry-run only. Start the authorized network sensor independently. Ctrl+C stops this supervisor."
# If any child stops, stop the remaining children rather than reporting a healthy pipeline.
if wait -n; then echo "An AIMMS child exited; stopping supervisor." >&2;exit 1;else exit $?;fi
