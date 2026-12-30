#!/usr/bin/env bash
# Runs the plugin of this checkout against the emulator in emulator/, and has the CCF plugin harness judge it.
#
#   e2e/check.sh collect OUT
#       collects everything once. Fails when a call breaks GitHub's specification, when an operation of the emulator's
#       scope is never read, or when a list is not read to its end.
#   e2e/check.sh policies OUT POLICIES BIN
#       runs every scenario of e2e/scenarios/ through the plugin, the CCF agent and the policies in the folder POLICIES,
#       with a token and as a GitHub App. BIN has the programs agent, harness and harness-policy.
#
# OUT is a folder for the reports. It must not have those of another run.
set -euo pipefail

usage() { sed -n '4,12s/^# \{0,1\}//p' "$0" >&2; exit 2; }
[ $# -ge 2 ] || usage
mode=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
case $mode in
  collect) [ $# -eq 2 ] || usage ;;
  policies) [ $# -eq 4 ] || usage; policies=$(cd "$3" && pwd); bin=$(cd "$4" && pwd) ;;
  *) usage ;;
esac
cd "$(dirname "$0")/.."

work=$(mktemp -d)
emulators=()
# shellcheck disable=SC2329 # the trap calls it
finish() {
  for pid in ${emulators[@]+"${emulators[@]}"}; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$work"
}
trap finish EXIT
go build -C emulator -o "$work/emulator" ./cmd
go build -o "$work/plugin" . # for collect too: its test builds the plugin where go can't download modules

# start NAME [SCENARIO] starts an emulator of its own on a free port, writes its credentials to $work/NAME/creds.json, and sets url.
start() {
  mkdir "$work/$1"
  "$work/emulator" --scenario "${2:-baseline}" --listen 127.0.0.1:0 --creds-out "$work/$1/creds.json" >"$work/$1/log" 2>&1 &
  emulators+=($!)
  for _ in $(seq 100); do
    url=$(grep -oE 'http://127\.0\.0\.1:[0-9]+' "$work/$1/log" | head -n 1 || true)
    if [ -n "$url" ] && [ -s "$work/$1/creds.json" ]; then return; fi
    sleep 0.1
  done
  echo "the emulator did not start:" >&2
  cat "$work/$1/log" >&2
  exit 3
}

if [ "$mode" = collect ]; then
  start collect many # every list has a second page there, so a plugin that does not ask for it is found
  go -C emulator tool harness run --contract . --upstream "$url" --creds "$work/collect/creds.json" --coverage read \
    --out "$out" -- go -C ../integration test -count=1 -v ./collect
  exit
fi

# check RUN FILE... checks the scenarios with one configuration of e2e/plugin.yaml.
check() {
  local run=$1
  shift
  "$bin/harness" policy check --contract emulator --upstream "$url" --creds "$work/$run/creds.json" \
    --checks e2e/checks.json --agent "$bin/agent" --plugin "$work/plugin" --policies "$policies" \
    --config e2e/plugin.yaml --run "$run" --out "$out/$run" "$@"
}

all=(e2e/scenarios/*/*.yaml)
app=()
for file in "${all[@]}"; do
  # GitHub refuses the IP allow list to the tokens of an App: e2e/plugin.yaml leaves the check out there.
  case $file in */ip_allowlist_enabled/*) ;; *) app+=("$file") ;; esac
done
# Both run at the same time, each with an emulator of its own.
start token
check token --coverage read "${all[@]}" >"$work/token.txt" 2>&1 & token=$!
start app
check app "${app[@]}" >"$work/app.txt" 2>&1 & app_pid=$!
result=0
wait "$token" || result=$?
wait "$app_pid" || result=$?
cat "$work/token.txt" "$work/app.txt"
exit "$result"
