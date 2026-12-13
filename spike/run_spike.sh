#!/usr/bin/env bash
# CrowdSec feasibility spike (Linux x86-64 / WSL). Replays labeled logs through
# CrowdSec scenarios grouped by token and prints a PASS/FAIL table for Q1-Q5.
set -euo pipefail

VERSION="${CROWDSEC_VERSION:-v1.8.3}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE="$HERE/.cache"
WORK="$HERE/.work"
REL="$CACHE/crowdsec-$VERSION"
BIN="$REL/cmd/crowdsec/crowdsec"
CLI="$REL/cmd/crowdsec-cli/cscli"
LAPI_PID=""

cleanup() { [ -n "$LAPI_PID" ] && kill "$LAPI_PID" 2>/dev/null || true; }
trap cleanup EXIT

# 1. binaries (cached)
if [ ! -x "$BIN" ]; then
  mkdir -p "$CACHE"
  echo ">> downloading CrowdSec $VERSION release"
  curl -fsSL -o "$CACHE/crowdsec-release.tgz" \
    "https://github.com/crowdsecurity/crowdsec/releases/download/$VERSION/crowdsec-release.tgz"
  tar xzf "$CACHE/crowdsec-release.tgz" -C "$CACHE"
fi

# 2. fresh working environment
rm -rf "$WORK"
mkdir -p "$WORK"/{config/hub,config/notifications,data,logs}
cp -r "$REL/config/patterns" "$WORK/config/patterns"
cp "$REL/config/simulation.yaml" "$WORK/config/simulation.yaml"
cp -r "$HERE/crowdsec/config/"* "$WORK/config/"
echo '{}' > "$WORK/config/hub/.index.json"
touch "$WORK/config/online_api_credentials.yaml" "$WORK/config/console.yaml"
cat > "$WORK/config/acquis.yaml" <<ACQ
filenames:
  - $WORK/logs/api.jsonl
labels:
  type: lychgate-api
ACQ
cat > "$WORK/dev.yaml" <<CFG
common:
  log_media: stdout
  log_level: info
config_paths:
  config_dir: $WORK/config
  data_dir: $WORK/data
  notification_dir: $WORK/config/notifications/
  hub_dir: $WORK/config/hub/
  index_path: $WORK/config/hub/.index.json
crowdsec_service:
  acquisition_path: $WORK/config/acquis.yaml
  parser_routines: 1
cscli:
  output: human
db_config:
  type: sqlite
  db_path: $WORK/data/crowdsec.db
api:
  client:
    credentials_path: $WORK/config/local_api_credentials.yaml
  server:
    listen_uri: 127.0.0.1:8081
    profiles_path: $WORK/config/profiles.yaml
prometheus:
  enabled: false
CFG

# 3. local API + machine
timeout 30 "$CLI" -c "$WORK/dev.yaml" machines add spike -p spikepassword \
  -f "$WORK/config/local_api_credentials.yaml" --force >/dev/null 2>&1
"$BIN" -c "$WORK/dev.yaml" -no-cs -no-capi > "$WORK/lapi.log" 2>&1 &
LAPI_PID=$!
for _ in $(seq 1 30); do
  curl -fs -m 2 http://127.0.0.1:8081/health >/dev/null 2>&1 && break
  sleep 1
done

# 4. data + replay (time-machine: uses event timestamps)
python3 "$HERE/gen_logs.py" "$WORK/logs/api.jsonl" "$WORK/labels.json"
timeout 120 "$BIN" -c "$WORK/dev.yaml" -dsn "file://$WORK/logs/api.jsonl" \
  -type lychgate-api -no-api -no-capi > "$WORK/agent.log" 2>&1 || true
if grep -q "level=fatal" "$WORK/agent.log"; then
  echo "!! CrowdSec agent failed:"; grep "level=fatal" "$WORK/agent.log"; exit 1
fi
sleep 3

# 5. read back decisions the way a token-aware bouncer would
timeout 30 "$CLI" -c "$WORK/dev.yaml" bouncers add spike-bouncer -o raw > "$WORK/bouncer.key" 2>/dev/null
KEY="$(tr -d '\n' < "$WORK/bouncer.key")"
curl -fs -m 10 -H "X-Api-Key: $KEY" "http://127.0.0.1:8081/v1/decisions?scope=token" > "$WORK/decisions.json" || echo "null" > "$WORK/decisions.json"
curl -fs -m 10 -H "X-Api-Key: $KEY" "http://127.0.0.1:8081/v1/decisions/stream?startup=true&scopes=token" > "$WORK/stream.json" || echo "{}" > "$WORK/stream.json"

# 6. verdict
python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
labels = json.load(open(f"{w}/labels.json"))
dec = json.load(open(f"{w}/decisions.json")) or []
stream = json.load(open(f"{w}/stream.json")) or {}
flagged = {}
for d in dec:
    flagged.setdefault(d["value"], set()).add(d["scenario"].split("/")[-1])
def ok(b): return "PASS" if b else "FAIL"
print("\n=== actor-level result (feasibility only, tiny hand-made dataset) ===")
for tok, lab in labels.items():
    got = sorted(flagged.get(tok, []))
    got_s = ",".join(got) or "-"
    verdict = (lab["hostile"] and bool(got)) or ((not lab["hostile"]) and not got)
    print(f"{tok:16} hostile={str(lab['hostile']):5} flagged_by={got_s:<28} {ok(verdict)}")
q = {"q1": "q1-token-multi-ip", "q2": "q2-token-enumeration", "q3": "q3-token-weak-signals"}
print()
for k, name in q.items():
    exp = [t for t, l in labels.items() if l.get("expected_by") == k]
    hit = all(name in flagged.get(t, set()) for t in exp)
    print(f"{k.upper()} reproducible: {ok(hit)}")
print(f"Q4 decision with non-IP scope 'token': {ok(bool(dec) and all(d['scope']=='token' for d in dec))}")
new = stream.get("new") or []
print(f"Q5 bouncer API serves token decisions (/v1/decisions + stream): {ok(bool(new))}  "
      "(a token-aware bouncer script still has to be written)")
PY