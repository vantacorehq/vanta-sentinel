#!/usr/bin/env bash
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/target/release/vanta-sentinel"
POLICY="$ROOT/sentinel.toml"
WORKSPACE="${1:-$ROOT/target/portfolio-checkouts}"
REPORTS="${2:-$ROOT/target/portfolio-reports}"

REPOSITORIES=(
  RedactProxy NIHIL nexus-wal vanta-alloc epoch-map orders pageclock netscope
  folio vantacorehq clob zwrap gridlock anchor zig-ringbuf ChangeProof
  vanta-sift traceveil warpforge singularity stateforge costgraph Mimic
  afterimage chaos-factory NEXUS COMMONS vanta-sentinel STRATUM
)

if [[ ! -x "$BIN" ]]; then
  echo "missing scanner binary: $BIN (run cargo build --release -p vanta-sentinel)" >&2
  exit 2
fi
mkdir -p "$WORKSPACE" "$REPORTS"
failed=0

for repo in "${REPOSITORIES[@]}"; do
  checkout="$WORKSPACE/$repo"
  report="$REPORTS/$repo.json"
  error_file="$REPORTS/$repo.error.txt"
  rm -rf "$checkout"
  echo "==> scanning $repo"
  if ! git clone --quiet --depth 1 "https://github.com/vantacorehq/$repo.git" "$checkout"; then
    echo "clone failed: $repo" | tee "$error_file" >&2
    failed=1
    continue
  fi
  if ! "$BIN" scan "$checkout" --policy "$POLICY" --json > "$report"; then
    echo "scanner failed: $repo" | tee "$error_file" >&2
    failed=1
  fi
done

python3 - "$REPORTS" "${REPOSITORIES[@]}" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
repositories = sys.argv[2:]
failed = False
total_files = total_loc = total_bytes = total_findings = 0
print("repository\tslop_score\tfiles\tloc\tbytes\tfindings")
for name in repositories:
    report_path = root / f"{name}.json"
    if not report_path.is_file():
        print(f"{name}\tERROR\t-\t-\t-\tmissing report")
        failed = True
        continue
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"{name}\tERROR\t-\t-\t-\t{error}")
        failed = True
        continue
    findings = report.get("findings", [])
    score = float(report.get("score", 100.0))
    files = int(report.get("files_scanned", 0))
    loc = int(report.get("lines_scanned", 0))
    byte_count = int(report.get("bytes_scanned", 0))
    total_files += files
    total_loc += loc
    total_bytes += byte_count
    total_findings += len(findings)
    print(f"{name}\t{score:.2f}%\t{files}\t{loc}\t{byte_count}\t{len(findings)}")
    for finding in findings:
        print(f"  {finding.get('path')}:{finding.get('line')} [{finding.get('detector')}] {finding.get('message')}")
    if score != 0.0 or findings:
        failed = True
print(f"TOTAL\t-\t{total_files}\t{total_loc}\t{total_bytes}\t{total_findings}")
sys.exit(1 if failed else 0)
PY
summary_status=$?
if [[ "$failed" -ne 0 || "$summary_status" -ne 0 ]]; then
  echo "portfolio dogfood gate failed: every repository must report 0.00% and zero findings" >&2
  exit 1
fi
echo "portfolio dogfood gate passed: 29 repositories, 0.00%, zero findings"
