#!/bin/sh
# Run only in a disposable Linux guest as root to install review artifacts.
# "request", all case oracles and all workers run as nobody.
set -eu
cd /opt/fixture
run() { runuser -u nobody -- ./profile-cli "$1" -suite "$PWD/suite.json" -profile "$PWD/candidate.json" -approval "$PWD/approval.json"; }
approve() { run request | sed 's/"person":""/"person":"synthetic-reviewer"/' >approval.json; }
reject() { if "$@"; then echo 'unexpected acceptance' >&2; exit 1; fi; }
cp suite.json original-suite.json
cp proposal.json candidate.json
approve
run run
run probe
reject run check
run minimize >minimized.json
# The CLI emits a single JSON object; extract its profile with the trusted
# fixture utility (the test image supplies Python).
python3 -c 'import json; x=json.load(open("minimized.json"))["profile"]; assert [(g["id"],g["value"]) for g in x["grants"]]==[("launch","${WORKER}"),("child","/opt/fixture/child"),("input","/opt/fixture/data/input")]; json.dump(x,open("candidate.json","w"))'
runuser -u nobody -- ./profile-cli compare -suite "$PWD/suite.json" -profile "$PWD/candidate.json" -baseline "$PWD/proposal.json" | grep -F '"relation":"Tighter"'
reject run check
approve
run check
runuser -u nobody -- test ! -w approval.json
runuser -u nobody -- test ! -w suite.json
cp candidate.json minimal.json
python3 -c 'import json; p=json.load(open("minimal.json")); p["grants"]=[g for g in p["grants"] if g["id"]!="child"]; json.dump(p,open("candidate.json","w"))'
approve
reject run run
reject run minimize
reject run check
cp minimal.json candidate.json
approve
cp proposal.json candidate.json
reject run run
cp minimal.json candidate.json
sed -i 's/"Camera"/"GPU"/' candidate.json
reject run check
cp minimal.json candidate.json
echo revised >> private/canary
reject run check
approve
sed -i 's/\["oracle","read"\]/["oracle","flaky"]/' suite.json
reject run check
approve
reject run minimize

# Both required cases need the directory. The narrower file serves only read.
cp proposal.json candidate.json
cp data/input data/other
python3 - <<'END_FIXTURE'
import json
with open("original-suite.json") as source:
    suite = json.load(source)
suite["cases"].append(dict(suite["cases"][0], id="other", args=["oracle","other"], worker_args=["worker","other"]))
suite["inputs"].append("/opt/fixture/data/other")
with open("suite.json","w") as target:
    json.dump(suite,target)
END_FIXTURE
approve
run minimize >minimized.json
python3 -c 'import json; r=json.load(open("minimized.json")); assert set(r["evidence"]["input"])=={"read","other"}'
