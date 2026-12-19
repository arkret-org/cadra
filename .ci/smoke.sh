#!/usr/bin/env bash
set -euo pipefail
ref=$1
run=(docker run --rm --pull=never --network=none --read-only --cap-drop=ALL)
"${run[@]}" --entrypoint python "$ref" -I -B -c '
import os
from livekit.rtc._ffi_client import FfiClient
assert os.getuid() != 0 and os.access("/opt/cadra/cadra", os.X_OK)
'
status=0
result=$("${run[@]}" "$ref" 2>&1) || status=$?
[[ $status == 1 && $result == "Cadra supervisor refused the job" ]]
