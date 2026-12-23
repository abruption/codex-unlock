"""Run the synthetic inheritance lab with only fixed public diagnostic keys."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def summarize(raw, exit_code):
    result = json.loads(raw)
    flags = ("ok", "collected", "measured")
    lists = ("failures", "incomplete", "errors", "mismatches", "pending_diagnostics")
    summary = {key: result.get(key) is True for key in flags}
    for key in lists:
        value = result.get(key)
        summary[key] = len(value) if isinstance(value, list) else None
    summary["sha256"] = hashlib.sha256(raw).hexdigest()
    summary["exit_code_zero"] = exit_code == 0
    summary["passed"] = (exit_code == 0 and all(summary[key] for key in flags)
                         and all(summary[key] == 0 for key in lists))
    return summary


def main():
    stage = "setup"
    try:
        parent = Path(os.environ["RUNNER_TEMP"])
        if not parent.is_absolute() or not parent.is_dir():
            raise ValueError("runner temporary root unavailable")
        root = Path(tempfile.mkdtemp(prefix="codex-127i-", dir=parent))
        root.chmod(0o700)
        result = root / "result.json"
        stage = "capture"
        with (root / "stdout").open("xb") as out, (root / "stderr").open("xb") as err:
            stage = "measurement"
            # The lab owns the bounded actor waits. Do not signal a process
            # on a deadline or expose an exception containing private paths.
            child = subprocess.Popen(
                [sys.executable, "-I", "-B", str(Path(__file__).with_name("inherit.py")),
                 "--scratch-root", str(root), "--result", str(result)],
                stdin=subprocess.DEVNULL, stdout=out, stderr=err)
            exit_code = child.wait()
        stage = "validation"
        summary = summarize(result.read_bytes(), exit_code)
    except Exception:
        # This is the public log boundary. Never interpolate exception text.
        summary = {"stage": stage, "passed": False}
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
