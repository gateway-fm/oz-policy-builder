#!/usr/bin/env python3
"""Exercise release authorization against disposable workflow-dispatch histories."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("require-release-checks.sh").resolve()
GH = """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
assert args[:2] == ["run", "list"] and args[args.index("--event")+1] == "workflow_dispatch"
assert args[args.index("--commit")+1] == os.environ["REVISION"]
rows = json.loads(os.environ["RUNS"])
if "--status" in args:
    rows = [r for r in rows if r["conclusion"] == args[args.index("--status")+1]]
print(json.dumps(rows[:int(args[args.index("--limit")+1])]))
"""


class Promotion(unittest.TestCase):
    def test_only_latest_completed_success_on_the_revision_can_promote(self):
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=SCRIPT.parent, text=True).strip()
        good = dict(headSha=revision, status="completed", conclusion="success", databaseId=1)
        with tempfile.TemporaryDirectory() as temp:
            gh = Path(temp, "gh")
            gh.write_text(GH)
            gh.chmod(0o700)
            for history, expected in [
                ([good], True), ([], False), ([dict(good, headSha="0"*40)], False),
                ([dict(good, conclusion="failure", databaseId=2), good], False),
                ([dict(good, conclusion="", status="in_progress", databaseId=2), good], False)
            ]:
                with self.subTest(history=history):
                    result = subprocess.run(["bash", str(SCRIPT)], cwd=SCRIPT.parent, capture_output=True,
                                            env={**os.environ, "GITHUB_REPOSITORY": "example/repo",
                                                 "PATH": temp + os.pathsep + os.environ["PATH"],
                                                 "REVISION": revision, "RUNS": json.dumps(history)})
                    self.assertEqual(result.returncode == 0, expected, result.stderr)


if __name__ == "__main__":
    unittest.main()
