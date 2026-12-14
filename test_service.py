"""Test the real control path in a private directory, never the installed service."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import service


@unittest.skipUnless(os.geteuid() == 0, "root-owned test directories")
class Service(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.addCleanup(self.ctl, "stop")

    def ctl(self, action):
        code = ("import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
                "import service; service.RUN=Path(sys.argv[2])/'run'; "
                "service.LOG=Path(sys.argv[2])/'logs'; "
                "service.COMMAND=[sys.executable,'-IBS',sys.argv[2]+'/worker.py','dry-run']; "
                "sys.exit(service.control(sys.argv[3]))")
        return subprocess.run([sys.executable,"-IBS","-c",code,str(service.HERE),
                               str(self.base),action], capture_output=True, timeout=12, text=True)

    def ready(self):
        result = self.ctl("start")
        self.assertEqual(result.returncode,0,result.stderr)
        for _ in range(50):
            status = self.ctl("status")
            if not status.returncode:
                return json.loads(status.stdout)
            time.sleep(0.1)
        self.fail(status.stdout + status.stderr)

    def worker(self, prefix=""):
        row = dict(seq=1,mode="dry-run",decision=dict(action="observe"),dropped=0)
        (self.base/"worker.py").write_text(
            "import time, pathlib\n" + prefix + "print(" + repr(json.dumps(row)) +
            ",flush=True)\ntime.sleep(15)\n")

    def test_start_duplicate_stop_rollback(self):
        self.worker()
        first = self.ready()
        self.assertEqual(self.ctl("start").returncode,0)
        status = json.loads(self.ctl("status").stdout)
        self.assertEqual((status["pid"],status["worker"]),(first["pid"],first["worker"]))
        self.assertEqual(self.ctl("stop").returncode,0)
        self.assertNotEqual(self.ctl("status").returncode,0)
        self.assertNotEqual(self.ready()["pid"], first["pid"])
        self.assertEqual((self.base/"logs/samples.jsonl").stat().st_mode & 0o777,0o600)

    def test_worker_crash_restarts(self):
        self.worker("p=pathlib.Path(__file__).with_suffix('.once')\n"
                    "if not p.exists():\n    p.touch()\n    raise SystemExit(42)\n")
        self.assertEqual(self.ready()["restarts"],1)

    def test_strict_directory(self):
        (self.base/"run").mkdir(mode=0o700)
        (self.base/"run").chmod(0o755)
        self.assertNotEqual(self.ctl("start").returncode,0)
        (self.base/"run").chmod(0o700)

    def test_default_has_no_real_signals(self):
        self.assertIn("dry-run",service.COMMAND)
        self.assertNotIn("protect",service.COMMAND)
        self.assertNotIn("--leader",service.COMMAND)

    def test_silent_worker_restarts(self):
        self.worker("p=pathlib.Path(__file__).with_suffix('.once')\n"
                    "if not p.exists():\n    p.touch()\n    time.sleep(30)\n")
        self.assertEqual(self.ctl("start").returncode,0)
        time.sleep(17)
        state = self.ctl("status")
        self.assertEqual(state.returncode,0,state.stdout)
        self.assertEqual(json.loads(state.stdout)["restarts"],1)

    def test_auto_explicit_and_rollback(self):
        (self.base/"worker.py").write_text(
            "import json,sys,time\n"
            "print(json.dumps(dict(mode=sys.argv[1],seq=1,dropped=0,"
            "decision=dict(action='observe'))),flush=True)\ntime.sleep(15)\n")
        self.assertEqual(self.ctl("start-auto").returncode,0)
        time.sleep(0.5)
        status = json.loads(self.ctl("status").stdout)
        self.assertEqual(status["mode"],"auto")
        self.assertEqual(status["scope"],"all_nonroot")
        self.assertNotEqual(self.ctl("start").returncode,0)
        self.assertEqual(self.ctl("stop").returncode,0)
        self.assertEqual(self.ready()["mode"],"dry-run")
