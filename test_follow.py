import json
from pathlib import Path
from queue import Queue, Empty
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest

HERE = Path(__file__).resolve().parent
FIXTURE = (HERE / "auth-live.jsonl").read_bytes().splitlines(keepends=True)


class FollowTest(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name).resolve()
        self.log=self.base/"local.jsonl"
        self.log.touch()

    def start(self,*args):
        p=subprocess.Popen([sys.executable,str(HERE/"follow.py"),str(self.log),
                            "--poll","0.05",*args],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        results=Queue()

        def read():
            for line in p.stdout:
                results.put(json.loads(line))

        Thread(target=read,daemon=True).start()

        def cleanup():
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=5)
            p.stdout.close()
            p.stderr.close()

        self.addCleanup(cleanup)
        self.expect(results,"watching")
        return p,results

    def expect(self,results,status):
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            try:
                row=results.get(timeout=max(deadline-time.monotonic(),0.001))
            except Empty:
                break
            if row["status"]==status:
                return row
        self.fail(f"no {status} status")

    def append(self,raw):
        with self.log.open("ab") as f:
            f.write(raw)

    def test_appended_findings_wait_until_complete_line(self):
        p,out=self.start()
        self.append(b"".join(FIXTURE[:-1])+FIXTURE[-1][:-1])
        with self.assertRaises(Empty):
            out.get(timeout=0.22)
        self.append(b"\n")
        event=self.expect(out,"finding")
        self.assertEqual(event["observed_failure_count"],3)
        self.assertEqual(event["evidence_offsets"],[0,len(FIXTURE[0]),sum(map(len,FIXTURE[:2])),
                                                       sum(map(len,FIXTURE[:3]))])
        self.assertNotIn("source_ip",event)
        self.assertNotIn("account",event)
        p.terminate()
        self.assertEqual(p.wait(timeout=5),0)

    def test_truncation_discards_partial_and_window(self):
        _,out=self.start()
        self.append(b"".join(FIXTURE[:-1])+b'{"incomplete":')
        time.sleep(0.25)
        self.log.write_bytes(b"")
        self.expect(out,"reset")
        self.append(FIXTURE[-1])
        with self.assertRaises(Empty):
            out.get(timeout=0.22)
        self.log.write_bytes(b"")
        self.expect(out,"reset")
        self.append(b"".join(FIXTURE))
        self.assertEqual(self.expect(out,"finding")["observed_failure_count"],3)

    def test_ignore_raw_extra_fields_and_rotation(self):
        p,out=self.start()
        line=json.loads(FIXTURE[0]); line["raw"]="private-message"
        self.append(json.dumps(line).encode()+b"\n")
        skipped=self.expect(out,"skipped")
        self.assertNotIn("private-message",json.dumps(skipped))
        self.log.rename(self.base/"old.jsonl")
        self.log.touch()
        event=self.expect(out,"stopped")
        self.assertIn("identity",event["reason"])
        self.assertEqual(p.wait(timeout=5),1)
