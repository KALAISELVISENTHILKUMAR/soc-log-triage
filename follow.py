"""Follow a dedicated optional local JSONL input without collecting credentials."""
import argparse
from collections import defaultdict, deque
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import sys
import time

from triage import positive, read_events

MAX_LINE = 16_384
MAX_KEYS = 4096


def emit(kind, **data):
    print(json.dumps({"status":kind,**data},sort_keys=True),flush=True)


class Rolling:
    def __init__(self,threshold,minutes):
        self.threshold=threshold
        self.window=timedelta(minutes=minutes)
        self.buckets=defaultdict(lambda:deque(maxlen=256))
        self.latest=None

    def accept(self, event, position):
        stamp,_,account,ip,outcome=event
        if self.latest is not None and stamp<self.latest:
            emit("ignored",offset=position,reason="event timestamp predates stream watermark")
            return
        self.latest=stamp
        cutoff=stamp-self.window
        for key, queue in list(self.buckets.items()):
            while queue and queue[0][0]<cutoff:
                queue.popleft()
            if not queue:
                del self.buckets[key]
        key=(account,ip)
        if outcome=="failure":
            if key not in self.buckets and len(self.buckets)>=MAX_KEYS:
                oldest=min(self.buckets,key=lambda k:self.buckets[k][-1][0])
                self.buckets.pop(oldest)
                emit("degraded",offset=position,reason="tracking key limit; oldest failure group evicted")
            self.buckets[key].append((stamp,position))
        elif key in self.buckets:
            recent=self.buckets.pop(key)
            if len(recent)>=self.threshold:
                alias=hashlib.sha256(json.dumps(key,separators=(",",":")).encode()).hexdigest()[:12]
                emit("finding",rule="auth_failures_then_success",at=stamp.isoformat(),
                     triage_key=alias,observed_failure_count=len(recent),
                     evidence_offsets=[offset for _,offset in recent]+[position],
                     disposition="needs_review")


def optional_file(path):
    if not hasattr(os,"O_NOFOLLOW"):
        raise ValueError("follow mode requires POSIX no-follow file support")
    target=Path(os.path.abspath(path))
    if any(p==".." for p in path.parts) or target.resolve()!=target:
        raise ValueError("follow path cannot use symlink components or '..'")
    fd=os.open(target,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    handle=os.fdopen(fd,"rb")
    st=os.fstat(handle.fileno())
    if not stat.S_ISREG(st.st_mode):
        handle.close()
        raise ValueError("follow input must be an existing regular file")
    return target,handle,st


def parse(line, offset, detector):
    try:
        # Only bounded structured auth metadata is accepted; raw messages / other fields are refused.
        row=json.loads(line)
        if not isinstance(row,dict) or set(row)!={"timestamp","account","source_ip","outcome"}:
            raise ValueError
        if not isinstance(row["account"],str) or len(row["account"])>128:
            raise ValueError
        event,=read_events([line.decode("utf-8")])
        detector.accept(event,offset)
    except (ValueError,OverflowError,RecursionError):
        emit("skipped",offset=offset,reason="record is not valid four-field auth metadata")


def follow(path,poll,threshold,minutes,from_start,max_polls):
    target,handle,opened=optional_file(path)
    stop=False

    def request_stop(*_):
        nonlocal stop
        stop=True

    for sig in (signal.SIGINT,signal.SIGTERM):
        signal.signal(sig,request_stop)
    detector=Rolling(threshold,minutes)
    identity=lambda st:(st.st_dev,st.st_ino)
    offset=0
    buf=bytearray()
    start=0
    drop=False
    # Remember the existing final byte. If startup ends within an unfinished record,
    # drop its subsequent continuation rather than interpret it as a fresh record.
    if opened.st_size and not from_start:
        handle.seek(-1,os.SEEK_END)
        drop=handle.read(1)!=b"\n"
        offset=handle.tell()
    polls=0
    with handle:
        emit("watching",mode="from_start" if from_start else "new_appends")
        sample=b""
        while not stop and (max_polls is None or polls<max_polls):
            current=target.stat(follow_symlinks=False)
            if target.resolve()!=target or identity(current)!=identity(opened):
                emit("stopped",reason="input was replaced or changed identity; restart to choose a new file")
                return 1
            # Compare an already-read suffix as well as length to identify many same-length rewrites.
            if current.st_size<offset or (sample and os.pread(handle.fileno(),len(sample),offset-len(sample))!=sample):
                emit("reset",reason="input truncated or rewritten; discarded partial records and alert state")
                handle.seek(0)
                offset,start,buf,drop,sample=0,0,bytearray(),False,b""
                detector=Rolling(threshold,minutes)
            handle.seek(offset)
            chunk=handle.read(65_536)
            if chunk and not stop:
                for segment in chunk.splitlines(keepends=True):
                    # splitlines treats more characters as boundaries; only LF completes a record.
                    if not buf and not drop:
                        start=offset
                    offset+=len(segment)
                    if not drop:
                        if len(buf)+len(segment)>MAX_LINE:
                            emit("skipped",offset=start,reason="line exceeds size limit")
                            buf.clear()
                            drop=True
                        else:
                            buf.extend(segment)
                    if segment.endswith(b"\n"):
                        if buf and not drop and buf.strip():
                            parse(bytes(buf),start,detector)
                        buf.clear()
                        drop=False
                sample=os.pread(handle.fileno(),min(offset,128),max(0,offset-128))
            polls+=1
            if not stop and not chunk and (max_polls is None or polls<max_polls):
                time.sleep(poll)
    emit("stopped",reason="local stop requested or poll limit reached")
    return 0


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path)
    p.add_argument("--poll",type=float,default=0.5)
    p.add_argument("--threshold",type=positive,default=3)
    p.add_argument("--window-minutes",type=positive,default=10)
    p.add_argument("--from-start",action="store_true",help="include existing complete records")
    p.add_argument("--max-polls",type=positive,help="optional finite run")
    a=p.parse_args()
    if not 0.02<=a.poll<=60 or a.threshold>256 or a.window_minutes>10080:
        p.error("poll, threshold or window out of bounds")
    try:
        return follow(a.input,a.poll,a.threshold,a.window_minutes,a.from_start,a.max_polls)
    except (OSError,ValueError) as exc:
        emit("fatal",reason=str(exc))
        return 2


if __name__=="__main__":
    raise SystemExit(main())
