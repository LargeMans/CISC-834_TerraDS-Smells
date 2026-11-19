"""How often does Terraform source contain a shell `case ... esac` (in heredocs/strings), and how many lack a `*)` arm?"""
import json, multiprocessing, re, sys, time
from collections import Counter
from pathlib import Path
REPO = Path(sys.argv[1]); ARCHIVE = Path(sys.argv[2]); OUT = Path(sys.argv[3])
sys.path.insert(0, str(REPO / "scripts")); sys.path.insert(0, str(REPO))
import detect_archive as da
CASE = re.compile(r"(?m)(?:^|[;\s\"'(])case\s+[^\n]{1,120}?\s+in\b(.*?)(?:\besac\b)", re.S)
DEFAULT_ARM = re.compile(r"(?m)(?:^|[\s;|])\*\s*\)")
def scan(task):
    repo_id, data = task
    c = Counter(); ex = []; status = Counter()
    for rel, payload in da.iter_tf_members(data, repo_id, status):
        if isinstance(payload, int): continue
        text = payload.decode("utf-8", "replace")
        if "esac" not in text: continue
        file_has = file_missing = False
        for m in CASE.finditer(text):
            body = m.group(1)
            if len(body) > 4000: continue
            c["blocks"] += 1; file_has = True
            if not DEFAULT_ARM.search(body):
                c["blocks_without_default"] += 1; file_missing = True
                if len(ex) < 3: ex.append((repo_id, rel, text.count("\n", 0, m.start()) + 1, m.group(0)[:160].replace("\n", " | ")))
        c["files_with_case"] += file_has; c["files_missing_default"] += file_missing
        if file_has: c["repos_marker"] += 0
    return repo_id, c, ex, (c["files_with_case"] > 0), (c["files_missing_default"] > 0)
if __name__ == "__main__":
    stat = Counter(); tot = Counter(); ex = []; rc = set(); rm = set(); t0 = time.time()
    with multiprocessing.Pool(2) as pool:
        members = da.read_members(ARCHIVE, 0, None, stat)
        for tasks, done in da.waves(members, 300, 48 * 1024 * 1024):
            for rid, c, e, hc, hm in pool.map(scan, tasks, chunksize=4):
                tot.update(c); ex.extend(e[: max(0, 6 - len(ex))])
                if hc: rc.add(rid)
                if hm: rm.add(rid)
    tot["repos_with_case"] = len(rc); tot["repos_missing_default"] = len(rm)
    OUT.write_text(json.dumps({"counts": dict(tot), "examples": ex, "seconds": round(time.time() - t0)}, indent=1))
    print(dict(tot))
