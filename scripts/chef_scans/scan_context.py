"""Second pass: classify the context of md5/sha1 uses, old-TLS lists, admin ARN/name hits. Regex only."""
import json, multiprocessing, re, sys, time
from collections import Counter, defaultdict
from pathlib import Path
REPO = Path(sys.argv[1]); ARCHIVE = Path(sys.argv[2]); OUT = Path(sys.argv[3])
sys.path.insert(0, str(REPO / "scripts")); sys.path.insert(0, str(REPO))
import detect_archive as da

HASH = re.compile(r"\b(file)?(md5|sha1)\s*\(", re.I)
CTX = [  # ordered; first match on the LINE decides
    ("etag/integrity-of-upload", re.compile(r"\b(?:etag|source_hash|content_md5|md5hash|md5_hash|checksum|source_code_hash|output_md5)\b", re.I)),
    ("change-trigger", re.compile(r"\b(?:triggers?|redeploy\w*|[a-z_]*hash[a-z_]*|[a-z_]*version[a-z_]*|revision|checksum|annotations?|config_hash|rollout\w*)\b\s*=|triggers", re.I)),
    ("naming/id-suffix", re.compile(r"\b(?:name|id|prefix|suffix|bucket|identifier|key|tags?|label)\b\s*=|\$\{", re.I)),
]
PW = re.compile(r"pass(?:word|wd)?|secret|token|credential|salt", re.I)
OLD_TLS = re.compile(r'"(?:tls[_ ]?v?1[._]?[01](?:_2016)?|tls1\.[01]|sslv[23]|ssl3|tls_1_[01]|elbsecuritypolicy-(?:2016-08|2015-05|tls-1-[01]-20\d\d-\d\d))"', re.I)
ANY_TLS = re.compile(r'"(?:tls[_ ]?v?1[._]?[0-3]|tls1\.[0-3]|sslv[23]|ssl3|tls_1_[0-3]|tlsv1\.[0-3])"', re.I)
NEWER = re.compile(r'"(?:tls[_ ]?v?1[._]?[23]|tls1\.[23]|tlsv1\.[23]|tls_1_[23])"', re.I)
ADMIN_ARN = re.compile(r"AdministratorAccess")
TLS_KEY = re.compile(r'^\s*([A-Za-z0-9_]*(?:tls|ssl|protocol|security_policy)[A-Za-z0-9_]*)\s*=', re.I)

def scan(task):
    repo_id, data = task
    out = Counter(); ex = defaultdict(list); status = Counter()
    for rel, payload in da.iter_tf_members(data, repo_id, status):
        if isinstance(payload, int): continue
        text = payload.decode("utf-8", "replace")
        for n, line in enumerate(text.split("\n"), 1):
            s = line.lstrip()
            if s.startswith("#") or s.startswith("//"): continue
            for m in HASH.finditer(line):
                fn = m.group(2).lower()
                if PW.search(line):
                    ctx = "password-or-secret-on-line"
                else:
                    ctx = "other"
                    for name, rx in CTX:
                        if rx.search(line): ctx = name; break
                out[(fn, ctx)] += 1
                if len(ex[(fn, ctx)]) < 5 and ctx in ("password-or-secret-on-line", "other"): ex[(fn, ctx)].append((repo_id, rel, n, line.strip()[:150]))
            if "AdministratorAccess" in line:
                if re.search(r"arn:aws[a-z-]*:iam::aws:policy/(?:[a-z-]+/)?AdministratorAccess\b", line): kind = "managed-policy-arn"
                elif re.search(r"AdministratorAccess[\w-]*", line) and re.search(r'"[^"]*Administrator\w*[^"]*"', line) and "policy_arn" not in line: kind = "name-or-other-mention"
                else: kind = "other"
                out[("admin_arn", kind)] += 1
                if kind != "managed-policy-arn" and len(ex[("admin_arn", kind)]) < 5: ex[("admin_arn", kind)].append((repo_id, rel, n, line.strip()[:150]))
            m = TLS_KEY.match(line)
            if m and ANY_TLS.search(line):
                old = bool(OLD_TLS.search(line)); new = bool(NEWER.search(line))
                kind = "only-old" if old and not new else ("old+newer-list" if old and new else ("only-1.2+" if new else "other"))
                out[("tls", kind)] += 1
                if kind in ("only-old", "old+newer-list") and len(ex[("tls", kind)]) < 5: ex[("tls", kind)].append((repo_id, rel, n, line.strip()[:150]))
            elif m and re.search(r'"1\.[01]"', line) and "tls" in line.lower():
                out[("tls", "only-old")] += 1
    return out, dict(ex)

if __name__ == "__main__":
    stat = Counter(); total = Counter(); examples = defaultdict(list); t0 = time.time()
    with multiprocessing.Pool(2) as pool:
        members = da.read_members(ARCHIVE, 0, None, stat)
        for tasks, done in da.waves(members, 300, 48 * 1024 * 1024):
            for out, ex in pool.map(scan, tasks, chunksize=4):
                total.update(out)
                for k, v in ex.items():
                    if len(examples[k]) < 5: examples[k].extend(v[: 5 - len(examples[k])])
    res = {f"{a}|{b}": c for (a, b), c in sorted(total.items())}
    OUT.write_text(json.dumps({"counts": res, "examples": {f"{a}|{b}": v for (a, b), v in examples.items()}, "seconds": round(time.time() - t0)}, indent=1))
    for k, v in res.items(): print(f"{k:50s} {v}")
