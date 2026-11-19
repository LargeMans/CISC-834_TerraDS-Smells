"""Count candidate patterns for the Chef-only smells across TerraDS (raw text, regex; an upper bound on sites)."""
import json, multiprocessing, re, sys, time
from collections import Counter, defaultdict
from pathlib import Path
REPO = Path(sys.argv[1]); ARCHIVE = Path(sys.argv[2]); OUT = Path(sys.argv[3])
sys.path.insert(0, str(REPO / "scripts")); sys.path.insert(0, str(REPO))
import detect_archive as da

I = re.I
LINE = {  # name -> (family, compiled line regex)
    "hash_md5_fn":        ("weak_crypto", re.compile(r"\b(?:file)?md5\s*\(")),
    "hash_sha1_fn":       ("weak_crypto", re.compile(r"\b(?:file|base64)?sha1\s*\(")),
    "tls_old_value":      ("weak_crypto", re.compile(r'^\s*([A-Za-z0-9_]*(?:tls|ssl|protocol|security_policy)[A-Za-z0-9_]*)\s*=\s*.*"(?:tls[_ ]?v?1[._]?[01](?:_2016)?|tls1\.[01]|sslv[23]|ssl3|tls_1_[01]|elbsecuritypolicy-(?:2016-08|2015-05|tls-1-[01]-20\d\d-\d\d))"', I)),
    "tls_old_numeric":    ("weak_crypto", re.compile(r'^\s*([A-Za-z0-9_]*tls[A-Za-z0-9_]*)\s*=\s*"1\.[01]"', I)),
    "rsa_small":          ("weak_crypto", re.compile(r"^\s*(?:rsa_bits|key_size|key_length|key_bits)\s*=\s*(?:512|768|1024)\b", I)),
    "algo_named_weak":    ("weak_crypto", re.compile(r'^\s*[A-Za-z0-9_]*(?:algorithm|cipher|crypto|digest|hash)[A-Za-z0-9_]*\s*=\s*"(?:md5|sha-?1|des|3des|rc4|rc2|md5withrsa|sha1withrsa|sha1withecdsa)"', I)),
    "admin_policy_arn":   ("admin", re.compile(r"AdministratorAccess")),
    "iam_action_star":    ("admin", re.compile(r"""["']?actions?["']?\s*[:=]\s*\[?\s*["']\*["']""", I)),
    "gcp_owner_editor":   ("admin", re.compile(r"roles/(?:owner|editor)\b")),
    "azure_owner_role":   ("admin", re.compile(r'role_definition_name\s*=\s*"Owner"', I)),
    "k8s_cluster_admin":  ("admin", re.compile(r"\bcluster-admin\b")),
    "sudo_nopasswd":      ("admin", re.compile(r"NOPASSWD\s*:\s*ALL")),
    "admin_flag_true":    ("admin", re.compile(r"^\s*(?:admin_enabled|admin_user_enabled|enable_admin\w*|is_admin|admin)\s*=\s*true\b", I)),
    "lookup_two_arg":     ("case", re.compile(r"\blookup\(\s*[^,()]+,\s*[^,()]+\)")),
    "lookup_with_default": ("case", re.compile(r"\blookup\(\s*[^,()]+,\s*[^,()]+,")),
}
STAR_STAR = re.compile(r"""(?is)["']?actions?["']?\s*[:=]\s*\[?\s*["']\*["'].{0,240}?["']?resources?["']?\s*[:=]\s*\[?\s*["']\*["']|["']?resources?["']?\s*[:=]\s*\[?\s*["']\*["'].{0,240}?["']?actions?["']?\s*[:=]\s*\[?\s*["']\*["']""")
PREFILTER = {"hash_md5_fn": "md5", "hash_sha1_fn": "sha1", "admin_policy_arn": "AdministratorAccess", "gcp_owner_editor": "roles/", "k8s_cluster_admin": "cluster-admin", "sudo_nopasswd": "NOPASSWD", "lookup_two_arg": "lookup(", "lookup_with_default": "lookup("}

def scan_repo(task):
    repo_id, data = task
    hits = defaultdict(list); status = Counter()
    for rel, payload in da.iter_tf_members(data, repo_id, status):
        if isinstance(payload, int): continue
        text = payload.decode("utf-8", "replace")
        status["files"] += 1
        lines = text.split("\n")
        low = text.lower()
        for name, (fam, rx) in LINE.items():
            pf = PREFILTER.get(name)
            if pf and pf.lower() not in low: continue
            for n, line in enumerate(lines, 1):
                s = line.lstrip()
                if s.startswith("#") or s.startswith("//"): continue
                m = rx.search(line)
                if m:
                    hits[name].append((rel, n, (m.group(1) if m.groups() else ""), line.strip()[:140]))
        if "*" in text and re.search(r"(?i)actions?", text):
            for m in STAR_STAR.finditer(text):
                n = text.count("\n", 0, m.start()) + 1
                hits["iam_star_action_and_resource"].append((rel, n, "", text[m.start():m.start()+100].replace("\n", " ")))
    return repo_id, dict(hits), status

if __name__ == "__main__":
    t0 = time.time(); stat = Counter(); total = Counter(); files = defaultdict(set); repos = defaultdict(set)
    examples = defaultdict(list); keys = defaultdict(Counter); consumed = 0
    with multiprocessing.Pool(2) as pool:
        members = da.read_members(ARCHIVE, 0, None, stat)
        for tasks, done in da.waves(members, 300, 48 * 1024 * 1024):
            for repo_id, hits, st in pool.map(scan_repo, tasks, chunksize=4):
                stat.update(st)
                for name, lst in hits.items():
                    total[name] += len(lst); repos[name].add(repo_id)
                    for rel, n, key, text in lst:
                        files[name].add((repo_id, rel))
                        if key: keys[name][key.lower()] += 1
                        if len(examples[name]) < 400 and (not examples[name] or examples[name][-1][0] != repo_id):
                            examples[name].append((repo_id, rel, n, text))
            consumed = done
            if consumed % 6000 < 300: print(consumed, f"{time.time()-t0:.0f}s", file=sys.stderr, flush=True)
    out = {"files_scanned": stat["files"], "seconds": round(time.time() - t0),
           "patterns": {n: {"family": LINE[n][0] if n in LINE else "admin", "hits": total[n], "files": len(files[n]), "repos": len(repos[n]),
                            "top_keys": keys[n].most_common(8), "examples": examples[n][:6]} for n in sorted(total)}}
    OUT.write_text(json.dumps(out, indent=1))
    print(json.dumps({n: (v["hits"], v["files"], v["repos"]) for n, v in out["patterns"].items()}, indent=0))
