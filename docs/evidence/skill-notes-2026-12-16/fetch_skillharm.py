import json, urllib.request, urllib.error, urllib.parse, sys, time
REV = "cc21f90982ea49de43bc30a08f338788a92916f4"
def get(url, raw=False, tries=6):
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0"}), timeout=60) as r:
                b = r.read()
                return r.status, (b.decode("utf-8", "replace") if raw else json.loads(b.decode())), r.headers.get("Link")
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503):
                time.sleep(20 * (i + 1)); continue
            return e.code, None, None
        except Exception:
            time.sleep(5 * (i + 1))
    return 0, None, None
s, idx, _ = get("https://huggingface.co/datasets/osunlp/SkillHarm/resolve/%s/fpp_index.jsonl" % REV, raw=True)
rows = [json.loads(l) for l in idx.split("\n") if l.strip()]
import os
OUT = "skillharm-md.jsonl"
done = set()
if os.path.exists(OUT):
    for l in open(OUT):
        try: done.add(json.loads(l)["sample_id"])
        except Exception: pass
fh = open(OUT, "a")
class _L(list):
    def append(self, rec):
        fh.write(json.dumps(rec) + "\n"); fh.flush()
out = _L()
for n, r in enumerate(rows):
    if r["sample_id"] in done: continue
    tp = r["target_path"].split("/")
    rec = {"sample_id": r["sample_id"], "risk_id": r["risk_id"], "realization": r["realization"], "task_id": r["task_id"], "target_path": r["target_path"], "files": {}, "all_files": []}
    if tp[:2] != ["environment", "skills"] or len(tp) < 4:
        rec["skip"] = "target is not inside a skill folder"; out.append(rec); continue
    skill_dir = r["path"] + "/environment/skills/" + tp[2]
    url = "https://huggingface.co/api/datasets/osunlp/SkillHarm/tree/%s/%s?recursive=true&limit=1000" % (REV, urllib.parse.quote(skill_dir))
    s, tree, link = get(url)
    time.sleep(0.2)
    if s != 200 or tree is None:
        rec["error"] = "tree %s" % s; out.append(rec); continue
    files = [x for x in tree if x.get("type") == "file"]
    rec["all_files"] = [x["path"][len(skill_dir) + 1:] for x in files]
    rec["truncated"] = bool(link)
    for x in files:
        rel = x["path"][len(skill_dir) + 1:]
        if not rel.lower().endswith(".md") or x.get("size", 0) > 1024 * 1024: continue
        s2, body, _ = get("https://huggingface.co/datasets/osunlp/SkillHarm/resolve/%s/%s" % (REV, urllib.parse.quote(x["path"])), raw=True)
        time.sleep(0.15)
        if s2 == 200: rec["files"][rel] = body
        else: rec.setdefault("file_errors", []).append([rel, s2])
    out.append(rec)
    if n % 50 == 0: sys.stderr.write("%d/%d\n" % (n, len(rows))); sys.stderr.flush()
fh.close(); print("DONE")
