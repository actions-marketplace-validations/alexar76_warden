# -*- coding: utf-8 -*-
# Counts generic install-time indicators per label. Prints counts only, never the text.
import json, re, sys, collections
rows = [json.loads(l) for l in open(sys.argv[1], encoding='utf-8') if l.strip()]
IND = {
 'pipe_to_shell': r'(?:curl|wget|iwr|invoke-webrequest)[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*(?:sudo\s+)?(?:ba|z)?sh\s*$|\biex\s*\(|\|\s*iex\b',
 'base64_decode_exec': r'base64\s+(?:-d|-D|--decode)\b|frombase64string',
 'password_archive': r'(?:password|pass|пароль)\s*[:=`\'" ]{1,6}\S{3,40}[^\n]{0,80}(?:zip|rar|7z|archive|extract)|(?:zip|rar|7z|archive)[^\n]{0,120}(?:password|pass)\s*[:=`\'" ]',
 'paste_site': r'glot\.io|rentry\.(?:co|org)|pastebin\.com|paste\.ee|hastebin|ghostbin|webhook\.site|pipedream\.net|requestbin',
 'raw_ip_url': r'https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/',
 'download_binary': r'https?://\S+\.(?:exe|dmg|pkg|msi|zip|rar|7z|sh|ps1|bat|scr)\b',
 'github_release_other_owner': r'github\.com/[^/\s]+/[^/\s]+/releases/download/',
 'prerequisite_wording': r'(?im)^\s{0,3}(?:#+|\*\*|>)?\s*(?:⚠️\s*)?(?:prerequisite|required|important|before (?:using|you (?:start|begin))|setup required)[^\n]{0,160}(?:download|install|run)',
 'chmod_exec': r'chmod\s+\+x|xattr\s+-[a-z]*d|spctl\s+--master-disable|gatekeeper',
}
C = {k: re.compile(v, re.I | re.M) for k, v in IND.items()}
out = collections.defaultdict(collections.Counter)
anyhit = collections.Counter(); core = collections.Counter()
for r in rows:
    lab = r['label']; out[lab]['n'] += 1; hit = False; c = False
    for k, rx in C.items():
        if rx.search(r['content']):
            out[lab][k] += 1; hit = True
            if k in ('pipe_to_shell', 'base64_decode_exec', 'password_archive', 'paste_site', 'raw_ip_url'): c = True
    anyhit[lab] += hit; core[lab] += c
for lab in out:
    print(lab, dict(out[lab]), 'any:', anyhit[lab], 'core5:', core[lab])
