#!/usr/bin/env python3
"""xalgorix-diff — compare vulnerability findings between two CLI scans.

Runs leave findings.json per scan dir under ~/.xalgorix/data/cli-scans/.
After fixing code and re-scanning, this tool tells you what disappeared
(likely fixed), what survived, and what appeared (new or regression).

Findings rarely keep stable IDs across runs (XALG-9 in one run may be
XALG-3 in the next), so matching is done on normalized titles with a
fuzzy fallback, and within-run duplicates are clustered first.

Usage:
  xalgorix-diff                 # two newest scan dirs overall
  xalgorix-diff SLUG            # two newest dirs for cli-scans/SLUG*
  xalgorix-diff OLD_DIR NEW_DIR # explicit dirs
Options:
  --threshold N   fuzzy match cutoff, 0..1 (default 0.72)
  --json          machine-readable output
"""

import json
import os
import re
import sys
from difflib import SequenceMatcher

# Honor XALGORIX_DATA_DIR the same way the binary does.
SCANS_ROOT = os.path.join(
    os.environ.get("XALGORIX_DATA_DIR", os.path.expanduser("~/.xalgorix/data")), "cli-scans"
)
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ID_NOISE = re.compile(r"\b(xalg-\d+|h-\d+|cwe-\d+|cve-\d{4}-\d+)\b", re.I)
PUNCT = re.compile(r"[^a-z0-9+/]+")
WS = re.compile(r"\s+")

USE_COLOR = sys.stdout.isatty()


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def load_findings(scan_dir):
    path = os.path.join(scan_dir, "findings.json")
    if not os.path.isfile(path):
        avail = ", ".join(sorted(os.listdir(scan_dir))) if os.path.isdir(scan_dir) else "directory missing"
        sys.exit(f"error: no findings.json in {scan_dir}\n  contents: {avail}")
    with open(path) as f:
        data = json.load(f)
    findings = data.get("findings", [])
    if not isinstance(findings, list):
        sys.exit(f"error: unexpected findings.json shape in {scan_dir}")
    return findings


def normalize_title(title):
    t = ID_NOISE.sub(" ", title.lower())
    t = PUNCT.sub(" ", t)
    return WS.sub(" ", t).strip()


def endpoint_path(endpoint):
    """Extract the URL path portion ('POST /auth/forgot (auth_controller.py:547)' -> '/auth/forgot')."""
    m = re.search(r"(/\S*)", endpoint or "")
    return m.group(1).split("(")[0].strip().rstrip("),") if m else ""


def similar(a, b):
    return SequenceMatcher(None, a, b).ratio()

STOP = {"in", "on", "of", "the", "a", "an", "via", "for", "any", "and", "or", "to", "with",
        "across", "by", "at", "from", "that", "this", "it", "is", "are", "be", "as", "into"}


def tokens(norm_title):
    return {w for w in norm_title.split() if w not in STOP and len(w) > 1}


def title_similarity(a, b):
    """Max of char-sequence ratio, token Jaccard, and token containment.

    Containment (shared >= 4 tokens covering >= 60% of the shorter side)
    catches findings that are heavily reworded between runs — agent models
    rarely phrase the same vulnerability twice the same way.
    """
    ratio = similar(a, b)
    ta, tb = tokens(a), tokens(b)
    if not ta or not tb:
        return ratio
    inter = len(ta & tb)
    jaccard = inter / len(ta | tb)
    containment = 0.0
    if inter >= 4 and inter / min(len(ta), len(tb)) >= 0.6:
        containment = inter / min(len(ta), len(tb))
    return max(ratio, jaccard, containment)


def cluster(findings, threshold):
    """Group within-run duplicates (same vuln reported under several IDs).

    Returns clusters: each is a list of findings; the first member is the
    cluster representative used for matching and display.
    """
    clusters = []
    for f in findings:
        norm = normalize_title(f.get("title", ""))
        placed = False
        for cl in clusters:
            rep = cl[0]
            sim = similar(norm, normalize_title(rep.get("title", "")))
            ep_a, ep_b = endpoint_path(f.get("endpoint", "")), endpoint_path(rep.get("endpoint", ""))
            if ep_a and ep_b and ep_a == ep_b:
                sim = max(sim, 0.85)
            if sim >= min(0.82, threshold + 0.1):
                cl.append(f)
                placed = True
                break
        if not placed:
            clusters.append([f])
    return clusters


def cluster_key(cluster):
    f = cluster[0]
    return normalize_title(f.get("title", "")), endpoint_path(f.get("endpoint", ""))


def match(old_clusters, new_clusters, threshold):
    """Greedy best-pair matching on title similarity, endpoint/CWE as boosters."""
    pairs, used_new = [], set()
    scored = []
    for i, oc in enumerate(old_clusters):
        ot, oe = cluster_key(oc)
        ocwe = (oc[0].get("cwe_id") or "").upper()
        for j, nc in enumerate(new_clusters):
            nt, ne = cluster_key(nc)
            ncwe = (nc[0].get("cwe_id") or "").upper()
            base = title_similarity(ot, nt)
            score = base
            if oe and ne:
                score += 0.15 * similar(oe, ne)
            if ocwe and ocwe == ncwe:
                score += 0.25
            gate = base >= threshold or (ocwe and ocwe == ncwe)
            if gate:
                scored.append((score, i, j))
    scored.sort(reverse=True)
    matched_old = set()
    for score, i, j in scored:
        if i in matched_old or j in used_new:
            continue
        pairs.append((i, j))
        matched_old.add(i)
        used_new.add(j)
    return pairs, matched_old, used_new


def sev_rank(s):
    s = (s or "").upper()
    return SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else len(SEVERITY_ORDER)


def sev_bar(counts):
    parts = [f"{s}={counts.get(s, 0)}" for s in SEVERITY_ORDER if counts.get(s, 0)]
    return "  ".join(parts) if parts else "none"


def pick_dirs(args, quiet=False):
    if len(args) >= 2:
        return args[0], args[1]
    if not os.path.isdir(SCANS_ROOT):
        sys.exit(f"error: {SCANS_ROOT} not found — no CLI scans recorded yet")
    dirs = sorted(
        (d for d in os.listdir(SCANS_ROOT) if os.path.isdir(os.path.join(SCANS_ROOT, d))),
        key=lambda d: os.path.getmtime(os.path.join(SCANS_ROOT, d)),
    )
    if args:
        dirs = [d for d in dirs if d.startswith(args[0])]
        if not dirs:
            sys.exit(f"error: no scan dirs matching slug {args[0]!r} under {SCANS_ROOT}")
    if len(dirs) < 2:
        sys.exit("error: need two scans to diff — run a re-scan first, or pass OLD_DIR NEW_DIR")
    old, new = dirs[-2], dirs[-1]
    if not quiet:
        if len(args) == 1:
            print(f"slug {args[0]!r}: comparing {old}  →  {new}\n")
        else:
            if old.split("-")[0] != new.split("-")[0]:
                print(c("warning: the two newest scans look like different targets\n", "33"))
            print(f"comparing {old}  →  {new}\n")
    return os.path.join(SCANS_ROOT, old), os.path.join(SCANS_ROOT, new)


def main():
    argv = sys.argv[1:]
    threshold = 0.72
    as_json = False
    positional = []
    i = 0
    while i < len(argv):
        if argv[i] == "--threshold":
            i += 1
            threshold = float(argv[i])
        elif argv[i] == "--json":
            as_json = True
        else:
            positional.append(argv[i])
        i += 1

    old_dir, new_dir = pick_dirs(positional, quiet=as_json)
    old_clusters = cluster(load_findings(old_dir), threshold)
    new_clusters = cluster(load_findings(new_dir), threshold)
    pairs, matched_old, used_new = match(old_clusters, new_clusters, threshold)

    still, fixed, new_items = [], [], []
    for i, j in pairs:
        oc, nc = old_clusters[i][0], new_clusters[j][0]
        entry = {
            "old_ids": [f["id"] for f in old_clusters[i]],
            "new_ids": [f["id"] for f in new_clusters[j]],
            "title": nc.get("title", ""),
            "old_severity": oc.get("severity", ""),
            "new_severity": nc.get("severity", ""),
            "endpoint": nc.get("endpoint", ""),
        }
        if entry["old_severity"].upper() != entry["new_severity"].upper():
            entry["severity_change"] = [
                f"{entry['old_severity']} → {entry['new_severity']}",
                sev_rank(entry["new_severity"]) - sev_rank(entry["old_severity"]),
            ]
        still.append(entry)
    for i, oc in enumerate(old_clusters):
        if i not in matched_old:
            fixed.append({"ids": [f["id"] for f in oc], "title": oc[0].get("title", ""),
                          "severity": oc[0].get("severity", ""), "endpoint": oc[0].get("endpoint", "")})
    for j, nc in enumerate(new_clusters):
        if j not in used_new:
            new_items.append({"ids": [f["id"] for f in nc], "title": nc[0].get("title", ""),
                              "severity": nc[0].get("severity", ""), "endpoint": nc[0].get("endpoint", "")})

    def sev_counts(sevs):
        counts = {}
        for s in sevs:
            s = (s or "").upper()
            counts[s] = counts.get(s, 0) + 1
        return counts

    old_counts = sev_counts([f["severity"] for f in fixed] + [e["old_severity"] for e in still])
    new_counts = sev_counts([f["severity"] for f in new_items] + [e["new_severity"] for e in still])

    result = {
        "old_scan": old_dir, "new_scan": new_dir,
        "still_present": still, "likely_fixed": fixed, "new_findings": new_items,
    }
    if as_json:
        print(json.dumps(result, indent=2))
        return

    hdr = c("═" * 72, "36")
    print(hdr)
    print(f"  {c('OLD', '2')} {old_dir}")
    print(f"  {c('NEW', '2')} {new_dir}")
    print(hdr)

    print(f"\n  {c('✔ LIKELY FIXED', '32')} — in OLD, gone from NEW (verify the fix closed it)")
    if not fixed:
        print("     (none)")
    for f in sorted(fixed, key=lambda x: sev_rank(x["severity"])):
        ids = "/".join(f["ids"])
        print(f"     {c('[' + ids + ']', '2')} {c(f['severity'], '31' if f['severity'].upper() in ('CRITICAL', 'HIGH') else '0')} {f['title']}")

    print(f"\n  {c('↯ NEW / REGRESSION', '31')} — appeared in NEW")
    if not new_items:
        print("     (none)")
    for f in sorted(new_items, key=lambda x: sev_rank(x["severity"])):
        ids = "/".join(f["ids"])
        print(f"     {c('[' + ids + ']', '2')} {c(f['severity'], '31' if f['severity'].upper() in ('CRITICAL', 'HIGH') else '0')} {f['title']}")

    print(f"\n  {c('● STILL PRESENT', '33')} — matched across runs")
    if not still:
        print("     (none)")
    for e in still:
        change = ""
        if "severity_change" in e:
            arrow = c("▲ worse", "31") if e["severity_change"][1] < 0 else c("▼ improved", "32")
            change = f"  [{arrow}: {e['severity_change'][0]}]"
        print(f"     {c('/'.join(e['old_ids']) + ' → ' + '/'.join(e['new_ids']), '2')} {e['title']}{change}")

    print(f"\n{hdr}")
    print(f"  OLD: {sev_bar(old_counts)}")
    print(f"  NEW: {sev_bar(new_counts)}")
    print(f"  fixed={len(fixed)}  new={len(new_items)}  still_present={len(still)}")
    print("  Next: verify each LIKELY FIXED against the actual fix, triage NEW with the agent's")
    print("        narrative, and re-check severity changes before treating them as real.")


if __name__ == "__main__":
    main()
