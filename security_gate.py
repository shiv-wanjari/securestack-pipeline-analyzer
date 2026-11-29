"""
Security Gate
-------------
Runs as the last check before deployment. It reads every scanner report
produced earlier in the pipeline, prints one consolidated summary, and
FAILS the pipeline (exit code 1) if the security policy is violated.

Policy (edit the THRESHOLDS below to change it):
  - any Critical or High dependency vulnerability  -> block
  - any committed secret                           -> block
  - any failed Terraform (Checkov) check           -> block

Usage:  python scripts/security_gate.py <reports_dir>
"""

import json
import os
import sys

REPORTS = sys.argv[1] if len(sys.argv) > 1 else "reports"

THRESHOLDS = {
    "dependency_critical": 0,
    "dependency_high": 0,
    "secrets": 0,
    "iac_failed_checks": 0,
}


def load(name):
    path = os.path.join(REPORTS, name)
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except json.JSONDecodeError:
        print(f"  [warn] {name} is not valid JSON - skipped")
        return None


rows = []          # (check, tool, result, status)
violations = []
sev_count = {"critical": 0, "high": 0, "medium": 0, "low": 0}

# ------------------------------------------------------------------ Snyk
snyk_used = False
for fname, label in [("snyk-python.json", "Python"), ("snyk-node.json", "Node.js")]:
    data = load(fname)
    if not data:
        continue
    projects = data if isinstance(data, list) else [data]
    for p in projects:
        if "vulnerabilities" not in p:
            print(f"  [warn] {fname}: {p.get('error', 'no vulnerabilities key')}")
            continue
        snyk_used = True
        unique = {(v["id"], v.get("packageName")): v for v in p["vulnerabilities"]}
        local = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for v in unique.values():
            sev = v.get("severity", "low").lower()
            local[sev] = local.get(sev, 0) + 1
            sev_count[sev] = sev_count.get(sev, 0) + 1
        rows.append((f"Dependencies ({label})", "Snyk",
                     f"C:{local['critical']} H:{local['high']} M:{local['medium']} L:{local['low']}",
                     "FAIL" if local["critical"] + local["high"] else "PASS"))

# -------------------------------------------- Backup scanners (no token)
if not snyk_used:
    npm = load("npm-audit.json")
    if npm and "metadata" in npm:
        v = npm["metadata"]["vulnerabilities"]
        for k in sev_count:
            sev_count[k] += v.get(k, 0) + (v.get("moderate", 0) if k == "medium" else 0)
        rows.append(("Dependencies (Node.js)", "npm audit",
                     f"C:{v.get('critical', 0)} H:{v.get('high', 0)} "
                     f"M:{v.get('moderate', 0)} L:{v.get('low', 0)}",
                     "FAIL" if v.get("critical", 0) + v.get("high", 0) else "PASS"))

pa = load("pip-audit.json")
if pa:
    deps = pa["dependencies"] if isinstance(pa, dict) else pa
    vulns = sum(len(d.get("vulns", [])) for d in deps)
    pkgs = sum(1 for d in deps if d.get("vulns"))
    rows.append(("Dependencies (Python)", "pip-audit", f"{vulns} CVEs in {pkgs} packages",
                 "FAIL" if vulns else "PASS"))
    if not snyk_used and vulns:
        # pip-audit gives no severity -> treat as High so the gate still works
        sev_count["high"] += vulns

if sev_count["critical"] > THRESHOLDS["dependency_critical"]:
    violations.append(f"{sev_count['critical']} Critical dependency vulnerabilities")
if sev_count["high"] > THRESHOLDS["dependency_high"]:
    violations.append(f"{sev_count['high']} High dependency vulnerabilities")

# -------------------------------------------------------------- Gitleaks
leaks = load("gitleaks.json")
if leaks is not None:
    files = sorted({l.get("File", "?") for l in leaks})
    rows.append(("Hard-coded secrets", "Gitleaks",
                 f"{len(leaks)} secrets in {len(files)} files", "FAIL" if leaks else "PASS"))
    if len(leaks) > THRESHOLDS["secrets"]:
        violations.append(f"{len(leaks)} secrets committed ({', '.join(files)})")

# --------------------------------------------------------------- Checkov
ck = load("checkov.json")
if ck is not None:
    blocks = ck if isinstance(ck, list) else [ck]
    failed = passed = 0
    for b in blocks:
        s = b.get("summary", {})
        failed += s.get("failed", 0)
        passed += s.get("passed", 0)
    rows.append(("Terraform misconfiguration", "Checkov",
                 f"{failed} failed / {passed} passed checks", "FAIL" if failed else "PASS"))
    if failed > THRESHOLDS["iac_failed_checks"]:
        violations.append(f"{failed} failed Terraform security checks")

# ----------------------------------------------------- Dataset insights
ins = load("security_insights.json")
if ins:
    rows.append(("Historical dataset", "analyze.py",
                 f"{ins['high_critical_total']} High/Critical, "
                 f"{ins['risky_pipeline_activities']} reached Deploy", "INFO"))

# ------------------------------------------------------------- Output
line = "+" + "-" * 30 + "+" + "-" * 12 + "+" + "-" * 40 + "+" + "-" * 8 + "+"
print(line)
print(f"| {'Check':<28} | {'Tool':<10} | {'Result':<38} | {'Status':<6} |")
print(line)
for r in rows:
    print(f"| {r[0]:<28} | {r[1]:<10} | {r[2]:<38} | {r[3]:<6} |")
print(line)

summary_md = ["## Security Gate", "", "| Check | Tool | Result | Status |", "|---|---|---|---|"]
icon = {"FAIL": "❌ FAIL", "PASS": "✅ PASS", "INFO": "ℹ️ INFO"}
summary_md += [f"| {a} | {b} | {c} | {icon[d]} |" for a, b, c, d in rows]

if violations:
    summary_md += ["", "### ⛔ Deployment BLOCKED", ""] + [f"- {v}" for v in violations]
    print("\nDEPLOYMENT BLOCKED - policy violations:")
    for v in violations:
        print(f"  - {v}")
else:
    summary_md += ["", "### ✅ All security checks passed - deployment allowed"]
    print("\nAll security checks passed - deployment allowed.")

if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write("\n".join(summary_md) + "\n")

sys.exit(1 if violations else 0)
