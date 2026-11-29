# SecureStack DevSecOps Pipeline Security Analyzer — Step-by-Step Guide

> ⚠️ This repository is **deliberately insecure**. It contains old, vulnerable
> libraries, fake secrets and misconfigured Terraform **on purpose**, so the
> security scanners have real problems to detect. Never deploy it.

This guide explains **what** every file is, **why** it was built that way, and
**exactly what you click and type** to finish the assessment.

---

## PART A — Understand the idea (read this first, 5 min)

### The problem in one sentence
SecureStack's pipeline deploys code automatically, but **nothing checks the code
for security problems before it goes to production**.

### The solution in one sentence
We add **automatic security checks inside the pipeline**. Every time someone
pushes code, the scanners run; if they find serious problems, a **security gate**
stops the deployment.

### How a normal pipeline vs. a DevSecOps pipeline looks

```
Normal CI/CD:     push code ──► build ──► test ──► DEPLOY  (bugs + vulns go live)

DevSecOps CI/CD:  push code ──► ┌ secret scan      (Gitleaks) ┐
                                ├ dependency scan  (Snyk)     ├──► SECURITY GATE ──► DEPLOY
                                ├ terraform scan   (Checkov)  │     (blocks if        (only if
                                └ insights         (Python)   ┘      anything bad)     gate passes)
```

This idea is called **"shift left"**: security problems are found while
developing, not after an attacker finds them in production.

### Which file solves which problem from the question paper

| Problem in the scenario | File that creates it (the "bad" sample) | Tool that catches it | Where in pipeline |
|---|---|---|---|
| Vulnerable open-source dependencies | `app/requirements.txt`, `app/package.json` | Snyk (+ pip-audit, npm audit) | `dependency-scan` job |
| Outdated libraries | same files | `pip list --outdated`, `npm outdated` | `dependency-scan` job |
| Insecure infrastructure configs | `infra/main.tf` | Terraform validate + Checkov | `iac-scan` job |
| Secrets committed to repo | `app/config.py` | Gitleaks | `secret-scan` job |
| Insecure build pipeline | — (fixed by design) | `permissions: read`, pinned versions, gate | `devsecops.yml` |
| Unauthorized changes to deploy scripts | — (fixed by design) | `CODEOWNERS` + branch protection | GitHub settings |
| "Security insights" (counts, severity…) | `data/devsecops_dataset.xlsx` | `scripts/analyze.py` | `insights` job |

---

## PART B — What each file is and how it was created

```
securestack-pipeline-analyzer/
├── .github/
│   ├── workflows/devsecops.yml   ← the pipeline (GitHub Actions)
│   └── CODEOWNERS                ← who must approve changes to deploy scripts
├── app/
│   ├── requirements.txt          ← vulnerable Python libraries (on purpose)
│   ├── package.json              ← vulnerable Node.js libraries (on purpose)
│   ├── config.py                 ← FAKE hard-coded secrets (on purpose)
│   └── server.js                 ← tiny demo API using those libraries
├── infra/
│   └── main.tf                   ← insecure Terraform (on purpose)
├── data/
│   └── devsecops_dataset.xlsx    ← the dataset you were given (200 rows)
├── scripts/
│   ├── analyze.py                ← turns the dataset into insights + charts
│   └── security_gate.py          ← reads all scan reports, PASS/FAIL decision
├── docs/
│   └── REPORT_DRAFT.md           ← draft of your 4–5 page report
└── .gitignore
```

### B1. `app/requirements.txt` and `app/package.json` — the vulnerable dependencies
**How it was created:** I picked library versions that have **publicly known CVEs**
(e.g. `django==2.2.0`, `lodash 4.17.4`, `jsonwebtoken 8.0.0`). Each line has a
comment naming one CVE so you can mention it in your report.

**Why not just scan the Excel file?** The versions in the dataset are random
(e.g. "django 0.8.15" never existed), so a real scanner would find nothing. We
therefore use the Excel file for **statistics** and these files for a **real,
live scan**. Say this in your report — it shows you understand the data.

**How it's used:** the `dependency-scan` job installs these packages and Snyk
compares every version against its vulnerability database.

### B2. `app/config.py` — the committed secrets
**How it was created:** values that *look* like real AWS keys (`AKIA` + 16
characters), a DB password inside a connection URL, and a JWT secret. **They are
fake and work nowhere.**

**How it's used:** Gitleaks uses regex patterns + entropy (randomness) checks to
recognise secret formats. It scans every file **and every old commit**
(`fetch-depth: 0`), because a secret deleted later still lives in git history.

### B3. `infra/main.tf` — the insecure infrastructure
**How it was created:** a small AWS setup (VPC, server, database, S3 bucket)
where each resource has typical real-world mistakes, each marked `# VULN:`

| Resource | Misconfiguration | Brief's category |
|---|---|---|
| Security group | SSH 22, RDP 3389, Postgres 5432 open to `0.0.0.0/0` | insecure network settings |
| EC2 server | public IP, IMDSv1, unencrypted disk, password in user_data | publicly exposed service |
| RDS database | `publicly_accessible = true`, not encrypted, no backups | misconfigured resource |
| S3 bucket | `public-read` ACL, public access block disabled, no encryption | publicly exposed storage |

**Important:** this file is **never applied**. `terraform validate` only checks
syntax, and Checkov reads the file as text. **No AWS account, no cost.**

### B4. `scripts/analyze.py` — Security Insights from your dataset
What it does, step by step:
1. Loads the Excel file and cleans text (spaces, capitalisation).
2. Gives each row a **risk score** = severity weight (Critical 4, High 3,
   Medium 2, Low 1) × 2 if publicly exposed × 1.5 if already at Deploy stage.
3. Calculates the insights the brief asks for:
   - number of vulnerable dependencies & severity breakdown
   - severity per repository
   - insecure `.tf` files (public resources + High/Critical vulns)
   - **risky pipeline activities** = High/Critical vulns that reached *Deploy*
4. Draws 6 charts (PNG) and writes `security_insights.md` + `.json`.

### B5. `scripts/security_gate.py` — the PASS/FAIL decision
Reads the JSON reports from all scanners, prints one summary table and **exits
with code 1** (= job fails) if: any Critical/High dependency vuln, any secret,
or any failed Checkov check. Because the `deploy` job `needs: security-gate`,
**deploy is skipped automatically** when the gate fails. You can relax the
policy by editing `THRESHOLDS` at the top.

### B6. `.github/workflows/devsecops.yml` — the pipeline
| Job | What it does |
|---|---|
| `secret-scan` | downloads Gitleaks, scans files + full history → `gitleaks.json` |
| `dependency-scan` | installs deps, runs **Snyk** (Python + Node), `snyk monitor`, outdated report, and backup scanners **pip-audit** + **npm audit** |
| `iac-scan` | `terraform fmt`, `terraform validate`, **Checkov** (readable + JSON) |
| `insights` | runs `analyze.py`, shows result on the run summary page |
| `security-gate` | downloads all reports, runs `security_gate.py` |
| `deploy` | simulated deploy; **only runs if the gate passes** |

Pipeline hardening already built in (mention in report):
- `permissions: contents: read` → the pipeline token can't modify the repo
- secrets come from `secrets.SNYK_TOKEN`, never hard-coded
- `concurrency` → old runs are cancelled, no race conditions
- scanners use `|| true` / `--soft-fail` so **every** report is collected; only the gate decides

---

## PART C — Do it yourself: step by step

### Step 1 — Create free accounts (10 min)
1. **GitHub**: https://github.com → Sign up (if you don't have one).
2. **Snyk**: https://app.snyk.io → "Sign up with GitHub" (free plan).
3. Get your Snyk token: Snyk → click your name (bottom-left) → **Account
   settings** → **Auth Token** → *click to show* → copy it.

### Step 2 — Create the GitHub repository (5 min)
1. GitHub → **+** (top right) → **New repository**.
2. Name: `securestack-pipeline-analyzer`, **Public** (Actions are free and
   unlimited for public repos), do **not** add a README. → **Create**.

### Step 3 — Upload the project files (5 min)
**Option A – using Git (recommended):**
```bash
# unzip the project, then:
cd securestack-pipeline-analyzer
git init
git add .
git commit -m "Initial commit: DevSecOps security analyzer"
git branch -M main
git remote add origin https://github.com/<your-username>/securestack-pipeline-analyzer.git
git push -u origin main
```
**Option B – no Git installed:** on the empty repo page click **"uploading an
existing file"** and drag all folders in. ⚠️ The `.github` folder is hidden on
some systems — make sure it is uploaded, otherwise no pipeline runs.

> **If GitHub blocks the push with "Push cannot contain secrets"** — this is
> GitHub's own secret scanning noticing the fake AWS key in `config.py`.
> That's actually proof the problem is real! **Take a screenshot** (great for
> your report), then open the link GitHub shows, choose **"It's used in tests"**
> → *Allow secret*, and push again.

### Step 4 — Add the Snyk token as a secret (2 min)
1. Repo → **Settings** → **Secrets and variables** → **Actions**.
2. **New repository secret** → Name: `SNYK_TOKEN` → Value: paste the token → **Add secret**.

(Without the token the pipeline still works — the Snyk steps are skipped and
pip-audit / npm audit are used instead. But the brief mentions Snyk, so add it.)

### Step 5 — Run the pipeline (5–8 min waiting)
1. Repo → **Actions** tab. If asked, click **"I understand my workflows, enable them"**.
2. Click **DevSecOps Security Analyzer** → **Run workflow** → **Run workflow**
   (or just push any change).
3. Wait. Expected result:
   - ✅ secret-scan, dependency-scan, iac-scan, insights (they *collect* findings)
   - ❌ **Security Gate** — FAILED (that's the goal: it found problems)
   - ⏭️ **Deploy** — skipped (insecure code was blocked)

### Step 6 — Take the screenshots (15 min)
| # | Where to click | What to capture | Report section |
|---|---|---|---|
| 1 | Repo → `.github/workflows/devsecops.yml` | the YAML file | CI/CD workflow config |
| 2 | Actions → your run | the job graph (green, red gate, skipped deploy) | pipeline security checks |
| 3 | run → **Dependency Scan** → *Snyk - Python dependencies* | list of vulns with severity | dependency scanning results |
| 4 | same job → *Snyk - Node.js* and *npm audit* | lodash / jsonwebtoken vulns | dependency scanning results |
| 5 | app.snyk.io → Projects | dashboard (from `snyk monitor`) | vulnerability reports |
| 6 | run → **Terraform Security Scan** → *Checkov scan (readable output)* | FAILED checks CKV_AWS_… | infrastructure risks |
| 7 | run → **Secret Scan** → *Scan repository for secrets* | Gitleaks findings | secrets detection |
| 8 | run → **Security Gate** → *Evaluate security policy* | PASS/FAIL table + "DEPLOYMENT BLOCKED" | pipeline security checks |
| 9 | run → **Summary** page (scroll down) | insights tables + gate table | vulnerability reports |
| 10 | run → Summary → **Artifacts** → download `security-insights` | the 6 PNG charts | key findings |

Tip: use Windows `Win + Shift + S` or Mac `Cmd + Shift + 4`.

### Step 7 — (Optional, great for marks) Prove the gate also *allows* safe code
1. Edit the `THRESHOLDS` in `scripts/security_gate.py`… **or better**, make a
   branch where you "fix" things (e.g. update `django==4.2.16`, delete
   `config.py`), open a Pull Request, and show the scan results changing.
2. Repo → **Settings** → **Branches** → **Add rule** for `main` → tick *Require
   a pull request*, *Require review from Code Owners*, *Require status checks:
   Security Gate*. Screenshot it → this covers "unauthorized changes in
   deployment scripts". (Edit `.github/CODEOWNERS` with your username first.)

### Step 8 — Write the report (20–30 min)
Open `docs/REPORT_DRAFT.md` — every section the brief asks for is already
written with the real numbers from your dataset. Paste it into Word / Google
Docs, insert the screenshots where marked `[SCREENSHOT n]`, adjust wording to
your own style, **export as PDF** (4–5 pages).

---

## PART D — Running things on your own laptop (optional)

```bash
# Insights + charts (needs Python 3.9+)
pip install pandas openpyxl matplotlib tabulate
python scripts/analyze.py data/devsecops_dataset.xlsx reports

# Terraform scan
pip install checkov
checkov -d infra --framework terraform --compact

# Secret scan (download gitleaks from github.com/gitleaks/gitleaks/releases)
gitleaks detect --source . -v

# Dependency scan
npm install -g snyk && snyk auth
cd app && pip install -r requirements.txt && snyk test --file=requirements.txt
```

---

## PART E — Troubleshooting

| Symptom | Fix |
|---|---|
| No workflow appears in Actions | the `.github/workflows/` folder wasn't uploaded — check it exists on GitHub |
| Snyk steps show "skipped" | `SNYK_TOKEN` secret missing or misspelled |
| Snyk "Authentication failed" | regenerate the token in Snyk account settings and update the secret |
| `pip install` error in dependency-scan | check the python-version is `3.10` in the workflow |
| Gitleaks finds 0 secrets | `fetch-depth: 0` missing, or `config.py` wasn't committed |
| Security Gate is green | something was not scanned — open each job's log to see which report is empty |
| Push blocked by GitHub secret scanning | see the note in Step 3 |

## PART F — Questions an examiner might ask you

- **Why does the pipeline fail?** Because it's *supposed* to — the gate found
  Critical/High issues and blocked deployment. That's the security control working.
- **SCA vs SAST vs IaC scanning?** SCA (Snyk) checks *third-party libraries*;
  SAST (e.g. Semgrep) checks *your own code*; IaC scanning (Checkov) checks
  *infrastructure definitions*.
- **Why scan git history for secrets?** Deleting a secret in a new commit
  doesn't remove it from old commits; the only real fix is to **rotate** it.
- **Why not apply the Terraform?** Static analysis finds misconfigurations
  *before* anything is created — cheaper and safer (shift-left).
- **Why is the Excel data not scanned by Snyk?** Its versions are synthetic;
  it's treated as historical scan results and analysed for trends.
