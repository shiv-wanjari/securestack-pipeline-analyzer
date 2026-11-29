# DevSecOps Pipeline Security Analyzer
**SecureStack Technologies — Scenario-Based Assessment, Set 1**
Name: ____________  Date: ____________

---

## 1. Overview

### 1.1 DevSecOps security challenges
SecureStack deploys cloud-native applications through automated CI/CD pipelines.
Automation speeds up delivery, but it also means that a vulnerable or malicious
change can reach production within minutes, with no human checking it. The
security team identified five weaknesses:

1. **Vulnerable open-source dependencies.** Applications include third-party
   libraries with known CVEs (for example log4j / Log4Shell).
2. **Insecure infrastructure configurations.** Terraform scripts create databases,
   servers and storage that are exposed to the internet.
3. **Secrets committed to repositories.** API keys and passwords are hard-coded
   in source files and remain in git history.
4. **Insecure build pipelines.** No security checks run, the pipeline token has
   too many permissions, and nothing blocks deployment.
5. **Unauthorized changes to deployment scripts.** Anyone can modify workflow or
   infrastructure files.

### 1.2 Objective
Design an **automated security analyzer embedded in the CI/CD pipeline** that,
on every push or pull request: scans dependencies, scans infrastructure code,
detects secrets, generates a consolidated security report with insights, and
**blocks deployment** when the security policy is violated ("shift-left" security).

---

## 2. Tool Setup

| Layer | Tool | Purpose |
|---|---|---|
| CI/CD orchestration | **GitHub Actions** | Runs all security jobs automatically on push / PR |
| Dependency scanning (SCA) | **Snyk CLI** | Detects vulnerable, outdated and insecure packages (Python + npm) |
| Backup SCA (open source) | **pip-audit, npm audit** | Cross-checks Snyk using the OSV / GitHub advisory databases |
| Infrastructure as Code | **Terraform** + **Checkov** | Validates syntax; detects cloud misconfigurations statically |
| Secret scanning | **Gitleaks** | Finds hard-coded credentials in files and git history |
| Security insights | **Python (pandas, matplotlib)** | Analyses the 200-row pipeline dataset, produces metrics and charts |
| Policy enforcement | **security_gate.py** | Consolidates all reports; PASS/FAIL decision before deploy |

**GitHub Actions.** The workflow `.github/workflows/devsecops.yml` is triggered on
`push`, `pull_request` and manual dispatch. It contains six jobs: four scanning
jobs run in parallel, then the `security-gate` job, then a simulated `deploy` job
that runs only if the gate passes. The pipeline token is restricted to
`contents: read`, and the Snyk token is stored as an encrypted repository secret.

**Snyk.** A free Snyk account was linked to GitHub. The CLI runs `snyk test`
against `requirements.txt` and `package.json`, and saves JSON reports. It also
runs `snyk monitor`, which sends a snapshot to the Snyk dashboard for ongoing
monitoring.

**Terraform / Checkov.** `terraform fmt` and `terraform validate` check the code
quality of `infra/main.tf` without deploying anything. Checkov then evaluates the
file against hundreds of built-in AWS security policies (CKV_AWS_*).

[SCREENSHOT 1 – devsecops.yml workflow file]

---

## 3. Detection Method

### 3.1 How vulnerabilities were identified
A demo application was created with intentionally outdated libraries, for
example django 2.2.0, flask 0.12.2, requests 2.19.0, lodash 4.17.4 and
jsonwebtoken 8.0.0. The pipeline installs the dependency tree. Snyk then matches
every package and version, including transitive dependencies, against its
vulnerability database. Each finding comes with a CVE/Snyk ID, a severity, and
the version that fixes it. pip-audit and npm audit provide an independent
open-source cross-check. `pip list --outdated` and `npm outdated` list libraries
that are behind their latest release.

The provided dataset (200 dependency records across 6 repositories) contains
synthetic version numbers, so it was used as **historical scan data** and
analysed by `analyze.py`. Each record received a risk score:
`severity weight (C=4, H=3, M=2, L=1) × 2 if publicly exposed × 1.5 if in Deploy stage`.

### 3.2 How pipeline security checks were implemented
- Four security jobs run automatically **before** the deploy job.
- Scanners run in soft-fail mode, so every report is collected; the
  **security gate** then applies the policy: **0 Critical, 0 High, 0 secrets,
  0 failed IaC checks**.
- If any limit is exceeded, the gate exits with an error and GitHub Actions
  **skips the deploy job** automatically.
- Hardening includes least-privilege `permissions`, secrets kept in GitHub
  Secrets, `concurrency` control, and `CODEOWNERS` plus branch protection on
  `.github/workflows/` and `infra/`, so deployment scripts cannot be changed
  without review.

### 3.3 How infrastructure risks were detected
Checkov parses the Terraform resources and evaluates policies such as
"security group allows ingress from 0.0.0.0/0 to port 22",
"RDS is publicly accessible", "S3 bucket has public ACL" and
"EBS / RDS not encrypted". In the dataset, infrastructure risk was measured as
High/Critical vulnerabilities on resources with `Public_Exposure = Yes`,
grouped by Terraform script and resource type.

[SCREENSHOT 2 – pipeline run graph: scans ✅, Security Gate ❌, Deploy skipped]

---

## 4. Screenshots

[SCREENSHOT 3 – Snyk dependency scan results (Python)]
[SCREENSHOT 4 – Snyk / npm audit results (Node.js)]
[SCREENSHOT 5 – Snyk dashboard project view]
[SCREENSHOT 6 – Checkov failed checks on main.tf]
[SCREENSHOT 7 – Gitleaks secrets detected]
[SCREENSHOT 8 – Security Gate summary table – DEPLOYMENT BLOCKED]
[SCREENSHOT 9 – Charts: severity distribution, severity vs public exposure, repository risk score]

---

## 5. Key Findings

### 5.1 Dataset insights (200 records, 6 repositories)

| Metric | Value |
|---|---|
| Total vulnerable dependency findings | **200** |
| Critical / High / Medium / Low | **56 / 42 / 47 / 55** |
| High + Critical | **98 (49%)** |
| High/Critical on **publicly exposed** resources | **54** (29 Critical + 25 High) |
| High/Critical that reached the **Deploy** stage (risky pipeline activity) | **34** |
| … of which also publicly exposed (highest priority) | **18** |

- **Highest-risk repositories:** `auth-api` (risk score 194.5, 22 High/Critical)
  and `user-profile` (180.5, 23 High/Critical). `auth-api` handles
  authentication, so a compromise there grants access to every other service.
- **Most dangerous libraries (High + Critical findings):** pandas 13,
  express 12, jsonwebtoken 12, flask 11, spring-core 11, **log4j 11**.
  `user-profile` runs **log4j 2.8.5 (Critical) on public storage at the Deploy
  stage**. This version is in the Log4Shell range (CVE-2021-44228, remote code
  execution).
- **Insecure configuration files:** `auth-api_infra.tf` (15 High/Critical
  findings on public resources, covering all 5 resource types),
  `user-profile_infra.tf` (12) and `analytics-worker_infra.tf` (10).
- **Most exposed resource types:** Server (15), Kubernetes cluster (12),
  Load balancer (10), Database (9), Storage (8). Publicly reachable databases
  and storage are a direct data-breach risk.
- **Data-quality note:** the brief defines severity as Low/Medium/High, but the
  dataset also contains **Critical**. It was kept as the highest level.

### 5.2 Live pipeline scan findings
*(Fill in the exact counts from your own run.)*
- **Dependencies:** Snyk reported __ vulnerabilities (__ Critical, __ High),
  for example SQL injection in django 2.2.0, prototype pollution in lodash
  4.17.4, and signature-verification bypass in jsonwebtoken 8.0.0.
- **Infrastructure:** Checkov reported __ failed checks, including SSH/RDP/
  Postgres open to 0.0.0.0/0, a publicly accessible unencrypted RDS database,
  a public-read S3 bucket, IMDSv1 enabled, and an unencrypted EBS volume.
- **Secrets:** Gitleaks found __ secrets: an AWS access key and secret in
  `config.py`, plus passwords in a DB URL and in Terraform.
- **Result:** the security gate **blocked deployment**. Without it, all of these
  issues would have gone to production.

---

## 6. Recommendations

1. **Enforce security gates and automate dependency upgrades.** Keep the
   "no Critical/High" policy as a *required status check* on `main`. Enable
   Dependabot or Snyk automatic fix PRs. Upgrade or replace the top risky
   libraries first, starting with log4j ≥ 2.17.1 in `user-profile`. Generate an
   SBOM for every build.
2. **Policy-as-code for infrastructure, and protect deployment scripts.** Run
   Checkov on every pull request that touches `infra/`. Make all databases
   private, encrypt all storage, restrict security groups to known CIDRs or a
   bastion/VPN, and enforce IMDSv2. Require Code-Owner review and signed commits
   for `.github/workflows/` and `infra/` to stop unauthorized changes.
3. **Eliminate hard-coded secrets.** Add Gitleaks as a pre-commit hook and turn
   on GitHub push protection. **Rotate** every exposed credential immediately.
   Store secrets in AWS Secrets Manager or HashiCorp Vault, and use GitHub OIDC
   short-lived credentials instead of long-lived cloud keys.

---
*Conclusion:* the analyzer turns security from a manual, after-the-fact review
into an automated control on every commit. It measures risk (98 High/Critical
findings, 34 reaching Deploy) and enforces policy by blocking insecure releases.
