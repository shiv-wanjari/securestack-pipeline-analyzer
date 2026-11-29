"""
DevSecOps Security Insights Generator
-------------------------------------
Reads the dependency / infrastructure dataset and produces the
"Security Insights" required by the assessment:

  1. number of vulnerable dependencies (by severity)
  2. severity of vulnerabilities per repository
  3. insecure configuration files (.tf scripts)
  4. risky pipeline activities (High/Critical reaching Deploy stage)
  5. a risk score per repository

Outputs (in the reports/ folder):
  - PNG charts                      -> screenshots for the report
  - security_insights.md            -> human-readable summary
  - security_insights.json          -> machine-readable (used by the gate)

Usage:
  python scripts/analyze.py [path/to/dataset.xlsx] [output_dir]
"""

import json
import os
import sys

import matplotlib

matplotlib.use("Agg")  # no display needed (works inside CI runners)
import matplotlib.pyplot as plt
import pandas as pd

DATASET = sys.argv[1] if len(sys.argv) > 1 else "data/devsecops_dataset.xlsx"
OUT = sys.argv[2] if len(sys.argv) > 2 else "reports"
os.makedirs(OUT, exist_ok=True)

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
SEVERITY_WEIGHT = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
SEVERITY_COLOR = {"Critical": "#8B0000", "High": "#E4572E", "Medium": "#F3A712", "Low": "#4C9F70"}

# ----------------------------------------------------------------------
# 1. Load + clean
# ----------------------------------------------------------------------
df = pd.read_excel(DATASET) if DATASET.endswith((".xlsx", ".xls")) else pd.read_csv(DATASET)
df.columns = [c.strip() for c in df.columns]
for col in df.columns:
    if not pd.api.types.is_numeric_dtype(df[col]):
        df[col] = df[col].astype(str).str.strip()
df["Vulnerability_Severity"] = df["Vulnerability_Severity"].str.title()
df["Public_Exposure"] = df["Public_Exposure"].str.title()

# ----------------------------------------------------------------------
# 2. Risk score: severity weight x 2 if resource is publicly exposed
#                x 1.5 extra if it is already in the Deploy stage
# ----------------------------------------------------------------------
df["Is_Public"] = df["Public_Exposure"].eq("Yes")
df["Risk_Score"] = (
    df["Vulnerability_Severity"].map(SEVERITY_WEIGHT)
    * df["Is_Public"].map({True: 2, False: 1})
    * df["CI_CD_Pipeline_Stage"].map({"Deploy": 1.5}).fillna(1)
)
df["High_or_Critical"] = df["Vulnerability_Severity"].isin(["High", "Critical"])

# ----------------------------------------------------------------------
# 3. Insights
# ----------------------------------------------------------------------
total = len(df)
by_sev = df["Vulnerability_Severity"].value_counts().reindex(SEVERITY_ORDER, fill_value=0)
sev_by_repo = pd.crosstab(df["Repository_Name"], df["Vulnerability_Severity"]).reindex(
    columns=SEVERITY_ORDER, fill_value=0
)
sev_vs_public = pd.crosstab(df["Vulnerability_Severity"], df["Public_Exposure"]).reindex(
    SEVERITY_ORDER, fill_value=0
)
risky_libs = (
    df[df["High_or_Critical"]]["Dependency_List"].value_counts().head(10)
)
stage_risk = pd.crosstab(df["CI_CD_Pipeline_Stage"], df["Vulnerability_Severity"]).reindex(
    columns=SEVERITY_ORDER, fill_value=0
)

# Risky pipeline activity = High/Critical vuln that has reached Deploy
risky_pipeline = df[df["High_or_Critical"] & df["CI_CD_Pipeline_Stage"].eq("Deploy")]
# Worst case = High/Critical + Deploy + publicly exposed
critical_path = risky_pipeline[risky_pipeline["Is_Public"]]

# Insecure configuration files = .tf scripts that expose resources publicly
# while carrying High/Critical vulnerabilities
insecure_tf = (
    df[df["Is_Public"] & df["High_or_Critical"]]
    .groupby("Infrastructure_Script")
    .agg(findings=("Risk_Score", "size"),
         public_resources=("Resource_Type", lambda s: ", ".join(sorted(set(s)))))
    .sort_values("findings", ascending=False)
)
public_by_resource = (
    df[df["Is_Public"] & df["High_or_Critical"]]["Resource_Type"].value_counts()
)

repo_risk = (
    df.groupby("Repository_Name")
    .agg(total_findings=("Risk_Score", "size"),
         high_critical=("High_or_Critical", "sum"),
         public_findings=("Is_Public", "sum"),
         risk_score=("Risk_Score", "sum"))
    .sort_values("risk_score", ascending=False)
)
repo_risk["risk_score"] = repo_risk["risk_score"].round(1)

# ----------------------------------------------------------------------
# 4. Charts
# ----------------------------------------------------------------------
plt.rcParams.update({"figure.dpi": 130, "axes.spines.top": False, "axes.spines.right": False})


def save(fig, name):
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, name))
    plt.close(fig)


# 4.1 severity distribution
fig, ax = plt.subplots(figsize=(6, 4))
bars = ax.bar(by_sev.index, by_sev.values, color=[SEVERITY_COLOR[s] for s in by_sev.index])
ax.bar_label(bars)
ax.set_title(f"Vulnerable dependencies by severity (total = {total})")
ax.set_ylabel("Findings")
save(fig, "01_severity_distribution.png")

# 4.2 severity per repository (stacked)
fig, ax = plt.subplots(figsize=(9, 4.5))
sev_by_repo.loc[repo_risk.index].plot(
    kind="barh", stacked=True, ax=ax, color=[SEVERITY_COLOR[s] for s in SEVERITY_ORDER]
)
ax.invert_yaxis()
ax.set_title("Vulnerability severity per repository")
ax.legend(title="Severity", bbox_to_anchor=(1.02, 1), loc="upper left")
ax.set_xlabel("Findings")
ax.set_ylabel("")
save(fig, "02_severity_by_repository.png")

# 4.3 top risky libraries
fig, ax = plt.subplots(figsize=(7, 4))
bars = ax.barh(risky_libs.index[::-1], risky_libs.values[::-1], color="#E4572E")
ax.bar_label(bars)
ax.set_title("Libraries with most High/Critical findings")
ax.set_xlabel("High + Critical findings")
save(fig, "03_top_risky_libraries.png")

# 4.4 severity vs public exposure
fig, ax = plt.subplots(figsize=(7.5, 4))
sev_vs_public.plot(kind="bar", ax=ax, color=["#9AA5B1", "#C0392B"], rot=0)
for c in ax.containers:
    ax.bar_label(c)
ax.set_title("Severity vs public exposure")
ax.set_ylabel("Findings")
ax.set_xlabel("")
ax.legend(title="Publicly exposed", bbox_to_anchor=(1.02, 1), loc="upper left")
save(fig, "04_severity_vs_public_exposure.png")

# 4.5 pipeline stage
fig, ax = plt.subplots(figsize=(7.5, 4))
stage_risk.loc[["Build", "Test", "Deploy"]].plot(
    kind="bar", stacked=True, ax=ax, color=[SEVERITY_COLOR[s] for s in SEVERITY_ORDER], rot=0
)
ax.set_title("Findings per CI/CD stage (vulns reaching Deploy = risky)")
ax.set_ylabel("Findings")
ax.set_xlabel("")
ax.legend(title="Severity", bbox_to_anchor=(1.02, 1), loc="upper left")
save(fig, "05_findings_by_pipeline_stage.png")

# 4.6 repo risk score
fig, ax = plt.subplots(figsize=(7, 4))
bars = ax.barh(repo_risk.index[::-1], repo_risk["risk_score"][::-1], color="#5B2A86")
ax.bar_label(bars)
ax.set_title("Repository risk score\n(severity weight x2 if public, x1.5 if in Deploy)")
ax.set_xlabel("Risk score")
save(fig, "06_repository_risk_score.png")

# ----------------------------------------------------------------------
# 5. Text + JSON report
# ----------------------------------------------------------------------
summary = {
    "total_findings": int(total),
    "by_severity": {k: int(v) for k, v in by_sev.items()},
    "high_critical_total": int(df["High_or_Critical"].sum()),
    "high_critical_public": int((df["High_or_Critical"] & df["Is_Public"]).sum()),
    "risky_pipeline_activities": int(len(risky_pipeline)),
    "critical_path_findings": int(len(critical_path)),
    "insecure_tf_files": insecure_tf["findings"].astype(int).to_dict(),
    "repo_risk_ranking": repo_risk["risk_score"].to_dict(),
    "top_risky_libraries": {k: int(v) for k, v in risky_libs.items()},
}
with open(os.path.join(OUT, "security_insights.json"), "w") as f:
    json.dump(summary, f, indent=2)

md = []
md.append("# Security Insights Report\n")
md.append(f"Dataset: `{DATASET}` - **{total} dependency findings** across "
          f"{df['Repository_Name'].nunique()} repositories.\n")
md.append("## 1. Vulnerable dependencies by severity\n")
md.append(by_sev.to_frame("Findings").to_markdown() + "\n")
md.append(f"- High + Critical: **{summary['high_critical_total']}** "
          f"({summary['high_critical_total'] / total:.0%} of all findings)\n")
md.append(f"- High + Critical on **publicly exposed** resources: "
          f"**{summary['high_critical_public']}**\n")
md.append("\n## 2. Severity vs public exposure\n")
md.append(sev_vs_public.to_markdown() + "\n")
md.append("\n## 3. Repository risk ranking\n")
md.append(repo_risk.to_markdown() + "\n")
md.append("\n## 4. Top risky libraries (High/Critical)\n")
md.append(risky_libs.to_frame("High+Critical").to_markdown() + "\n")
md.append("\n## 5. Insecure configuration files (.tf)\n")
md.append("Terraform scripts that expose resources publicly while carrying "
          "High/Critical vulnerabilities:\n\n")
md.append(insecure_tf.to_markdown() + "\n")
md.append("\nPublicly exposed resource types with High/Critical findings:\n\n")
md.append(public_by_resource.to_frame("Findings").to_markdown() + "\n")
md.append("\n## 6. Risky pipeline activities\n")
md.append(f"- **{len(risky_pipeline)}** High/Critical vulnerable dependencies "
          f"reached the **Deploy** stage without being blocked.\n")
md.append(f"- **{len(critical_path)}** of them are also on publicly exposed "
          f"resources (highest priority):\n\n")
md.append(critical_path[["Repository_Name", "Dependency_List", "Dependency_Version",
                         "Vulnerability_Severity", "Resource_Type",
                         "Infrastructure_Script"]]
          .sort_values(["Vulnerability_Severity", "Repository_Name"])
          .to_markdown(index=False) + "\n")
with open(os.path.join(OUT, "security_insights.md"), "w") as f:
    f.write("\n".join(md))

# Console output (this is what appears in the GitHub Actions log)
print("=" * 60)
print(" DEVSECOPS SECURITY INSIGHTS")
print("=" * 60)
print(f"Total findings           : {total}")
for s in SEVERITY_ORDER:
    print(f"  {s:<9}              : {by_sev[s]}")
print(f"High/Critical + public   : {summary['high_critical_public']}")
print(f"Risky Deploy-stage vulns : {summary['risky_pipeline_activities']}")
print(f"  ...and publicly exposed: {summary['critical_path_findings']}")
print("\nRepository risk ranking:")
print(repo_risk.to_string())
print(f"\nReports written to: {OUT}/")
