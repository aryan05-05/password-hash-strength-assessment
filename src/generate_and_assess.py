import hashlib
from pathlib import Path
import numpy as np
import pandas as pd

SEED = 107
N_ROWS = 65_000
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
DATA_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)

rng = np.random.default_rng(SEED)

# Hashing algorithm reference table
dim_algo = pd.DataFrame([
    ("ALGO_01", "MD5",           "Legacy Fast",     "Non-Compliant",     1.64e11),
    ("ALGO_02", "SHA-1",         "Legacy Fast",     "Non-Compliant",     5.00e10),
    ("ALGO_03", "SHA-256",       "General Hash",    "Non-Compliant",     2.20e10),
    ("ALGO_04", "PBKDF2-SHA256", "KDF",             "Conditional OWASP", 1.00e10),
    ("ALGO_05", "bcrypt",        "Adaptive KDF",    "OWASP Compliant",   1.80e5),
    ("ALGO_06", "Argon2id",      "Memory-Hard KDF", "OWASP Recommended", 1.50e4),
], columns=["algo_id", "algo_name", "algo_family", "owasp_status", "gpu_base_hashes_per_sec"])

# Portal / application list
dim_app = pd.DataFrame([
    ("APP_01", "Student-ERP",    "Academics",          "Production"),
    ("APP_02", "Exam-Portal",    "Examination",        "Critical"),
    ("APP_03", "Library-Login",  "Library",            "Internal"),
    ("APP_04", "Hostel-Portal",  "Student-Welfare",    "Legacy"),
    ("APP_05", "Fee-Gateway",    "Accounts",           "Critical"),
    ("APP_06", "Placement-Cell", "Training-Placement", "External"),
    ("APP_07", "Faculty-Mail",   "Administration",     "Production"),
    ("APP_08", "Lab-Server",     "IT-Infra",           "Internal"),
    ("APP_09", "Campus-WiFi",    "IT-Infra",           "Legacy"),
    ("APP_10", "Admin-Panel",    "Administration",     "Critical"),
], columns=["app_id", "app_name", "department", "environment_tier"])

# Assign algorithms and applications
algo_probs = [0.13, 0.11, 0.17, 0.23, 0.21, 0.15]
algo_idx = rng.choice(len(dim_algo), size=N_ROWS, p=algo_probs)
app_idx = rng.integers(0, len(dim_app), size=N_ROWS)

algo_ids = dim_algo["algo_id"].values[algo_idx]
algo_names = dim_algo["algo_name"].values[algo_idx]
app_ids = dim_app["app_id"].values[app_idx]

# Legacy hashes are often stored without salt
is_salted = np.ones(N_ROWS, dtype=int)
legacy_mask = np.isin(algo_names, ["MD5", "SHA-1", "SHA-256"])
is_salted[legacy_mask] = rng.choice([0, 1], size=legacy_mask.sum(), p=[0.62, 0.38])

# Work factors for KDF algorithms
work_factor = np.zeros(N_ROWS, dtype=int)
pbkdf_mask = algo_names == "PBKDF2-SHA256"
bcrypt_mask = algo_names == "bcrypt"
argon_mask = algo_names == "Argon2id"

work_factor[pbkdf_mask] = rng.choice([10000, 100000, 310000, 600000, 1000000], size=pbkdf_mask.sum(), p=[0.14, 0.24, 0.22, 0.25, 0.15])
work_factor[bcrypt_mask] = rng.choice([6, 8, 10, 12, 14], size=bcrypt_mask.sum(), p=[0.10, 0.22, 0.34, 0.26, 0.08])
work_factor[argon_mask] = rng.choice([8, 12, 19, 46, 64], size=argon_mask.sum(), p=[0.10, 0.16, 0.34, 0.25, 0.15])

entropy_bits = np.round(rng.normal(loc=43, scale=11, size=N_ROWS).clip(20, 76), 2)
is_privileged = rng.choice([0, 1], size=N_ROWS, p=[0.91, 0.09])

end_ts = pd.Timestamp("2026-12-01 23:59:59")
days_ago = rng.integers(0, 365, size=N_ROWS)
seconds_offset = rng.integers(0, 86400, size=N_ROWS)
last_rotated_ts = end_ts - pd.to_timedelta(days_ago, unit="D") - pd.to_timedelta(seconds_offset, unit="s")

account_ids = [f"USR{str(i).zfill(6)}" for i in range(1, N_ROWS + 1)]
audit_ids = [f"AUD{str(i).zfill(6)}" for i in range(1, N_ROWS + 1)]
common_pwd_pool = rng.integers(1, 2200, size=N_ROWS)

hash_digests = []
for i in range(N_ROWS):
    if is_salted[i] == 0:
        raw = f"{algo_names[i]}:common_{common_pwd_pool[i]}"
    else:
        raw = f"{algo_names[i]}:{account_ids[i]}:salt_{i}"
    hash_digests.append(hashlib.sha256(raw.encode()).hexdigest()[:32])

# Offline GPU crack time estimation
eff_speed = np.zeros(N_ROWS, dtype=float)
eff_speed[algo_names == "MD5"] = 1.64e11
eff_speed[algo_names == "SHA-1"] = 5.00e10
eff_speed[algo_names == "SHA-256"] = 2.20e10
eff_speed[pbkdf_mask] = 1.00e10 / np.maximum(work_factor[pbkdf_mask], 1)
eff_speed[bcrypt_mask] = 1.80e5 / (2.0 ** (work_factor[bcrypt_mask] - 5))
eff_speed[argon_mask] = 1.50e4 / (work_factor[argon_mask] / 19.0)

est_crack_seconds = np.round(np.minimum((0.5 * (2.0 ** entropy_bits)) / eff_speed, 1e12), 2)

def crack_bucket(sec):
    if sec < 60:
        return "< 1 Minute (Critical)"
    if sec < 3600:
        return "< 1 Hour (High)"
    if sec < 86400:
        return "< 24 Hours (High)"
    if sec < 86400 * 365:
        return "Days to Months (Medium)"
    return "1+ Years (Strong)"

df = pd.DataFrame({
    "audit_id": audit_ids,
    "account_id": account_ids,
    "app_id": app_ids,
    "algo_id": algo_ids,
    "algo_name": algo_names,
    "hash_digest": hash_digests,
    "is_salted": is_salted,
    "work_factor": work_factor,
    "entropy_bits": entropy_bits,
    "est_crack_seconds": est_crack_seconds,
    "est_crack_time_label": [crack_bucket(s) for s in est_crack_seconds],
    "is_privileged": is_privileged,
    "days_since_rotation": days_ago,
    "last_rotated_ts": last_rotated_ts.strftime("%Y-%m-%d %H:%M:%S"),
})

# Security rule evaluation
df["hash_reuse_count"] = df.groupby("hash_digest")["account_id"].transform("count")
df["rule1_weak_algo"] = df["algo_name"].isin(["MD5", "SHA-1", "SHA-256"]).astype(int)
df["rule2_unsalted_reuse"] = ((df["is_salted"] == 0) & (df["hash_reuse_count"] > 1)).astype(int)
df["rule3_low_work_factor"] = (
    ((df["algo_name"] == "PBKDF2-SHA256") & (df["work_factor"] < 600000)) |
    ((df["algo_name"] == "bcrypt") & (df["work_factor"] < 10)) |
    ((df["algo_name"] == "Argon2id") & (df["work_factor"] < 19))
).astype(int)
df["rule4_stale_privileged"] = (
    (df["is_privileged"] == 1) &
    ((df["days_since_rotation"] > 180) | (df["est_crack_seconds"] < 86400))
).astype(int)

rule_cols = [
    ("rule1_weak_algo", "R1_Weak_Algo"),
    ("rule2_unsalted_reuse", "R2_Unsalted_Reuse"),
    ("rule3_low_work_factor", "R3_Low_Work_Factor"),
    ("rule4_stale_privileged", "R4_Stale_Privileged"),
]

triggered = []
for row in df[[c for c, _ in rule_cols]].itertuples(index=False):
    tags = [label for val, (_, label) in zip(row, rule_cols) if val == 1]
    triggered.append("|".join(tags) if tags else "Compliant")

df["triggered_rules"] = triggered
df["rules_triggered_count"] = df[[c for c, _ in rule_cols]].sum(axis=1)
df["is_vulnerable"] = (df["rules_triggered_count"] > 0).astype(int)

# Save CSV outputs
dim_algo.to_csv(DATA_DIR / "dim_hash_algo.csv", index=False)
dim_app.to_csv(DATA_DIR / "dim_application.csv", index=False)
df.to_csv(DATA_DIR / "fact_hash_audit.csv", index=False)

# Save summary markdown report
vuln_count = int(df["is_vulnerable"].sum())
compliance_pct = (1 - vuln_count / N_ROWS) * 100
unsalted_pct = (df["is_salted"] == 0).mean() * 100
reused_count = int((df["hash_reuse_count"] > 1).sum())
crit_admin = int(df["rule4_stale_privileged"].sum())

report_md = f"""# Password Hash Audit Summary

- Total Accounts Checked: {N_ROWS:,}
- Vulnerable Accounts: {vuln_count:,} ({vuln_count / N_ROWS * 100:.2f}%)
- OWASP Compliance Rate: {compliance_pct:.2f}%
- Unsalted Hash Rate: {unsalted_pct:.2f}%
- Accounts Sharing Duplicate Hashes: {reused_count:,}
- Privileged Account Risks: {crit_admin:,}

## Rule Counts
- R1_Weak_Algo: {int(df['rule1_weak_algo'].sum()):,}
- R2_Unsalted_Reuse: {int(df['rule2_unsalted_reuse'].sum()):,}
- R3_Low_Work_Factor: {int(df['rule3_low_work_factor'].sum()):,}
- R4_Stale_Privileged: {int(df['rule4_stale_privileged'].sum()):,}
"""
(REPORTS_DIR / "audit_summary_report.md").write_text(report_md, encoding="utf-8")
print("Done: generated 65,000 records and updated audit_summary_report.md")
