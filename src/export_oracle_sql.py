from pathlib import Path
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
SQL_DIR = BASE_DIR / "sql"

dim_algo = pd.read_csv(DATA_DIR / "dim_hash_algo.csv")
dim_app = pd.read_csv(DATA_DIR / "dim_application.csv")
fact_sample = pd.read_csv(DATA_DIR / "fact_hash_audit.csv").head(200)

lines = ["-- Auto-generated Oracle SQL sample load script\n"]

for r in dim_algo.itertuples(index=False):
    lines.append(
        f"INSERT INTO DIM_HASH_ALGO VALUES ('{r.algo_id}', '{r.algo_name}', "
        f"'{r.algo_family}', '{r.owasp_status}', {r.gpu_base_hashes_per_sec});"
    )

lines.append("")
for r in dim_app.itertuples(index=False):
    lines.append(
        f"INSERT INTO DIM_APPLICATION VALUES ('{r.app_id}', '{r.app_name}', "
        f"'{r.department}', '{r.environment_tier}');"
    )

lines.append("")
for r in fact_sample.itertuples(index=False):
    lines.append(
        f"INSERT INTO FACT_HASH_AUDIT VALUES ('{r.audit_id}', '{r.account_id}', "
        f"'{r.app_id}', '{r.algo_id}', '{r.hash_digest}', {r.is_salted}, "
        f"{r.work_factor}, {r.entropy_bits}, {r.est_crack_seconds}, "
        f"{r.is_privileged}, {r.days_since_rotation}, "
        f"TO_TIMESTAMP('{r.last_rotated_ts}', 'YYYY-MM-DD HH24:MI:SS'), "
        f"'{r.triggered_rules}', {r.is_vulnerable});"
    )

lines.append("\nCOMMIT;")
(SQL_DIR / "02_load_sample_data.sql").write_text("\n".join(lines), encoding="utf-8")
print("[DONE] 02_load_sample_data.sql ban gayi!")
