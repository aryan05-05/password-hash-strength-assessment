cat << 'EOF' > README.md
# Password Hash Strength Analyzer

Live Dashboard: https://password-hash-strength-assessment-jurc7mty8duwjxaaqgkaob.streamlit.app/

This project checks how secure stored password hashes are across 65,000 simulated campus portal accounts. It compares fast/legacy hashes (MD5, SHA-1, SHA-256) with modern key derivation functions (PBKDF2-SHA256, bcrypt, Argon2id) based on OWASP password storage guidelines.

## What It Checks
- Weak algorithms: flags MD5, SHA-1, and raw SHA-256 hashes.
- Unsalted hash reuse: uses Oracle SQL window functions (`COUNT(*) OVER (PARTITION BY hash_digest)`) to spot duplicate hashes shared by multiple accounts.
- Low work factor: flags PBKDF2 under 600,000 iterations, bcrypt under cost 10, and Argon2id under 19 MiB memory.
- Privileged account risk: flags admin accounts not rotated in 180+ days or crackable in under 24 hours on a GPU.

## Project Files
- `src/generate_and_assess.py` - creates the 65,000 record dataset, estimates GPU crack time, flags security rules, and writes a summary report.
- `src/export_oracle_sql.py` - builds an Oracle SQL sample insert script (`sql/02_load_sample_data.sql`).
- `sql/` - Oracle SQL schema (`DIM_HASH_ALGO`, `DIM_APPLICATION`, `FACT_HASH_AUDIT`), window-function audit queries, and KPI views.
- `dashboard/app.py` - 4-tab Streamlit app with overview metrics, rule breakdown, filterable audit table, and a live password/hash tester.
- `reports/audit_summary_report.md` - summary counts generated from the latest run.

## How to Run Locally

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    python src/generate_and_assess.py
    streamlit run dashboard/app.py
EOF