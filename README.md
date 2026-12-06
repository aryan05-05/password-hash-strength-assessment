# Password Hash Strength Assessment
**Live Interactive Dashboard:** https://password-hash-strength-assessment-jurc7mty8duwjxaaqgkaob.streamlit.app/

End-to-end cybersecurity credential auditing pipeline built using **Python**, **Oracle SQL**, and **Streamlit + Plotly** to assess password hash strength against **OWASP / NIST** storage guidelines across 100K synthetic enterprise accounts.

## Key Audit Metrics
- **Total Accounts Audited:** 100K
- **Vulnerable Hashes:** 67.5K
- **OWASP Compliance Rate:** 32.48%
- **Unsalted Hash Rate:** 27.21%
- **Reused Hash Accounts:** 26.5K
- **Critical Admin Risk:** 7,033

## Security Audit Rules
- **R1_Weak_Algo**: Flags broken or fast general-purpose hashes (MD5, SHA-1, SHA-256).
- **R2_Unsalted_Reuse**: Uses Oracle SQL window functions (`COUNT(*) OVER (PARTITION BY hash_digest)`) to detect unsalted duplicate hashes shared across multiple accounts.
- **R3_Low_Work_Factor**: Flags KDFs configured below OWASP thresholds (PBKDF2 < 600,000 iterations, bcrypt cost < 10, Argon2id memory < 19 MiB).
- **R4_Stale_Privileged**: Flags admin/privileged accounts unrotated for >180 days or crackable offline in under 24 hours.

## Tech Stack & Architecture
1. **Python Pipeline (`src/`)**: Generates 100K realistic credential audit records (MD5, SHA-1, SHA-256, PBKDF2-SHA256, bcrypt, Argon2id), estimates offline GPU crack time, flags rules, and exports Oracle SQL loader scripts.
2. **Oracle SQL Star Schema (`sql/`)**: Star schema (`FACT_HASH_AUDIT`, `DIM_APPLICATION`, `DIM_HASH_ALGO`), window-function reuse detection & application risk ranking, and executive KPI views.
3. **Interactive 3-Page Dashboard (`dashboard/app.py`)**:
   - **Executive Security Overview**: 6 KPI cards and monthly rotations vs. vulnerable hashes trend.
   - **Algorithm & Rule Analysis**: Rule overlap chart, interactive Department -> Application -> Algorithm drill-down, and crack-time distribution.
   - **Vulnerable Accounts Audit**: Multi-filter interactive audit table with filtered CSV export.

## How to Run Locally

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    python src/generate_and_assess.py
    streamlit run dashboard/app.py
