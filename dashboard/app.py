import hashlib
import math
import re
import secrets
import subprocess
import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(
    page_title="Password Hash Strength Assessment",
    page_icon="🔐",
    layout="wide",
)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"


@st.cache_data
def load_data():
    if not (DATA_DIR / "fact_hash_audit.csv").exists():
        subprocess.run(
            [sys.executable, str(BASE_DIR / "src" / "generate_and_assess.py")],
            check=True,
        )

    fact = pd.read_csv(DATA_DIR / "fact_hash_audit.csv")
    dim_app = pd.read_csv(DATA_DIR / "dim_application.csv")
    dim_algo = pd.read_csv(DATA_DIR / "dim_hash_algo.csv")

    df = fact.merge(dim_app, on="app_id", how="left").merge(
        dim_algo[["algo_id", "algo_family", "owasp_status"]],
        on="algo_id",
        how="left",
    )
    df["last_rotated_dt"] = pd.to_datetime(df["last_rotated_ts"])
    df["rotation_month"] = df["last_rotated_dt"].dt.to_period("M").astype(str)
    df["salted_label"] = df["is_salted"].map({1: "Salted", 0: "Unsalted"})
    df["privileged_label"] = df["is_privileged"].map({1: "Admin / Privileged", 0: "Standard"})
    return df


def estimate_entropy(password: str) -> float:
    if not password:
        return 0.0
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 32
    return round(len(password) * math.log2(max(pool, 1)), 2)


def format_duration(seconds: float) -> str:
    if seconds < 0.001:
        return "Instant (< 1 ms)"
    if seconds < 1:
        return f"{seconds * 1000:.1f} ms"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 86400 * 365:
        return f"{seconds / 86400:.1f} days"
    years = seconds / (86400 * 365)
    if years < 1_000:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years / 1_000:.1f}K years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f}M years"
    return "1B+ years (Practically Uncrackable)"


def analyze_hash_string(raw_hash: str) -> dict:
    h = raw_hash.strip()

    if h.startswith(("$argon2id$", "$argon2i$", "$argon2d$")):
        mem_match = re.search(r"m=(\d+)", h)
        mem_kib = int(mem_match.group(1)) if mem_match else 0
        mem_mib = mem_kib / 1024
        if mem_mib >= 19:
            return {
                "algo": "Argon2id / Argon2",
                "level": "success",
                "verdict": "OWASP Recommended (PASS)",
                "detail": f"Memory-hard salted KDF detected (~{mem_mib:.1f} MiB memory).",
                "fix": "No migration required. Keep current Argon2id parameters.",
            }
        return {
            "algo": "Argon2 (Low Memory Parameter)",
            "level": "warning",
            "verdict": "Below OWASP Baseline (WARN)",
            "detail": f"Detected Argon2 format, but memory cost ({mem_mib:.1f} MiB) is below the 19 MiB OWASP minimum.",
            "fix": "Increase Argon2id memory to at least 19 MiB (m=19456) with iterations t>=2.",
        }

    if re.match(r"^\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}$", h):
        cost = int(h.split("$")[2])
        if cost >= 10:
            return {
                "algo": f"bcrypt (cost={cost})",
                "level": "success",
                "verdict": "OWASP Compliant (PASS)",
                "detail": f"Adaptive salted hash with work factor {cost} (2^{cost} rounds).",
                "fix": "Compliant. Consider cost 12 or migrating new systems to Argon2id.",
            }
        return {
            "algo": f"bcrypt (cost={cost})",
            "level": "warning",
            "verdict": "Weak Work Factor (FAIL - R3)",
            "detail": f"bcrypt cost {cost} is below the OWASP minimum baseline of 10.",
            "fix": "Increase bcrypt cost factor to >= 10 (recommended 12) and rehash on next login.",
        }

    if h.startswith(("pbkdf2:sha256:", "$pbkdf2-sha256$")):
        iter_match = re.search(r"(\d{4,7})", h)
        iters = int(iter_match.group(1)) if iter_match else 0
        if iters >= 600_000:
            return {
                "algo": f"PBKDF2-SHA256 ({iters:,} iterations)",
                "level": "success",
                "verdict": "OWASP Compliant (PASS)",
                "detail": "Salted PBKDF2-SHA256 meets OWASP 600,000+ iteration guideline.",
                "fix": "Compliant. For GPU/ASIC resistance, consider Argon2id for future upgrades.",
            }
        return {
            "algo": f"PBKDF2-SHA256 ({iters:,} iterations)",
            "level": "warning",
            "verdict": "Low Iterations (FAIL - R3)",
            "detail": f"Iteration count ({iters:,}) is below the OWASP 600,000 minimum.",
            "fix": "Raise PBKDF2-SHA256 iterations to >= 600,000 or migrate to Argon2id / bcrypt.",
        }

    if re.fullmatch(r"[0-9a-fA-F]{32}", h):
        return {
            "algo": "MD5 (32-char hex)",
            "level": "error",
            "verdict": "Critical Vulnerability (FAIL - R1)",
            "detail": "MD5 is cryptographically broken and cracks at ~164 Billion hashes/sec on modern GPUs.",
            "fix": "Immediately migrate to Argon2id or bcrypt (cost >= 12) with per-user random salts.",
        }

    if re.fullmatch(r"[0-9a-fA-F]{40}", h):
        return {
            "algo": "SHA-1 (40-char hex)",
            "level": "error",
            "verdict": "Critical Vulnerability (FAIL - R1)",
            "detail": "SHA-1 is deprecated, fast (~50 Billion hashes/sec), and vulnerable to rainbow tables when unsalted.",
            "fix": "Replace with Argon2id or bcrypt (cost >= 12) and force password rotation for privileged users.",
        }

    if re.fullmatch(r"[0-9a-fA-F]{64}", h):
        return {
            "algo": "Raw SHA-256 (64-char hex)",
            "level": "error",
            "verdict": "Non-Compliant Fast Hash (FAIL - R1)",
            "detail": "Raw SHA-256 is a general-purpose digest (~22 Billion hashes/sec), not a password KDF.",
            "fix": "Wrap password storage with Argon2id, bcrypt, or PBKDF2-SHA256 (>= 600K iterations) + unique salt.",
        }

    if re.fullmatch(r"[0-9a-fA-F]{128}", h):
        return {
            "algo": "Raw SHA-512 (128-char hex)",
            "level": "error",
            "verdict": "Non-Compliant Fast Hash (FAIL - R1)",
            "detail": "Raw SHA-512 is still too fast for password hashing without key stretching and salting.",
            "fix": "Migrate to Argon2id or bcrypt with per-account cryptographic salt.",
        }

    return {
        "algo": "Unknown / Custom Format",
        "level": "info",
        "verdict": "Unrecognized Hash Format",
        "detail": "Input did not match standard MD5, SHA-1, SHA-256, SHA-512, PBKDF2, bcrypt, or Argon2id patterns.",
        "fix": "Verify full hash string format (e.g., 32/40/64 hex chars or modular crypt format starting with $).",
    }


df = load_data()

st.title("🔐 Password Hash Strength Assessment Dashboard")
st.caption("OWASP / NIST Enterprise Credential Audit — 100K Synthetic Accounts + Live Hash Tester")

tab1, tab2, tab3, tab4 = st.tabs([
    "1. Executive Security Overview",
    "2. Algorithm & Rule Analysis",
    "3. Vulnerable Accounts Audit",
    "4. Live Password & Hash Tester",
])

# ==========================================
# PAGE 1: EXECUTIVE SECURITY OVERVIEW
# ==========================================
with tab1:
    total_accounts = len(df)
    vuln_hashes = int(df["is_vulnerable"].sum())
    compliance_pct = (1 - vuln_hashes / total_accounts) * 100
    unsalted_pct = (df["is_salted"] == 0).mean() * 100
    reused_accounts = int((df["hash_reuse_count"] > 1).sum())
    crit_admin = int(df["rule4_stale_privileged"].sum())

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total Accounts", f"{total_accounts/1000:.0f}K")
    c2.metric("Vulnerable Hashes", f"{vuln_hashes/1000:.1f}K")
    c3.metric("OWASP Compliance %", f"{compliance_pct:.2f}%")
    c4.metric("Unsalted Rate %", f"{unsalted_pct:.2f}%")
    c5.metric("Reused Hash Accounts", f"{reused_accounts/1000:.1f}K")
    c6.metric("Critical Admin Risk", f"{crit_admin:,}")

    st.divider()

    monthly = (
        df.groupby("rotation_month", as_index=False)
        .agg(
            total_rotated=("account_id", "count"),
            vulnerable=("is_vulnerable", "sum"),
        )
        .sort_values("rotation_month")
    )

    fig_trend = go.Figure()
    fig_trend.add_trace(
        go.Bar(
            x=monthly["rotation_month"],
            y=monthly["total_rotated"],
            name="Total Rotated Accounts",
            marker_color="#1f77b4",
        )
    )
    fig_trend.add_trace(
        go.Scatter(
            x=monthly["rotation_month"],
            y=monthly["vulnerable"],
            name="Vulnerable Hashes",
            mode="lines+markers",
            line=dict(color="#e63946", width=3),
        )
    )
    fig_trend.update_layout(
        title="Monthly Password Rotations vs. Vulnerable Hashes",
        xaxis_title="Rotation Month",
        yaxis_title="Account Count",
        hovermode="x unified",
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        height=450,
    )
    st.plotly_chart(fig_trend, use_container_width=True)

# ==========================================
# PAGE 2: ALGORITHM & RULE ANALYSIS
# ==========================================
with tab2:
    left_col, right_col = st.columns(2)

    with left_col:
        st.subheader("Triggered Security Rules (Excluding Compliant)")
        rule_df = (
            df[df["triggered_rules"] != "Compliant"]
            .groupby("triggered_rules", as_index=False)
            .agg(
                Total_Accounts=("account_id", "count"),
                Privileged_Exposed=("is_privileged", "sum"),
            )
            .sort_values("Total_Accounts", ascending=True)
            .tail(10)
        )
        fig_rules = go.Figure()
        fig_rules.add_trace(
            go.Bar(
                y=rule_df["triggered_rules"],
                x=rule_df["Total_Accounts"],
                name="Total Flagged",
                orientation="h",
                marker_color="#1f77b4",
            )
        )
        fig_rules.add_trace(
            go.Bar(
                y=rule_df["triggered_rules"],
                x=rule_df["Privileged_Exposed"],
                name="Privileged Exposed",
                orientation="h",
                marker_color="#e63946",
            )
        )
        fig_rules.update_layout(
            barmode="group",
            xaxis_title="Account Count",
            yaxis_title="",
            height=460,
            legend=dict(orientation="h", y=1.05),
        )
        st.plotly_chart(fig_rules, use_container_width=True)

    with right_col:
        st.subheader("Vulnerability Drill-Down")
        drill_level = st.radio(
            "View By:",
            ["Department", "Application", "Algorithm"],
            horizontal=True,
        )
        col_map = {
            "Department": "department",
            "Application": "app_name",
            "Algorithm": "algo_name",
        }
        group_col = col_map[drill_level]
        drill_df = (
            df[df["is_vulnerable"] == 1]
            .groupby(group_col, as_index=False)
            .agg(Vulnerable_Hashes=("account_id", "count"))
            .sort_values("Vulnerable_Hashes", ascending=True)
        )
        fig_drill = px.bar(
            drill_df,
            x="Vulnerable_Hashes",
            y=group_col,
            orientation="h",
            color="Vulnerable_Hashes",
            color_continuous_scale="Blues",
            height=420,
        )
        fig_drill.update_layout(
            xaxis_title="Vulnerable Hashes",
            yaxis_title="",
            coloraxis_showscale=False,
        )
        st.plotly_chart(fig_drill, use_container_width=True)

    st.divider()
    st.subheader("Estimated GPU Crack Time Distribution by Algorithm")
    crack_df = (
        df.groupby(["algo_name", "est_crack_time_label"], as_index=False)
        .size()
        .rename(columns={"size": "Account_Count"})
    )
    fig_crack = px.bar(
        crack_df,
        x="algo_name",
        y="Account_Count",
        color="est_crack_time_label",
        barmode="stack",
        height=380,
    )
    fig_crack.update_layout(xaxis_title="Hash Algorithm", yaxis_title="Accounts")
    st.plotly_chart(fig_crack, use_container_width=True)

# ==========================================
# PAGE 3: VULNERABLE ACCOUNTS AUDIT
# ==========================================
with tab3:
    st.subheader("Interactive Credential Audit Table")

    f1, f2, f3, f4 = st.columns(4)
    sel_algo = f1.multiselect("Algorithm", sorted(df["algo_name"].unique()))
    sel_salt = f2.selectbox("Salted Status", ["All", "Unsalted", "Salted"])
    sel_dept = f3.multiselect("Department", sorted(df["department"].unique()))
    sel_rule = f4.multiselect(
        "Triggered Rules",
        sorted(df[df["is_vulnerable"] == 1]["triggered_rules"].unique()),
    )

    filtered = df[df["is_vulnerable"] == 1].copy()
    if sel_algo:
        filtered = filtered[filtered["algo_name"].isin(sel_algo)]
    if sel_salt != "All":
        filtered = filtered[filtered["salted_label"] == sel_salt]
    if sel_dept:
        filtered = filtered[filtered["department"].isin(sel_dept)]
    if sel_rule:
        filtered = filtered[filtered["triggered_rules"].isin(sel_rule)]

    st.write(f"Showing top 500 of **{len(filtered):,}** matching vulnerable accounts:")
    audit_cols = [
        "account_id",
        "app_name",
        "department",
        "algo_name",
        "salted_label",
        "work_factor",
        "est_crack_time_label",
        "triggered_rules",
        "privileged_label",
        "last_rotated_ts",
    ]
    st.dataframe(filtered[audit_cols].head(500), use_container_width=True, height=450)

    csv_export = filtered[audit_cols].head(5000).to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download Filtered Audit CSV (up to 5,000 rows)",
        data=csv_export,
        file_name="filtered_vulnerable_accounts.csv",
        mime="text/csv",
    )

# ==========================================
# PAGE 4: LIVE PASSWORD & HASH TESTER
# ==========================================
with tab4:
    sim_col, check_col = st.columns(2, gap="large")

    # --- Left Panel: Live Password Strength & Hash Simulator ---
    with sim_col:
        st.subheader("Live Password Strength & Hash Simulator")
        st.caption("Type any sample password (never enter your real password) to compare hashing security.")

        sample_pwd = st.text_input("Sample Password", value="Admin@2026!", key="sim_pwd_input")

        if sample_pwd:
            entropy = estimate_entropy(sample_pwd)
            if entropy < 35:
                rating = "Weak"
            elif entropy < 55:
                rating = "Moderate"
            elif entropy < 75:
                rating = "Strong"
            else:
                rating = "Very Strong"

            m1, m2, m3 = st.columns(3)
            m1.metric("Length", f"{len(sample_pwd)} chars")
            m2.metric("Entropy", f"{entropy:.1f} bits")
            m3.metric("Strength", rating)

            # Generate real hashes using Python standard library
            pwd_bytes = sample_pwd.encode("utf-8")
            md5_hex = hashlib.md5(pwd_bytes).hexdigest()
            sha1_hex = hashlib.sha1(pwd_bytes).hexdigest()
            sha256_hex = hashlib.sha256(pwd_bytes).hexdigest()
            salt_hex = secrets.token_hex(8)
            pbkdf2_hex = hashlib.pbkdf2_hmac(
                "sha256", pwd_bytes, salt_hex.encode("utf-8"), 600_000
            ).hex()

            st.markdown("**Generated Sample Hashes**")
            st.code(
                f"MD5 (Unsalted):     {md5_hex}\n"
                f"SHA-1 (Unsalted):   {sha1_hex}\n"
                f"SHA-256 (Unsalted): {sha256_hex}\n"
                f"PBKDF2-SHA256:      pbkdf2:sha256:600000${salt_hex}${pbkdf2_hex[:32]}...",
                language="text",
            )

            # Side-by-side offline GPU crack time comparison
            keyspace_half = 0.5 * (2.0 ** entropy)
            benchmarks = [
                ("MD5 (Unsalted)",              1.64e11,                "Non-Compliant"),
                ("SHA-1 (Unsalted)",            5.00e10,                "Non-Compliant"),
                ("SHA-256 (Unsalted)",          2.20e10,                "Non-Compliant"),
                ("PBKDF2-SHA256 (600K iters)",  1.00e10 / 600_000,      "OWASP Compliant"),
                ("bcrypt (cost = 12)",          1.80e5 / (2 ** 7),      "OWASP Compliant"),
                ("Argon2id (19 MiB)",           1.50e4,                 "OWASP Recommended"),
            ]
            comp_rows = [
                {
                    "Algorithm": name,
                    "Est. Offline GPU Crack Time": format_duration(keyspace_half / speed),
                    "OWASP Status": status,
                }
                for name, speed, status in benchmarks
            ]
            st.markdown("**Estimated Offline GPU Crack Time Comparison**")
            st.dataframe(pd.DataFrame(comp_rows), use_container_width=True, hide_index=True)

    # --- Right Panel: Hash Format & Risk Checker ---
    with check_col:
        st.subheader("Hash Format & OWASP Risk Checker")
        st.caption("Paste any hash string (or pick a preset example) to detect its algorithm and compliance risk.")

        presets = {
            "Custom (Paste Your Own)": "",
            "MD5 Example (Broken)": "5f4dcc3b5aa765d61d8327deb882cf99",
            "SHA-256 Example (Fast Unsalted)": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "bcrypt Cost 8 Example (Weak Work Factor)": "$2b$08$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
            "bcrypt Cost 12 Example (OWASP Pass)": "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
            "Argon2id Example (OWASP Recommended)": "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        }
        selected_preset = st.selectbox("Quick Demo Presets", list(presets.keys()))
        hash_input = st.text_area(
            "Hash String to Inspect",
            value=presets[selected_preset],
            height=90,
            placeholder="Paste an MD5, SHA-1, SHA-256, PBKDF2, bcrypt ($2b$...), or Argon2id ($argon2id$...) hash...",
        )

        if hash_input.strip():
            result = analyze_hash_string(hash_input)
            msg = f"**{result['verdict']}** — Detected: `{result['algo']}`"
            if result["level"] == "success":
                st.success(msg)
            elif result["level"] == "warning":
                st.warning(msg)
            elif result["level"] == "error":
                st.error(msg)
            else:
                st.info(msg)

            st.markdown(f"**Analysis:** {result['detail']}")
            st.markdown(f"**Recommended Action:** {result['fix']}")
