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
    page_title="Password Hash Strength Analyzer",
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
    df["privileged_label"] = df["is_privileged"].map({1: "Admin", 0: "Standard"})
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
    return "1B+ years"


def analyze_hash_string(raw_hash: str) -> dict:
    h = raw_hash.strip()

    if h.startswith(("$argon2id$", "$argon2i$", "$argon2d$")):
        mem_match = re.search(r"m=(\d+)", h)
        mem_kib = int(mem_match.group(1)) if mem_match else 0
        mem_mib = mem_kib / 1024
        if mem_mib >= 19:
            return {
                "algo": "Argon2id",
                "level": "success",
                "verdict": "OWASP Recommended (Pass)",
                "detail": f"Memory-hard salted hash detected (~{mem_mib:.1f} MiB memory).",
                "fix": "No change needed.",
            }
        return {
            "algo": "Argon2 (Low Memory)",
            "level": "warning",
            "verdict": "Low Memory Setting (Warn)",
            "detail": f"Memory cost ({mem_mib:.1f} MiB) is under the 19 MiB OWASP baseline.",
            "fix": "Set Argon2id memory to at least 19 MiB (m=19456).",
        }

    if re.match(r"^\$2[aby]\$(\d{2})\$[./A-Za-z0-9]{53}$", h):
        cost = int(h.split("$")[2])
        if cost >= 10:
            return {
                "algo": f"bcrypt (cost={cost})",
                "level": "success",
                "verdict": "OWASP Compliant (Pass)",
                "detail": f"Salted adaptive hash with cost factor {cost}.",
                "fix": "Safe to use. Cost 12 or Argon2id is preferred for new apps.",
            }
        return {
            "algo": f"bcrypt (cost={cost})",
            "level": "warning",
            "verdict": "Low Work Factor (Fail - R3)",
            "detail": f"Cost {cost} is below the minimum recommended value of 10.",
            "fix": "Increase bcrypt cost to at least 10 or 12.",
        }

    if h.startswith(("pbkdf2:sha256:", "$pbkdf2-sha256$")):
        iter_match = re.search(r"(\d{4,7})", h)
        iters = int(iter_match.group(1)) if iter_match else 0
        if iters >= 600_000:
            return {
                "algo": f"PBKDF2-SHA256 ({iters:,} iterations)",
                "level": "success",
                "verdict": "OWASP Compliant (Pass)",
                "detail": "Meets the 600,000+ iteration guideline.",
                "fix": "Safe for current use.",
            }
        return {
            "algo": f"PBKDF2-SHA256 ({iters:,} iterations)",
            "level": "warning",
            "verdict": "Low Iterations (Fail - R3)",
            "detail": f"Iteration count ({iters:,}) is under 600,000.",
            "fix": "Increase iterations to 600,000+ or switch to bcrypt/Argon2id.",
        }

    if re.fullmatch(r"[0-9a-fA-F]{32}", h):
        return {
            "algo": "MD5 (32-char hex)",
            "level": "error",
            "verdict": "Weak Hash (Fail - R1)",
            "detail": "MD5 is broken and very fast on GPUs (~164B hashes/sec).",
            "fix": "Migrate to Argon2id or bcrypt with random per-user salt.",
        }

    if re.fullmatch(r"[0-9a-fA-F]{40}", h):
        return {
            "algo": "SHA-1 (40-char hex)",
            "level": "error",
            "verdict": "Weak Hash (Fail - R1)",
            "detail": "SHA-1 is deprecated and cracks fast (~50B hashes/sec).",
            "fix": "Switch to Argon2id or bcrypt and rotate affected passwords.",
        }

    if re.fullmatch(r"[0-9a-fA-F]{64}", h):
        return {
            "algo": "Raw SHA-256 (64-char hex)",
            "level": "error",
            "verdict": "Fast General Hash (Fail - R1)",
            "detail": "Raw SHA-256 is not designed for password storage (~22B hashes/sec).",
            "fix": "Use PBKDF2-SHA256 (600K+ iters), bcrypt, or Argon2id with salt.",
        }

    if re.fullmatch(r"[0-9a-fA-F]{128}", h):
        return {
            "algo": "Raw SHA-512 (128-char hex)",
            "level": "error",
            "verdict": "Fast General Hash (Fail - R1)",
            "detail": "Raw SHA-512 lacks key stretching and salting.",
            "fix": "Move to Argon2id or bcrypt.",
        }

    return {
        "algo": "Unknown Format",
        "level": "info",
        "verdict": "Not Recognized",
        "detail": "Input does not match standard MD5, SHA-1, SHA-256, PBKDF2, bcrypt, or Argon2id formats.",
        "fix": "Paste a valid hex digest or modular crypt hash string.",
    }


df = load_data()

# Sidebar with project info and department filter
st.sidebar.header("Project Info")
st.sidebar.write("Student: Aryan Gupta")
st.sidebar.write("Section: ECE-A")
st.sidebar.write("Roll No: 2500320310032")
st.sidebar.divider()
selected_depts = st.sidebar.multiselect(
    "Filter Overview & Analysis by Department",
    options=sorted(df["department"].unique()),
    default=[],
)
view_df = df[df["department"].isin(selected_depts)] if selected_depts else df

st.title("Password Hash Strength Analyzer")
st.caption("Audit of 65,000 password hashes using Python, Oracle SQL, and Streamlit")

tab1, tab2, tab3, tab4 = st.tabs([
    "1. Security Overview",
    "2. Algorithm & Rules",
    "3. Vulnerable Accounts",
    "4. Live Hash Tester",
])

# Tab 1: Overview
with tab1:
    total_accounts = len(view_df)
    denom = max(total_accounts, 1)
    vuln_hashes = int(view_df["is_vulnerable"].sum())
    compliance_pct = (1 - vuln_hashes / denom) * 100
    unsalted_pct = (view_df["is_salted"] == 0).mean() * 100 if total_accounts else 0
    reused_accounts = int((view_df["hash_reuse_count"] > 1).sum())
    crit_admin = int(view_df["rule4_stale_privileged"].sum())

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Accounts Audited", f"{total_accounts:,}")
    c2.metric("Vulnerable Hashes", f"{vuln_hashes:,}")
    c3.metric("OWASP Compliance", f"{compliance_pct:.2f}%")
    c4.metric("Unsalted Rate", f"{unsalted_pct:.2f}%")
    c5.metric("Duplicate Hashes", f"{reused_accounts:,}")
    c6.metric("Admin Risk", f"{crit_admin:,}")

    st.divider()

    monthly = (
        view_df.groupby("rotation_month", as_index=False)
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
            name="Total Rotated",
            marker_color="#0f766e",
        )
    )
    fig_trend.add_trace(
        go.Scatter(
            x=monthly["rotation_month"],
            y=monthly["vulnerable"],
            name="Vulnerable Hashes",
            mode="lines+markers",
            line=dict(color="#ea580c", width=3),
        )
    )
    fig_trend.update_layout(
        title="Monthly Password Rotations vs Vulnerable Hashes",
        xaxis_title="Month",
        yaxis_title="Accounts",
        hovermode="x unified",
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        height=440,
    )
    st.plotly_chart(fig_trend, use_container_width=True)

# Tab 2: Algorithm & Rules
with tab2:
    left_col, right_col = st.columns(2)

    with left_col:
        st.subheader("Triggered Security Rules")
        rule_df = (
            view_df[view_df["triggered_rules"] != "Compliant"]
            .groupby("triggered_rules", as_index=False)
            .agg(
                Total_Accounts=("account_id", "count"),
                Admin_Exposed=("is_privileged", "sum"),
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
                marker_color="#0f766e",
            )
        )
        fig_rules.add_trace(
            go.Bar(
                y=rule_df["triggered_rules"],
                x=rule_df["Admin_Exposed"],
                name="Admin Exposed",
                orientation="h",
                marker_color="#ea580c",
            )
        )
        fig_rules.update_layout(
            barmode="group",
            xaxis_title="Accounts",
            yaxis_title="",
            height=450,
            legend=dict(orientation="h", y=1.05),
        )
        st.plotly_chart(fig_rules, use_container_width=True)

    with right_col:
        st.subheader("Vulnerability Breakdown")
        drill_level = st.radio(
            "Group By:",
            ["Department", "Portal", "Algorithm"],
            horizontal=True,
        )
        col_map = {
            "Department": "department",
            "Portal": "app_name",
            "Algorithm": "algo_name",
        }
        group_col = col_map[drill_level]
        drill_df = (
            view_df[view_df["is_vulnerable"] == 1]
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
            color_continuous_scale="Teal",
            height=410,
        )
        fig_drill.update_layout(
            xaxis_title="Vulnerable Hashes",
            yaxis_title="",
            coloraxis_showscale=False,
        )
        st.plotly_chart(fig_drill, use_container_width=True)

    st.divider()
    st.subheader("Estimated GPU Crack Time by Algorithm")
    crack_df = (
        view_df.groupby(["algo_name", "est_crack_time_label"], as_index=False)
        .size()
        .rename(columns={"size": "Account_Count"})
    )
    fig_crack = px.bar(
        crack_df,
        x="algo_name",
        y="Account_Count",
        color="est_crack_time_label",
        barmode="stack",
        height=370,
    )
    fig_crack.update_layout(xaxis_title="Algorithm", yaxis_title="Accounts")
    st.plotly_chart(fig_crack, use_container_width=True)

# Tab 3: Vulnerable Accounts Table
with tab3:
    st.subheader("Vulnerable Accounts Audit Table")

    f1, f2, f3, f4 = st.columns(4)
    sel_algo = f1.multiselect("Algorithm", sorted(df["algo_name"].unique()))
    sel_salt = f2.selectbox("Salted Status", ["All", "Unsalted", "Salted"])
    sel_dept = f3.multiselect("Department", sorted(df["department"].unique()))
    sel_rule = f4.multiselect(
        "Rule Flagged",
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

    st.write(f"Showing top 500 of **{len(filtered):,}** matching accounts:")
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
    st.dataframe(filtered[audit_cols].head(500), use_container_width=True, height=440)

    csv_export = filtered[audit_cols].head(5000).to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download Filtered CSV (up to 5,000 rows)",
        data=csv_export,
        file_name="vulnerable_accounts_filtered.csv",
        mime="text/csv",
    )

# Tab 4: Live Password & Hash Tester
with tab4:
    sim_col, check_col = st.columns(2, gap="large")

    with sim_col:
        st.subheader("Password Strength & Hash Simulator")
        st.caption("Enter any test password (do not enter real passwords) to compare hash strength.")

        sample_pwd = st.text_input("Test Password", value="Campus@2026!", key="sim_pwd_input")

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
            m3.metric("Rating", rating)

            pwd_bytes = sample_pwd.encode("utf-8")
            md5_hex = hashlib.md5(pwd_bytes).hexdigest()
            sha1_hex = hashlib.sha1(pwd_bytes).hexdigest()
            sha256_hex = hashlib.sha256(pwd_bytes).hexdigest()
            salt_hex = secrets.token_hex(8)
            pbkdf2_hex = hashlib.pbkdf2_hmac(
                "sha256", pwd_bytes, salt_hex.encode("utf-8"), 600_000
            ).hex()

            st.markdown("**Generated Hashes**")
            st.code(
                f"MD5 (Unsalted):     {md5_hex}\n"
                f"SHA-1 (Unsalted):   {sha1_hex}\n"
                f"SHA-256 (Unsalted): {sha256_hex}\n"
                f"PBKDF2-SHA256:      pbkdf2:sha256:600000${salt_hex}${pbkdf2_hex[:32]}...",
                language="text",
            )

            keyspace_half = 0.5 * (2.0 ** entropy)
            benchmarks = [
                ("MD5 (Unsalted)",             1.64e11,           "Non-Compliant"),
                ("SHA-1 (Unsalted)",           5.00e10,           "Non-Compliant"),
                ("SHA-256 (Unsalted)",         2.20e10,           "Non-Compliant"),
                ("PBKDF2-SHA256 (600K iters)", 1.00e10 / 600_000, "OWASP Compliant"),
                ("bcrypt (cost = 12)",         1.80e5 / (2 ** 7), "OWASP Compliant"),
                ("Argon2id (19 MiB)",          1.50e4,            "OWASP Recommended"),
            ]
            comp_rows = [
                {
                    "Algorithm": name,
                    "Est. Offline GPU Crack Time": format_duration(keyspace_half / speed),
                    "Status": status,
                }
                for name, speed, status in benchmarks
            ]
            st.markdown("**Offline GPU Crack Time Comparison**")
            st.dataframe(pd.DataFrame(comp_rows), use_container_width=True, hide_index=True)

    with check_col:
        st.subheader("Hash Format & Risk Checker")
        st.caption("Paste a hash string or select a sample to check its algorithm and security level.")

        presets = {
            "Custom Input": "",
            "MD5 Sample": "5f4dcc3b5aa765d61d8327deb882cf99",
            "SHA-256 Sample": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "bcrypt Cost 8 Sample": "$2b$08$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
            "bcrypt Cost 12 Sample": "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
            "Argon2id Sample": "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        }
        selected_preset = st.selectbox("Sample Hashes", list(presets.keys()))
        hash_input = st.text_area(
            "Hash String",
            value=presets[selected_preset],
            height=90,
            placeholder="Paste MD5, SHA-1, SHA-256, PBKDF2, bcrypt, or Argon2id hash...",
        )

        if hash_input.strip():
            result = analyze_hash_string(hash_input)
            msg = f"**{result['verdict']}** - Detected: `{result['algo']}`"
            if result["level"] == "success":
                st.success(msg)
            elif result["level"] == "warning":
                st.warning(msg)
            elif result["level"] == "error":
                st.error(msg)
            else:
                st.info(msg)

            st.markdown(f"**Details:** {result['detail']}")
            st.markdown(f"**Suggestion:** {result['fix']}")