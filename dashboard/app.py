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


df = load_data()

st.title("🔐 Password Hash Strength Assessment Dashboard")
st.caption("OWASP / NIST Enterprise Credential Audit — 100K Synthetic Accounts")

tab1, tab2, tab3 = st.tabs([
    "1. Executive Security Overview",
    "2. Algorithm & Rule Analysis",
    "3. Vulnerable Accounts Audit",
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
