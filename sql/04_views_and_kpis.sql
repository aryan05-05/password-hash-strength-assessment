CREATE OR REPLACE VIEW VW_SECURITY_EXECUTIVE_KPIS AS
SELECT
    COUNT(*) AS total_accounts,
    SUM(is_vulnerable) AS vulnerable_hashes,
    ROUND((1 - SUM(is_vulnerable) / COUNT(*)) * 100, 2) AS owasp_compliance_pct,
    ROUND(SUM(CASE WHEN is_salted = 0 THEN 1 ELSE 0 END) * 100.0 / COUNT(*), 2) AS unsalted_rate_pct,
    SUM(CASE WHEN is_privileged = 1 AND is_vulnerable = 1 THEN 1 ELSE 0 END) AS critical_admin_risk
FROM FACT_HASH_AUDIT;

CREATE OR REPLACE VIEW VW_RULE_PERFORMANCE AS
SELECT
    triggered_rules,
    COUNT(*) AS account_count,
    SUM(is_privileged) AS privileged_exposed,
    ROUND(AVG(entropy_bits), 2) AS avg_entropy_bits
FROM FACT_HASH_AUDIT
GROUP BY triggered_rules
ORDER BY account_count DESC;
