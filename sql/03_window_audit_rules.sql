WITH hash_clusters AS (
    SELECT
        f.audit_id, f.account_id, a.app_name, h.algo_name, f.hash_digest, f.is_salted,
        COUNT(*) OVER (PARTITION BY f.hash_digest) AS identical_hash_accounts
    FROM FACT_HASH_AUDIT f
    JOIN DIM_APPLICATION a ON f.app_id = a.app_id
    JOIN DIM_HASH_ALGO h   ON f.algo_id = h.algo_id
)
SELECT * FROM hash_clusters
WHERE is_salted = 0 AND identical_hash_accounts > 1
ORDER BY identical_hash_accounts DESC, account_id;

SELECT
    a.department, a.app_name,
    COUNT(*) AS total_accounts,
    SUM(f.is_vulnerable) AS vulnerable_accounts,
    ROUND(SUM(f.is_vulnerable) * 100.0 / COUNT(*), 2) AS vulnerability_pct,
    DENSE_RANK() OVER (ORDER BY SUM(f.is_vulnerable) DESC) AS risk_rank
FROM FACT_HASH_AUDIT f
JOIN DIM_APPLICATION a ON f.app_id = a.app_id
GROUP BY a.department, a.app_name;
