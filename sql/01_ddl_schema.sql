CREATE TABLE DIM_HASH_ALGO (
    algo_id                 VARCHAR2(10) PRIMARY KEY,
    algo_name               VARCHAR2(30) NOT NULL,
    algo_family             VARCHAR2(30),
    owasp_status            VARCHAR2(30),
    gpu_base_hashes_per_sec NUMBER
);

CREATE TABLE DIM_APPLICATION (
    app_id           VARCHAR2(10) PRIMARY KEY,
    app_name         VARCHAR2(50) NOT NULL,
    department       VARCHAR2(40),
    environment_tier VARCHAR2(20)
);

CREATE TABLE FACT_HASH_AUDIT (
    audit_id              VARCHAR2(15) PRIMARY KEY,
    account_id            VARCHAR2(15) NOT NULL,
    app_id                VARCHAR2(10) REFERENCES DIM_APPLICATION(app_id),
    algo_id               VARCHAR2(10) REFERENCES DIM_HASH_ALGO(algo_id),
    hash_digest           VARCHAR2(64) NOT NULL,
    is_salted             NUMBER(1),
    work_factor           NUMBER(10),
    entropy_bits          NUMBER(6,2),
    est_crack_seconds     NUMBER(16,2),
    is_privileged         NUMBER(1),
    days_since_rotation   NUMBER(5),
    last_rotated_ts       TIMESTAMP,
    triggered_rules       VARCHAR2(120),
    is_vulnerable         NUMBER(1)
);
