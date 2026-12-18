-- MySQL 8.0+; initialize a NEW empty AIMMS database selected by the operator.
-- No DROP, DELETE, database creation, or credential changes.
-- Do not apply to a legacy populated database: back up and migrate separately.
CREATE TABLE IF NOT EXISTS events (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 event_type VARCHAR(32) NOT NULL,
 source_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 username VARCHAR(128), message VARCHAR(2048),
 created_at DATETIME NOT NULL,
 INDEX events_window (created_at,event_type,source_ip)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS network_events (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 source_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 dest_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 port SMALLINT UNSIGNED NOT NULL, protocol VARCHAR(3) NOT NULL,
 `timestamp` DATETIME NOT NULL, packet_length INT UNSIGNED NULL, connection_attempt BOOLEAN NULL,
 INDEX network_window (`timestamp`,source_ip,dest_ip,port)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS incidents (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 source_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 rule_type VARCHAR(32) NOT NULL, detail VARCHAR(255) NOT NULL,
 window_start DATETIME NOT NULL, detected_at DATETIME NOT NULL,
 UNIQUE KEY incident_window (source_ip,rule_type,window_start),
 INDEX incident_recent (detected_at,source_ip)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS user_profiles (
 source_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 avg_login_attempts DOUBLE NOT NULL DEFAULT 0, total_observations INT UNSIGNED NOT NULL DEFAULT 0,
 avg_ports_per_min DOUBLE NOT NULL DEFAULT 0, net_observations INT UNSIGNED NOT NULL DEFAULT 0,
 active_hours CHAR(24) NOT NULL DEFAULT '000000000000000000000000',
 first_seen DATETIME NOT NULL, last_seen DATETIME NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS anomalies (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 source_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 anomaly_type VARCHAR(32) NOT NULL, current_value DOUBLE NOT NULL,
 baseline_value DOUBLE NOT NULL, deviation_ratio DOUBLE,
 window_start DATETIME NOT NULL, detected_at DATETIME NOT NULL,
 UNIQUE KEY anomaly_window (source_ip,anomaly_type,window_start),
 INDEX anomaly_recent (detected_at,source_ip)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS risk_scores (
 source_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 score_brute INT UNSIGNED NOT NULL, score_portscan INT UNSIGNED NOT NULL,
 score_anomaly INT UNSIGNED NOT NULL, score_odd_hour INT UNSIGNED NOT NULL,
 total_score INT UNSIGNED NOT NULL, risk_level VARCHAR(16) NOT NULL,
 last_calculated DATETIME NOT NULL, latest_evidence_at DATETIME NULL,
 INDEX risk_recent (last_calculated,total_score)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mitigations (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 source_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 action VARCHAR(32) NOT NULL, trigger_score INT UNSIGNED NULL,
 trigger_level VARCHAR(16) NULL, ban_duration_s INT UNSIGNED NULL,
 unblock_at DATETIME NULL, note VARCHAR(255), actioned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 INDEX mitigation_ip (source_ip,actioned_at)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS mitigation_previews (
 source_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 evidence_at DATETIME NOT NULL, state ENUM('ACTIVE','EXPIRED','CANCELLED') NOT NULL,
 trigger_score INT UNSIGNED NOT NULL, started_at DATETIME NOT NULL, expires_at DATETIME NOT NULL,
 updated_at DATETIME NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS traffic_summary (
 src_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 window_start DATETIME NOT NULL, packet_count BIGINT UNSIGNED NOT NULL,
 total_bytes BIGINT UNSIGNED NOT NULL, known_byte_packets BIGINT UNSIGNED NOT NULL,
 unique_ports INT UNSIGNED NOT NULL,
 PRIMARY KEY(src_ip,window_start), INDEX traffic_window(window_start)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS worker_checkpoints (
 worker_name VARCHAR(32) PRIMARY KEY, next_window DATETIME NOT NULL
) ENGINE=InnoDB;

-- Written only after every preceding table is created successfully.
CREATE TABLE IF NOT EXISTS schema_migrations (
 version INT UNSIGNED PRIMARY KEY,
 applied_at DATETIME NOT NULL
) ENGINE=InnoDB;
INSERT INTO schema_migrations(version,applied_at) VALUES (1,UTC_TIMESTAMP())
ON DUPLICATE KEY UPDATE version=version;
