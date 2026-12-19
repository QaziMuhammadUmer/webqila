-- =============================================================================
-- WebQila — Simplified MySQL HeatWave Schema (Pure MySQL 8.0+/8.4 DDL)
-- 14 cohesive tables focused strictly on WebQila scanning, remediation & admin config.
-- Preserves separate academic 27-table architecture docs under docs/.
-- =============================================================================

CREATE DATABASE IF NOT EXISTS `webqila`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_0900_ai_ci;

USE `webqila`;

-- 1. organizations
CREATE TABLE `organizations` (
  `organization_id`   BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `organization_name` VARCHAR(150)    NOT NULL,
  `slug`              VARCHAR(100)    NOT NULL,
  `contact_email`     VARCHAR(255)    NOT NULL,
  `is_active`         TINYINT(1)      NOT NULL DEFAULT 1,
  `created_at`        DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`organization_id`),
  UNIQUE KEY `uq_orgs_slug` (`slug`),
  CONSTRAINT `chk_orgs_active` CHECK (`is_active` IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 2. user_roles
CREATE TABLE `user_roles` (
  `role_id`               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `role_code`             VARCHAR(40)     NOT NULL,
  `role_name`             VARCHAR(80)     NOT NULL,
  `can_manage_org`        TINYINT(1)      NOT NULL DEFAULT 0,
  `can_authorize_targets` TINYINT(1)      NOT NULL DEFAULT 0,
  `can_launch_scans`      TINYINT(1)      NOT NULL DEFAULT 0,
  `can_manage_vulns`      TINYINT(1)      NOT NULL DEFAULT 0,
  `can_view_audit_logs`   TINYINT(1)      NOT NULL DEFAULT 0,
  `created_at`            DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`role_id`),
  UNIQUE KEY `uq_roles_code` (`role_code`),
  CONSTRAINT `chk_roles_code` CHECK (`role_code` IN ('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER', 'AUDITOR', 'VIEWER'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 3. users
CREATE TABLE `users` (
  `user_id`           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `email`             VARCHAR(255)    NOT NULL,
  `full_name`         VARCHAR(150)    NOT NULL,
  `password_hash`     VARCHAR(255)    NOT NULL,
  `is_active`         TINYINT(1)      NOT NULL DEFAULT 1,
  `account_status`    VARCHAR(20)     NOT NULL DEFAULT 'ACTIVE',
  `is_platform_admin` TINYINT(1)      NOT NULL DEFAULT 0,
  `last_login_at`     DATETIME(6)     NULL,
  `created_at`        DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`user_id`),
  UNIQUE KEY `uq_users_email` (`email`),
  CONSTRAINT `chk_users_active` CHECK (`is_active` IN (0, 1)),
  CONSTRAINT `chk_users_status` CHECK (`account_status` IN ('ACTIVE', 'SUSPENDED', 'DEACTIVATED')),
  CONSTRAINT `chk_users_platform_admin` CHECK (`is_platform_admin` IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 4. organization_memberships
CREATE TABLE `organization_memberships` (
  `membership_id`     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `organization_id`   BIGINT UNSIGNED NOT NULL,
  `user_id`           BIGINT UNSIGNED NOT NULL,
  `role_id`           BIGINT UNSIGNED NOT NULL,
  `membership_status` VARCHAR(20)     NOT NULL DEFAULT 'ACTIVE',
  `joined_at`         DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`membership_id`),
  UNIQUE KEY `uq_org_mem_pair` (`organization_id`, `user_id`),
  CONSTRAINT `fk_mem_org`  FOREIGN KEY (`organization_id`) REFERENCES `organizations` (`organization_id`) ON DELETE CASCADE,
  CONSTRAINT `fk_mem_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`) ON DELETE CASCADE,
  CONSTRAINT `fk_mem_role` FOREIGN KEY (`role_id`) REFERENCES `user_roles` (`role_id`) ON DELETE RESTRICT,
  CONSTRAINT `chk_mem_status` CHECK (`membership_status` IN ('ACTIVE', 'INVITED', 'SUSPENDED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 5. targets (authorized web targets with SSRF & scope controls)
CREATE TABLE `targets` (
  `target_id`             BIGINT UNSIGNED   NOT NULL AUTO_INCREMENT,
  `organization_id`       BIGINT UNSIGNED   NOT NULL,
  `owner_user_id`         BIGINT UNSIGNED   NOT NULL,
  `authorized_by_user_id` BIGINT UNSIGNED   NOT NULL,
  `target_name`           VARCHAR(150)      NOT NULL,
  `base_url`              VARCHAR(512)      NOT NULL,
  `normalized_host`       VARCHAR(255)      NOT NULL,
  `port`                  SMALLINT UNSIGNED NOT NULL DEFAULT 443,
  `protocol`              VARCHAR(10)       NOT NULL DEFAULT 'HTTPS',
  `environment`           VARCHAR(20)       NOT NULL DEFAULT 'STAGING',
  `scope_pattern`         VARCHAR(255)      NOT NULL DEFAULT '/*',
  `verification_method`   VARCHAR(30)       NOT NULL DEFAULT 'MANUAL_APPROVAL',
  `authorization_status`  VARCHAR(20)       NOT NULL DEFAULT 'PENDING',
  `allow_private_ip`      TINYINT(1)        NOT NULL DEFAULT 0,
  `max_requests_per_sec`  SMALLINT UNSIGNED NOT NULL DEFAULT 5,
  `authorized_at`         DATETIME(6)       NULL,
  `expires_at`            DATETIME(6)       NULL,
  `notes`                 TEXT              NULL,
  `created_at`            DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`target_id`),
  UNIQUE KEY `uq_targets_org_scope` (`organization_id`, `protocol`, `normalized_host`, `port`, `scope_pattern`),
  KEY `idx_targets_auth_status` (`authorization_status`),
  KEY `idx_targets_owner` (`owner_user_id`),
  CONSTRAINT `fk_targets_org`   FOREIGN KEY (`organization_id`) REFERENCES `organizations` (`organization_id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_targets_owner` FOREIGN KEY (`owner_user_id`) REFERENCES `users` (`user_id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_targets_user`  FOREIGN KEY (`authorized_by_user_id`) REFERENCES `users` (`user_id`) ON DELETE RESTRICT,
  CONSTRAINT `chk_targets_proto` CHECK (`protocol` IN ('HTTP', 'HTTPS')),
  CONSTRAINT `chk_targets_env` CHECK (`environment` IN ('LAB', 'DEVELOPMENT', 'STAGING', 'PRODUCTION')),
  CONSTRAINT `chk_targets_auth` CHECK (`authorization_status` IN ('PENDING', 'AUTHORIZED', 'EXPIRED', 'REVOKED')),
  CONSTRAINT `chk_targets_rps` CHECK (`max_requests_per_sec` BETWEEN 1 AND 50),
  CONSTRAINT `chk_targets_priv` CHECK (`allow_private_ip` IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 6. scans (WebQila scan job history)
CREATE TABLE `scans` (
  `scan_id`              BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT,
  `target_id`            BIGINT UNSIGNED  NOT NULL,
  `triggered_by_user_id` BIGINT UNSIGNED  NOT NULL,
  `scan_profile`         VARCHAR(25)      NOT NULL DEFAULT 'STANDARD',
  `enabled_checks`       JSON             NOT NULL,
  `scan_status`          VARCHAR(20)      NOT NULL DEFAULT 'QUEUED',
  `progress_percent`     TINYINT UNSIGNED NOT NULL DEFAULT 0,
  `max_pages`            INT UNSIGNED     NOT NULL DEFAULT 100,
  `endpoints_discovered` INT UNSIGNED     NOT NULL DEFAULT 0,
  `vulns_found`          INT UNSIGNED     NOT NULL DEFAULT 0,
  `is_demo_result`       TINYINT(1)       NOT NULL DEFAULT 0,
  `queued_at`            DATETIME(6)      NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  `started_at`           DATETIME(6)      NULL,
  `completed_at`         DATETIME(6)      NULL,
  `error_summary`        TEXT             NULL,
  PRIMARY KEY (`scan_id`),
  KEY `idx_scans_target_queued` (`target_id`, `queued_at`),
  KEY `idx_scans_status` (`scan_status`),
  CONSTRAINT `fk_scans_target` FOREIGN KEY (`target_id`) REFERENCES `targets` (`target_id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_scans_user`   FOREIGN KEY (`triggered_by_user_id`) REFERENCES `users` (`user_id`) ON DELETE RESTRICT,
  CONSTRAINT `chk_scans_profile` CHECK (`scan_profile` IN ('PASSIVE', 'SAFE_ACTIVE', 'STANDARD', 'RETEST', 'FULL')),
  CONSTRAINT `chk_scans_status` CHECK (`scan_status` IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED')),
  CONSTRAINT `chk_scans_progress` CHECK (`progress_percent` BETWEEN 0 AND 100),
  CONSTRAINT `chk_scans_demo` CHECK (`is_demo_result` IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 7. endpoints (discovered URLs per target)
CREATE TABLE `endpoints` (
  `endpoint_id`       BIGINT UNSIGNED   NOT NULL AUTO_INCREMENT,
  `target_id`         BIGINT UNSIGNED   NOT NULL,
  `last_scan_id`      BIGINT UNSIGNED   NULL,
  `http_method`       VARCHAR(10)       NOT NULL,
  `normalized_path`   VARCHAR(512)      NOT NULL,
  `full_url`          VARCHAR(1024)     NOT NULL,
  `endpoint_hash`     CHAR(64)          NOT NULL,
  `last_http_status`  SMALLINT UNSIGNED NULL,
  `content_type`      VARCHAR(120)      NULL,
  `first_seen_at`     DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  `last_seen_at`      DATETIME(6)       NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`endpoint_id`),
  UNIQUE KEY `uq_endpoints_target_hash` (`target_id`, `endpoint_hash`),
  CONSTRAINT `fk_ep_target` FOREIGN KEY (`target_id`) REFERENCES `targets` (`target_id`) ON DELETE CASCADE,
  CONSTRAINT `fk_ep_scan`   FOREIGN KEY (`last_scan_id`) REFERENCES `scans` (`scan_id`) ON DELETE SET NULL,
  CONSTRAINT `chk_ep_method` CHECK (`http_method` IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 8. scan_tests (catalog of WebQila detector modules)
CREATE TABLE `scan_tests` (
  `test_id`              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `detector_code`        VARCHAR(40)     NOT NULL,
  `category`             VARCHAR(40)     NOT NULL,
  `test_name`            VARCHAR(150)    NOT NULL,
  `default_severity`     VARCHAR(15)     NOT NULL,
  `is_enabled`           TINYINT(1)      NOT NULL DEFAULT 1,
  `remediation_template` TEXT            NOT NULL,
  PRIMARY KEY (`test_id`),
  UNIQUE KEY `uq_scan_tests_code` (`detector_code`),
  CONSTRAINT `chk_tests_sev` CHECK (`default_severity` IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
  CONSTRAINT `chk_tests_cat` CHECK (`category` IN (
    'SQL_INJECTION', 'XSS', 'AUTH_WEAKNESS', 'ACCESS_CONTROL_IDOR',
    'CSRF', 'SECURITY_HEADERS_COOKIES', 'PATH_TRAVERSAL', 'FILE_UPLOAD',
    'INFO_DISCLOSURE', 'EXTERNAL_ZAP', 'EXTERNAL_NUCLEI'
  ))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 9. test_executions (per-scan detector run log)
CREATE TABLE `test_executions` (
  `execution_id`     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `scan_id`          BIGINT UNSIGNED NOT NULL,
  `test_id`          BIGINT UNSIGNED NOT NULL,
  `endpoint_id`      BIGINT UNSIGNED NULL,
  `execution_status` VARCHAR(20)     NOT NULL,
  `duration_ms`      INT UNSIGNED    NULL,
  `error_detail`     VARCHAR(512)    NULL,
  `executed_at`      DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`execution_id`),
  KEY `idx_exec_scan` (`scan_id`),
  CONSTRAINT `fk_exec_scan` FOREIGN KEY (`scan_id`) REFERENCES `scans` (`scan_id`) ON DELETE CASCADE,
  CONSTRAINT `fk_exec_test` FOREIGN KEY (`test_id`) REFERENCES `scan_tests` (`test_id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_exec_ep`   FOREIGN KEY (`endpoint_id`) REFERENCES `endpoints` (`endpoint_id`) ON DELETE SET NULL,
  CONSTRAINT `chk_exec_status` CHECK (`execution_status` IN ('PASSED', 'VULNERABLE', 'SKIPPED', 'ERROR'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 10. vulnerabilities (deduplicated WebQila findings)
CREATE TABLE `vulnerabilities` (
  `vulnerability_id`     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `target_id`            BIGINT UNSIGNED NOT NULL,
  `test_id`              BIGINT UNSIGNED NOT NULL,
  `endpoint_id`          BIGINT UNSIGNED NULL,
  `last_scan_id`         BIGINT UNSIGNED NULL,
  `fingerprint`          CHAR(64)        NOT NULL,
  `title`                VARCHAR(255)    NOT NULL,
  `description`          TEXT            NOT NULL,
  `severity`             VARCHAR(15)     NOT NULL,
  `confidence_score`     DECIMAL(5,2)    NOT NULL DEFAULT 0.80,
  `status`               VARCHAR(25)     NOT NULL DEFAULT 'OPEN',
  `occurrence_count`     INT UNSIGNED    NOT NULL DEFAULT 1,
  `remediation_guidance` TEXT            NOT NULL,
  `first_detected_at`    DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  `last_detected_at`     DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  `resolved_at`          DATETIME(6)     NULL,
  PRIMARY KEY (`vulnerability_id`),
  UNIQUE KEY `uq_vulns_target_fp` (`target_id`, `fingerprint`),
  KEY `idx_vulns_sev_status` (`severity`, `status`),
  CONSTRAINT `fk_vuln_target`   FOREIGN KEY (`target_id`) REFERENCES `targets` (`target_id`) ON DELETE CASCADE,
  CONSTRAINT `fk_vuln_test`     FOREIGN KEY (`test_id`) REFERENCES `scan_tests` (`test_id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_vuln_endpoint` FOREIGN KEY (`endpoint_id`) REFERENCES `endpoints` (`endpoint_id`) ON DELETE SET NULL,
  CONSTRAINT `fk_vuln_scan`     FOREIGN KEY (`last_scan_id`) REFERENCES `scans` (`scan_id`) ON DELETE SET NULL,
  CONSTRAINT `chk_vuln_sev` CHECK (`severity` IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
  CONSTRAINT `chk_vuln_conf` CHECK (`confidence_score` BETWEEN 0.00 AND 1.00),
  CONSTRAINT `chk_vuln_status` CHECK (`status` IN (
    'OPEN', 'IN_PROGRESS', 'PENDING_RETEST', 'FIXED', 'REOPENED', 'ACCEPTED_RISK', 'FALSE_POSITIVE'
  ))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 11. evidence (sanitized HTTP snippets & header diffs)
CREATE TABLE `evidence` (
  `evidence_id`       BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `vulnerability_id`  BIGINT UNSIGNED NOT NULL,
  `evidence_type`     VARCHAR(30)     NOT NULL,
  `title`             VARCHAR(180)    NOT NULL,
  `content_sanitized` MEDIUMTEXT      NOT NULL,
  `content_hash`      CHAR(64)        NOT NULL,
  `captured_at`       DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`evidence_id`),
  KEY `idx_evidence_vuln` (`vulnerability_id`),
  CONSTRAINT `fk_ev_vuln` FOREIGN KEY (`vulnerability_id`) REFERENCES `vulnerabilities` (`vulnerability_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 12. remediation_tasks
CREATE TABLE `remediation_tasks` (
  `task_id`             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `vulnerability_id`    BIGINT UNSIGNED NOT NULL,
  `assigned_to_user_id` BIGINT UNSIGNED NULL,
  `created_by_user_id`  BIGINT UNSIGNED NOT NULL,
  `title`               VARCHAR(200)    NOT NULL,
  `priority`            VARCHAR(15)     NOT NULL DEFAULT 'MEDIUM',
  `task_status`         VARCHAR(25)     NOT NULL DEFAULT 'OPEN',
  `due_date`            DATE            NULL,
  `resolution_notes`    TEXT            NULL,
  `completed_at`        DATETIME(6)     NULL,
  `created_at`          DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`task_id`),
  KEY `idx_rem_status` (`task_status`),
  CONSTRAINT `fk_rem_vuln`    FOREIGN KEY (`vulnerability_id`) REFERENCES `vulnerabilities` (`vulnerability_id`) ON DELETE CASCADE,
  CONSTRAINT `fk_rem_assign`  FOREIGN KEY (`assigned_to_user_id`) REFERENCES `users` (`user_id`) ON DELETE SET NULL,
  CONSTRAINT `fk_rem_creator` FOREIGN KEY (`created_by_user_id`) REFERENCES `users` (`user_id`) ON DELETE RESTRICT,
  CONSTRAINT `chk_rem_prio` CHECK (`priority` IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  CONSTRAINT `chk_rem_status` CHECK (`task_status` IN ('OPEN', 'IN_PROGRESS', 'READY_FOR_RETEST', 'VERIFIED_FIXED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 13. audit_logs
CREATE TABLE `audit_logs` (
  `audit_log_id`    BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `organization_id` BIGINT UNSIGNED NULL,
  `actor_user_id`   BIGINT UNSIGNED NULL,
  `action_type`     VARCHAR(60)     NOT NULL,
  `entity_type`     VARCHAR(50)     NOT NULL,
  `entity_id`       BIGINT UNSIGNED NULL,
  `outcome`         VARCHAR(15)     NOT NULL DEFAULT 'SUCCESS',
  `source_ip`       VARCHAR(45)     NULL,
  `details_json`    JSON            NULL,
  `created_at`      DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`audit_log_id`),
  KEY `idx_audit_org_created` (`organization_id`, `created_at`),
  CONSTRAINT `fk_audit_org`  FOREIGN KEY (`organization_id`) REFERENCES `organizations` (`organization_id`) ON DELETE SET NULL,
  CONSTRAINT `fk_audit_user` FOREIGN KEY (`actor_user_id`) REFERENCES `users` (`user_id`) ON DELETE SET NULL,
  CONSTRAINT `chk_audit_outcome` CHECK (`outcome` IN ('SUCCESS', 'DENIED', 'FAILURE'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 14. system_settings (scanner limits & platform security settings)
CREATE TABLE `system_settings` (
  `setting_key`        VARCHAR(80)     NOT NULL,
  `setting_value`      JSON            NOT NULL,
  `description`        VARCHAR(255)    NOT NULL,
  `updated_by_user_id` BIGINT UNSIGNED NULL,
  `updated_at`         DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`setting_key`),
  CONSTRAINT `fk_settings_user` FOREIGN KEY (`updated_by_user_id`) REFERENCES `users` (`user_id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Views
CREATE OR REPLACE VIEW `v_scan_summary` AS
SELECT
  s.`scan_id`,
  t.`organization_id`,
  s.`target_id`,
  t.`target_name`,
  s.`scan_profile`,
  s.`scan_status`,
  s.`endpoints_discovered`,
  s.`vulns_found`,
  TIMESTAMPDIFF(SECOND, s.`started_at`, s.`completed_at`) AS `duration_seconds`,
  s.`queued_at`
FROM `scans` s
INNER JOIN `targets` t ON t.`target_id` = s.`target_id`;

CREATE OR REPLACE VIEW `v_vulnerability_summary` AS
SELECT
  v.`vulnerability_id`,
  t.`organization_id`,
  t.`target_name`,
  st.`detector_code`,
  st.`category`,
  v.`title`,
  v.`severity`,
  v.`status`,
  v.`occurrence_count`,
  e.`http_method`,
  e.`normalized_path`,
  v.`last_detected_at`
FROM `vulnerabilities` v
INNER JOIN `targets` t ON t.`target_id` = v.`target_id`
INNER JOIN `scan_tests` st ON st.`test_id` = v.`test_id`
LEFT JOIN `endpoints` e ON e.`endpoint_id` = v.`endpoint_id`;
