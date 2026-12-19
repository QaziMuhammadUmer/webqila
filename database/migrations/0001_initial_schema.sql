-- =============================================================================
-- Migration 0001 UP — WebQila Initial Schema (MySQL HeatWave 8.0 / 8.4)
-- Tracks migration version explicitly via schema_migrations table.
-- Execute from repository root:
--   mysql --ssl-mode=VERIFY_IDENTITY --ssl-ca=/etc/webqila/oci-mysql-ca.pem \
--     -h <host> -u <admin> -p webqila < database/migrations/0001_initial_schema.sql
-- =============================================================================

SOURCE database/schema/001_webqila_mysql_heatwave.sql;

USE `webqila`;

CREATE TABLE IF NOT EXISTS `schema_migrations` (
  `version`    VARCHAR(32)  NOT NULL,
  `checksum`   VARCHAR(128) NOT NULL,
  `applied_at` DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (`version`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

INSERT INTO `schema_migrations` (`version`, `checksum`)
VALUES ('0001_initial_schema', 'webqila-v1.0-14tables-2views-rbac')
ON DUPLICATE KEY UPDATE `checksum` = VALUES(`checksum`);
