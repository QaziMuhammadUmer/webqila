-- =============================================================================
-- Migration 0001 DOWN — Rollback WebQila Initial Schema (Test/Dev Only)
-- WARNING: Destructive. Never execute against production data.
-- =============================================================================

USE `webqila`;

SET FOREIGN_KEY_CHECKS = 0;

DROP VIEW IF EXISTS `v_vulnerability_summary`;
DROP VIEW IF EXISTS `v_scan_summary`;

DROP PROCEDURE IF EXISTS `sp_record_retest_result`;

DROP TABLE IF EXISTS `system_settings`;
DROP TABLE IF EXISTS `audit_logs`;
DROP TABLE IF EXISTS `remediation_tasks`;
DROP TABLE IF EXISTS `evidence`;
DROP TABLE IF EXISTS `vulnerabilities`;
DROP TABLE IF EXISTS `test_executions`;
DROP TABLE IF EXISTS `scan_tests`;
DROP TABLE IF EXISTS `endpoints`;
DROP TABLE IF EXISTS `scans`;
DROP TABLE IF EXISTS `targets`;
DROP TABLE IF EXISTS `organization_memberships`;
DROP TABLE IF EXISTS `users`;
DROP TABLE IF EXISTS `user_roles`;
DROP TABLE IF EXISTS `organizations`;
DROP TABLE IF EXISTS `schema_migrations`;

SET FOREIGN_KEY_CHECKS = 1;
