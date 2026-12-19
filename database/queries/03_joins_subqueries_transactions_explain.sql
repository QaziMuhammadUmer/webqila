-- =============================================================================
-- WebQila — SQL Operations & Query Plan Catalogue
-- Covers DDL, DML, CRUD, INNER/LEFT/RIGHT/Self JOIN, Subqueries, Transactions & EXPLAIN.
-- =============================================================================

USE `webfusion`;

-- 1. CRUD Demonstration: Applications
INSERT INTO `applications` (`organization_id`, `created_by_user_id`, `application_name`, `app_code`, `environment`, `criticality`)
VALUES (1, 1, 'Demo Temp App', 'DEMO-TMP', 'LAB', 'LOW');

SELECT `application_id`, `application_name`, `app_code`, `environment`, `criticality`
FROM `applications` WHERE `app_code` = 'DEMO-TMP';

UPDATE `applications` SET `criticality` = 'MEDIUM', `description` = 'Updated via CRUD demo'
WHERE `app_code` = 'DEMO-TMP';

DELETE FROM `applications` WHERE `app_code` = 'DEMO-TMP';

-- 2. RIGHT JOIN Demonstration: Ensure every RBAC role appears even with zero members
SELECT r.role_code, r.role_name, COUNT(m.membership_id) AS member_count
FROM `organization_memberships` m
RIGHT JOIN `user_roles` r ON r.role_id = m.role_id
GROUP BY r.role_code, r.role_name
ORDER BY member_count DESC;

-- 3. Multi-Table Cross-Layer JOIN: JS Asset -> Endpoint -> Finding -> Detector
SELECT
  js.asset_url,
  jse.reference_type,
  ep.http_method,
  ep.normalized_path,
  f.title AS finding_title,
  f.severity,
  tc.scanner_engine
FROM `js_assets` js
INNER JOIN `js_asset_endpoints` jse ON jse.js_asset_id = js.js_asset_id
INNER JOIN `endpoints` ep ON ep.endpoint_id = jse.endpoint_id
INNER JOIN `finding_endpoints` fe ON fe.endpoint_id = ep.endpoint_id
INNER JOIN `findings` f ON f.finding_id = fe.finding_id
INNER JOIN `test_cases` tc ON tc.test_case_id = f.test_case_id
ORDER BY f.risk_score DESC;

-- 4. Self-JOIN Demonstration: Finding Correlation Graph
SELECT
  f1.finding_id AS source_id, f1.title AS source_title,
  fr.relationship_type, fr.confidence_score,
  f2.finding_id AS target_id, f2.title AS target_title
FROM `finding_relationships` fr
INNER JOIN `findings` f1 ON f1.finding_id = fr.source_finding_id
INNER JOIN `findings` f2 ON f2.finding_id = fr.target_finding_id
ORDER BY fr.confidence_score DESC;

-- 5. Nested Subquery with IN: Applications that have at least one CRITICAL or HIGH finding
SELECT a.application_id, a.application_name
FROM `applications` a
WHERE a.application_id IN (
  SELECT DISTINCT f.application_id FROM `findings` f WHERE f.severity IN ('CRITICAL', 'HIGH')
);

-- 6. Transaction Rollback Demonstration (Safe Atomic Test)
START TRANSACTION;
  INSERT INTO `audit_logs` (`action_type`, `entity_type`, `outcome`, `details_json`)
  VALUES ('TX_ROLLBACK_TEST', 'audit_logs', 'SUCCESS', JSON_OBJECT('note', 'should be reverted'));
ROLLBACK;

-- 7. EXPLAIN Query-Plan Analysis Targets (run on live MySQL HeatWave with seed/bench rows)
EXPLAIN SELECT * FROM `findings`
WHERE `application_id` = 1 AND `severity` = 'CRITICAL' AND `finding_status` = 'OPEN';

EXPLAIN SELECT * FROM `endpoints`
WHERE `application_id` = 1 AND `endpoint_hash` = REPEAT('a', 64);

EXPLAIN SELECT * FROM `scan_jobs`
WHERE `application_id` = 1 ORDER BY `queued_at` DESC LIMIT 20;
