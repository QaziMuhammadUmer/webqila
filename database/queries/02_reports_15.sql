-- =============================================================================
-- WebQila — 10 Focused SQL Reports (MySQL HeatWave Compatible)
-- =============================================================================

USE `webqila`;

-- 01. Total scans per target
SELECT t.`target_name`, t.`environment`, COUNT(s.`scan_id`) AS `total_scans`
FROM `targets` t
LEFT JOIN `scans` s ON s.`target_id` = t.`target_id`
GROUP BY t.`target_id`, t.`target_name`, t.`environment`
ORDER BY `total_scans` DESC;

-- 02. Vulnerabilities grouped by severity
SELECT `severity`, COUNT(*) AS `vuln_count`
FROM `vulnerabilities`
GROUP BY `severity`
ORDER BY FIELD(`severity`, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO');

-- 03. Vulnerabilities grouped by category
SELECT st.`category`, COUNT(v.`vulnerability_id`) AS `vuln_count`
FROM `vulnerabilities` v
INNER JOIN `scan_tests` st ON st.`test_id` = v.`test_id`
GROUP BY st.`category`
ORDER BY `vuln_count` DESC;

-- 04. Critical and High open vulnerabilities
SELECT t.`target_name`, v.`title`, v.`severity`, v.`status`, e.`normalized_path`
FROM `vulnerabilities` v
INNER JOIN `targets` t ON t.`target_id` = v.`target_id`
LEFT JOIN `endpoints` e ON e.`endpoint_id` = v.`endpoint_id`
WHERE v.`severity` IN ('CRITICAL', 'HIGH')
  AND v.`status` NOT IN ('FIXED', 'FALSE_POSITIVE', 'ACCEPTED_RISK')
ORDER BY FIELD(v.`severity`, 'CRITICAL', 'HIGH'), v.`last_detected_at` DESC;

-- 05. Most vulnerable discovered endpoints
SELECT e.`http_method`, e.`normalized_path`, COUNT(v.`vulnerability_id`) AS `vuln_count`
FROM `endpoints` e
INNER JOIN `vulnerabilities` v ON v.`endpoint_id` = e.`endpoint_id`
GROUP BY e.`endpoint_id`, e.`http_method`, e.`normalized_path`
ORDER BY `vuln_count` DESC
LIMIT 10;

-- 06. Authorized targets with no completed scans
SELECT t.`target_name`, t.`base_url`, t.`environment`
FROM `targets` t
WHERE t.`authorization_status` = 'AUTHORIZED'
  AND NOT EXISTS (
    SELECT 1 FROM `scans` s WHERE s.`target_id` = t.`target_id` AND s.`scan_status` = 'COMPLETED'
  );

-- 07. Open remediation tasks
SELECT rt.`task_id`, rt.`title`, rt.`priority`, rt.`task_status`, u.`full_name` AS `assigned_to`, rt.`due_date`
FROM `remediation_tasks` rt
LEFT JOIN `users` u ON u.`user_id` = rt.`assigned_to_user_id`
WHERE rt.`task_status` IN ('OPEN', 'IN_PROGRESS', 'READY_FOR_RETEST')
ORDER BY FIELD(rt.`priority`, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'), rt.`due_date` ASC;

-- 08. Average scan duration by profile
SELECT `scan_profile`, COUNT(*) AS `completed_scans`, ROUND(AVG(`duration_seconds`), 1) AS `avg_duration_sec`
FROM `v_scan_summary`
WHERE `scan_status` = 'COMPLETED' AND `duration_seconds` IS NOT NULL
GROUP BY `scan_profile`;

-- 09. Fixed vs unresolved vulnerabilities by target
SELECT
  t.`target_name`,
  SUM(CASE WHEN v.`status` = 'FIXED' THEN 1 ELSE 0 END) AS `fixed_count`,
  SUM(CASE WHEN v.`status` NOT IN ('FIXED', 'FALSE_POSITIVE', 'ACCEPTED_RISK') THEN 1 ELSE 0 END) AS `unresolved_count`
FROM `targets` t
LEFT JOIN `vulnerabilities` v ON v.`target_id` = t.`target_id`
GROUP BY t.`target_id`, t.`target_name`;

-- 10. Monthly scan activity
SELECT
  DATE_FORMAT(`queued_at`, '%Y-%m') AS `scan_month`,
  COUNT(*) AS `total_scans`,
  SUM(CASE WHEN `scan_status` = 'COMPLETED' THEN 1 ELSE 0 END) AS `completed_scans`,
  SUM(CASE WHEN `scan_status` = 'FAILED' THEN 1 ELSE 0 END) AS `failed_scans`
FROM `scans`
GROUP BY DATE_FORMAT(`queued_at`, '%Y-%m')
ORDER BY `scan_month` ASC;
