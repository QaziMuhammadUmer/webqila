-- =============================================================================
-- WebQila — MySQL HeatWave Stored Procedures (Pure MySQL SQL)
-- Atomic remediation verification transaction.
-- =============================================================================

USE `webqila`;

DELIMITER $$

DROP PROCEDURE IF EXISTS `sp_record_retest_result`$$

CREATE PROCEDURE `sp_record_retest_result`(
  IN p_vulnerability_id  BIGINT UNSIGNED,
  IN p_task_id           BIGINT UNSIGNED,
  IN p_actor_user_id     BIGINT UNSIGNED,
  IN p_outcome           VARCHAR(25),
  IN p_notes             TEXT
)
BEGIN
  DECLARE v_prev_status VARCHAR(25);
  DECLARE v_new_status  VARCHAR(25);
  DECLARE v_org_id      BIGINT UNSIGNED;
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;

  START TRANSACTION;

  SELECT v.`status`, t.`organization_id`
    INTO v_prev_status, v_org_id
  FROM `vulnerabilities` v
  INNER JOIN `targets` t ON t.`target_id` = v.`target_id`
  WHERE v.`vulnerability_id` = p_vulnerability_id
  FOR UPDATE;

  IF v_prev_status IS NULL THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Vulnerability not found.';
  END IF;

  IF p_task_id IS NOT NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM `remediation_tasks`
      WHERE `task_id` = p_task_id AND `vulnerability_id` = p_vulnerability_id
    ) THEN
      SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Remediation task does not belong to this vulnerability.';
    END IF;
  END IF;

  SET v_new_status = CASE
    WHEN p_outcome = 'FIXED' THEN 'FIXED'
    WHEN p_outcome = 'STILL_VULNERABLE' AND v_prev_status IN ('FIXED', 'PENDING_RETEST') THEN 'REOPENED'
    ELSE v_prev_status
  END;

  UPDATE `vulnerabilities`
  SET `status`      = v_new_status,
      `resolved_at` = CASE WHEN v_new_status = 'FIXED' THEN CURRENT_TIMESTAMP(6) ELSE NULL END
  WHERE `vulnerability_id` = p_vulnerability_id;

  IF p_task_id IS NOT NULL THEN
    IF p_outcome = 'FIXED' THEN
      UPDATE `remediation_tasks`
      SET `task_status` = 'VERIFIED_FIXED',
          `resolution_notes` = p_notes,
          `completed_at` = CURRENT_TIMESTAMP(6)
      WHERE `task_id` = p_task_id;
    ELSEIF p_outcome = 'STILL_VULNERABLE' THEN
      UPDATE `remediation_tasks`
      SET `task_status` = 'OPEN',
          `resolution_notes` = p_notes,
          `completed_at` = NULL
      WHERE `task_id` = p_task_id;
    END IF;
  END IF;

  INSERT INTO `audit_logs` (
    `organization_id`, `actor_user_id`, `action_type`, `entity_type`, `entity_id`, `outcome`, `details_json`
  ) VALUES (
    v_org_id,
    p_actor_user_id,
    'VULNERABILITY_RETESTED',
    'vulnerabilities',
    p_vulnerability_id,
    'SUCCESS',
    JSON_OBJECT('outcome', p_outcome, 'previous_status', v_prev_status, 'new_status', v_new_status)
  );

  COMMIT;
END$$

DELIMITER ;
