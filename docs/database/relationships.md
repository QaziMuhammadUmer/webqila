# WebFusion — Complete Foreign-Key Relationship Documentation

Every foreign-key relationship below maps 1-to-1 to `database/schema/001_webfusion_mysql_heatwave.sql`, `docs/diagrams/logical-erd.mmd`, and `docs/diagrams/physical-erd.mmd`.

| # | Constraint Name | Parent Table | Child Table | Cardinality | FK Column(s) | ON DELETE | ON UPDATE | Business Reason |
|---|---|---|---|---|---|---|---|---|
| 1 | `fk_orgmem_org` | `organizations` | `organization_memberships` | `1 : 0..N` | `organization_id` | `CASCADE` | `CASCADE` | Removing an organization removes its memberships. |
| 2 | `fk_orgmem_user` | `users` | `organization_memberships` | `1 : 0..N` | `user_id` | `CASCADE` | `CASCADE` | Removing a user removes their memberships. |
| 3 | `fk_orgmem_role` | `user_roles` | `organization_memberships` | `1 : 0..N` | `role_id` | `RESTRICT` | `CASCADE` | Prevents deleting a role still assigned to members. |
| 4 | `fk_orgmem_inviter` | `users` | `organization_memberships` | `0..1 : 0..N` | `invited_by_user_id` | `SET NULL` | `CASCADE` | Preserves membership record even if inviter leaves. |
| 5 | `fk_apps_org` | `organizations` | `applications` | `1 : 0..N` | `organization_id` | `RESTRICT` | `CASCADE` | Protects organizations with active applications from accidental deletion. |
| 6 | `fk_apps_creator` | `users` | `applications` | `0..1 : 0..N` | `created_by_user_id` | `SET NULL` | `CASCADE` | Keeps application if creator account is deleted. |
| 7 | `fk_targets_app` | `applications` | `authorized_targets` | `1 : 0..N` | `application_id` | `CASCADE` | `CASCADE` | Scope allowlist entries belong exclusively to an application. |
| 8 | `fk_targets_auth_user` | `users` | `authorized_targets` | `1 : 0..N` | `authorized_by_user_id` | `RESTRICT` | `CASCADE` | Retains accountability for who authorized a target scope. |
| 9 | `fk_scans_app` | `applications` | `scan_jobs` | `1 : 0..N` | `application_id` | `RESTRICT` | `CASCADE` | Preserves historical scan records for compliance/audit. |
| 10 | `fk_scans_target` | `authorized_targets` | `scan_jobs` | `1 : 0..N` | `target_id` | `RESTRICT` | `CASCADE` | Cannot delete a target with historical scans; revoke instead. |
| 11 | `fk_scans_user` | `users` | `scan_jobs` | `1 : 0..N` | `triggered_by_user_id` | `RESTRICT` | `CASCADE` | Preserves non-repudiation of who launched a scan. |
| 12 | `fk_modruns_scan` | `scan_jobs` | `scan_module_runs` | `1 : 1..N` | `scan_id` | `CASCADE` | `CASCADE` | Module runs (WebQila/DOMTrace/Intel) exist only inside a scan job. |
| 13 | `fk_pages_app` | `applications` | `web_pages` | `1 : 0..N` | `application_id` | `CASCADE` | `CASCADE` | Discovered pages belong to an application inventory. |
| 14 | `fk_pages_disc_scan` | `scan_jobs` | `web_pages` | `0..1 : 0..N` | `discovered_in_scan_id` | `SET NULL` | `CASCADE` | Records first scan that discovered the page. |
| 15 | `fk_pages_last_scan` | `scan_jobs` | `web_pages` | `0..1 : 0..N` | `last_seen_scan_id` | `SET NULL` | `CASCADE` | Records most recent scan that observed the page. |
| 16 | `fk_endpoints_app` | `applications` | `endpoints` | `1 : 0..N` | `application_id` | `CASCADE` | `CASCADE` | Endpoints belong to an application's attack surface. |
| 17 | `fk_endpoints_page` | `web_pages` | `endpoints` | `0..1 : 0..N` | `page_id` | `SET NULL` | `CASCADE` | Optional parent HTML page hosting the form/API call. |
| 18 | `fk_endpoints_disc_scan` | `scan_jobs` | `endpoints` | `0..1 : 0..N` | `discovered_in_scan_id` | `SET NULL` | `CASCADE` | Tracks discovery provenance scan. |
| 19 | `fk_endpoints_last_scan` | `scan_jobs` | `endpoints` | `0..1 : 0..N` | `last_seen_scan_id` | `SET NULL` | `CASCADE` | Tracks last confirmation scan. |
| 20 | `fk_params_endpoint` | `endpoints` | `parameters` | `1 : 0..N` | `endpoint_id` | `CASCADE` | `CASCADE` | Parameters cannot exist without a parent endpoint. |
| 21 | `fk_js_app` | `applications` | `js_assets` | `1 : 0..N` | `application_id` | `CASCADE` | `CASCADE` | JS bundles/scripts belong to an application. |
| 22 | `fk_js_page` | `web_pages` | `js_assets` | `0..1 : 0..N` | `page_id` | `SET NULL` | `CASCADE` | Optional HTML page loading the script. |
| 23 | `fk_js_disc_scan` | `scan_jobs` | `js_assets` | `0..1 : 0..N` | `discovered_in_scan_id` | `SET NULL` | `CASCADE` | Tracks discovery scan for the JS asset. |
| 24 | `fk_js_last_scan` | `scan_jobs` | `js_assets` | `0..1 : 0..N` | `last_seen_scan_id` | `SET NULL` | `CASCADE` | Tracks latest observation scan for the JS asset. |
| 25 | `fk_jsep_js` | `js_assets` | `js_asset_endpoints` | `1 : 0..N` | `js_asset_id` | `CASCADE` | `CASCADE` | Cross-layer edge removed if JS asset is deleted. |
| 26 | `fk_jsep_ep` | `endpoints` | `js_asset_endpoints` | `1 : 0..N` | `endpoint_id` | `CASCADE` | `CASCADE` | Cross-layer edge removed if endpoint is deleted. |
| 27 | `fk_jsep_scan` | `scan_jobs` | `js_asset_endpoints` | `0..1 : 0..N` | `scan_id` | `SET NULL` | `CASCADE` | Records scan that observed the JS-to-endpoint call. |
| 28 | `fk_deps_js` | `js_assets` | `dependencies` | `1 : 0..N` | `js_asset_id` | `CASCADE` | `CASCADE` | Dependencies extracted from a JS bundle/manifest/lockfile. |
| 29 | `fk_depadv_dep` | `dependencies` | `dependency_advisories` | `1 : 0..N` | `dependency_id` | `CASCADE` | `CASCADE` | Bridge row deleted if dependency is deleted. |
| 30 | `fk_depadv_adv` | `vulnerability_advisories` | `dependency_advisories` | `1 : 0..N` | `advisory_id` | `CASCADE` | `CASCADE` | Bridge row deleted if advisory is pruned. |
| 31 | `fk_texec_modrun` | `scan_module_runs` | `test_executions` | `1 : 0..N` | `module_run_id` | `CASCADE` | `CASCADE` | Every detector run belongs to a scanner module run. |
| 32 | `fk_texec_tc` | `test_cases` | `test_executions` | `1 : 0..N` | `test_case_id` | `RESTRICT` | `CASCADE` | Preserves detector definitions that were executed historically. |
| 33 | `fk_texec_ep` | `endpoints` | `test_executions` | `0..1 : 0..N` | `endpoint_id` | `SET NULL` | `CASCADE` | Optional endpoint target tested by WebQila. |
| 34 | `fk_texec_js` | `js_assets` | `test_executions` | `0..1 : 0..N` | `js_asset_id` | `SET NULL` | `CASCADE` | Optional JS asset analyzed by DOMTrace. |
| 35 | `fk_texec_param` | `parameters` | `test_executions` | `0..1 : 0..N` | `parameter_id` | `SET NULL` | `CASCADE` | Optional parameter tested by an injection/XSS detector. |
| 36 | `fk_texec_dep` | `dependencies` | `test_executions` | `0..1 : 0..N` | `dependency_id` | `SET NULL` | `CASCADE` | Optional dependency audited against advisories. |
| 37 | `fk_findings_app` | `applications` | `findings` | `1 : 0..N` | `application_id` | `CASCADE` | `CASCADE` | Deduplicated findings are scoped per application. |
| 38 | `fk_findings_tc` | `test_cases` | `findings` | `1 : 0..N` | `test_case_id` | `RESTRICT` | `CASCADE` | Protects detector catalog rows referenced by findings. |
| 39 | `fk_findings_modrun` | `scan_module_runs` | `findings` | `0..1 : 0..N` | `primary_module_run_id` | `SET NULL` | `CASCADE` | First scanner execution that originated the finding. |
| 40 | `fk_focc_finding` | `findings` | `finding_occurrences` | `1 : 1..N` | `finding_id` | `CASCADE` | `CASCADE` | Links canonical finding to every detection event. |
| 41 | `fk_focc_exec` | `test_executions` | `finding_occurrences` | `1 : 0..N` | `test_execution_id` | `CASCADE` | `CASCADE` | Links detection event back to exact test execution. |
| 42 | `fk_focc_modrun` | `scan_module_runs` | `finding_occurrences` | `1 : 0..N` | `module_run_id` | `CASCADE` | `CASCADE` | Enables fast per-scan/per-scanner duplicate aggregation. |
| 43 | `fk_fep_finding` | `findings` | `finding_endpoints` | `1 : 0..N` | `finding_id` | `CASCADE` | `CASCADE` | M:N bridge from findings to endpoints. |
| 44 | `fk_fep_ep` | `endpoints` | `finding_endpoints` | `1 : 0..N` | `endpoint_id` | `CASCADE` | `CASCADE` | M:N bridge from endpoints to findings. |
| 45 | `fk_fep_param` | `parameters` | `finding_endpoints` | `0..1 : 0..N` | `parameter_id` | `SET NULL` | `CASCADE` | Specific vulnerable parameter on that endpoint (if any). |
| 46 | `fk_fjs_finding` | `findings` | `finding_js_assets` | `1 : 0..N` | `finding_id` | `CASCADE` | `CASCADE` | M:N bridge from findings to JS assets. |
| 47 | `fk_fjs_js` | `js_assets` | `finding_js_assets` | `1 : 0..N` | `js_asset_id` | `CASCADE` | `CASCADE` | M:N bridge from JS assets to findings. |
| 48 | `fk_fev_finding` | `findings` | `finding_evidence` | `1 : 0..N` | `finding_id` | `CASCADE` | `CASCADE` | Evidence rows exist to substantiate a finding. |
| 49 | `fk_fev_exec` | `test_executions` | `finding_evidence` | `0..1 : 0..N` | `test_execution_id` | `SET NULL` | `CASCADE` | Provenance test run that captured the evidence. |
| 50 | `fk_frel_source` | `findings` | `finding_relationships` | `1 : 0..N` | `source_finding_id` | `CASCADE` | `CASCADE` | Self-join edge: source finding in correlation graph. |
| 51 | `fk_frel_target` | `findings` | `finding_relationships` | `1 : 0..N` | `target_finding_id` | `CASCADE` | `CASCADE` | Self-join edge: target finding in correlation graph. |
| 52 | `fk_frel_scan` | `scan_jobs` | `finding_relationships` | `0..1 : 0..N` | `created_in_scan_id` | `SET NULL` | `CASCADE` | Scan during which correlation engine inferred the link. |
| 53 | `fk_rem_finding` | `findings` | `remediation_tasks` | `1 : 0..N` | `finding_id` | `CASCADE` | `CASCADE` | Tasks track remediation of a specific finding. |
| 54 | `fk_rem_assignee` | `users` | `remediation_tasks` | `0..1 : 0..N` | `assigned_to_user_id` | `SET NULL` | `CASCADE` | Retains task even if assignee is removed. |
| 55 | `fk_rem_creator` | `users` | `remediation_tasks` | `1 : 0..N` | `created_by_user_id` | `RESTRICT` | `CASCADE` | Preserves task creator attribution. |
| 56 | `fk_retest_finding` | `findings` | `retest_results` | `1 : 0..N` | `finding_id` | `CASCADE` | `CASCADE` | Retest history belongs to a finding lifecycle. |
| 57 | `fk_retest_task` | `remediation_tasks` | `retest_results` | `0..1 : 0..N` | `remediation_task_id` | `SET NULL` | `CASCADE` | Links retest back to the remediation task verified. |
| 58 | `fk_retest_scan` | `scan_jobs` | `retest_results` | `1 : 0..N` | `retest_scan_id` | `RESTRICT` | `CASCADE` | Preserves the scan job that verified the fix. |
| 59 | `fk_retest_exec` | `test_executions` | `retest_results` | `0..1 : 0..N` | `test_execution_id` | `SET NULL` | `CASCADE` | Specific re-run detector execution producing outcome. |
| 60 | `fk_retest_user` | `users` | `retest_results` | `1 : 0..N` | `requested_by_user_id` | `RESTRICT` | `CASCADE` | Preserves who initiated retest verification. |
| 61 | `fk_audit_org` | `organizations` | `audit_logs` | `0..1 : 0..N` | `organization_id` | `SET NULL` | `CASCADE` | Audit records survive org removal for forensics. |
| 62 | `fk_audit_user` | `users` | `audit_logs` | `0..1 : 0..N` | `actor_user_id` | `SET NULL` | `CASCADE` | Audit records survive user deletion. |

**Total Foreign Keys:** **62** — 100% consistent with SQL DDL and Mermaid ERDs.
