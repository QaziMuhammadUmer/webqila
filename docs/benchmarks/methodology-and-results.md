# Benchmark Methodology & Status (WebQila vs OWASP ZAP vs Nuclei)

## Status: **NOT RUN**

No live comparative benchmarks against OWASP Juice Shop, WebGoat, or crAPI have been executed in this environment because neither the target applications nor OWASP ZAP / ProjectDiscovery Nuclei binaries are installed in the build sandbox. **No benchmark numbers are fabricated or estimated.**

## Reproducible Procedure (Run Locally on Authorized Lab Targets)

1. Start an authorized local vulnerable training application in an isolated host-only network (e.g., Docker):
   - OWASP Juice Shop (`http://127.0.0.1:3000`)
   - OWASP WebGoat (`http://127.0.0.1:8080/WebGoat`)
   - OWASP crAPI (`http://127.0.0.1:8888`)
2. Create a target-specific ground-truth manifest modeled on `benchmarks/ground_truth/example_schema.json`.
3. Run each engine independently with matching rate limits (`5 rps`) and timeouts:
   - **WebQila**: set `WEBQILA_ENV=development` and `WEBQILA_ALLOW_PRIVATE_LAB_TARGETS=true`, run scan, export normalized findings JSON.
   - **OWASP ZAP**: run ZAP daemon against the same target, export alerts via `zap_adapter.normalize_zap_alerts`.
   - **ProjectDiscovery Nuclei**: run `nuclei -u <target> -jsonl -silent -rate-limit 5`, convert via `nuclei_adapter.normalize_nuclei_jsonl`.
4. Execute the reproducible scorer:
   ```bash
   python benchmarks/benchmark_runner.py \
     --ground-truth benchmarks/ground_truth/juice_shop.json \
     --result webqila=benchmarks/results/webqila.json \
     --result zap=benchmarks/results/zap.json \
     --result nuclei=benchmarks/results/nuclei.json \
     --json-out benchmarks/results/summary.json
   ```

## Evaluation Matrix

| Target App | Engine | Status | TP | FP | FN | Precision | Recall | F1 | Duration (s) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| OWASP Juice Shop | WebQila Native | NOT RUN | — | — | — | — | — | — | — |
| OWASP Juice Shop | OWASP ZAP | NOT RUN | — | — | — | — | — | — | — |
| OWASP Juice Shop | ProjectDiscovery Nuclei | NOT RUN | — | — | — | — | — | — | — |
| OWASP WebGoat | WebQila Native | NOT RUN | — | — | — | — | — | — | — |
| OWASP crAPI | WebQila Native | NOT RUN | — | — | — | — | — | — | — |

## Honest Current Scope Notes

- WebQila native crawling uses stdlib HTML + JS regex extraction (no headless Chromium execution for SPAs yet — see known limitations).
- Active fuzzing, blind time-based exploit verification, and authenticated multi-step login flows remain future enhancements compared to full OWASP ZAP / Nuclei template ecosystems.
