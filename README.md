# sakaforge-demo

Deliberately vulnerable AcmeDocs app used as a **live end-to-end test target**
for [SakaForge](https://sakaforge.art) — PR-preview security scanning.

Every pull request:
1. Deploys a containerized preview on the runner VPS (port `3000 + PR#`);
2. Registers a GitHub deployment (`environment: pr-N`) and marks it success;
3. Pings the SakaForge webhook (HMAC-signed `deployment_status`);
4. SakaForge crawls the preview dual-tenant, attacks it, proves findings
   (3-condition contract) and posts the report as a PR review.

⚠️ Contains intentional access-control bugs (F1–F7). Never deploy for real.
