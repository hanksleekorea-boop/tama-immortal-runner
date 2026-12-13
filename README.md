# tama-immortal-runner

Stateless Zero-IP public compute harness for zero-cost multi-provider evaluation batches.
- Contains **zero** API keys, **zero** datasets, and **zero** proprietary prompt or evaluation assets.
- All configuration and credentials are supplied exclusively at runtime via GitHub Encrypted Secrets and HMAC-SHA256 authenticated HTTPS API calls.
- Enforces strict `$0` free-tier provider isolation (`paidHostCalls === 0`).
