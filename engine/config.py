"""The synthetic test case. One retail credit model, three monthly extracts of development data in one
store and a hold-out table in another. Nothing here is real data."""
CFG = {"model_id": "CR-PD-RETAIL-001", "version": "1.0", "model_owner": "Retail Credit Risk (synthetic)",
       "intended_use": "probability of default for unsecured retail lending decisions (synthetic test case)",
       "model_tier": "Tier 1 (illustrative)", "months": ["2026-09", "2026-10", "2026-11"], "rows_per_month": 20000,
       "prefix": "development/cr-pd-retail-001", "records_prefix": "model-records", "schema": "credit", "table": "holdout",
       "dev_bucket": "evid-dev", "db_bucket": "evid-db", "snapshot": "holdout-2026-12", "commit": "uncommitted"}
