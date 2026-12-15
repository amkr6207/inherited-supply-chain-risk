-- BigQuery Standard SQL. Bind @cutoff_date as a DATE, normally 2026-12-14.
-- Pick the latest full dataset snapshot on or before the inclusive UTC cutoff.
SELECT MAX(Time) AS snapshot_timestamp
FROM `bigquery-public-data.deps_dev_v1.Snapshots`
WHERE Time < TIMESTAMP(DATE_ADD(@cutoff_date, INTERVAL 1 DAY), 'UTC');
