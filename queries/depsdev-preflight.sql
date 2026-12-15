-- BigQuery Standard SQL. Bind @cutoff_date as a DATE, normally 2026-12-14.
-- Dry-run this query to inspect bytes before running the candidate-frame export.
WITH selected_snapshot AS (
  SELECT MAX(Time) AS snapshot_timestamp
  FROM `bigquery-public-data.deps_dev_v1.Snapshots`
  WHERE Time < TIMESTAMP(DATE_ADD(@cutoff_date, INTERVAL 1 DAY), 'UTC')
), systems AS (
  SELECT system
  FROM UNNEST(['PYPI', 'NPM', 'CARGO']) AS system
), release_counts AS (
  SELECT
    System,
    COUNTIF(VersionInfo.IsRelease AND Purl IS NOT NULL) AS stable_rows_with_purl,
    COUNTIF(VersionInfo.IsRelease AND Purl IS NULL) AS stable_rows_without_purl
  FROM `bigquery-public-data.deps_dev_v1.PackageVersions`
  WHERE SnapshotAt = (SELECT snapshot_timestamp FROM selected_snapshot)
    AND System IN ('PYPI', 'NPM', 'CARGO')
  GROUP BY System
), dependent_counts AS (
  SELECT System, COUNT(*) AS dependent_rows
  FROM `bigquery-public-data.deps_dev_v1.Dependents`
  WHERE SnapshotAt = (SELECT snapshot_timestamp FROM selected_snapshot)
    AND System IN ('PYPI', 'NPM', 'CARGO')
  GROUP BY System
)
SELECT
  selected_snapshot.snapshot_timestamp,
  systems.system,
  COALESCE(release_counts.stable_rows_with_purl, 0) AS stable_rows_with_purl,
  COALESCE(release_counts.stable_rows_without_purl, 0) AS stable_rows_without_purl,
  COALESCE(dependent_counts.dependent_rows, 0) AS dependent_rows
FROM selected_snapshot
CROSS JOIN systems
LEFT JOIN release_counts ON release_counts.System = systems.system
LEFT JOIN dependent_counts ON dependent_counts.System = systems.system
ORDER BY systems.system;
