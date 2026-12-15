-- BigQuery Standard SQL. Snapshot fixed from depsdev-snapshot.sql:
-- 2026-12-07 21:01:04.771010 UTC. Export the result as UTF-8 CSV with headers.
--
-- Universe: highest stable release per package name/system in one complete
-- PackageVersions snapshot. Do not condition inclusion on repository mapping,
-- Scorecard, OSV, or successful dependency resolution.
--
-- Reuse measure: distinct package names whose highest release with a resolved
-- graph directly depends on any version of the candidate package. This is a
-- frozen deps.dev graph-derived measure, not downloads or current popularity.
-- Each large source table is read once, with the snapshot partition specified.
WITH releases AS (
  SELECT System, Name, Purl
  FROM `bigquery-public-data.deps_dev_v1.PackageVersions`
  WHERE SnapshotAt = TIMESTAMP '2026-12-07 21:01:04.771010+00'
    AND System IN ('PYPI', 'NPM', 'CARGO')
    AND VersionInfo.IsRelease
    AND Purl IS NOT NULL
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY System, Name
    ORDER BY VersionInfo.Ordinal DESC, Version DESC
  ) = 1
), direct_reuse AS (
  SELECT
    System,
    Name,
    COUNT(DISTINCT IF(
      MinimumDepth = 1
        AND DependentIsHighestReleaseWithResolution
        AND Dependent.System = System,
      Dependent.Name,
      NULL
    )) AS direct_dependents
  FROM `bigquery-public-data.deps_dev_v1.Dependents`
  WHERE SnapshotAt = TIMESTAMP '2026-12-07 21:01:04.771010+00'
    AND System IN ('PYPI', 'NPM', 'CARGO')
  GROUP BY System, Name
)
SELECT
  releases.Purl AS purl,
  COALESCE(direct_reuse.direct_dependents, 0) AS direct_dependents
FROM releases
LEFT JOIN direct_reuse USING (System, Name)
ORDER BY purl;
