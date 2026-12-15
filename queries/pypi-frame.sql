-- BigQuery Standard SQL. Bind @snapshot to a TIMESTAMP available in both tables.
-- Unknown reuse stays NULL when the ecosystem's dependents partition is missing.
WITH releases AS (
  SELECT Name, Purl
  FROM `bigquery-public-data.deps_dev_v1.PackageVersions`
  WHERE SnapshotAt = @snapshot AND System = 'PYPI' AND VersionInfo.IsRelease
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY Name ORDER BY VersionInfo.Ordinal DESC, Version DESC
  ) = 1
), incoming AS (
  SELECT Name, COUNT(DISTINCT IF(MinimumDepth = 1 AND DependentIsHighestReleaseWithResolution,
                                Dependent.Name, NULL)) AS n
  FROM `bigquery-public-data.deps_dev_v1.Dependents`
  WHERE SnapshotAt = @snapshot AND System = 'PYPI'
  GROUP BY Name
)
SELECT Purl AS purl,
       IF(EXISTS(SELECT 1 FROM incoming), COALESCE(n, 0), NULL) AS direct_dependents
FROM releases LEFT JOIN incoming USING (Name)
ORDER BY Name
