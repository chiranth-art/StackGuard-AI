
from pydantic import BaseModel, Field, ConfigDict


class ProjectSummary(BaseModel):
    total_dependencies: int
    scanned_dependencies: int
    skipped_dependencies: int
    failed_scans: int
    vulnerable_packages: int
    total_vulnerabilities: int
    project_risk_score: int | None
    project_risk_level: str


class MaintenanceSummary(BaseModel):
    active: int
    moderate: int
    low: int
    stale: int
    unknown: int


class LicenseSummary(BaseModel):
    permissive: int
    weak_copyleft: int
    copyleft: int
    public_domain: int
    unknown: int


class VersionSummary(BaseModel):
    up_to_date: int
    outdated: int
    ahead_of_pypi: int
    skipped: int
    unknown: int
    failed: int


class HealthSummary(BaseModel):
    maintenance: MaintenanceSummary
    licenses: LicenseSummary
    versions: VersionSummary


class Vulnerability(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str | None = None
    summary: str = "No summary available"
    severity: str = "UNKNOWN"
    modified: str | None = None
    references: list[str] = Field(default_factory=list)


class RiskAnalysis(BaseModel):
    risk_score: int | None = None
    risk_level: str = "UNKNOWN"
    reason: str | None = None


class MaintenanceAnalysis(BaseModel):
    model_config = ConfigDict(extra="allow")

    package: str | None = None
    maintenance_status: str = "UNKNOWN"
    maintenance_score: int | None = None
    last_release: str | None = None
    days_since_last_release: int | None = None
    reason: str | None = None
    project_url: str | None = None
    homepage: str | None = None
    status: str | None = None
    error: str | None = None


class LicenseAnalysis(BaseModel):
    model_config = ConfigDict(extra="allow")

    package: str | None = None
    license: str = "UNKNOWN"
    category: str = "UNKNOWN"
    risk_score: int | None = None
    risk_level: str = "UNKNOWN"
    description: str | None = None
    status: str | None = None
    error: str | None = None


class VersionHealth(BaseModel):
    model_config = ConfigDict(extra="allow")

    package: str | None = None
    installed_version: str | None = None
    declared_version: str | None = None
    latest_version: str | None = None
    version_status: str = "UNKNOWN"
    update_available: bool | None = None
    versions_behind: int | None = None
    reason: str | None = None
    status: str | None = None
    error: str | None = None


class DependencyScanResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    operator: str | None = None
    version: str | None = None
    version_constraint: str = "unspecified"
    is_exact: bool = False

    scan_status: str = "UNKNOWN"
    vulnerable: bool | None = None
    vulnerability_count: int | None = None
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)

    risk: RiskAnalysis = Field(default_factory=RiskAnalysis)
    maintenance: MaintenanceAnalysis = Field(
        default_factory=MaintenanceAnalysis
    )
    license: LicenseAnalysis = Field(
        default_factory=LicenseAnalysis
    )
    version_health: VersionHealth = Field(
        default_factory=VersionHealth
    )


class ScanResponse(BaseModel):
    project_summary: ProjectSummary
    health_summary: HealthSummary
    dependencies: list[DependencyScanResult]
