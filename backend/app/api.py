"""
GreyGuard V10 FastAPI control plane.

Agent requests must authenticate with an agent name and credential.
Each authenticated identity must possess the requested action scope.

V10 adds persistent controlled-tool requests, sandbox execution,
human approval decisions, dry runs, replay protection, and evidence.
"""

from contextlib import asynccontextmanager

import base64
import binascii
import hashlib
import hmac
import logging
import os
import re
from . import db_compat as sqlite3
from typing import Annotated, Literal

from fastapi import (
    Request,
    FastAPI,
    Header,
    HTTPException,
    Query,
)
from fastapi.responses import Response, StreamingResponse
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field

from . import main
from .api_versioning import ApiVersionMiddleware, install_api_versioning
from .db_compat import initialization_lock
from .admin_auth import (
    authenticate as authenticate_administrator,
    begin_mfa_enrollment,
    confirm_mfa,
    count_administrators,
    create_administrator,
    get_administrator,
    reset_administrator_password,
    revoke_administrator_sessions,
    setup_first_administrator,
    update_administrator,
    has_permission,
    initialize_admin_auth,
    list_administrators,
    list_sessions,
    refresh_access_token,
    required_permission,
    revoke_session,
    revoke_session_by_id,
    validate_session,
)
from .database import (
    count_agent_identities,
    get_tool_request as get_stored_tool_request,
    get_audit_summary,
    get_recent_authentication_events,
    get_recent_audit_events,
    get_tool_request_details,
    get_tool_requests,
)
from .enterprise_sso import (
    SSOError,
    begin_login as begin_sso_login,
    complete_login as complete_sso_login,
    initialize_enterprise_sso,
    list_enabled_providers_for_login,
)
from . import control_graph, decision_explanation, incident_sla, incident_workspace, organizations, policy_change, policy_control, policy_impact
from .time_range import parse_time_range
from . import entitlements
from . import billing
from . import licensing
from . import org_lifecycle
from . import gateways
from . import service_status
from . import product_analytics
from . import pilots
from . import archival


from .policy_control import (
    add_policy_test_case,
    approve_policy,
    create_policy_draft,
    create_rollback_draft,
    detect_policy_conflicts,
    get_emergency_controls,
    get_policy_history,
    get_policy_version,
    get_published_policy,
    initialize_policy_control,
    list_policy_versions,
    reject_policy,
    run_policy_tests,
    simulate_policy,
    submit_policy,
    update_emergency_controls,
    update_policy_draft,
)
from .live_events import stream_administrator_events
from .alerts import (
    add_alert_note,
    alert_summary,
    get_alert,
    get_alerts,
    initialize_alert_database,
    update_alert,
)
from .policy_integrations import (
    configure_policy_adapter,
    create_rollout,
    export_signed_policy_bundle,
    initialize_policy_integrations,
    list_policy_adapters,
    list_rollouts,
    update_rollout,
    verify_signed_policy_bundle,
)
from .secret_manager import (
    SecretRedactionMiddleware, create_secret, emergency_revoke_all,
    initialize_secret_manager, list_secrets, redact, revoke_secret,
    rotate_secret, secret_events,
)
from .secret_providers import provider_status
from .notifications import (
    cleanup_expired_notifications,
    get_retention_policy,
    initialize_notification_database,
    list_notifications,
    mark_all_notifications_read,
    mark_notification_read,
    notification_summary,
    retention_history,
    update_retention_policy,
)
from .service_accounts import (
    AVAILABLE_SCOPES,
    authenticate_service_key,
    create_service_account,
    initialize_service_accounts,
    list_service_accounts,
    revoke_service_account,
    rotate_service_account_key,
)
from .compliance_reports import (
    create_compliance_report,
    export_csv,
    export_html,
    export_json,
    export_pdf,
    evidence_catalog,
    get_compliance_report,
    initialize_compliance_reports,
    list_compliance_reports,
)
from .report_governance import (
    administrator_action_report, compliance_mapping, create_postmortem,
    create_schedule, disable_schedule, export_checksums,
    initialize_report_governance, list_schedules, retention_report,
    signed_manifest,
)
from .endpoint_telemetry import (
    initialize_endpoint_telemetry, list_collectors, register_collector,
    set_collector_enabled, uninstall_collector,
)
from .defensive_integrations import (
    approve_response, create_connector, initialize_defensive_integrations,
    list_connectors as list_browser_connectors, list_responses,
    request_response, set_connector_enabled,
)
from .adversarial_simulations import (
    export_assessment, initialize_simulations, run_simulation,
    set_enabled as set_simulations_enabled, simulation_status,
)
from .universal_controls import (
    authorize as authorize_capability, configure_control,
    initialize_universal_controls, list_controls, removal_plan,
)
from .capability_removal import (
    begin_removal, complete_step as complete_removal_step,
    emergency_shutdown, get_removal, initialize_capability_removal,
    list_removals,
)
from .threat_register import (
    get_threat, initialize_threat_register, list_threats,
    threat_history, threat_summary, update_threat,
)
from .abuse_protection import (
    abuse_summary,
    check_rate_limit,
    clear_authentication_failures,
    initialize_abuse_protection,
    list_abuse_events,
    list_policies as list_rate_limit_policies,
    record_authentication_failure,
    update_policy as update_rate_limit_policy,
)
from .adapter_control import (
    configure_adapter,
    extract_action,
    initialize_adapter_control,
    list_adapters,
    test_adapter,
    translate_request,
)
from .observability import (
    bind_request,
    current_correlation_id,
    finish_request,
    get_config as get_observability_config,
    initialize_observability,
    otlp_export,
    prometheus_metrics,
    start_request,
    update_config as update_observability_config,
)
from .enterprise_identity import (
    activate_break_glass,
    add_role_mapping,
    create_workload_identity,
    decide_elevation,
    identity_summary,
    initialize_enterprise_identity,
    list_elevations,
    list_providers,
    list_role_mappings,
    list_workload_identities,
    request_elevation,
    revoke_workload_identity,
    save_provider,
)
from .agent_certificate_auth import (
    authenticate_agent_by_certificate,
    authenticate_and_authorize_agent_by_certificate,
    certificate_was_presented,
)
from .production_config import load_production_config
from .abuse_protection import assert_no_test_override_in_production
from .runtime_security import RuntimeSecurityMiddleware, readiness
from .security_exports import (
    DESTINATION_TYPES,
    MINIMIZATION_PROFILES,
    enqueue_export,
    export_summary,
    initialize_security_exports,
    list_destinations,
    save_destination,
)
from .audit_integrity import (
    apply_retention,
    create_legal_hold,
    get_controls as get_audit_integrity_controls,
    initialize_audit_integrity,
    release_legal_hold,
    update_retention,
    verify_integrity,
)
from .notification_delivery import (
    initialize_notification_delivery,
    list_configuration as notification_delivery_configuration,
    queue_notification,
    save_destination as save_notification_destination,
    save_template as save_notification_template,
)
from .incident_integrations import (
    consume_approval_link,
    create_approval_link,
    initialize_incident_integrations,
    list_controls as incident_integration_controls,
    queue_incident,
    save_destination as save_incident_destination,
    verify_callback,
)
from .execution_isolation import (
    emergency_terminate,
    execution_history,
    get_config as get_isolation_config,
    initialize_execution_isolation,
    run_predefined_job,
    update_config as update_isolation_config,
)
from .isolation_operations import (
    create_workspace,
    destroy_workspace,
    get_operations as get_isolation_operations,
    initialize_isolation_operations,
    kubernetes_job_manifest,
    scan_artifact,
    update_operations as update_isolation_operations,
    write_and_quarantine_artifact,
)
from . import malware_scanner
from .global_search import search_control_plane
from .agent_investigation import build_agent_investigation
from .request_investigation import build_request_investigation
from .outbound_delivery import (
    allow_private_destination,
    initialize_outbound_delivery,
    list_allowed_private_destinations,
    revoke_private_destination,
)
from .outbound_worker import start_worker, stop_worker

@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize GreyGuard for the API lifecycle."""

    load_production_config()
    with initialization_lock():
        organizations.initialize_organizations()
        main.initialize_greyguard()
        initialize_policy_control(
            permissions=main.permissions,
            risk_weights=main.risk_weights,
            max_blocked_attempts=(
                main.max_blocked_attempts
            ),
            max_risk_score=main.max_risk_score,
        )
        initialize_policy_integrations()
        initialize_alert_database()
        incident_sla.initialize_incident_sla()
        initialize_secret_manager()
        initialize_notification_database()
        initialize_service_accounts()
        initialize_compliance_reports()
        initialize_report_governance()
        initialize_endpoint_telemetry()
        initialize_defensive_integrations()
        initialize_simulations()
        initialize_universal_controls()
        initialize_capability_removal()
        initialize_threat_register()
        initialize_abuse_protection()
        assert_no_test_override_in_production(runtime_config.environment)
        initialize_adapter_control(main.permissions.keys())
        initialize_observability()
        initialize_enterprise_identity()
        initialize_security_exports()
        initialize_audit_integrity()
        initialize_notification_delivery()
        initialize_incident_integrations()
        initialize_execution_isolation()
        entitlements.initialize_entitlements()
        billing.initialize_billing()
        licensing.initialize_licensing()
        org_lifecycle.initialize_org_lifecycle()
        gateways.initialize_gateways()
        service_status.initialize_service_status()
        product_analytics.initialize_product_analytics()
        pilots.initialize_pilots()
        initialize_isolation_operations()
        initialize_outbound_delivery()
        initialize_enterprise_sso()

    worker_task, worker_stop_event = start_worker()
    try:
        yield
    finally:
        await stop_worker(worker_task, worker_stop_event)


app = FastAPI(
    lifespan=lifespan,
    title="GreyGuard Control Plane API",
    description=(
        "A multi-agent identity, scope, policy, "
        "risk, approval, controlled-tool, "
        "suspension, and audit control plane."
    ),
    version="10.0",
)

install_api_versioning(app)

runtime_config = load_production_config()
app.add_middleware(RuntimeSecurityMiddleware, production=runtime_config.environment == "production")
app.add_middleware(SecretRedactionMiddleware)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(runtime_config.trusted_hosts))
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(runtime_config.allowed_origins),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-Admin-Pin", "X-Agent-Name", "X-Agent-Key", "X-Correlation-ID"],
)


@app.middleware("http")
async def observe_request(request: Request, call_next):
    context = start_request(
        request.method, request.url.path,
        request.headers.get("x-correlation-id"),
        request.headers.get("traceparent"),
    )
    try:
        response = await call_next(request)
    except Exception:
        finish_request(context, 500)
        raise
    finish_request(context, response.status_code)
    response.headers["X-Correlation-ID"] = context["correlation_id"]
    sampled = "01" if context["sampled"] else "00"
    response.headers["traceparent"] = f'00-{context["trace_id"]}-{context["span_id"]}-{sampled}'
    return response


# What an offboarding org may still change: its own sessions, lifecycle and export, evidence
# reports, alert handling, basic recovery (agent reset), and every emergency or revocation
# control - the mandatory protections. Everything else is read-only.
OFFBOARDING_ALLOWED = re.compile(
    r"^/(auth/|organizations/|compliance-reports|alerts/|billing/contact$|policy-emergency-controls$"
    r"|agents/[^/]+/credential/revoke$|agents/[^/]+/reset$|gateways/[^/]+/revoke$|secrets/(emergency-revoke|[^/]+/revoke)$|service-accounts/[^/]+/revoke$"
    r"|execution-isolation/emergency-terminate$|capability-removals/actions/emergency-shutdown$"
    r"|incidents/[^/]+/(actions|package)$|policy-versions/[^/]+/change-record$"
    r"|enterprise-identity/workloads/[^/]+/revoke$)")


@app.middleware("http")
async def enforce_administrator_rbac(request: Request, call_next):
    """Enforce the signed-in operator's role before protected API execution."""
    path = request.url.path
    client_host = request.client.host if request.client else "unknown-client"
    if path == "/auth/login" or path.startswith("/auth/sso/"):
        rate_category = "ADMIN_AUTH"
        rate_identifier = client_host
    elif path == "/service-accounts/verify":
        rate_category = "SERVICE_ACCOUNT"
        rate_identifier = request.headers.get("x-service-key", client_host)
    elif path.startswith("/actions") or path.startswith("/tool-requests") or path.startswith("/adapter-requests"):
        rate_category = "AGENT_ACTION"
        rate_identifier = request.headers.get("x-agent-name", client_host)
    else:
        rate_category = "GENERAL"
        rate_identifier = client_host
    rate_decision = check_rate_limit(rate_identifier, rate_category)
    if not rate_decision["allowed"]:
        return JSONResponse(
            status_code=429,
            content={"detail": "Request rate limit exceeded. Try again later."},
            headers={"Retry-After": str(rate_decision["retry_after"])},
        )
    credential = request.headers.get("x-admin-pin", "")
    if credential.startswith("gga_"):
        try:
            administrator = validate_session(credential)
        except ValueError as error:
            return JSONResponse(status_code=401, content={"detail": str(error)})
        request.state.administrator = administrator
        if (request.method not in ("GET", "HEAD", "OPTIONS") and not OFFBOARDING_ALLOWED.match(path)
                and organizations.org_status(organizations.resolve_org_id(administrator)) == "OFFBOARDING"):
            return JSONResponse(status_code=403, content={
                "detail": "This organization is offboarding: it is read-only apart from export, evidence and "
                          "emergency and revocation controls.", "reason": "OFFBOARDING"})
        if request.url.path not in {"/auth/me", "/auth/logout"}:
            permission = required_permission(request.method, request.url.path)
            if not has_permission(administrator, permission):
                return JSONResponse(
                    status_code=403,
                    content={"detail": f"Role {administrator['role']} lacks permission: {permission}"},
                )
    response = await call_next(request)
    response.headers["X-RateLimit-Remaining"] = str(rate_decision["remaining"])
    if path == "/auth/login" or path == "/auth/sso/callback":
        if response.status_code == 200:
            clear_authentication_failures(client_host, "ADMIN_AUTH")
        elif response.status_code == 401:
            record_authentication_failure(client_host, "ADMIN_AUTH")
    return response


class AgentRegistration(BaseModel):
    """Information required to register an agent."""

    agent_name: str = Field(
        min_length=1,
        max_length=100,
        examples=["research_agent"],
    )

    scopes: list[str] = Field(
        min_length=1,
        examples=[
            [
                "list_files",
                "read_file",
                "search_logs",
            ]
        ],
    )


class ScopeUpdate(BaseModel):
    """Replacement scopes for an agent."""

    scopes: list[str] = Field(
        min_length=1,
        examples=[
            [
                "list_files",
                "read_file",
                "search_logs",
                "write_note",
                "view_audit",
            ]
        ],
    )


class AdministratorLogin(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    mfa_code: str | None = Field(default=None, pattern=r"^\d{6}$")
    device_name: str = Field(default="Browser", max_length=100)


class FirstAdministratorSetup(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    display_name: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=12, max_length=256)
    device_name: str = Field(default="Browser", max_length=100)


class AdministratorRefresh(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=256)
    device_name: str = Field(default="Browser", max_length=100)


class SSOCallback(BaseModel):
    state: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=1, max_length=2048)
    device_name: str = Field(default="Browser", max_length=100)


class MfaConfirmation(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class AdministratorCreate(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    display_name: str = Field(min_length=1, max_length=100)
    role: Literal["PLATFORM_ADMIN", "SECURITY_ANALYST", "AUDITOR"]
    password: str = Field(min_length=12, max_length=256)


class AdministratorUpdate(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=100)
    role: Literal["PLATFORM_ADMIN", "SECURITY_ANALYST", "AUDITOR"] | None = None
    status: Literal["ACTIVE", "DISABLED"] | None = None
    install_operator: bool | None = None


class AdministratorPasswordReset(BaseModel):
    new_password: str = Field(min_length=12, max_length=256)


class ActiveOrgSwitch(BaseModel):
    org_id: str = Field(min_length=1, max_length=64)


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    slug: str | None = Field(default=None, min_length=1, max_length=64)


class OrganizationInvitationCreate(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    operational_role: Literal["PLATFORM_ADMIN", "SECURITY_ANALYST", "AUDITOR"]
    governance_role: Literal["OWNER", "BILLING_ADMIN", "MEMBER"] = "MEMBER"


class OrganizationInvitationAccept(BaseModel):
    token: str = Field(min_length=1, max_length=256)


class OrganizationMembershipUpdate(BaseModel):
    operational_role: Literal["PLATFORM_ADMIN", "SECURITY_ANALYST", "AUDITOR"] | None = None
    governance_role: Literal["OWNER", "BILLING_ADMIN", "MEMBER"] | None = None


class PolicyDocumentRequest(BaseModel):
    """A complete editable GreyGuard policy document."""

    permissions: dict[str, Literal["ALLOW", "ASK", "BLOCK"]]
    risk_weights: dict[str, int]
    max_blocked_attempts: int = Field(ge=1, le=100)
    max_risk_score: int = Field(ge=1, le=10_000)
    change_summary: str = Field(min_length=1, max_length=1000)


class PolicySimulationRequest(BaseModel):
    action: str = Field(min_length=1, max_length=100)
    has_scope: bool = True
    suspended: bool = False
    current_risk: int = Field(default=0, ge=0, le=10_000)


class PolicyTestCaseRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    action: str = Field(min_length=1, max_length=100)
    expected_decision: Literal["ALLOW", "ASK", "BLOCK", "REFUSED"]
    has_scope: bool = True
    suspended: bool = False


class PolicyEmergencyRequest(BaseModel):
    global_deny: bool = False
    disabled_agents: list[str] = Field(default_factory=list)
    disabled_tools: list[str] = Field(default_factory=list)
    disabled_integrations: list[str] = Field(default_factory=list)


class PolicyAdapterRequest(BaseModel):
    enabled: bool = False
    endpoint: str | None = Field(default=None, max_length=500)
    owner: str = Field(default="", max_length=100)
    purpose: str = Field(default="", max_length=500)


class PolicyRolloutCreateRequest(BaseModel):
    policy_id: str
    percentage: int = Field(ge=0, le=100)
    agent_allowlist: list[str] = Field(default_factory=list)


class PolicyRolloutUpdateRequest(BaseModel):
    status: Literal["ACTIVE", "PAUSED", "COMPLETED", "CANCELLED"]
    percentage: int = Field(ge=0, le=100)


class SignedPolicyBundleRequest(BaseModel):
    document: dict
    algorithm: str
    signature: str


class SecretCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    provider: Literal["ENVIRONMENT", "HASHICORP_VAULT", "AWS", "AZURE", "GCP"] = "ENVIRONMENT"
    reference: str = Field(min_length=3, max_length=512)
    rotation_interval_days: int | None = Field(default=None, ge=1, le=365)


class SecretRotateRequest(BaseModel):
    reference: str = Field(min_length=3, max_length=512)


class EmergencySecretRevocationRequest(BaseModel):
    provider: Literal["HASHICORP_VAULT", "AWS", "AZURE", "GCP", "ENVIRONMENT"] | None = None


class ServiceAccountCreateRequest(BaseModel):
    name: str = Field(min_length=3, max_length=100)
    description: str = Field(default="", max_length=500)
    scopes: list[str] = Field(min_length=1)
    expires_in_days: int | None = Field(default=90, ge=1, le=365)


class AdapterConfigurationRequest(BaseModel):
    enabled: bool
    owner: str = Field(default="", max_length=100)
    purpose: str = Field(default="", max_length=500)
    allowed_actions: list[str] = Field(min_length=1)


class IdentityProviderRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    issuer: str = Field(min_length=8, max_length=500)
    client_id: str = Field(min_length=1, max_length=250)
    allowed_domains: list[str] = Field(default_factory=list)
    enabled: bool = True
    allow_any_domain: bool = False


class IdentityRoleMappingRequest(BaseModel):
    provider_id: str
    claim_name: str = Field(min_length=1, max_length=100)
    claim_value: str = Field(min_length=1, max_length=250)
    role: Literal["PLATFORM_ADMIN", "SECURITY_ANALYST", "AUDITOR"]
    priority: int = Field(default=100, ge=1, le=1000)


class WorkloadIdentityRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    subject: str = Field(min_length=2, max_length=250)
    certificate_pem: str = Field(min_length=32, max_length=20_000)
    scopes: list[str] = Field(min_length=1)
    expires_in_days: int = Field(default=90, ge=1, le=365)
    agent_name: str | None = Field(default=None, min_length=1, max_length=100)


class WorkloadIdentityRevocation(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class ElevationRequest(BaseModel):
    role: Literal["PLATFORM_ADMIN", "SECURITY_ANALYST", "AUDITOR"]
    reason: str = Field(min_length=8, max_length=1000)
    minutes: int = Field(default=30, ge=5, le=120)


class ElevationDecisionRequest(BaseModel):
    approved: bool


class BreakGlassRequest(BaseModel):
    reason: str = Field(min_length=12, max_length=1000)
    minutes: int = Field(default=30, ge=5, le=60)


class ObservabilityConfigurationRequest(BaseModel):
    tracing_enabled: bool
    metrics_enabled: bool
    structured_logs_enabled: bool
    sample_rate: float = Field(ge=0, le=1)
    retention_limit: int = Field(ge=100, le=100_000)


class ExportDestinationRequest(BaseModel):
    name: str = Field(min_length=3, max_length=100)
    destination_type: Literal["SIGNED_WEBHOOK", "SPLUNK", "MICROSOFT_SENTINEL", "ELASTIC", "GRAFANA_LOKI", "SYSLOG", "STIX_TAXII"]
    endpoint: str = Field(min_length=8, max_length=500)
    enabled: bool = False
    signing_key_reference: str | None = Field(default=None, max_length=128)
    minimization_profile: Literal["MINIMAL", "STANDARD", "FORENSIC"] = "STANDARD"
    rate_limit_per_minute: int = Field(default=60, ge=1, le=10_000)
    max_attempts: int = Field(default=5, ge=1, le=20)


class SecurityExportRequest(BaseModel):
    destination_id: str
    event: dict


class AuditRetentionRequest(BaseModel):
    retention_days: int = Field(ge=30, le=3650)
    immutable_enabled: bool = False


class LegalHoldRequest(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    reason: str = Field(min_length=12, max_length=1000)
    agent_name: str | None = Field(default=None, max_length=100)
    starts_at: str | None = None
    ends_at: str | None = None


class RetentionExecutionRequest(BaseModel):
    confirm: bool = False


class NotificationDestinationRequest(BaseModel):
    name: str = Field(min_length=3,max_length=100)
    channel: Literal["EMAIL","SLACK","MICROSOFT_TEAMS","PAGERDUTY","OPSGENIE"]
    endpoint_reference: str = Field(min_length=3,max_length=128)
    enabled: bool = False
    minimum_severity: Literal["INFO","LOW","MEDIUM","HIGH","CRITICAL"] = "HIGH"
    quiet_start_hour: int | None = Field(default=None,ge=0,le=23)
    quiet_end_hour: int | None = Field(default=None,ge=0,le=23)
    critical_bypass: bool = True
    escalation_minutes: int = Field(default=15,ge=0,le=1440)


class NotificationTemplateRequest(BaseModel):
    name: str = Field(min_length=3,max_length=100)
    event_type: str = Field(min_length=1,max_length=100)
    subject_template: str = Field(min_length=1,max_length=200)
    body_template: str = Field(min_length=1,max_length=2000)


class ExternalNotificationRequest(BaseModel):
    destination_id: str
    template_id: str | None = None
    event: dict


class IncidentDestinationRequest(BaseModel):
    name: str = Field(min_length=3,max_length=100)
    system_type: Literal["JIRA","SERVICENOW"]
    endpoint: str = Field(min_length=8,max_length=500)
    credential_reference: str = Field(min_length=3,max_length=128)
    project_or_table: str = Field(min_length=1,max_length=100)
    enabled: bool = False


class ExternalIncidentRequest(BaseModel):
    destination_id: str
    alert: dict


class PrivateDestinationAllowRequest(BaseModel):
    host: str = Field(min_length=1,max_length=255)
    reason: str = Field(min_length=3,max_length=500)


class ApprovalLinkCreateRequest(BaseModel):
    request_id: str
    decision: Literal["APPROVED","DENIED"]
    minutes: int = Field(default=15,ge=5,le=60)


class ApprovalLinkConsumeRequest(BaseModel):
    token: str = Field(min_length=32,max_length=256)


class SignedCallbackRequest(BaseModel):
    record_id: str
    payload: dict
    signature: str
    key_reference: str = Field(min_length=3,max_length=128)


class IsolationConfigurationRequest(BaseModel):
    enabled: bool = False
    image: str = Field(min_length=3,max_length=128)
    cpu_limit: float = Field(ge=.1,le=2)
    memory_mb: int = Field(ge=64,le=1024)
    pids_limit: int = Field(ge=16,le=256)
    timeout_seconds: int = Field(ge=1,le=300)


class IsolatedJobRequest(BaseModel):
    job_type: Literal["SANDBOX_PROBE"]


class IsolationOperationsRequest(BaseModel):
    global_kill_switch: bool = False
    network_enabled: bool = False
    destination_allowlist: list[str] = Field(default_factory=list)
    dns_allowlist: list[str] = Field(default_factory=list)


class WorkspaceCreateRequest(BaseModel):
    agent_name: str = Field(min_length=1,max_length=64)


class KubernetesJobRequest(BaseModel):
    agent_name: str = Field(min_length=1,max_length=64)
    job_id: str = Field(min_length=1,max_length=64)


class ArtifactQuarantineRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=128)
    content_base64: str = Field(min_length=1, max_length=2_000_000)


class ServiceAccountRotateRequest(BaseModel):
    expires_in_days: int | None = Field(default=90, ge=1, le=365)


class ComplianceReportRequest(BaseModel):
    title: str = Field(min_length=3, max_length=150)
    date_from: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    date_to: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    severities: list[Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]] = Field(default_factory=list)
    event_types: list[Literal["POLICY", "AUTHENTICATION", "APPROVAL", "EXECUTION"]] = Field(default_factory=list)


class ReportScheduleRequest(BaseModel):
    title: str = Field(min_length=3,max_length=150)
    frequency: Literal["DAILY","WEEKLY","MONTHLY"]
    next_run_at: str = Field(min_length=10,max_length=40)


class PostmortemRequest(BaseModel):
    incident_id: str = Field(min_length=1,max_length=100)
    title: str = Field(min_length=3,max_length=150)


class EndpointCollectorRequest(BaseModel):
    name: str = Field(min_length=3,max_length=100)
    owner: str = Field(min_length=3,max_length=100)
    purpose: str = Field(min_length=5,max_length=300)
    consent_reference: str = Field(min_length=6,max_length=150)
    permissions: list[Literal["PROCESS_HEALTH","FILESYSTEM_EVENTS","NETWORK_METADATA","RESOURCE_USAGE"]]
    approved_directories: list[str] = Field(default_factory=list,max_length=20)
    retention_days: int = Field(ge=1,le=90)
    public_key_fingerprint: str = Field(min_length=32,max_length=128)


class EndpointCollectorStateRequest(BaseModel):
    enabled: bool


class BrowserConnectorRequest(BaseModel):
    name: str = Field(min_length=3,max_length=100)
    owner: str = Field(min_length=3,max_length=100)
    purpose: str = Field(min_length=5,max_length=300)
    domains: list[str] = Field(min_length=1,max_length=50)
    consent_reference: str = Field(min_length=6,max_length=150)


class BrowserConnectorStateRequest(BaseModel):
    enabled: bool


class DefensiveResponseRequest(BaseModel):
    action: Literal["TERMINATE_APPROVED_PROCESS","QUARANTINE_FILE","TEMPORARY_NETWORK_ISOLATION","REVOKE_CREDENTIAL","SUSPEND_AGENT","DISABLE_TOOL","DISABLE_INTEGRATION"]
    target: str = Field(min_length=1,max_length=200)
    reason: str = Field(min_length=5,max_length=500)
    duration_minutes: int = Field(ge=1,le=1440)


class SimulationStateRequest(BaseModel):
    enabled: bool


class SimulationRunRequest(BaseModel):
    scenario_id: str = Field(min_length=3,max_length=80)


class UniversalControlRequest(BaseModel):
    enabled: bool
    owner: str = Field(default="",max_length=100)
    purpose: str = Field(default="",max_length=300)
    permissions: list[str] = Field(default_factory=list,max_length=100)
    agent_allowlist: list[str] = Field(default_factory=list,max_length=100)
    target_allowlist: list[str] = Field(default_factory=list,max_length=100)
    expires_at: str | None = Field(default=None,max_length=40)
    human_approval: bool = True
    dry_run: bool = True
    rate_limit_per_minute: int = Field(default=10,ge=1,le=1000)
    resource_limit: int = Field(default=10,ge=1,le=1000)
    global_kill_switch: bool = False
    disabled_agents: list[str] = Field(default_factory=list,max_length=100)
    integration_kill_switch: bool = False


class CapabilityRemovalRequest(BaseModel):
    capability: str = Field(min_length=2,max_length=100)
    reason: str = Field(min_length=8,max_length=500)


class RemovalStepRequest(BaseModel):
    step_name: str = Field(min_length=3,max_length=100)
    evidence: str = Field(min_length=5,max_length=1000)


class EmergencyShutdownRequest(BaseModel):
    reason: str = Field(min_length=8,max_length=500)


class ThreatRegisterRequest(BaseModel):
    status: Literal["NEEDS_REVIEW","OPEN","MONITORED","MITIGATED","ACCEPTED"]
    severity: Literal["LOW","MEDIUM","HIGH","CRITICAL"]
    asset: str = Field(min_length=3,max_length=300)
    threat_actor: str = Field(min_length=3,max_length=300)
    attack_path: str = Field(min_length=3,max_length=1000)
    existing_controls: list[str] = Field(default_factory=list,max_length=100)
    residual_risk: Literal["LOW","MEDIUM","HIGH","CRITICAL"]
    test_evidence: list[str] = Field(default_factory=list,max_length=100)
    incident_response: str = Field(min_length=3,max_length=1000)
    owner: str = Field(min_length=3,max_length=150)
    review_date: str | None = Field(default=None,max_length=10)


class RateLimitPolicyRequest(BaseModel):
    enabled: bool
    request_limit: int = Field(ge=1, le=10_000)
    window_seconds: int = Field(ge=1, le=86_400)
    block_seconds: int = Field(ge=1, le=86_400)
    max_failed_attempts: int = Field(ge=1, le=100)


class ActionRequest(BaseModel):
    """An action requested by an agent."""

    action: str = Field(
        min_length=1,
        max_length=100,
        examples=["read_file"],
    )

    approval: Literal[
        "APPROVED",
        "DENIED",
    ] | None = Field(
        default=None,
        description=(
            "Human decision for a legacy "
            "policy-evaluation request."
        ),
        examples=["APPROVED"],
    )


class ToolRequestCreate(BaseModel):
    """A controlled tool request."""

    action: str = Field(
        min_length=1,
        max_length=100,
        examples=["read_file"],
    )

    target: str = Field(
        default="",
        max_length=500,
        examples=["public_report.txt"],
    )

    payload: dict = Field(
        default_factory=dict,
        examples=[{}],
    )

    dry_run: bool = Field(
        default=False,
        description=(
            "Preview the operation without "
            "changing sandbox files."
        ),
    )


class AlertUpdateRequest(BaseModel):
    """Administrator alert workflow update."""

    status: Literal["OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "DISMISSED"]
    assigned_to: str | None = Field(default=None, max_length=100)
    note: str | None = Field(default=None, max_length=2000)


class AlertNoteRequest(BaseModel):
    """Administrator investigation note."""

    note: str = Field(min_length=1, max_length=2000)


class NotificationRetentionUpdate(BaseModel):
    retention_days: int = Field(ge=7, le=3650)


class ToolApprovalDecision(BaseModel):
    """An administrator's approval decision."""

    decision: Literal[
        "APPROVED",
        "DENIED",
    ]

    note: str | None = Field(
        default=None,
        max_length=1000,
        examples=[
            "Approved after reviewing the target."
        ],
    )


def require_admin(x_admin_pin: str | None):
    """Authenticate a named administrator session or the temporary legacy PIN."""
    if not x_admin_pin:
        raise HTTPException(
            status_code=401,
            detail="Administrator authentication is required.",
        )
    if x_admin_pin.startswith("gga_"):
        try:
            return validate_session(x_admin_pin)
        except ValueError as error:
            raise HTTPException(status_code=401, detail=str(error)) from error
    configured_pin = os.getenv("GREYGUARD_ADMIN_PIN")
    # The shared PIN bypasses named accounts and MFA, so it is never honoured in production.
    legacy_pin_allowed = os.getenv("GREYGUARD_ENV", "development").strip().lower() != "production"
    if legacy_pin_allowed and configured_pin and x_admin_pin and hmac.compare_digest(x_admin_pin, configured_pin):
        return {"admin_id": "legacy", "email": "legacy", "display_name": "Legacy Administrator", "role": "PLATFORM_ADMIN", "install_operator": True, "permissions": ["admin:manage", "approval:manage", "identity:manage", "incident:manage", "read"]}
    raise HTTPException(status_code=401, detail="Administrator authentication failed.")


def serialize_agent(
    agent_name,
    state,
):
    """Convert an agent state into API data."""

    identity = None

    try:
        identity = (
            main.get_public_agent_identity(
                agent_name
            )
        )

    except KeyError:
        identity = None

    return {
        "agent_name": agent_name,
        "agent_status": state[
            "agent_status"
        ],
        "risk_score": state["risk_score"],
        "risk_level": main.get_risk_level(
            state["risk_score"]
        ),
        "blocked_attempts": state[
            "blocked_attempts"
        ],
        "identity": identity,
    }


def authenticate_request(
    x_agent_name,
    x_agent_key,
    action,
    x_ssl_client_verify=None,
    x_ssl_client_cert=None,
):
    """Authenticate an agent and enforce scope.

    A client certificate verified by the reverse proxy (see
    docs/agent-certificate-authentication.md) takes priority whenever one was actually
    presented; an agent that never presents one authenticates exactly as it always has, via
    X-Agent-Name/X-Agent-Key. A presented-but-invalid certificate fails outright rather than
    silently retrying against the credential headers.
    """

    try:
        if certificate_was_presented(x_ssl_client_verify):
            return authenticate_and_authorize_agent_by_certificate(
                verify_header=x_ssl_client_verify,
                client_cert_pem=x_ssl_client_cert,
                action=action,
                claimed_agent_name=x_agent_name,
            )

        return (
            main.authenticate_and_authorize_agent(
                agent_name=x_agent_name,
                credential=x_agent_key,
                action=action,
            )
        )

    except (
        main.AgentAuthenticationError
    ) as error:
        raise HTTPException(
            status_code=401,
            detail=str(error),
            headers={
                "WWW-Authenticate": (
                    "AgentCredential"
                )
            },
        ) from error

    except main.AgentScopeError as error:
        raise HTTPException(
            status_code=403,
            detail=str(error),
        ) from error


def authenticate_agent_owner(
    requested_agent_name,
    x_agent_name,
    x_agent_key,
    required_scope,
    x_ssl_client_verify=None,
    x_ssl_client_cert=None,
):
    """Authenticate an agent accessing its records."""

    authentication = authenticate_request(
        x_agent_name=x_agent_name,
        x_agent_key=x_agent_key,
        action=required_scope,
        x_ssl_client_verify=x_ssl_client_verify,
        x_ssl_client_cert=x_ssl_client_cert,
    )

    identity = authentication["identity"]

    normalized_requested_name = (
        main.normalize_agent_name(
            requested_agent_name
        )
    )

    if (
        identity["agent_name"]
        != normalized_requested_name
    ):
        main.record_authentication_event(
            claimed_agent_name=(
                identity["agent_name"]
            ),
            authenticated_agent_name=(
                identity["agent_name"]
            ),
            action=required_scope,
            outcome="RESOURCE_DENIED",
            reason=(
                "Agent attempted to access "
                "another agent's records."
            ),
        )

        raise HTTPException(
            status_code=403,
            detail=(
                "Authenticated agent cannot "
                "access another agent's records."
            ),
        )

    return identity


@app.post("/auth/login")
def administrator_login(credentials: AdministratorLogin, request: Request):
    try:
        return authenticate_administrator(
            credentials.email, credentials.password, credentials.mfa_code,
            credentials.device_name, request.client.host if request.client else "",
        )
    except PermissionError as error:
        raise HTTPException(status_code=428, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error


@app.get("/auth/setup-status")
def setup_status():
    """Public, pre-authentication check so the frontend knows whether to route a fresh
    install into the one-time first-administrator setup wizard instead of the login page."""
    return {"needs_setup": count_administrators() == 0}


@app.post("/auth/setup", status_code=201)
def complete_first_administrator_setup(payload: FirstAdministratorSetup, request: Request):
    try:
        return setup_first_administrator(
            payload.email, payload.display_name, payload.password,
            payload.device_name, request.client.host if request.client else "",
        )
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.get("/auth/sso/providers")
def sso_providers():
    """Public, pre-authentication listing so the login page knows whether to show an SSO button."""
    return {"providers": list_enabled_providers_for_login()}


@app.post("/auth/sso/{provider_id}/begin")
def sso_begin(provider_id: str):
    try:
        return begin_sso_login(provider_id)
    except SSOError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/auth/sso/callback")
def sso_callback(payload: SSOCallback, request: Request):
    try:
        return complete_sso_login(
            payload.state, payload.code, payload.device_name,
            request.client.host if request.client else "",
        )
    except SSOError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error


@app.post("/auth/refresh")
def administrator_refresh(credentials: AdministratorRefresh, request: Request):
    try:
        return refresh_access_token(
            credentials.refresh_token, credentials.device_name,
            request.client.host if request.client else "",
        )
    except ValueError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error


@app.get("/auth/me")
def current_administrator(x_admin_pin: str | None = Header(default=None)):
    return require_admin(x_admin_pin)


@app.post("/auth/active-org")
def switch_active_organization(payload: ActiveOrgSwitch, x_admin_pin: str | None = Header(default=None)):
    """Switch which org the current session acts as, without re-authenticating."""
    actor = require_admin(x_admin_pin)
    if not x_admin_pin or not x_admin_pin.startswith("gga_"):
        raise HTTPException(status_code=400, detail="The legacy administrator PIN has no session to switch.")
    try:
        organizations.switch_active_org(actor["admin_id"], payload.org_id, hashlib.sha256(x_admin_pin.encode()).hexdigest())
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error
    return validate_session(x_admin_pin)


@app.post("/organizations", status_code=201)
def create_organization_route(payload: OrganizationCreate, x_admin_pin: str | None = Header(default=None)):
    actor = require_install_operator(x_admin_pin)
    try:
        return organizations.create_organization(payload.name, actor["admin_id"], payload.slug)
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.get("/organizations/{org_id}/members")
def list_organization_members(org_id: str, x_admin_pin: str | None = Header(default=None)):
    actor = require_admin(x_admin_pin)
    if organizations.get_membership(org_id, actor["admin_id"]) is None:
        raise HTTPException(status_code=403, detail="You are not a member of that organization.")
    return {"members": organizations.list_members(org_id)}


@app.post("/organizations/{org_id}/invitations", status_code=201)
def create_organization_invitation(org_id: str, payload: OrganizationInvitationCreate, x_admin_pin: str | None = Header(default=None)):
    actor = require_admin(x_admin_pin)
    try:
        return organizations.create_invitation(
            org_id, payload.email, payload.operational_role, payload.governance_role, actor["admin_id"],
        )
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/organizations/invitations/accept")
def accept_organization_invitation(payload: OrganizationInvitationAccept, x_admin_pin: str | None = Header(default=None)):
    actor = require_admin(x_admin_pin)
    try:
        return organizations.accept_invitation(payload.token, actor["admin_id"], actor["email"])
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.delete("/organizations/{org_id}/invitations/{invitation_id}")
def revoke_organization_invitation(org_id: str, invitation_id: str, x_admin_pin: str | None = Header(default=None)):
    actor = require_admin(x_admin_pin)
    try:
        organizations.revoke_invitation(org_id, invitation_id, actor["admin_id"])
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    return {"revoked": True}


@app.put("/organizations/{org_id}/members/{admin_id}")
def update_organization_member(org_id: str, admin_id: str, payload: OrganizationMembershipUpdate, x_admin_pin: str | None = Header(default=None)):
    actor = require_admin(x_admin_pin)
    try:
        return organizations.update_membership(
            org_id, admin_id, actor["admin_id"], payload.operational_role, payload.governance_role,
        )
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.delete("/organizations/{org_id}/members/{admin_id}")
def remove_organization_member(org_id: str, admin_id: str, x_admin_pin: str | None = Header(default=None)):
    actor = require_admin(x_admin_pin)
    try:
        organizations.remove_membership(org_id, admin_id, actor["admin_id"])
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    return {"removed": True}


@app.post("/auth/logout")
def administrator_logout(x_admin_pin: str | None = Header(default=None)):
    administrator = require_admin(x_admin_pin)
    if x_admin_pin and x_admin_pin.startswith("gga_"):
        revoke_session(x_admin_pin)
    return {"logged_out": True, "administrator": administrator["email"]}


@app.post("/auth/mfa/enroll")
def administrator_mfa_enroll(x_admin_pin: str | None = Header(default=None)):
    administrator = require_admin(x_admin_pin)
    return begin_mfa_enrollment(administrator["admin_id"])


@app.post("/auth/mfa/confirm")
def administrator_mfa_confirm(payload: MfaConfirmation, x_admin_pin: str | None = Header(default=None)):
    administrator = require_admin(x_admin_pin)
    try:
        return confirm_mfa(administrator["admin_id"], payload.code)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/auth/sessions")
def administrator_sessions(x_admin_pin: str | None = Header(default=None)):
    administrator = require_admin(x_admin_pin)
    return {"sessions": list_sessions(administrator["admin_id"])}


@app.delete("/auth/sessions/{session_id}")
def administrator_revoke_session(session_id: str, x_admin_pin: str | None = Header(default=None)):
    administrator = require_admin(x_admin_pin)
    try:
        revoke_session_by_id(administrator["admin_id"], session_id)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    return {"revoked": True, "session_id": session_id}


class MeterLimits(BaseModel):
    soft: int = Field(ge=0)
    hard: int = Field(ge=0)


class ContractLimits(BaseModel):
    agents: MeterLimits
    integrations: MeterLimits


class PlanAssignmentRequest(BaseModel):
    plan: Literal["UNASSIGNED", "FOUNDATION", "ENTERPRISE", "DEDICATED"]
    status: Literal["ACTIVE", "TRIAL", "EXPIRED", "SUSPENDED"] = "ACTIVE"
    trial_days: int | None = Field(default=None, ge=1, le=entitlements.MAX_TRIAL_DAYS)
    contract_limits: ContractLimits | None = Field(default=None, description="Required for Dedicated: the contract's agent and integration limits.")


class EntitlementOverrideRequest(BaseModel):
    key: str = Field(min_length=3, max_length=100)
    value: bool | int | None = None
    reason: str = Field(min_length=10, max_length=500)
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


@app.get("/entitlements")
def current_entitlements(x_admin_pin: str | None = Header(default=None)):
    """The administrator's own org's plan, features, limits and usage (read-only for every role,
    so reviewers and auditors can see what governs them)."""
    return entitlements.get_entitlements(organizations.resolve_org_id(require_admin(x_admin_pin)))


@app.get("/entitlements/{org_id}")
def organization_entitlements(org_id: str, x_admin_pin: str | None = Header(default=None)):
    require_install_operator(x_admin_pin)
    _require_existing_org(org_id)
    return {**entitlements.get_entitlements(org_id), "history": entitlements.entitlement_history(org_id)}


@app.put("/entitlements/{org_id}")
def assign_organization_plan(org_id: str, payload: PlanAssignmentRequest, x_admin_pin: str | None = Header(default=None)):
    """Plans are assigned by install operators, never by the org itself."""
    administrator = require_install_operator(x_admin_pin)
    _require_existing_org(org_id)
    try:
        entitlements.assign_plan(org_id, payload.plan, payload.status, policy_actor(administrator), payload.trial_days,
                                 payload.contract_limits.model_dump() if payload.contract_limits else None)
        return entitlements.get_entitlements(org_id)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/entitlements/{org_id}/overrides", status_code=201)
def add_entitlement_override(org_id: str, payload: EntitlementOverrideRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    _require_existing_org(org_id)
    try:
        return entitlements.add_override(org_id, payload.key, payload.value, payload.reason,
                                         policy_actor(administrator), payload.expires_in_days)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.delete("/entitlements/{org_id}/overrides/{override_id}")
def revoke_entitlement_override(org_id: str, override_id: str, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    try:
        return entitlements.revoke_override(org_id, override_id, policy_actor(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


class BillingLinkRequest(BaseModel):
    plan: Literal["FOUNDATION", "ENTERPRISE", "DEDICATED"]
    billing_email: str = Field(min_length=3, max_length=254)


class BillingContactRequest(BaseModel):
    billing_email: str = Field(min_length=3, max_length=254)


class BillingSimulationRequest(BaseModel):
    event_type: Literal["PAYMENT_SUCCEEDED", "PAYMENT_FAILED", "SUBSCRIPTION_CANCELED"]
    amount_minor: int | None = Field(default=None, ge=0)
    currency: str | None = Field(default=None, min_length=3, max_length=3)


class LicenseLeaseRequest(BaseModel):
    token: str = Field(min_length=20, max_length=4000)


def require_billing_manager(x_admin_pin):
    """Billing is an org-governance concern: its owners and billing administrators manage it,
    whatever their operational role. Install operators can always see it."""
    administrator = require_admin(x_admin_pin)
    if administrator.get("governance_role") not in ("OWNER", "BILLING_ADMIN") and not administrator.get("install_operator"):
        raise HTTPException(status_code=403, detail="Organization owner or billing administrator access is required.")
    return administrator


@app.get("/billing")
def current_billing(x_admin_pin: str | None = Header(default=None)):
    """Billing status for the administrator's own org. GreyGuard holds no card data to show."""
    return billing.billing_summary(organizations.resolve_org_id(require_admin(x_admin_pin)))


@app.get("/billing/events")
def current_billing_events(x_admin_pin: str | None = Header(default=None)):
    org_id = organizations.resolve_org_id(require_billing_manager(x_admin_pin))
    return {"events": billing.billing_events(org_id), "verification": billing.verify_billing_evidence(org_id)}


@app.put("/billing/contact")
def update_billing_contact(payload: BillingContactRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_billing_manager(x_admin_pin)
    try:
        return billing.update_contact(organizations.resolve_org_id(administrator), payload.billing_email, policy_actor(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except billing.BillingError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/billing/webhooks/{provider_name}")
async def receive_billing_webhook(provider_name: str, request: Request):
    """Provider webhooks authenticate by signature, not by session. Rejections say only why the
    request was not trusted; acknowledgements never reveal whether a subscription exists."""
    body = await request.body()
    if len(body) > 64_000:
        raise HTTPException(status_code=413, detail="Billing webhook body is too large.")
    try:
        return billing.handle_webhook(provider_name, body, request.headers)
    except billing.WebhookRejected as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    except billing.BillingError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.get("/billing/{org_id}")
def organization_billing(org_id: str, x_admin_pin: str | None = Header(default=None)):
    require_install_operator(x_admin_pin)
    _require_existing_org(org_id)
    return {**billing.billing_summary(org_id), "events": billing.billing_events(org_id),
            "verification": billing.verify_billing_evidence(org_id)}


@app.post("/billing/{org_id}/link", status_code=201)
def link_organization_billing(org_id: str, payload: BillingLinkRequest, x_admin_pin: str | None = Header(default=None)):
    """Open a subscription at the provider and assign the matching plan. Plans stay
    install-operator decisions: an org never subscribes itself into a plan."""
    administrator = require_install_operator(x_admin_pin)
    _require_existing_org(org_id)
    actor = policy_actor(administrator)
    try:
        summary = billing.link_account(org_id, payload.plan, payload.billing_email, actor)
    except billing.BillingError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    entitlements.assign_plan(org_id, payload.plan, "ACTIVE", actor)
    return summary


@app.post("/billing/{org_id}/cancel")
def cancel_organization_billing(org_id: str, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    try:
        return billing.cancel_account(org_id, policy_actor(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except billing.BillingError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/billing/{org_id}/simulate")
def simulate_organization_billing_event(org_id: str, payload: BillingSimulationRequest, x_admin_pin: str | None = Header(default=None)):
    """Sandbox only: drive a mock-provider event through the real signed webhook path."""
    require_install_operator(x_admin_pin)
    try:
        result = billing.simulate_event(org_id, payload.event_type, payload.amount_minor, payload.currency)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except (billing.BillingError, billing.WebhookRejected) as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    return {**result, "billing": billing.billing_summary(org_id)}


@app.get("/license")
def install_license(x_admin_pin: str | None = Header(default=None)):
    require_install_operator(x_admin_pin)
    return {**licensing.license_status(), "history": licensing.license_history()}


@app.put("/license")
def install_license_lease(payload: LicenseLeaseRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    try:
        return licensing.install_lease(payload.token, policy_actor(administrator))
    except licensing.LicenseError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


class OrganizationOnboardRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    slug: str | None = Field(default=None, max_length=100)
    owner_email: str = Field(min_length=3, max_length=254)
    plan: Literal["FOUNDATION", "ENTERPRISE", "DEDICATED"] | None = None
    trial_days: int | None = Field(default=None, ge=1, le=entitlements.MAX_TRIAL_DAYS)
    pilot: bool = Field(default=False, description="Start the standard paid-pilot template (Enterprise, 90-day trial); overrides plan and trial_days.")


class OffboardingRequest(BaseModel):
    reason: str = Field(min_length=10, max_length=1000)
    retention_days: int = Field(default=org_lifecycle.DEFAULT_RETENTION_DAYS, ge=0, le=org_lifecycle.MAX_RETENTION_DAYS)


class OrganizationDeletionRequest(BaseModel):
    confirm_slug: str = Field(min_length=1, max_length=200)


def require_org_owner(org_id, x_admin_pin):
    """An owner of this org (its governance role, whatever the operational role), or an install
    operator."""
    administrator = require_admin(x_admin_pin)
    if administrator.get("install_operator"):
        _require_existing_org(org_id)
        return administrator
    membership = organizations.get_membership(org_id, administrator["admin_id"])
    if not membership or membership["governance_role"] != "OWNER" or membership.get("status", "ACTIVE") != "ACTIVE":
        raise HTTPException(status_code=403, detail="Organization owner access is required.")
    return administrator


def _lifecycle_call(function, *args):
    try:
        return function(*args)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except (org_lifecycle.LifecycleError, ValueError) as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.post("/organizations/onboard", status_code=201)
def onboard_organization(payload: OrganizationOnboardRequest, x_admin_pin: str | None = Header(default=None)):
    """Create a customer org without joining it, invite its first owner, optionally assign a plan."""
    administrator = require_install_operator(x_admin_pin)
    result = _lifecycle_call(org_lifecycle.onboard, payload.name, payload.slug, payload.owner_email,
                             administrator["admin_id"], policy_actor(administrator),
                             None if payload.pilot else payload.plan, None if payload.pilot else payload.trial_days)
    if payload.pilot:
        result["pilot"] = _pilot_call(pilots.start_pilot, result["organization"]["org_id"], policy_actor(administrator))
    return result


@app.get("/organizations/{org_id}/lifecycle")
def organization_lifecycle(org_id: str, x_admin_pin: str | None = Header(default=None)):
    administrator = require_admin(x_admin_pin)
    if not administrator.get("install_operator") and organizations.get_membership(org_id, administrator["admin_id"]) is None:
        raise HTTPException(status_code=403, detail="You are not a member of that organization.")
    return _lifecycle_call(org_lifecycle.lifecycle, org_id)


@app.post("/organizations/{org_id}/export")
def export_organization_data(org_id: str, x_admin_pin: str | None = Header(default=None)):
    """Everything the org owns, as one JSON bundle. Available in every state short of deletion -
    evidence export is a mandatory protection."""
    administrator = require_org_owner(org_id, x_admin_pin)
    bundle = _lifecycle_call(org_lifecycle.export_organization, org_id, policy_actor(administrator))
    return JSONResponse(bundle, headers={"Content-Disposition": f'attachment; filename="greyguard-{org_id}-export.json"'})


@app.post("/organizations/{org_id}/offboarding")
def start_organization_offboarding(org_id: str, payload: OffboardingRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_org_owner(org_id, x_admin_pin)
    return _lifecycle_call(org_lifecycle.start_offboarding, org_id, policy_actor(administrator), payload.reason,
                           payload.retention_days)


@app.delete("/organizations/{org_id}/offboarding")
def cancel_organization_offboarding(org_id: str, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    return _lifecycle_call(org_lifecycle.cancel_offboarding, org_id, policy_actor(administrator))


@app.post("/organizations/{org_id}/deletion")
def delete_organization_route(org_id: str, payload: OrganizationDeletionRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    _require_existing_org(org_id)
    return _lifecycle_call(org_lifecycle.delete_organization, org_id, policy_actor(administrator), payload.confirm_slug)


@app.get("/organizations/{org_id}/deletion-certificate")
def organization_deletion_certificate(org_id: str, x_admin_pin: str | None = Header(default=None)):
    require_install_operator(x_admin_pin)
    certificate = _lifecycle_call(org_lifecycle.deletion_certificate, org_id)
    return {**certificate, "verified": org_lifecycle.verify_certificate(certificate)}


class GatewayCreateRequest(BaseModel):
    name: str = Field(min_length=3, max_length=100)
    max_offline_seconds: int = Field(default=gateways.DEFAULT_OFFLINE_SECONDS, ge=gateways.MIN_OFFLINE_SECONDS,
                                     le=gateways.MAX_OFFLINE_SECONDS)


class GatewayEnrollRequest(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    node_version: str | None = Field(default=None, max_length=100)


class GatewayHeartbeatRequest(BaseModel):
    applied_digest: str | None = Field(default=None, max_length=64)
    node_version: str | None = Field(default=None, max_length=100)


class GatewayRevokeRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


def _gateway_node(x_gateway_node, x_gateway_key):
    try:
        return gateways.authenticate(x_gateway_node, x_gateway_key)
    except gateways.GatewayAuthError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error


def _signing_call(function, *args):
    try:
        return function(*args)
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@app.get("/gateways")
def list_gateway_nodes(x_admin_pin: str | None = Header(default=None)):
    """The org's gateway fleet: which nodes are in sync, out of date or silent past their offline allowance."""
    return gateways.list_nodes(organizations.resolve_org_id(require_admin(x_admin_pin)))


@app.post("/gateways", status_code=201)
def create_gateway_node(payload: GatewayCreateRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    entitlements.require_feature(org_id, "gateway_nodes")
    try:
        return gateways.create_node(org_id, payload.name, policy_actor(administrator), payload.max_offline_seconds)
    except gateways.GatewayError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.post("/gateways/{node_id}/revoke")
def revoke_gateway_node(node_id: str, payload: GatewayRevokeRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return gateways.revoke_node(organizations.resolve_org_id(administrator), node_id, policy_actor(administrator), payload.reason)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.get("/gateways/distribution-key")
def gateway_distribution_key():
    """The public key gateways verify policy bundles with. Public by design."""
    return _signing_call(gateways.public_key)


@app.post("/gateways/enroll")
def enroll_gateway_node(payload: GatewayEnrollRequest):
    """Node side: a one-time enrollment token is the only authentication."""
    try:
        return _signing_call(gateways.enroll, payload.token, payload.node_version)
    except gateways.GatewayAuthError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error


@app.get("/gateways/bundle")
def gateway_policy_bundle(x_gateway_node: str | None = Header(default=None), x_gateway_key: str | None = Header(default=None)):
    return _signing_call(gateways.issue_bundle, _gateway_node(x_gateway_node, x_gateway_key))


@app.post("/gateways/heartbeat")
def gateway_heartbeat(payload: GatewayHeartbeatRequest, x_gateway_node: str | None = Header(default=None),
                      x_gateway_key: str | None = Header(default=None)):
    node = _gateway_node(x_gateway_node, x_gateway_key)
    return gateways.heartbeat(node, payload.applied_digest, payload.node_version)


class StatusIncidentRequest(BaseModel):
    title: str = Field(min_length=5, max_length=200)
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4"]
    components: list[Literal["api", "database", "delivery_worker", "policy_distribution"]] = Field(min_length=1)
    message: str = Field(min_length=5, max_length=2000)


class StatusUpdateRequest(BaseModel):
    state: Literal["INVESTIGATING", "IDENTIFIED", "MONITORING", "RESOLVED"]
    message: str = Field(min_length=5, max_length=2000)


class StatusMaintenanceRequest(BaseModel):
    title: str = Field(min_length=5, max_length=200)
    components: list[Literal["api", "database", "delivery_worker", "policy_distribution"]] = Field(min_length=1)
    starts_at: str = Field(min_length=10, max_length=40)
    ends_at: str = Field(min_length=10, max_length=40)
    message: str = Field(default="", max_length=2000)


def _status_call(function, *args):
    try:
        return function(*args)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except service_status.StatusError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/status")
def public_service_status():
    """Public, tenant-free service status for the operated service."""
    return service_status.public_status()


@app.get("/status/history")
def public_status_history():
    return service_status.history()


@app.get("/status/severities")
def public_status_severities():
    return {"severities": service_status.SEVERITIES, "note": service_status.NOT_AN_OUTAGE}


@app.post("/status/incidents", status_code=201)
def open_status_incident(payload: StatusIncidentRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    return _status_call(service_status.open_incident, payload.title, payload.severity, payload.components,
                        payload.message, policy_actor(administrator))


@app.post("/status/incidents/{incident_id}/updates")
def update_status_incident(incident_id: str, payload: StatusUpdateRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    return _status_call(service_status.update_incident, incident_id, payload.state, payload.message, policy_actor(administrator))


@app.post("/status/maintenance", status_code=201)
def schedule_status_maintenance(payload: StatusMaintenanceRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    return _status_call(service_status.schedule_maintenance, payload.title, payload.components, payload.starts_at,
                        payload.ends_at, payload.message, policy_actor(administrator))


class PageViewRequest(BaseModel):
    path: str = Field(min_length=2, max_length=90)


class AnalyticsSettingRequest(BaseModel):
    enabled: bool


class IncidentSlaTarget(BaseModel):
    acknowledge_minutes: int | None = Field(default=None, ge=1, le=incident_sla.MAX_MINUTES)
    resolve_minutes: int | None = Field(default=None, ge=1, le=incident_sla.MAX_MINUTES)


class IncidentSlaRequest(BaseModel):
    """The whole set of targets; a severity left out has no target."""

    targets: dict[Literal["CRITICAL", "HIGH"], IncidentSlaTarget]


def _sla_org(org_id: str, administrator: dict) -> None:
    """SLA targets are read and changed for the active organization only. Another org is the same
    404 whether or not it exists or the caller belongs to it."""
    if org_id != organizations.resolve_org_id(administrator) or organizations.get_membership(org_id, administrator["admin_id"]) is None:
        raise HTTPException(status_code=404, detail="Organization not found.")


@app.get("/organizations/{org_id}/incident-sla")
def get_incident_sla(org_id: str, x_admin_pin: str | None = Header(default=None)):
    """The org's incident response targets (P7.5 item 5, step 4). Any read role."""
    administrator = require_admin(x_admin_pin)
    _sla_org(org_id, administrator)
    return {**incident_sla.get_targets(org_id), "can_edit": has_permission(administrator, "admin:manage")}


@app.put("/organizations/{org_id}/incident-sla")
def put_incident_sla(org_id: str, payload: IncidentSlaRequest, x_admin_pin: str | None = Header(default=None)):
    """Replace the org's targets. admin:manage (the permission layer); an empty set means "No SLA set"."""
    administrator = require_admin(x_admin_pin)
    if not has_permission(administrator, "admin:manage"):
        raise HTTPException(status_code=403, detail="Changing response targets needs the Platform Administrator role.")
    _sla_org(org_id, administrator)
    try:
        result = incident_sla.set_targets(org_id, {severity: target.model_dump() for severity, target in payload.targets.items()},
                                          administrator.get("email") or policy_actor(administrator))
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    return {**result, "can_edit": True}


@app.post("/analytics/page-view", status_code=204)
def record_product_page_view(payload: PageViewRequest, x_admin_pin: str | None = Header(default=None)):
    """Counts one view of a fixed navigation path for the caller's org - nothing else is recorded."""
    product_analytics.record_page_view(organizations.resolve_org_id(require_admin(x_admin_pin)), payload.path)
    return Response(status_code=204)


@app.get("/organizations/{org_id}/adoption")
def organization_adoption(org_id: str, x_admin_pin: str | None = Header(default=None)):
    require_org_owner(org_id, x_admin_pin)
    return product_analytics.adoption(org_id)


@app.put("/organizations/{org_id}/analytics")
def set_organization_analytics(org_id: str, payload: AnalyticsSettingRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_org_owner(org_id, x_admin_pin)
    return product_analytics.set_org_enabled(org_id, payload.enabled, policy_actor(administrator))


class PilotConfirmationRequest(BaseModel):
    criterion: Literal["evidence_accepted", "no_service_incident"]
    note: str = Field(min_length=10, max_length=1000)


class PilotDecisionRequest(BaseModel):
    outcome: Literal["CONVERT", "EXTEND", "OFFBOARD"]
    reason: str = Field(min_length=10, max_length=1000)
    extend_days: int | None = Field(default=None, ge=1, le=pilots.MAX_EXTENSION_DAYS)


def _pilot_call(function, *args):
    try:
        return function(*args)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except (pilots.PilotError, org_lifecycle.LifecycleError) as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.get("/organizations/{org_id}/pilot")
def organization_pilot(org_id: str, x_admin_pin: str | None = Header(default=None)):
    """The org's pilot and its measured success criteria; members and install operators."""
    administrator = require_admin(x_admin_pin)
    if not administrator.get("install_operator") and organizations.get_membership(org_id, administrator["admin_id"]) is None:
        raise HTTPException(status_code=403, detail="You are not a member of that organization.")
    return {"pilot": _pilot_call(pilots.pilot_status, org_id)}


@app.post("/organizations/{org_id}/pilot", status_code=201)
def start_organization_pilot(org_id: str, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    _require_existing_org(org_id)
    return _pilot_call(pilots.start_pilot, org_id, policy_actor(administrator))


@app.post("/organizations/{org_id}/pilot/confirmations")
def confirm_organization_pilot_criterion(org_id: str, payload: PilotConfirmationRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    return _pilot_call(pilots.confirm, org_id, payload.criterion, payload.note, policy_actor(administrator))


@app.post("/organizations/{org_id}/pilot/decision")
def decide_organization_pilot(org_id: str, payload: PilotDecisionRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    return _pilot_call(pilots.decide, org_id, payload.outcome, payload.reason, policy_actor(administrator), payload.extend_days)


def with_capacity_notice(result, capacity):
    """Attach a soft-limit warning to a creation response, so the caller sees it at once."""
    if isinstance(result, dict) and capacity and capacity.get("warning"):
        return {**result, "capacity_warning": {"meter": capacity["meter"], "usage": capacity["usage"],
                                               "limit": capacity["limit"], "message": capacity["warning"]}}
    return result


def _integration_capacity(org_id, table, name, enabled):
    try:
        return entitlements.require_new_integration_capacity(org_id, table, name, enabled)
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


class ArchiveRequest(BaseModel):
    reason: str = Field(min_length=10, max_length=1000)


def _archive_call(function, *args):
    try:
        return function(*args)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except archival.ArchiveError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.post("/agents/{agent_name}/archive")
def archive_agent_identity(agent_name: str, payload: ArchiveRequest, x_admin_pin: str | None = Header(default=None)):
    """Retire an agent for good: its credential is revoked, its record and evidence stay, and it
    stops consuming plan capacity. Another org's agent is treated as missing."""
    administrator = require_platform_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    return _archive_call(archival.archive_agent, org_id, agent_name, policy_actor(administrator), payload.reason)


@app.post("/integrations/{kind}/{destination_id}/archive")
def archive_integration_destination(kind: Literal["security_export", "incident", "notification"], destination_id: str,
                                    payload: ArchiveRequest, x_admin_pin: str | None = Header(default=None)):
    """Retire a SIEM, incident-system or notification destination: disabled for good, history kept,
    capacity freed."""
    administrator = require_platform_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    return _archive_call(archival.archive_destination, org_id, kind, destination_id, policy_actor(administrator), payload.reason)


def _require_existing_org(org_id):
    try:
        organizations.get_organization(org_id)
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Organization not found.") from error


@app.get("/administrators")
def administrators(x_admin_pin: str | None = Header(default=None)):
    actor = require_install_operator(x_admin_pin)
    return {"administrators": list_administrators(), "count": len(list_administrators())}


@app.post("/administrators", status_code=201)
def register_administrator(registration: AdministratorCreate, x_admin_pin: str | None = Header(default=None)):
    actor = require_install_operator(x_admin_pin)
    try:
        created = create_administrator(registration.email, registration.display_name, registration.role, registration.password)
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    # Pair the new account into the actor's own org so they have a resolvable role on next login.
    organizations.ensure_membership(
        organizations.resolve_org_id(actor),
        created["admin_id"], registration.role, "MEMBER",
        invited_by=actor.get("admin_id"),
    )
    return created


@app.put("/administrators/{admin_id}")
def edit_administrator(admin_id: str, update: AdministratorUpdate, x_admin_pin: str | None = Header(default=None)):
    actor = require_install_operator(x_admin_pin)
    try:
        return update_administrator(admin_id, update.display_name, update.role, update.status,
                                    update.install_operator)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.post("/administrators/{admin_id}/password")
def reset_admin_password(admin_id: str, reset: AdministratorPasswordReset, x_admin_pin: str | None = Header(default=None)):
    actor = require_install_operator(x_admin_pin)
    try:
        return reset_administrator_password(admin_id, reset.new_password)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/administrators/{admin_id}/sessions/revoke")
def revoke_admin_sessions(admin_id: str, x_admin_pin: str | None = Header(default=None)):
    actor = require_install_operator(x_admin_pin)
    try:
        return {"admin_id": admin_id, "revoked_sessions": revoke_administrator_sessions(admin_id)}
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.get("/")
def home():
    """Return basic GreyGuard information."""

    return {
        "application": "GreyGuard",
        "version": "10.0",
        "status": "running",
        "purpose": (
            "Multi-agent identity, permission, "
            "and controlled-tool security"
        ),
        "documentation": "/docs",
    }


@app.get("/health")
def health():
    """Return API health information."""

    return {
        "status": "healthy",
        "version": "10.0",
        "registered_agents": len(
            main.agent_states
        ),
        "registered_identities": count_agent_identities(),
        "controlled_tools": len(
            main.get_supported_tools()
        ),
        "sandbox_initialized": True,
    }


def require_policy_editor(x_admin_pin):
    """Drafting policy is for Platform Admins (owner decision, 2026-11-02: analysts later, FU-SC-01).

    The permission layer already required admin:manage for every policy write; this states it
    here too, so the route and the layer agree instead of one silently overriding the other."""

    administrator = require_admin(x_admin_pin)

    if administrator["role"] != "PLATFORM_ADMIN":
        raise HTTPException(
            status_code=403,
            detail="Only a Platform Administrator can prepare policy changes.",
        )

    return administrator


def policy_actor(administrator):
    """Return a stable administrator audit identity."""

    return administrator.get("admin_id") or administrator["email"]


@app.post("/policy-versions/drafts", status_code=201)
def create_policy_version_draft(
    payload: PolicyDocumentRequest,
    x_admin_pin: str | None = Header(default=None),
):
    """Create an isolated policy draft."""

    administrator = require_policy_editor(x_admin_pin)

    try:
        return create_policy_draft(
            permissions=payload.permissions,
            risk_weights=payload.risk_weights,
            max_blocked_attempts=payload.max_blocked_attempts,
            max_risk_score=payload.max_risk_score,
            change_summary=payload.change_summary,
            created_by=policy_actor(administrator),
            org_id=organizations.resolve_org_id(administrator),
        )
    except (ValueError, RuntimeError) as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error


@app.put("/policy-versions/{policy_id}/draft")
def update_policy_version_draft(
    policy_id: str,
    payload: PolicyDocumentRequest,
    x_admin_pin: str | None = Header(default=None),
):
    """Update an isolated policy draft."""

    administrator = require_policy_editor(x_admin_pin)

    try:
        return update_policy_draft(
            policy_id=policy_id,
            permissions=payload.permissions,
            risk_weights=payload.risk_weights,
            max_blocked_attempts=payload.max_blocked_attempts,
            max_risk_score=payload.max_risk_score,
            change_summary=payload.change_summary,
            actor=policy_actor(administrator),
            org_id=organizations.resolve_org_id(administrator),
        )
    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error
    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error


def require_platform_admin(x_admin_pin):
    administrator = require_admin(x_admin_pin)
    if administrator["role"] != "PLATFORM_ADMIN":
        raise HTTPException(status_code=403, detail="Platform Admin approval is required.")
    return administrator


def require_install_operator(x_admin_pin):
    """Gate for install-wide controls no single tenant may own: administrator accounts, org
    creation, SSO configuration, rate limiting, observability and the SSRF allowlist.

    PLATFORM_ADMIN is not enough here: since P2.1 it is resolved from the caller's active org
    membership, and any administrator can create an org (and become its PLATFORM_ADMIN) - so
    gating these on it let any tenant's admin reset another org owner's password or open the
    install's private network to its own destinations. install_operator is a global account flag
    that no org-level action can grant."""
    administrator = require_admin(x_admin_pin)
    if not administrator.get("install_operator"):
        raise HTTPException(status_code=403, detail="Install operator access is required.")
    return administrator


@app.exception_handler(entitlements.EntitlementError)
async def entitlement_refused(_request: Request, error: entitlements.EntitlementError):
    """Plan, limit and restricted-mode refusals are 403s that say exactly what the plan allows."""
    return JSONResponse(status_code=403, content={"detail": str(error), "reason": "ENTITLEMENT"})


# Range bounds for the evidence lists (see time_range.py). Annotated, so a direct call in a test
# defaults to None rather than to a Query object.
RangeBound = Annotated[str | None, Query(max_length=64)]


def alert_scope(administrator):
    """Which alerts and notifications an administrator sees: their active org's, plus - for an
    install operator only - install-level ones that belong to no tenant (see
    alerts._visibility())."""
    return {
        "org_id": organizations.resolve_org_id(administrator),
        "include_install_level": bool(administrator.get("install_operator")),
    }


def require_agent_in_org(agent_name, administrator):
    """The normalized agent name, if that agent belongs to the administrator's active org.

    Agent names are a global namespace, so every administrator-facing /agents route must check
    ownership explicitly: otherwise one org's admin could rotate another org's agent credential
    and receive the new one. Another org's agent gets the same 404 as a missing one."""
    normalized_name = main.normalize_agent_name(agent_name)
    if main.agent_org_id(normalized_name) != organizations.resolve_org_id(administrator):
        raise HTTPException(status_code=404, detail="Agent not found.")
    return normalized_name


@app.post("/policy-versions/{policy_id}/submit")
def submit_policy_version(policy_id: str, x_admin_pin: str | None = Header(default=None)):
    administrator = require_policy_editor(x_admin_pin)
    try:
        return submit_policy(policy_id, policy_actor(administrator), org_id=organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/policy-versions/{policy_id}/approve")
def approve_policy_version(policy_id: str, acknowledge_conflicts: bool = Query(default=False),
                           impact_digest: str | None = Query(default=None, max_length=64, pattern="^[0-9a-f]{1,64}$"),
                           without_preview: bool = Query(default=False),
                           impact_since: str | None = Query(default=None, max_length=64),
                           impact_until: str | None = Query(default=None, max_length=64),
                           x_admin_pin: str | None = Header(default=None)):
    """Publish a pending version. What the impact preview says at approval, and whether the approver
    saw that same preview (impact_digest) or confirmed approving without one, is recorded with it.
    The preview is recomputed over the window the approver chose (impact_since/until), default 30 days."""
    administrator = require_platform_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    window = parse_time_range(impact_since, impact_until, org_id=org_id)
    try:
        preview = policy_impact.impact(policy_id, org_id=org_id, window=window)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except Exception:  # the preview is evidence for the record, never a reason to block publication
        logging.getLogger("greyguard.policy_impact").exception("Impact preview failed at approval of policy %s", policy_id)
        preview = None
    try:
        # Publishing is enforcement: the agent's org's published policy is read on every
        # decision (main.evaluate_action()), so there is no process-wide copy to update - before
        # P2.2's policy batch, approval overwrote one shared in-memory policy for every org, and a
        # restart silently reverted enforcement to the built-in rules.
        return approve_policy(policy_id, policy_actor(administrator), org_id=org_id, acknowledge_conflicts=acknowledge_conflicts,
                              impact_note=policy_impact.approval_note(preview, impact_digest, without_preview))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except policy_control.ApprovalRefused as error:
        # 409: the request is valid, but the change may not be published in its current state.
        raise HTTPException(status_code=409, detail=str(error), headers={"X-GreyGuard-Refusal": error.code}) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


class PolicyRebaseRequest(BaseModel):
    """For each conflicting item ("tool:<name>" or "threshold:<name>"), which side to keep."""

    resolutions: dict[str, Literal["draft", "published"]] = Field(default_factory=dict, max_length=500)


@app.post("/policy-versions/{policy_id}/rebase", status_code=201)
def rebase_policy_version(policy_id: str, payload: PolicyRebaseRequest | None = None, x_admin_pin: str | None = Header(default=None)):
    """A new draft with this version's own changes on the published version (P7.5 item 7)."""
    administrator = require_policy_editor(x_admin_pin)
    try:
        return policy_change.rebase(policy_id, policy_actor(administrator), (payload.resolutions if payload else None),
                                    org_id=organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Policy version not found.") from error
    except policy_change.RebaseConflict as error:
        raise HTTPException(status_code=409, detail={"message": str(error), "conflicts": error.conflicts}) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/policy-versions/{policy_id}/reject")
def reject_policy_version(policy_id: str, note: str = Query(min_length=3, max_length=1000), x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return reject_policy(policy_id, policy_actor(administrator), note, org_id=organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/policy-versions/{policy_id}/rollback", status_code=201)
def rollback_policy_version(policy_id: str, x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return create_rollback_draft(policy_id, policy_actor(administrator), org_id=organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/policy-versions")
def policy_versions(
    x_admin_pin: str | None = Header(default=None),
):
    """Return the administrator's org's policy versions, newest first."""

    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))

    return {
        "versions": list_policy_versions(org_id=org_id),
        "published": get_published_policy(org_id=org_id),
    }


@app.post("/policy-versions/{policy_id}/simulate")
def simulate_policy_version(policy_id: str, payload: PolicySimulationRequest, x_admin_pin: str | None = Header(default=None)):
    """Safely preview a decision with no enforcement side effects."""
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    try:
        return simulate_policy(policy_id, payload.action, payload.has_scope, payload.suspended, payload.current_risk, org_id=org_id)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.get("/policy-versions/{policy_id}/conflicts")
def policy_version_conflicts(policy_id: str, x_admin_pin: str | None = Header(default=None)):
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    try:
        return detect_policy_conflicts(policy_id, org_id=org_id)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.post("/policy-versions/{policy_id}/tests", status_code=201)
def create_policy_test(policy_id: str, payload: PolicyTestCaseRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_policy_editor(x_admin_pin)
    try:
        return add_policy_test_case(policy_id, payload.name, payload.action, payload.expected_decision, payload.has_scope, payload.suspended, org_id=organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/policy-versions/{policy_id}/tests/run")
def execute_policy_tests(policy_id: str, x_admin_pin: str | None = Header(default=None)):
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    try:
        return run_policy_tests(policy_id, org_id=org_id)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.get("/policy-emergency-controls")
def policy_emergency_control_state(x_admin_pin: str | None = Header(default=None)):
    return get_emergency_controls(org_id=organizations.resolve_org_id(require_admin(x_admin_pin)))


@app.put("/policy-emergency-controls")
def configure_policy_emergency_controls(payload: PolicyEmergencyRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    # Emergency controls are per org: global_deny stops this org's agents, never another org's.
    return update_emergency_controls(payload.global_deny, payload.disabled_agents, payload.disabled_tools, payload.disabled_integrations, policy_actor(administrator), org_id=organizations.resolve_org_id(administrator))


@app.get("/policy-adapters")
def policy_adapters(x_admin_pin: str | None = Header(default=None)):
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    return {"adapters": list_policy_adapters(org_id=org_id), "network_authority_automatic": False}


@app.put("/policy-adapters/{adapter_type}")
def update_policy_adapter(adapter_type: str, payload: PolicyAdapterRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return configure_policy_adapter(adapter_type, payload.enabled, payload.endpoint, payload.owner, payload.purpose, policy_actor(administrator), org_id=organizations.resolve_org_id(administrator))
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/policy-rollouts")
def policy_rollouts(x_admin_pin: str | None = Header(default=None)):
    return {"rollouts": list_rollouts(org_id=organizations.resolve_org_id(require_admin(x_admin_pin)))}


@app.post("/policy-rollouts", status_code=201)
def create_policy_rollout(payload: PolicyRolloutCreateRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return create_rollout(payload.policy_id, payload.percentage, payload.agent_allowlist, policy_actor(administrator), org_id=organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.put("/policy-rollouts/{rollout_id}")
def change_policy_rollout(rollout_id: str, payload: PolicyRolloutUpdateRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return update_rollout(rollout_id, payload.status, payload.percentage, policy_actor(administrator), org_id=organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/policy-versions/{policy_id}/bundle")
def signed_policy_bundle(policy_id: str, x_admin_pin: str | None = Header(default=None)):
    org_id = organizations.resolve_org_id(require_platform_admin(x_admin_pin))
    try:
        return export_signed_policy_bundle(policy_id, org_id=org_id)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@app.post("/policy-bundles/verify")
def verify_policy_bundle(payload: SignedPolicyBundleRequest, x_admin_pin: str | None = Header(default=None)):
    require_admin(x_admin_pin)
    try:
        return verify_signed_policy_bundle(payload.model_dump())
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@app.get("/policy-versions/{policy_id}/impact")
def policy_version_impact(policy_id: str, since: str | None = Query(default=None, max_length=64),
                          until: str | None = Query(default=None, max_length=64), x_admin_pin: str | None = Header(default=None)):
    """What publishing this version would change across the org (P7.5 item 7, step 3). Any read role;
    read-only and never cached. 30 days by default, never past retained history."""
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    window = parse_time_range(since, until, org_id=org_id)
    try:
        return policy_impact.impact(policy_id, org_id=org_id, window=window)
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Policy version not found.") from error


@app.get("/policy-versions/timeline")
def policy_version_timeline(x_admin_pin: str | None = Header(default=None)):
    """Every policy version of the org with its evidence, and the chain status (P7.5 item 7, step 5). Any read role."""
    return policy_change.timeline(org_id=organizations.resolve_org_id(require_admin(x_admin_pin)))


@app.get("/policy-versions/integrity")
def policy_change_integrity(x_admin_pin: str | None = Header(default=None)):
    """Recompute the org's policy change chain (P7.5 item 7, step 4). Any read role."""
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    return policy_control.verify_policy_chain(org_id=org_id)


@app.post("/policy-versions/{policy_id}/change-record")
def policy_change_record(policy_id: str, x_admin_pin: str | None = Header(default=None)):
    """Export one version's change record. Any read role, also while offboarding; every export is recorded."""
    administrator = require_admin(x_admin_pin)
    try:
        return policy_change.change_record(policy_id, org_id=organizations.resolve_org_id(administrator), viewer=administrator,
                                           viewer_actor=policy_actor(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Policy version not found.") from error


# Registered before /policy-versions/{policy_id}, so "compare" is never read as a version id.
@app.get("/policy-versions/compare")
def compare_policy_versions(from_id: str = Query(alias="from", min_length=1, max_length=64),
                            to_id: str = Query(alias="to", min_length=1, max_length=64),
                            x_admin_pin: str | None = Header(default=None)):
    """What changes between two of the org's policy versions (P7.5 item 7). Any read role."""
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    try:
        return policy_change.compare(from_id, to_id, org_id=org_id)
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Policy version not found.") from error


@app.get("/policy-versions/{policy_id}/review")
def review_policy_version(policy_id: str, x_admin_pin: str | None = Header(default=None)):
    """A version against the published one, and whether it is still based on it. Any read role."""
    administrator = require_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    try:
        return policy_change.review(policy_id, org_id=org_id, viewer=administrator, viewer_actor=policy_actor(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Policy version not found.") from error


@app.get("/policy-versions/{policy_id}")
def policy_version(
    policy_id: str,
    x_admin_pin: str | None = Header(default=None),
):
    """Return one of the administrator's org's policy versions."""

    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))

    try:
        return get_policy_version(policy_id, org_id=org_id)
    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error


@app.get("/policy-versions/{policy_id}/history")
def policy_version_history(
    policy_id: str,
    x_admin_pin: str | None = Header(default=None),
):
    """Return the immutable history of one policy."""

    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))

    try:
        return {
            "policy_id": policy_id,
            "events": get_policy_history(policy_id, org_id=org_id),
        }
    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error


@app.get("/secrets")
def secret_references(x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin)
    return {"secrets": list_secrets(organizations.resolve_org_id(administrator)), "providers": provider_status(), "values_exposed": False}


@app.post("/secrets", status_code=201)
def create_secret_reference(payload: SecretCreateRequest, x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try: return create_secret(payload.name,payload.reference,policy_actor(administrator),payload.provider,payload.rotation_interval_days,organizations.resolve_org_id(administrator))
    except ValueError as error: raise HTTPException(status_code=400,detail=redact(error)) from error


@app.post("/secrets/{secret_id}/rotate")
def rotate_secret_reference(secret_id: str,payload: SecretRotateRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try: return rotate_secret(secret_id,payload.reference,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except KeyError as error: raise HTTPException(status_code=404,detail=str(error)) from error
    except ValueError as error: raise HTTPException(status_code=400,detail=redact(error)) from error


@app.post("/secrets/{secret_id}/revoke")
def revoke_secret_reference(secret_id: str,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try: return revoke_secret(secret_id,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except KeyError as error: raise HTTPException(status_code=404,detail=str(error)) from error


@app.get("/secret-events")
def secret_access_evidence(secret_id: str | None = Query(default=None), x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin)
    return {"events": secret_events(secret_id,org_id=organizations.resolve_org_id(administrator)), "values_exposed": False}


@app.post("/secrets/emergency-revoke")
def emergency_secret_revocation(payload: EmergencySecretRevocationRequest, x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    return emergency_revoke_all(policy_actor(administrator),payload.provider,organizations.resolve_org_id(administrator))


@app.get("/service-accounts")
def administrator_service_accounts(x_admin_pin: str | None = Header(default=None)):
    """Return machine identities without plaintext API keys."""
    administrator = require_platform_admin(x_admin_pin)
    return {
        "service_accounts": list_service_accounts(organizations.resolve_org_id(administrator)),
        "available_scopes": sorted(AVAILABLE_SCOPES),
        "plaintext_keys_stored": False,
    }


@app.get("/health/live", include_in_schema=False)
def liveness():
    return {"status": "alive"}


@app.get("/health/ready", include_in_schema=False)
def readiness_probe():
    result = readiness()
    if result["status"] != "ready":
        return JSONResponse(status_code=503, content=result)
    return result


@app.post("/service-accounts", status_code=201)
def administrator_create_service_account(
    payload: ServiceAccountCreateRequest,
    x_admin_pin: str | None = Header(default=None),
):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return create_service_account(
            payload.name, payload.description, payload.scopes,
            payload.expires_in_days, policy_actor(administrator),
            organizations.resolve_org_id(administrator),
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/service-accounts/{account_id}/rotate")
def administrator_rotate_service_account_key(
    account_id: str,
    payload: ServiceAccountRotateRequest,
    x_admin_pin: str | None = Header(default=None),
):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return rotate_service_account_key(
            account_id, payload.expires_in_days, policy_actor(administrator),
            organizations.resolve_org_id(administrator),
        )
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/service-accounts/{account_id}/revoke")
def administrator_revoke_service_account(
    account_id: str,
    x_admin_pin: str | None = Header(default=None),
):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return revoke_service_account(account_id, policy_actor(administrator), organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.post("/service-accounts/verify")
def verify_service_account_key(
    required_scope: str | None = Query(default=None),
    x_service_key: str | None = Header(default=None),
):
    """Authenticate a machine identity and record key usage."""
    try:
        return authenticate_service_key(x_service_key or "", required_scope)
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error


@app.get("/adapters")
def administrator_adapters(x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    return {
        "adapters": list_adapters(organizations.resolve_org_id(administrator)),
        "disabled_by_default": True,
        "network_egress": False,
    }


@app.put("/adapters/{adapter_id}")
def administrator_configure_adapter(
    adapter_id: str,
    payload: AdapterConfigurationRequest,
    x_admin_pin: str | None = Header(default=None),
):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return configure_adapter(
            adapter_id, payload.enabled, payload.owner, payload.purpose,
            payload.allowed_actions, policy_actor(administrator),
            organizations.resolve_org_id(administrator),
        )
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/adapters/{adapter_id}/test")
def administrator_test_adapter(
    adapter_id: str,
    x_admin_pin: str | None = Header(default=None),
):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return test_adapter(adapter_id, organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/adapter-requests/{adapter_id}", status_code=201)
def create_adapter_request(
    adapter_id: str,
    payload: dict,
    x_agent_name: str | None = Header(default=None),
    x_agent_key: str | None = Header(default=None),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    x_ssl_client_verify: str | None = Header(default=None),
    x_ssl_client_cert: str | None = Header(default=None),
):
    candidate_action = extract_action(adapter_id, payload)
    authentication = authenticate_request(
        x_agent_name=x_agent_name,
        x_agent_key=x_agent_key,
        action=candidate_action,
        x_ssl_client_verify=x_ssl_client_verify,
        x_ssl_client_cert=x_ssl_client_cert,
    )
    try:
        # An agent-facing request belongs to the authenticated agent's own org, resolved from its
        # identity - never from anything the caller supplies.
        translated = translate_request(adapter_id, payload,
                                       main.agent_org_id(authentication["identity"]["agent_name"]))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    if idempotency_key is not None and not 8 <= len(idempotency_key) <= 128:
        raise HTTPException(status_code=400, detail="Idempotency-Key must be between 8 and 128 characters.")
    stable_request_id = None
    if idempotency_key:
        agent_name = authentication["identity"]["agent_name"]
        digest = hashlib.sha256(f"{agent_name}:{adapter_id}:{idempotency_key}".encode()).hexdigest()
        stable_request_id = f"idem_{digest[:32]}"
    result = main.submit_tool_request(
        agent_name=authentication["identity"]["agent_name"],
        action=translated["action"], target=translated["target"],
        payload=translated["payload"], dry_run=translated["dry_run"],
        request_id=stable_request_id,
    )
    bind_request(result.get("request_id"), current_correlation_id.get())
    return result


@app.get("/observability/config")
def observability_configuration(x_admin_pin: str | None = Header(default=None)):
    require_install_operator(x_admin_pin)
    return get_observability_config()


@app.put("/observability/config")
def configure_observability(
    payload: ObservabilityConfigurationRequest,
    x_admin_pin: str | None = Header(default=None),
):
    administrator = require_install_operator(x_admin_pin)
    return update_observability_config(
        payload.tracing_enabled, payload.metrics_enabled,
        payload.structured_logs_enabled, payload.sample_rate,
        payload.retention_limit, policy_actor(administrator),
    )


@app.get("/observability/metrics")
def observability_metrics(x_admin_pin: str | None = Header(default=None)):
    require_install_operator(x_admin_pin)
    return Response(content=prometheus_metrics(), media_type="text/plain; version=0.0.4")


@app.get("/observability/traces")
def observability_traces(
    limit: int = Query(default=200, ge=1, le=1000),
    x_admin_pin: str | None = Header(default=None),
):
    require_install_operator(x_admin_pin)
    return otlp_export(limit)


@app.get("/security-exports")
def security_export_control(x_admin_pin: str | None = Header(default=None)):
    administrator = require_platform_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    return {
        "destinations": list_destinations(org_id),
        "summary": export_summary(org_id),
        "destination_types": sorted(DESTINATION_TYPES),
        "minimization_profiles": sorted(MINIMIZATION_PROFILES),
    }


@app.post("/security-exports/destinations", status_code=201)
def configure_security_export_destination(
    payload: ExportDestinationRequest,
    x_admin_pin: str | None = Header(default=None),
):
    administrator = require_platform_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    entitlements.require_feature(org_id, "siem_export")
    capacity = _integration_capacity(org_id, "export_destinations", payload.name, payload.enabled)
    try:
        return with_capacity_notice(save_destination(
            payload.name, payload.destination_type, payload.endpoint, payload.enabled,
            payload.signing_key_reference, payload.minimization_profile,
            payload.rate_limit_per_minute, payload.max_attempts, policy_actor(administrator),
            organizations.resolve_org_id(administrator),
        ), capacity)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/security-exports/queue", status_code=202)
def queue_security_export(
    payload: SecurityExportRequest,
    x_admin_pin: str | None = Header(default=None),
):
    administrator = require_platform_admin(x_admin_pin)
    try:
        return enqueue_export(payload.destination_id, payload.event, policy_actor(administrator),
                              organizations.resolve_org_id(administrator))
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/audit-integrity")
def audit_integrity_controls(x_admin_pin: str | None = Header(default=None)):
    require_install_operator(x_admin_pin)
    return get_audit_integrity_controls()


@app.post("/audit-integrity/verify")
def verify_audit_chain(x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    return verify_integrity(policy_actor(administrator))


@app.put("/audit-integrity/retention")
def configure_audit_retention(payload: AuditRetentionRequest, x_admin_pin: str | None = Header(default=None)):
    administrator = require_install_operator(x_admin_pin)
    try: return update_retention(payload.retention_days,payload.immutable_enabled,policy_actor(administrator))
    except PermissionError as error: raise HTTPException(status_code=409,detail=str(error)) from error


@app.post("/audit-integrity/legal-holds",status_code=201)
def add_audit_legal_hold(payload: LegalHoldRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_install_operator(x_admin_pin)
    try: return create_legal_hold(payload.name,payload.reason,payload.agent_name,payload.starts_at,payload.ends_at,policy_actor(administrator))
    except ValueError as error: raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/audit-integrity/legal-holds/{hold_id}/release")
def release_audit_legal_hold(hold_id: str,x_admin_pin: str | None = Header(default=None)):
    administrator=require_install_operator(x_admin_pin)
    try: return release_legal_hold(hold_id,policy_actor(administrator))
    except KeyError as error: raise HTTPException(status_code=404,detail=str(error)) from error


@app.post("/audit-integrity/apply-retention")
def execute_audit_retention(payload: RetentionExecutionRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_install_operator(x_admin_pin)
    try: return apply_retention(policy_actor(administrator),payload.confirm)
    except PermissionError as error: raise HTTPException(status_code=409,detail=str(error)) from error


@app.get("/notification-delivery")
def notification_delivery_controls(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);return notification_delivery_configuration(organizations.resolve_org_id(administrator))


@app.post("/notification-delivery/destinations",status_code=201)
def configure_notification_destination(payload: NotificationDestinationRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    capacity=_integration_capacity(organizations.resolve_org_id(administrator),"notification_destinations",payload.name,payload.enabled)
    try:return with_capacity_notice(save_notification_destination(payload.name,payload.channel,payload.endpoint_reference,payload.enabled,payload.minimum_severity,payload.quiet_start_hour,payload.quiet_end_hour,payload.critical_bypass,payload.escalation_minutes,policy_actor(administrator),organizations.resolve_org_id(administrator)),capacity)
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/notification-delivery/templates",status_code=201)
def configure_notification_template(payload: NotificationTemplateRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return save_notification_template(payload.name,payload.event_type,payload.subject_template,payload.body_template,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/notification-delivery/queue",status_code=202)
def queue_external_notification(payload: ExternalNotificationRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return queue_notification(payload.destination_id,payload.event,payload.template_id,org_id=organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except PermissionError as error:raise HTTPException(status_code=403,detail=str(error)) from error


@app.get("/incident-integrations")
def incident_integration_configuration(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);return incident_integration_controls(organizations.resolve_org_id(administrator))


@app.post("/incident-integrations/destinations",status_code=201)
def configure_incident_destination(payload: IncidentDestinationRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);org_id=organizations.resolve_org_id(administrator)
    entitlements.require_feature(org_id,"incident_integrations")
    capacity=_integration_capacity(org_id,"incident_destinations",payload.name,payload.enabled)
    try:return with_capacity_notice(save_incident_destination(payload.name,payload.system_type,payload.endpoint,payload.credential_reference,payload.project_or_table,payload.enabled,policy_actor(administrator),organizations.resolve_org_id(administrator)),capacity)
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/incident-integrations/incidents",status_code=202)
def create_external_incident(payload: ExternalIncidentRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return queue_incident(payload.destination_id,payload.alert,organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except PermissionError as error:raise HTTPException(status_code=403,detail=str(error)) from error
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/incident-integrations/approval-links",status_code=201)
def issue_expiring_approval_link(payload: ApprovalLinkCreateRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin);org_id=organizations.resolve_org_id(administrator)
    # A link can only be issued for a tool request in the administrator's own org.
    if get_stored_tool_request(payload.request_id,org_id=org_id) is None:raise HTTPException(status_code=404,detail="Tool request not found.")
    return create_approval_link(payload.request_id,payload.decision,payload.minutes,policy_actor(administrator),org_id)


@app.post("/incident-integrations/approval-links/consume")
def use_expiring_approval_link(payload: ApprovalLinkConsumeRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin)
    try:
        claim=consume_approval_link(payload.token,policy_actor(administrator),organizations.resolve_org_id(administrator))
        return main.review_tool_request(request_id=claim["request_id"],actor=policy_actor(administrator),decision=claim["decision"],note=f"Decision through expiring approval link {claim['link_id']}.",org_id=organizations.resolve_org_id(administrator))
    except (ValueError,KeyError) as error:raise HTTPException(status_code=409,detail=str(error)) from error


@app.post("/incident-integrations/callbacks")
def receive_signed_incident_callback(payload: SignedCallbackRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return verify_callback(payload.record_id,payload.payload,payload.signature,payload.key_reference,organizations.resolve_org_id(administrator))
    except PermissionError as error:raise HTTPException(status_code=403,detail=str(error)) from error
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.get("/outbound-delivery/private-allowlist")
def outbound_private_allowlist(x_admin_pin: str | None = Header(default=None)):
    require_install_operator(x_admin_pin);return {"hosts":list_allowed_private_destinations()}


@app.post("/outbound-delivery/private-allowlist",status_code=201)
def allow_outbound_private_destination(payload: PrivateDestinationAllowRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_install_operator(x_admin_pin)
    try:return allow_private_destination(payload.host,payload.reason,policy_actor(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.delete("/outbound-delivery/private-allowlist/{host}")
def revoke_outbound_private_destination(host: str,x_admin_pin: str | None = Header(default=None)):
    administrator=require_install_operator(x_admin_pin)
    try:return revoke_private_destination(host,policy_actor(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error


@app.get("/execution-isolation")
def execution_isolation_controls(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);org_id=organizations.resolve_org_id(administrator);return {"config":get_isolation_config(org_id),"history":execution_history(org_id=org_id)}


@app.put("/execution-isolation")
def configure_execution_isolation(payload: IsolationConfigurationRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return update_isolation_config(payload.enabled,payload.image,payload.cpu_limit,payload.memory_mb,payload.pids_limit,payload.timeout_seconds,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/execution-isolation/jobs",status_code=202)
def execute_isolated_job(payload: IsolatedJobRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return run_predefined_job(payload.job_type,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except PermissionError as error:raise HTTPException(status_code=403,detail=str(error)) from error


@app.post("/execution-isolation/emergency-terminate")
def terminate_isolated_jobs(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);return emergency_terminate(policy_actor(administrator),organizations.resolve_org_id(administrator))


@app.get("/isolation-operations")
def isolation_operations_control(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);return get_isolation_operations(organizations.resolve_org_id(administrator))


@app.put("/isolation-operations")
def configure_isolation_operations(payload: IsolationOperationsRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return update_isolation_operations(payload.global_kill_switch,payload.network_enabled,payload.destination_allowlist,payload.dns_allowlist,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/isolation-operations/workspaces",status_code=201)
def create_isolated_agent_workspace(payload: WorkspaceCreateRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return create_workspace(payload.agent_name,organizations.resolve_org_id(administrator))
    except (ValueError,PermissionError) as error:raise HTTPException(status_code=409,detail=str(error)) from error


@app.delete("/isolation-operations/workspaces/{workspace_id}")
def destroy_isolated_agent_workspace(workspace_id: str,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return destroy_workspace(workspace_id,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error


@app.post("/isolation-operations/workspaces/{workspace_id}/artifacts",status_code=201)
def quarantine_workspace_artifact(workspace_id: str,payload: ArtifactQuarantineRequest,x_admin_pin: str | None = Header(default=None)):
    """Write the supplied bytes into the workspace and immediately quarantine them. The content
    is never opened, parsed, executed, or rendered - only hashed and stored."""
    administrator=require_platform_admin(x_admin_pin)
    try:
        content=base64.b64decode(payload.content_base64,validate=True)
    except (ValueError,binascii.Error) as error:
        raise HTTPException(status_code=400,detail="Artifact content must be valid base64.") from error
    try:return write_and_quarantine_artifact(workspace_id,payload.filename,content,organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except (ValueError,PermissionError) as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/isolation-operations/artifacts/{artifact_id}/scan")
def scan_quarantined_artifact(artifact_id: str,x_admin_pin: str | None = Header(default=None)):
    """Scan a quarantined artifact. Disabled by default: GREYGUARD_MALWARE_SCANNING_ENABLED
    must be explicitly set before this will ever contact a scanner."""
    administrator=require_platform_admin(x_admin_pin)
    if not malware_scanner.scanning_enabled():
        raise HTTPException(status_code=403,detail="Malware scanning is not enabled on this deployment.")
    try:return scan_artifact(artifact_id,malware_scanner.real_scanner,organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error


@app.post("/isolation-operations/kubernetes-manifest")
def create_kubernetes_isolated_job(payload: KubernetesJobRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return kubernetes_job_manifest(payload.agent_name,payload.job_id,org_id=organizations.resolve_org_id(administrator))
    except (ValueError,PermissionError) as error:raise HTTPException(status_code=409,detail=str(error)) from error


@app.get("/compliance-reports")
def compliance_report_history(x_admin_pin: str | None = Header(default=None)):
    """Return immutable compliance-report history."""
    return {"reports": list_compliance_reports(org_id=organizations.resolve_org_id(require_admin(x_admin_pin)))}


@app.post("/compliance-reports", status_code=201)
def generate_compliance_report(
    payload: ComplianceReportRequest,
    x_admin_pin: str | None = Header(default=None),
):
    """Capture a point-in-time security evidence snapshot."""
    administrator = require_admin(x_admin_pin)
    try:
        return create_compliance_report(
            payload.title,
            {
                "date_from": payload.date_from,
                "date_to": payload.date_to,
                "severities": payload.severities,
                "event_types": payload.event_types,
            },
            policy_actor(administrator),
            # Before P2.2 this was omitted, so every report was built from the default org's
            # evidence whichever org requested it.
            org_id=organizations.resolve_org_id(administrator),
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/compliance-reports/{report_id}")
def compliance_report_details(
    report_id: str,
    x_admin_pin: str | None = Header(default=None),
):
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    try:
        return get_compliance_report(report_id, org_id=org_id)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.get("/compliance-reports/{report_id}/export")
def export_compliance_report(
    report_id: str,
    format: Literal["json", "csv", "html", "pdf"] = Query(default="json"),
    x_admin_pin: str | None = Header(default=None),
):
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    try:
        if format == "csv":
            content = export_csv(report_id, org_id=org_id)
            media_type = "text/csv; charset=utf-8"
        elif format == "html":
            content = export_html(report_id, org_id=org_id)
            media_type = "text/html; charset=utf-8"
        elif format == "pdf":
            content = export_pdf(report_id, org_id=org_id)
            media_type = "application/pdf"
        else:
            content = export_json(report_id, org_id=org_id)
            media_type = "application/json"
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{report_id}.{format}"'},
    )


@app.get("/compliance-reports/{report_id}/evidence-catalog")
def compliance_evidence_catalog(report_id: str,x_admin_pin: str | None = Header(default=None)):
    org_id=organizations.resolve_org_id(require_admin(x_admin_pin))
    try:return {"categories":evidence_catalog(report_id,org_id=org_id)}
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error


@app.get("/report-governance")
def report_governance_overview(x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin);org_id=organizations.resolve_org_id(administrator)
    return {"schedules":list_schedules(org_id),"control_mapping":compliance_mapping(),"retention":retention_report(org_id)}


@app.post("/report-governance/schedules",status_code=201)
def schedule_security_report(payload: ReportScheduleRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    entitlements.require_feature(organizations.resolve_org_id(administrator),"scheduled_reports")
    try:return create_schedule(payload.title,payload.frequency,payload.next_run_at,policy_actor(administrator),org_id=organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.delete("/report-governance/schedules/{schedule_id}")
def remove_report_schedule(schedule_id: str,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return disable_schedule(schedule_id,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error


@app.get("/compliance-reports/{report_id}/signed-manifest")
def report_signed_manifest(report_id: str,x_admin_pin: str | None = Header(default=None)):
    org_id=organizations.resolve_org_id(require_admin(x_admin_pin))
    try:
        report=get_compliance_report(report_id,include_evidence=False,org_id=org_id)
        exporters={"json":export_json,"csv":export_csv,"html":export_html,"pdf":export_pdf}
        checksums=export_checksums(report_id,{name:(lambda export:lambda rid:export(rid,org_id=org_id))(export) for name,export in exporters.items()})
        return signed_manifest(report,checksums)
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except RuntimeError as error:raise HTTPException(status_code=503,detail=str(error)) from error


@app.get("/report-governance/administrator-actions")
def governance_administrator_actions(x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin);return administrator_action_report(org_id=organizations.resolve_org_id(administrator))


@app.post("/report-governance/postmortems",status_code=201)
def generate_postmortem_template(payload: PostmortemRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin)
    try:return create_postmortem(payload.incident_id,payload.title,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.get("/endpoint-telemetry")
def endpoint_telemetry_overview(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);return {"collectors":list_collectors(organizations.resolve_org_id(administrator)),"disabled_by_default":True,"payload_capture":False}


@app.post("/endpoint-telemetry/collectors",status_code=201)
def create_endpoint_collector(payload: EndpointCollectorRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return register_collector(payload.name,payload.owner,payload.purpose,payload.consent_reference,payload.permissions,payload.approved_directories,payload.retention_days,payload.public_key_fingerprint,organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.put("/endpoint-telemetry/collectors/{collector_id}")
def update_endpoint_collector(collector_id: str,payload: EndpointCollectorStateRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return set_collector_enabled(collector_id,payload.enabled,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except PermissionError as error:raise HTTPException(status_code=409,detail=str(error)) from error


@app.delete("/endpoint-telemetry/collectors/{collector_id}")
def remove_endpoint_collector(collector_id: str,confirm: bool = Query(default=False),x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return uninstall_collector(collector_id,confirm,organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except PermissionError as error:raise HTTPException(status_code=409,detail=str(error)) from error


@app.get("/defensive-integrations")
def defensive_integrations_overview(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);org_id=organizations.resolve_org_id(administrator);return {"browser_connectors":list_browser_connectors(org_id),"responses":list_responses(org_id),"disabled_by_default":True,"hack_back":False}


@app.post("/defensive-integrations/browser-connectors",status_code=201)
def register_browser_connector(payload: BrowserConnectorRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return create_connector(payload.name,payload.owner,payload.purpose,payload.domains,payload.consent_reference,organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.put("/defensive-integrations/browser-connectors/{connector_id}")
def update_browser_connector(connector_id: str,payload: BrowserConnectorStateRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return set_connector_enabled(connector_id,payload.enabled,organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except PermissionError as error:raise HTTPException(status_code=409,detail=str(error)) from error


@app.post("/defensive-integrations/responses",status_code=201)
def create_defensive_response(payload: DefensiveResponseRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return request_response(payload.action,payload.target,payload.reason,payload.duration_minutes,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/defensive-integrations/responses/{response_id}/approve")
def authorize_defensive_response(response_id: str,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return approve_response(response_id,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except PermissionError as error:raise HTTPException(status_code=409,detail=str(error)) from error


@app.get("/simulations")
def simulation_lab_overview(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);return simulation_status(organizations.resolve_org_id(administrator))


@app.put("/simulations")
def update_simulation_lab(payload: SimulationStateRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);return set_simulations_enabled(payload.enabled,policy_actor(administrator),organizations.resolve_org_id(administrator))


@app.post("/simulations/run",status_code=201)
def execute_safe_simulation(payload: SimulationRunRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    actor=policy_actor(administrator)
    org_id=organizations.resolve_org_id(administrator)
    try:
        authorize_capability("SIMULATION_LAB",actor,org_id,"RUN",payload.scenario_id,"",True,True,1)
        return run_simulation(payload.scenario_id,actor,org_id)
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except PermissionError as error:raise HTTPException(status_code=409,detail=str(error)) from error


@app.get("/simulations/{run_id}/assessment")
def simulation_assessment(run_id: str,x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin)
    try:return export_assessment(run_id,organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error


@app.get("/universal-controls")
def universal_control_overview(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);return {"controls":list_controls(organizations.resolve_org_id(administrator)),"fail_closed":True}


@app.put("/universal-controls/{capability}")
def update_universal_control(capability: str,payload: UniversalControlRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return configure_control(capability,payload.model_dump(),policy_actor(administrator),organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.get("/universal-controls/{capability}/removal-plan")
def universal_control_removal(capability: str,x_admin_pin: str | None = Header(default=None)):
    require_platform_admin(x_admin_pin)
    try:return removal_plan(capability.upper())
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error


@app.get("/capability-removals")
def capability_removal_history(x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin);return {"removals":list_removals(organizations.resolve_org_id(administrator)),"automatic_audit_deletion":False}


@app.post("/capability-removals",status_code=201)
def start_capability_removal(payload: CapabilityRemovalRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return begin_removal(payload.capability,payload.reason,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/capability-removals/actions/emergency-shutdown",status_code=202)
def start_emergency_capability_shutdown(payload: EmergencyShutdownRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return emergency_shutdown(payload.reason,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.post("/capability-removals/{removal_id}/steps")
def record_capability_removal_step(removal_id: str,payload: RemovalStepRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return complete_removal_step(removal_id,payload.step_name,payload.evidence,policy_actor(administrator),organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except (ValueError,PermissionError) as error:raise HTTPException(status_code=409,detail=str(error)) from error


@app.get("/capability-removals/{removal_id}")
def capability_removal_details(removal_id: str,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return get_removal(removal_id,organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error


@app.get("/threat-register")
def threat_register_overview(status: str | None = None,severity: str | None = None,x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin);org_id=organizations.resolve_org_id(administrator);return {"summary":threat_summary(org_id),"threats":list_threats(status,severity,org_id)}


@app.get("/threat-register/{threat_id}")
def threat_register_record(threat_id: str,x_admin_pin: str | None = Header(default=None)):
    administrator=require_admin(x_admin_pin);org_id=organizations.resolve_org_id(administrator)
    try:return {"threat":get_threat(threat_id,org_id),"history":threat_history(threat_id,org_id)}
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error


@app.put("/threat-register/{threat_id}")
def revise_threat_register_record(threat_id: str,payload: ThreatRegisterRequest,x_admin_pin: str | None = Header(default=None)):
    administrator=require_platform_admin(x_admin_pin)
    try:return update_threat(threat_id,payload.model_dump(),policy_actor(administrator),organizations.resolve_org_id(administrator))
    except KeyError as error:raise HTTPException(status_code=404,detail=str(error)) from error
    except ValueError as error:raise HTTPException(status_code=400,detail=str(error)) from error


@app.get("/abuse-protection")
def abuse_protection_overview(x_admin_pin: str | None = Header(default=None)):
    """Return throttling policy, block metrics, and recent defensive evidence."""
    require_install_operator(x_admin_pin)
    return {
        "summary": abuse_summary(),
        "policies": list_rate_limit_policies(),
        "events": list_abuse_events(limit=100),
    }


@app.put("/abuse-protection/policies/{category}")
def administrator_update_rate_limit_policy(
    category: str,
    payload: RateLimitPolicyRequest,
    x_admin_pin: str | None = Header(default=None),
):
    administrator = require_install_operator(x_admin_pin)
    try:
        return update_rate_limit_policy(
            category,
            payload.model_dump(),
            policy_actor(administrator),
        )
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/permissions")
def permissions(x_admin_pin: str | None = Header(default=None)):
    """Return the administrator's org's enforced action policy.

    Before P2.2's policy batch this route was unauthenticated and returned the process-wide
    in-memory rules - which, after a restart, were the built-in defaults even when a different
    policy had been approved. It now returns exactly what main.evaluate_action() enforces for
    the caller's org."""

    published_policy = get_published_policy(
        org_id=organizations.resolve_org_id(require_admin(x_admin_pin))
    )

    return {
        "policy_id": published_policy["policy_id"],
        "version_number": published_policy["version_number"],
        "permissions": published_policy["permissions"],
        "risk_weights": published_policy["risk_weights"],
        "available_scopes": sorted(
            main.permissions.keys()
        ),
        "controlled_tools": (
            main.get_supported_tools()
        ),
        "max_blocked_attempts": (
            published_policy["max_blocked_attempts"]
        ),
        "max_risk_score": (
            published_policy["max_risk_score"]
        ),
    }


@app.get("/tools")
def tools():
    """Return controlled gateway information."""

    return {
        "tools": main.get_supported_tools(),
        "sandbox_only": True,
        "network_access": False,
        "arbitrary_command_execution": False,
        "absolute_paths_allowed": False,
        "path_escape_allowed": False,
    }


@app.get("/agents")
def list_agents(
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Return the administrator's org's agents."""

    administrator = require_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)

    return [
        serialize_agent(
            agent_name,
            state,
        )
        for agent_name, state in sorted(
            main.agent_states.items()
        )
        if main.agent_org_id(agent_name) == org_id
    ]


@app.get("/agent-investigations/{agent_name}")
def agent_investigation(
    agent_name: str,
    limit: int = Query(default=100, ge=1, le=200),
    x_admin_pin: str | None = Header(default=None),
):
    """Return a redacted, administrator-scoped agent investigation view."""
    agent_name = require_agent_in_org(agent_name, require_admin(x_admin_pin))
    try:
        return build_agent_investigation(agent_name, limit, org_id=main.agent_org_id(agent_name))
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Agent not found.") from error


@app.get("/agents/{agent_name}/graph")
def agent_control_graph(
    agent_name: str,
    depth: int = Query(default=2, ge=1, le=2),
    limit: int = Query(default=control_graph.DEFAULT_LIMIT, ge=1, le=control_graph.MAX_LIMIT),
    x_admin_pin: str | None = Header(default=None),
    since: RangeBound = None,
    until: RangeBound = None,
    cache_control: Annotated[str | None, Header(max_length=200)] = None,
):
    """One agent's relationships, read-only (P7.5 Control Graph).

    Ownership is checked first: another org's agent is a 404, like a missing one. Every query in
    control_graph then passes this org, so no node from another org can appear. Any role with
    read access may see it, because it shows only records they could already open one by one."""
    administrator = require_admin(x_admin_pin)
    agent_name = require_agent_in_org(agent_name, administrator)
    org_id = organizations.resolve_org_id(administrator)
    window = parse_time_range(since, until, org_id=org_id)
    # Authorization above runs on every request; only then may the 15-second cache answer.
    return control_graph.cached_control_graph(
        agent_name, org_id=org_id, viewer=administrator, window=window, depth=depth, limit=limit,
        bypass="no-cache" in (cache_control or "").lower(),
    )


@app.get("/agents/{agent_name}/impact-preview")
def agent_impact_preview(
    agent_name: str,
    change: str = Query(max_length=32),
    target: Annotated[str | None, Query(max_length=100)] = None,
    x_admin_pin: str | None = Header(default=None),
):
    """What revoking a scope or credential, or disabling a tool, would affect. Reads only.

    A GET, so an AUDITOR may use it (owner decision 3); it can change nothing, and the change
    itself stays on the Agents or Policies page under that page's own permission checks."""
    administrator = require_admin(x_admin_pin)
    agent_name = require_agent_in_org(agent_name, administrator)
    try:
        return control_graph.impact_preview(agent_name, change, target, org_id=organizations.resolve_org_id(administrator))
    except control_graph.PreviewError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@app.post(
    "/agents",
    status_code=201,
)
def register_agent_identity(
    registration: AgentRegistration,
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Register an agent and issue a credential."""

    administrator = require_admin(x_admin_pin)
    capacity = entitlements.require_capacity(organizations.resolve_org_id(administrator), "agents")

    try:
        return with_capacity_notice(main.issue_agent_credential(
            agent_name=(
                registration.agent_name
            ),
            scopes=registration.scopes,
            actor=policy_actor(administrator),
            org_id=organizations.resolve_org_id(administrator),
        ), capacity)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error


@app.get("/agents/{agent_name}")
def get_agent(
    agent_name: str,
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Return one agent to an administrator."""

    normalized_name = require_agent_in_org(
        agent_name,
        require_admin(x_admin_pin),
    )

    try:
        state = main.get_agent_state(
            normalized_name
        )

    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    return serialize_agent(
        normalized_name,
        state,
    )


@app.put("/agents/{agent_name}/scopes")
def update_agent_scopes(
    agent_name: str,
    update: ScopeUpdate,
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Replace an agent's scopes."""

    administrator = require_admin(x_admin_pin)

    try:
        identity = main.set_agent_scopes(
            agent_name=agent_name,
            scopes=update.scopes,
            org_id=organizations.resolve_org_id(administrator),
        )

    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    return {
        "updated": True,
        "identity": identity,
    }


@app.post(
    "/agents/{agent_name}/credential/rotate"
)
def rotate_credential(
    agent_name: str,
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Rotate an agent credential."""

    administrator = require_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    record = archival.agent_record(org_id, agent_name)
    if record and record["archived_at"]:
        raise HTTPException(status_code=409, detail="This agent is archived; its record is kept as history and cannot be reactivated.")
    # Re-issuing a revoked agent's credential reactivates it, so it consumes capacity again.
    capacity = entitlements.require_capacity(org_id, "agents") if record and record["credential_status"] == "REVOKED" else None

    try:
        return with_capacity_notice(main.rotate_agent_credential(
            agent_name,
            actor=policy_actor(administrator),
            org_id=org_id,
        ), capacity)

    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error


@app.post(
    "/agents/{agent_name}/credential/revoke"
)
def revoke_credential(
    agent_name: str,
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Revoke an agent credential."""

    administrator = require_admin(x_admin_pin)

    try:
        return main.revoke_agent_credential(
            agent_name,
            actor=policy_actor(administrator),
            org_id=organizations.resolve_org_id(administrator),
        )

    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error


@app.get("/agents/{agent_name}/credential-history")
def agent_credential_history(
    agent_name: str,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    x_admin_pin: str | None = Header(default=None),
):
    """Return one page of an agent's credential issue/rotate/revoke evidence."""

    administrator = require_admin(x_admin_pin)

    try:
        return main.get_agent_credential_history(
            agent_name,
            limit=limit,
            offset=offset,
            org_id=organizations.resolve_org_id(administrator),
        )

    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error


@app.post("/actions/evaluate")
def evaluate_action(
    request: ActionRequest,
    x_agent_name: str | None = Header(
        default=None,
    ),
    x_agent_key: str | None = Header(
        default=None,
    ),
    x_ssl_client_verify: str | None = Header(
        default=None,
    ),
    x_ssl_client_cert: str | None = Header(
        default=None,
    ),
):
    """Authenticate and evaluate an action."""

    authentication = authenticate_request(
        x_agent_name=x_agent_name,
        x_agent_key=x_agent_key,
        action=request.action,
        x_ssl_client_verify=x_ssl_client_verify,
        x_ssl_client_cert=x_ssl_client_cert,
    )

    authenticated_name = (
        authentication["identity"][
            "agent_name"
        ]
    )

    try:
        result = main.evaluate_action(
            agent_name=authenticated_name,
            action=authentication["action"],
            approval=request.approval,
        )

    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    return {
        "identity_authenticated": True,
        "scope_authorized": True,
        **result,
    }


@app.post(
    "/tool-requests",
    status_code=201,
)
def create_tool_request(
    request: ToolRequestCreate,
    x_agent_name: str | None = Header(
        default=None,
    ),
    x_agent_key: str | None = Header(
        default=None,
    ),
    idempotency_key: str | None = Header(
        default=None,
        alias="Idempotency-Key",
    ),
    x_ssl_client_verify: str | None = Header(
        default=None,
    ),
    x_ssl_client_cert: str | None = Header(
        default=None,
    ),
):
    """Submit a controlled tool request."""

    authentication = authenticate_request(
        x_agent_name=x_agent_name,
        x_agent_key=x_agent_key,
        action=request.action,
        x_ssl_client_verify=x_ssl_client_verify,
        x_ssl_client_cert=x_ssl_client_cert,
    )

    authenticated_name = (
        authentication["identity"][
            "agent_name"
        ]
    )

    stable_request_id = None
    if idempotency_key is not None:
        if not 8 <= len(idempotency_key) <= 128:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Idempotency-Key must be between "
                    "8 and 128 characters."
                ),
            )

        digest = hashlib.sha256(
            f"{authenticated_name}:{idempotency_key}".encode(
                "utf-8"
            )
        ).hexdigest()
        stable_request_id = f"idem_{digest[:32]}"

    try:
        result = main.submit_tool_request(
            agent_name=authenticated_name,
            action=authentication["action"],
            # authenticate_request() above used the certificate whenever one was presented.
            authentication_method="CLIENT_CERTIFICATE" if certificate_was_presented(x_ssl_client_verify) else "AGENT_KEY",
            target=request.target,
            payload=request.payload,
            dry_run=request.dry_run,
            request_id=stable_request_id,
        )
        bind_request(result.get("request_id"), current_correlation_id.get())
        return result

    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error



@app.get("/tool-requests")
def list_tool_requests(
    agent_name: str | None = Query(
        default=None,
        min_length=1,
        max_length=100,
    ),
    approval_status: str | None = Query(
        default=None,
    ),
    execution_status: str | None = Query(
        default=None,
    ),
    limit: int = Query(
        default=50,
        ge=1,
        le=200,
    ),
    policy_decision: Annotated[str | None, Query(max_length=20)] = None,
    x_admin_pin: str | None = Header(
        default=None,
    ),
    since: RangeBound = None,
    until: RangeBound = None,
):
    """Return the administrator's org's tool requests, optionally within a time range.

    Pending requests are returned whatever the range: open work is never hidden by one."""

    administrator = require_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    time_range = parse_time_range(since, until, org_id=org_id)

    requests = get_tool_requests(
        agent_name=agent_name,
        approval_status=approval_status,
        execution_status=execution_status,
        policy_decision=policy_decision,
        # One row past the limit tells the page whether more exist than are shown.
        limit=limit + 1,
        org_id=org_id,
        time_range=time_range,
    )
    truncated = len(requests) > limit
    requests = requests[:limit]

    return {
        "requests": requests,
        "count": len(requests),
        "truncated": truncated,
        "range": time_range.as_dict() if time_range else None,
        "filters": {
            "agent_name": agent_name,
            "approval_status": approval_status,
            "execution_status": execution_status,
            "policy_decision": policy_decision,
            "limit": limit,
        },
    }


@app.get("/tool-requests/{request_id}")
def get_tool_request(
    request_id: str,
    x_agent_name: str | None = Header(
        default=None,
    ),
    x_agent_key: str | None = Header(
        default=None,
    ),
    x_ssl_client_verify: str | None = Header(
        default=None,
    ),
    x_ssl_client_cert: str | None = Header(
        default=None,
    ),
):
    """Return an agent's tool-request evidence.

    The agent is authenticated first and the request is then looked up in that agent's own org,
    so an agent can never even confirm that another org's request id exists. Scope is enforced
    for the request's action once it is known. (Before P2.2 agent batch B this route read a
    "request" key the lookup never returned, so it failed with a 500 for every existing request.)
    """

    try:
        if certificate_was_presented(x_ssl_client_verify):
            identity = authenticate_agent_by_certificate(
                x_ssl_client_verify, x_ssl_client_cert, x_agent_name,
            )
        else:
            identity = main.authenticate_agent(
                agent_name=x_agent_name,
                credential=x_agent_key,
            )
    except main.AgentAuthenticationError as error:
        raise HTTPException(
            status_code=401,
            detail=str(error),
            headers={"WWW-Authenticate": "AgentCredential"},
        ) from error

    details = get_tool_request_details(
        request_id,
        org_id=main.agent_org_id(identity["agent_name"]),
    )

    if details is None:
        raise HTTPException(
            status_code=404,
            detail="Tool request not found.",
        )

    if identity["agent_name"] != details["agent_name"]:
        main.record_authentication_event(
            claimed_agent_name=identity["agent_name"],
            authenticated_agent_name=identity["agent_name"],
            action=details["action"],
            outcome="RESOURCE_DENIED",
            reason=(
                "Agent attempted to access "
                "another agent's tool request."
            ),
        )

        raise HTTPException(
            status_code=403,
            detail=(
                "Authenticated agent cannot "
                "access another agent's "
                "tool request."
            ),
        )

    try:
        main.enforce_agent_scope(identity, details["action"])
    except main.AgentScopeError as error:
        raise HTTPException(
            status_code=403,
            detail=str(error),
        ) from error

    return details


@app.post(
    "/tool-requests/{request_id}/decision"
)
def review_tool_request(
    request_id: str,
    review: ToolApprovalDecision,
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Approve or deny a pending tool request in the administrator's org."""

    administrator = require_admin(x_admin_pin)

    try:
        return main.review_tool_request(
            request_id=request_id,
            actor="administrator",
            decision=review.decision,
            note=review.note,
            org_id=organizations.resolve_org_id(administrator),
        )

    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=409,
            detail=str(error),
        ) from error


@app.get("/agents/{agent_name}/audit")
def recent_audit_events(
    agent_name: str,
    limit: int = Query(
        default=10,
        ge=1,
        le=100,
    ),
    x_agent_name: str | None = Header(
        default=None,
    ),
    x_agent_key: str | None = Header(
        default=None,
    ),
    x_ssl_client_verify: str | None = Header(
        default=None,
    ),
    x_ssl_client_cert: str | None = Header(
        default=None,
    ),
):
    """Return an agent's audit events."""

    authenticate_agent_owner(
        requested_agent_name=agent_name,
        x_agent_name=x_agent_name,
        x_agent_key=x_agent_key,
        required_scope="view_audit",
        x_ssl_client_verify=x_ssl_client_verify,
        x_ssl_client_cert=x_ssl_client_cert,
    )

    events = get_recent_audit_events(
        main.normalize_agent_name(
            agent_name
        ),
        limit=limit,
        org_id=main.agent_org_id(agent_name),
    )

    return [
        {
            "agent_name": event[0],
            "timestamp": event[1],
            "action": event[2],
            "decision": event[3],
            "approval": event[4],
            "risk_score": event[5],
            "risk_level": event[6],
            "agent_status": event[7],
        }
        for event in events
    ]


@app.get("/agents/{agent_name}/summary")
def audit_summary(
    agent_name: str,
    x_agent_name: str | None = Header(
        default=None,
    ),
    x_agent_key: str | None = Header(
        default=None,
    ),
    x_ssl_client_verify: str | None = Header(
        default=None,
    ),
    x_ssl_client_cert: str | None = Header(
        default=None,
    ),
):
    """Return an agent's audit summary."""

    authenticate_agent_owner(
        requested_agent_name=agent_name,
        x_agent_name=x_agent_name,
        x_agent_key=x_agent_key,
        required_scope="audit_summary",
        x_ssl_client_verify=x_ssl_client_verify,
        x_ssl_client_cert=x_ssl_client_cert,
    )

    normalized_name = (
        main.normalize_agent_name(
            agent_name
        )
    )

    return {
        "agent_name": normalized_name,
        **get_audit_summary(
            normalized_name,
            org_id=main.agent_org_id(normalized_name),
        ),
    }


@app.get(
    "/agents/{agent_name}/authentication-events"
)
def authentication_events(
    agent_name: str,
    limit: int = Query(
        default=20,
        ge=1,
        le=100,
    ),
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Return authentication events to an admin."""

    normalized_name = require_agent_in_org(
        agent_name,
        require_admin(x_admin_pin),
    )

    return get_recent_authentication_events(
        normalized_name,
        limit=limit,
    )


@app.post("/agents/{agent_name}/reset")
def reset_agent(
    agent_name: str,
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Administratively reset one agent."""

    normalized_name = require_agent_in_org(
        agent_name,
        require_admin(x_admin_pin),
    )

    try:
        result = main.reset_agent(
            normalized_name
        )

    except KeyError as error:
        raise HTTPException(
            status_code=404,
            detail=str(error),
        ) from error

    return {
        "agent_name": result["agent_name"],
        "reset": result["reset"],
        "message": result["message"],
        "state": serialize_agent(
            result["agent_name"],
            result["state"],
        ),
    }


@app.get("/audit-events")
def administrator_audit_events(
    event_type: str | None = Query(
        default=None,
    ),
    agent_name: str | None = Query(
        default=None,
    ),
    limit: int = Query(
        default=100,
        ge=1,
        le=500,
    ),
    x_admin_pin: str | None = Header(
        default=None,
    ),
    since: RangeBound = None,
    until: RangeBound = None,
):
    """Return the administrator's org's unified audit evidence, optionally within a time range."""

    administrator = require_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    time_range = parse_time_range(since, until, org_id=org_id)

    from .database import (
        get_administrator_audit_events,
    )

    return get_administrator_audit_events(
        event_type=event_type,
        agent_name=agent_name,
        limit=limit,
        org_id=org_id,
        time_range=time_range,
    )


@app.get("/live-events")
def live_administrator_events(
    request: Request,
    event_type: str | None = Query(
        default=None,
    ),
    agent_name: str | None = Query(
        default=None,
    ),
    limit: int = Query(
        default=100,
        ge=1,
        le=200,
    ),
    include_history: bool = Query(
        default=True,
    ),
    poll_interval: float = Query(
        default=1.0,
        ge=0.5,
        le=10.0,
    ),
    last_event_id: str | None = Query(default=None, max_length=200),
    x_admin_pin: str | None = Header(
        default=None,
    ),
    since: RangeBound = None,
):
    """Stream the administrator's org's live security evidence.

    since bounds only the initial history; the live stream itself has no end."""

    administrator = require_admin(x_admin_pin)
    org_id = organizations.resolve_org_id(administrator)
    history_range = parse_time_range(since, None, org_id=org_id)

    event_stream = stream_administrator_events(
        request=request,
        event_type=event_type,
        agent_name=agent_name,
        limit=limit,
        include_history=include_history,
        poll_interval=poll_interval,
        last_event_id=last_event_id,
        org_id=org_id,
        history_range=history_range,
    )

    return StreamingResponse(
        event_stream,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/alerts/summary")
def administrator_alert_summary(x_admin_pin: str | None = Header(default=None)):
    """Return administrator alert metrics."""
    return alert_summary(**alert_scope(require_admin(x_admin_pin)))


@app.get("/notifications/summary")
def administrator_notification_summary(x_admin_pin: str | None = Header(default=None)):
    """Return unread administrator notification counts."""
    return notification_summary(**alert_scope(require_admin(x_admin_pin)))


@app.get("/notifications")
def administrator_notifications(
    unread_only: bool = Query(default=False),
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    x_admin_pin: str | None = Header(default=None),
):
    """Return the persistent in-app security notification inbox."""
    return list_notifications(unread_only, severity, limit, **alert_scope(require_admin(x_admin_pin)))


@app.get("/notifications/retention")
def administrator_notification_retention(x_admin_pin: str | None = Header(default=None)):
    """Return retention configuration and recent retention evidence."""
    org_id = organizations.resolve_org_id(require_admin(x_admin_pin))
    return {"policy": get_retention_policy(org_id), "history": retention_history(org_id=org_id)}


@app.put("/notifications/retention")
def administrator_update_notification_retention(
    update: NotificationRetentionUpdate,
    x_admin_pin: str | None = Header(default=None),
):
    """Update notification retention as a platform administrator."""
    administrator = require_admin(x_admin_pin)
    if not has_permission(administrator, "admin:manage"):
        raise HTTPException(status_code=403, detail="Platform Administrator permission is required.")
    return update_retention_policy(update.retention_days, administrator.get("email", "administrator"),
                                   organizations.resolve_org_id(administrator))


@app.post("/notifications/retention/cleanup")
def administrator_cleanup_notifications(x_admin_pin: str | None = Header(default=None)):
    """Delete expired notification rows and preserve retention evidence."""
    administrator = require_admin(x_admin_pin)
    if not has_permission(administrator, "admin:manage"):
        raise HTTPException(status_code=403, detail="Platform Administrator permission is required.")
    return cleanup_expired_notifications(administrator.get("email", "administrator"), **alert_scope(administrator))


@app.put("/notifications/read-all")
def administrator_read_all_notifications(x_admin_pin: str | None = Header(default=None)):
    """Mark every unread notification as reviewed."""
    administrator = require_admin(x_admin_pin)
    return {
        "updated": mark_all_notifications_read(administrator.get("email", "administrator"), **alert_scope(administrator))
    }


@app.get("/request-investigations/{request_id}")
def request_investigation(
    request_id: str,
    x_admin_pin: str | None = Header(default=None),
):
    """Return a redacted request lifecycle investigation bundle."""
    administrator = require_admin(x_admin_pin)
    result = build_request_investigation(request_id, org_id=organizations.resolve_org_id(administrator), viewer=administrator)
    if result is None:
        raise HTTPException(status_code=404, detail="Tool request not found.")
    return result


@app.get("/request-investigations/{request_id}/explanation")
def request_explanation(
    request_id: str,
    x_admin_pin: str | None = Header(default=None),
):
    """Why GreyGuard decided as it did, for one request in the caller's org (P7.5 item 6).

    Any read role may see it. Another org's request is the same 404 as a missing one."""
    administrator = require_admin(x_admin_pin)
    result = decision_explanation.build_explanation(request_id, org_id=organizations.resolve_org_id(administrator), viewer=administrator)
    if result is None:
        raise HTTPException(status_code=404, detail="Tool request not found.")
    return result


@app.get("/search")
def global_search(
    q: str = Query(min_length=2, max_length=120),
    limit: int = Query(default=30, ge=1, le=50),
    x_admin_pin: str | None = Header(default=None),
):
    """Search permission-filtered control-plane records."""
    administrator = require_admin(x_admin_pin)
    return search_control_plane(q, administrator.get("permissions", []), limit,
                                organizations.resolve_org_id(administrator))


@app.put("/notifications/{notification_id}/read")
def administrator_read_notification(
    notification_id: str,
    x_admin_pin: str | None = Header(default=None),
):
    """Mark one notification as reviewed."""
    administrator = require_admin(x_admin_pin)
    try:
        return mark_notification_read(
            notification_id, administrator.get("email", "administrator"), **alert_scope(administrator)
        )
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Notification not found.") from error


@app.get("/alerts")
def administrator_alerts(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    agent_name: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    x_admin_pin: str | None = Header(default=None),
    since: RangeBound = None,
    until: RangeBound = None,
):
    """Return filtered security alerts, optionally within a time range.

    Unresolved alerts are returned whatever the range: open work is never hidden by one."""
    scope = alert_scope(require_admin(x_admin_pin))
    time_range = parse_time_range(since, until, org_id=scope["org_id"])
    result = get_alerts(status, severity, agent_name, limit, **scope, time_range=time_range)
    # SLA state per incident (P7.5 step 4): one targets read and one action-record read per page.
    states = incident_sla.evaluate_many(result["alerts"], scope["org_id"])
    for alert in result["alerts"]:
        alert["sla"] = states[alert["alert_id"]]
    return result


@app.get("/incidents/{alert_id}/workspace")
def incident_workspace_view(alert_id: str, x_admin_pin: str | None = Header(default=None)):
    """The investigation workspace for one incident (P7.5 item 5). Read-only.

    Same visibility as /alerts/{id}: another org's incident is the same 404 as a missing one, and
    install-level incidents are for install operators only."""
    administrator = require_admin(x_admin_pin)
    scope = alert_scope(administrator)
    result = incident_workspace.build_workspace(alert_id, caller_org=scope["org_id"], include_install_level=scope["include_install_level"],
                                                viewer=administrator)
    if result is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return result


class IncidentActionRequest(BaseModel):
    """Containment from an incident: what, why, and the typed confirmation."""

    action: Literal["revoke_credential", "disable_agent", "disable_tool", "terminate_isolation"]
    reason: str = Field(min_length=1, max_length=1000)
    confirm: str = Field(min_length=1, max_length=120)


@app.post("/incidents/{alert_id}/actions")
def incident_action(alert_id: str, payload: IncidentActionRequest, x_admin_pin: str | None = Header(default=None)):
    """Take a containment action from an incident (P7.5 item 5, owner decision 1).

    The permission layer requires incident:manage for this route; the action then applies the
    same guard as its own route. A foreign or missing incident is the same 404."""
    administrator = require_admin(x_admin_pin)
    scope = alert_scope(administrator)
    try:
        return incident_workspace.run_containment(alert_id, payload.action, payload.reason, payload.confirm,
                                                  caller_org=scope["org_id"], include_install_level=scope["include_install_level"],
                                                  viewer=administrator)
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Incident not found.") from error
    except incident_workspace.ActionForbidden as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except incident_workspace.ActionRefused as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/incidents/{alert_id}/package")
def incident_package(alert_id: str, x_admin_pin: str | None = Header(default=None)):
    """Export the incident package. Any read role may (owner decision 4); every export is recorded."""
    administrator = require_admin(x_admin_pin)
    scope = alert_scope(administrator)
    result = incident_workspace.build_package(alert_id, caller_org=scope["org_id"],
                                              include_install_level=scope["include_install_level"], viewer=administrator)
    if result is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return result


@app.get("/alerts/{alert_id}")
def administrator_alert(alert_id: str, x_admin_pin: str | None = Header(default=None)):
    """Return one alert and its evidence."""
    result = get_alert(alert_id, **alert_scope(require_admin(x_admin_pin)))
    if result is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return result


@app.put("/alerts/{alert_id}")
def administrator_update_alert(
    alert_id: str,
    update: AlertUpdateRequest,
    x_admin_pin: str | None = Header(default=None),
):
    """Update alert workflow state.

    The action record names the person (their email), not just "administrator". A new owner must
    be an active member of the incident's organization, never free text; an owner set before this
    rule (free text) may be kept or replaced, never newly typed."""
    administrator = require_admin(x_admin_pin)
    scope = alert_scope(administrator)
    current = get_alert(alert_id, **scope)
    if current is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    owner = (update.assigned_to or "").strip() or None
    if owner and owner != current.get("assigned_to"):
        members = organizations.list_members(current["org_id"]) if current.get("org_id") else []
        if owner not in {member["email"] for member in members if member["status"] == "ACTIVE"}:
            raise HTTPException(status_code=400, detail="The owner must be an active member of this incident's organization.")
    try:
        return update_alert(
            alert_id, update.status, administrator["email"], owner, update.note, **scope
        )
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Alert not found.") from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/alerts/{alert_id}/notes", status_code=201)
def administrator_add_alert_note(
    alert_id: str,
    request: AlertNoteRequest,
    x_admin_pin: str | None = Header(default=None),
):
    """Append investigation evidence."""
    administrator = require_admin(x_admin_pin)
    scope = alert_scope(administrator)
    try:
        return add_alert_note(alert_id, administrator["email"], request.note, **scope)
    except KeyError as error:
        raise HTTPException(status_code=404, detail="Alert not found.") from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/sandbox/resources")
def sandbox_resources(
    x_admin_pin: str | None = Header(
        default=None,
    ),
):
    """Return safe sandbox metadata to an administrator."""

    require_admin(x_admin_pin)

    from .tool_gateway import (
        initialize_sandbox,
        list_files,
    )

    initialization = initialize_sandbox()
    listing = list_files("")

    return {
        "initialized": True,
        "sandbox_name": "GreyGuard controlled sandbox",
        "controls": {
            "sandbox_only": True,
            "network_access": False,
            "arbitrary_command_execution": False,
            "absolute_paths_allowed": False,
            "path_escape_allowed": False,
        },
        "initialization": initialization,
        "resources": listing,
    }


def _platform_admin(token):
    # Enterprise identity (SSO providers, role mappings, workload identities, elevation
    # decisions) is install-wide configuration: a role mapping can grant PLATFORM_ADMIN to anyone
    # an IdP vouches for, so it must not be editable from inside a single tenant.
    return require_install_operator(token)


@app.get("/enterprise-identity")
def enterprise_identity_overview(x_admin_pin: str | None = Header(default=None)):
    _platform_admin(x_admin_pin)
    return {"summary": identity_summary(), "providers": list_providers(),
            "mappings": list_role_mappings(), "workloads": list_workload_identities(),
            "elevations": list_elevations()}


@app.post("/enterprise-identity/providers", status_code=201)
def configure_identity_provider(payload: IdentityProviderRequest, x_admin_pin: str | None = Header(default=None)):
    actor = _platform_admin(x_admin_pin)
    try:
        return save_provider(actor["admin_id"], payload.name, payload.issuer, payload.client_id,
                             payload.allowed_domains, payload.enabled, payload.allow_any_domain)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/enterprise-identity/mappings", status_code=201)
def configure_identity_mapping(payload: IdentityRoleMappingRequest, x_admin_pin: str | None = Header(default=None)):
    actor = _platform_admin(x_admin_pin)
    try:
        return add_role_mapping(actor["admin_id"], payload.provider_id, payload.claim_name,
                                payload.claim_value, payload.role, payload.priority)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/enterprise-identity/workloads", status_code=201)
def register_workload_identity(payload: WorkloadIdentityRequest, x_admin_pin: str | None = Header(default=None)):
    actor = _platform_admin(x_admin_pin)
    try:
        return create_workload_identity(actor["admin_id"], payload.name, payload.subject,
                                        payload.certificate_pem, payload.scopes, payload.expires_in_days,
                                        payload.agent_name)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except (ValueError, sqlite3.IntegrityError) as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.post("/enterprise-identity/workloads/{workload_id}/revoke")
def revoke_workload_identity_route(workload_id: str, payload: WorkloadIdentityRevocation, x_admin_pin: str | None = Header(default=None)):
    actor = _platform_admin(x_admin_pin)
    try:
        return revoke_workload_identity(actor["admin_id"], workload_id, payload.reason)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/enterprise-identity/elevations", status_code=201)
def create_elevation_request(payload: ElevationRequest, x_admin_pin: str | None = Header(default=None)):
    actor = require_admin(x_admin_pin)
    try:
        return request_elevation(actor["admin_id"], payload.role, payload.reason, payload.minutes)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.post("/enterprise-identity/elevations/{elevation_id}/decision")
def review_elevation_request(elevation_id: str, payload: ElevationDecisionRequest,
                             x_admin_pin: str | None = Header(default=None)):
    actor = _platform_admin(x_admin_pin)
    try:
        return decide_elevation(actor["admin_id"], elevation_id, payload.approved)
    except KeyError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.post("/enterprise-identity/break-glass", status_code=201)
def emergency_identity_activation(payload: BreakGlassRequest, x_admin_pin: str | None = Header(default=None)):
    actor = require_admin(x_admin_pin)
    try:
        return activate_break_glass(actor["admin_id"], payload.reason, payload.minutes)
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


# SECURITY: keep this registration LAST so ApiVersionMiddleware is the outermost layer.
# Every security middleware above must see the canonical path, never /api/v1/... .
app.add_middleware(ApiVersionMiddleware)
