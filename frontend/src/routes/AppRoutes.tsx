import {
  Navigate,
  Route,
  Routes,
} from "react-router-dom"

import { SplashScreen } from "../components/brand/SplashScreen"
import { useAuth } from "../context/AuthContext"
import { useSetupStatus } from "../hooks/useSetupStatus"
import { AppShell } from "../layouts/AppShell"
import AgentsPage from "../pages/AgentsPage"
import AgentDetailPage from "../pages/AgentDetailPage"
import { DashboardPage } from "../pages/DashboardPage"
import { InstallWizardPage } from "../pages/InstallWizardPage"
import { LoginPage } from "../pages/LoginPage"
import { StatusPage } from "../pages/StatusPage"
import { SsoCallbackPage } from "../pages/SsoCallbackPage"
import LiveOperationsPage from "../pages/LiveOperationsPage"
import ToolRequestsPage from "../pages/ToolRequestsPage"
import RequestDetailPage from "../pages/RequestDetailPage"
import ApprovalsPage from "../pages/ApprovalsPage"
import PoliciesPage from "../pages/PoliciesPage"
import PolicyChangePage from "../pages/PolicyChangePage"
import PolicyHistoryPage from "../pages/PolicyHistoryPage"
import RiskCenterPage from "../pages/RiskCenterPage"
import AuditTrailPage from "../pages/AuditTrailPage"
import IncidentCenterPage from "../pages/IncidentCenterPage"
import IncidentWorkspacePage from "../pages/IncidentWorkspacePage"
import AuthenticationPage from "../pages/AuthenticationPage"
import SandboxPage from "../pages/SandboxPage"

import SettingsPage from "../pages/SettingsPage"
import GettingStartedPage from "../pages/GettingStartedPage"
import TeamAccessPage from "../pages/TeamAccessPage"
import SecretsPage from "../pages/SecretsPage"
import NotificationsPage from "../pages/NotificationsPage"
import ServiceAccountsPage from "../pages/ServiceAccountsPage"
import ComplianceReportsPage from "../pages/ComplianceReportsPage"
import AbuseProtectionPage from "../pages/AbuseProtectionPage"
import AgentAdaptersPage from "../pages/AgentAdaptersPage"
import ObservabilityPage from "../pages/ObservabilityPage"
import AccountSecurityPage from "../pages/AccountSecurityPage"
import EnterpriseIdentityPage from "../pages/EnterpriseIdentityPage"
import SecurityExportsPage from "../pages/SecurityExportsPage"
import AuditIntegrityPage from "../pages/AuditIntegrityPage"
import CommunicationIntegrationsPage from "../pages/CommunicationIntegrationsPage"
import IncidentIntegrationsPage from "../pages/IncidentIntegrationsPage"
import ExecutionIsolationPage from "../pages/ExecutionIsolationPage"
import IsolationOperationsPage from "../pages/IsolationOperationsPage"
import EndpointTelemetryPage from "../pages/EndpointTelemetryPage"
import DefensiveIntegrationsPage from "../pages/DefensiveIntegrationsPage"
import SimulationsPage from "../pages/SimulationsPage"
import UniversalControlsPage from "../pages/UniversalControlsPage"
import CapabilityRemovalPage from "../pages/CapabilityRemovalPage"
import ThreatRegisterPage from "../pages/ThreatRegisterPage"

function UnauthenticatedRoutes() {
  const setupStatus = useSetupStatus()

  return (
    <Routes>
      <Route path="/auth/sso/callback" element={<SsoCallbackPage />} />
      <Route path="/status" element={<StatusPage />} />
      <Route path="/setup" element={<InstallWizardPage />} />
      <Route
        path="*"
        element={setupStatus.data?.needs_setup ? <Navigate to="/setup" replace /> : <LoginPage />}
      />
    </Routes>
  )
}

export function AppRoutes() {
  const { isAuthenticated, isResumingSession, isWaitingForControlPlane } = useAuth()

  if (isResumingSession) {
    return <SplashScreen waiting={isWaitingForControlPlane} />
  }

  if (!isAuthenticated) {
    return <UnauthenticatedRoutes />
  }

  return (
    <Routes>
      <Route path="/status" element={<StatusPage />} />
      <Route element={<AppShell />}>
        <Route
          index
          element={
            <Navigate
              to="/dashboard"
              replace
            />
          }
        />

        <Route
          path="/dashboard"
          element={<DashboardPage />}
        />

        <Route
          path="/live"
          element={<LiveOperationsPage />}
        />

        <Route
          path="/agents"
          element={<AgentsPage />}
        />
        <Route path="/agents/:agentName" element={<AgentDetailPage />} />


        <Route
          path="/requests"
          element={<ToolRequestsPage />}
        />
        <Route path="/requests/:requestId" element={<RequestDetailPage />} />
        <Route path="/incidents/:alertId" element={<IncidentWorkspacePage />} />
        <Route path="/policies/history" element={<PolicyHistoryPage />} />
        <Route path="/policies/changes/:policyId" element={<PolicyChangePage />} />

        <Route
          path="/approvals"
          element={<ApprovalsPage />}
        />

        <Route
          path="/policies"
          element={<PoliciesPage />}
        />
        <Route
          path="/risk"
          element={<RiskCenterPage />}
        />

        <Route
          path="/incidents"
          element={<IncidentCenterPage />}
        />

        <Route path="/notifications" element={<NotificationsPage />} />

        <Route
          path="/audit"
          element={<AuditTrailPage />}
        />

        <Route path="/compliance" element={<ComplianceReportsPage />} />

        <Route
          path="/authentication"
          element={<AuthenticationPage />}
        />

        <Route
          path="/sandbox"
          element={<SandboxPage />}
        />

        <Route
          path="/team"
          element={<TeamAccessPage />}
        />

        <Route path="/getting-started" element={<GettingStartedPage />} />

        <Route path="/secrets" element={<SecretsPage />} />

        <Route path="/service-accounts" element={<ServiceAccountsPage />} />

        <Route path="/abuse-protection" element={<AbuseProtectionPage />} />

        <Route path="/adapters" element={<AgentAdaptersPage />} />

        <Route path="/observability" element={<ObservabilityPage />} />

        <Route path="/security-exports" element={<SecurityExportsPage />} />

        <Route path="/audit-integrity" element={<AuditIntegrityPage />} />

        <Route path="/communication-integrations" element={<CommunicationIntegrationsPage />} />

        <Route path="/incident-integrations" element={<IncidentIntegrationsPage />} />

        <Route path="/execution-isolation" element={<ExecutionIsolationPage />} />

        <Route path="/isolation-operations" element={<IsolationOperationsPage />} />

        <Route path="/endpoint-telemetry" element={<EndpointTelemetryPage />} />

        <Route path="/defensive-integrations" element={<DefensiveIntegrationsPage />} />

        <Route path="/simulations" element={<SimulationsPage />} />

        <Route path="/universal-controls" element={<UniversalControlsPage />} />

        <Route path="/capability-removals" element={<CapabilityRemovalPage />} />

        <Route path="/threat-register" element={<ThreatRegisterPage />} />

        <Route path="/account-security" element={<AccountSecurityPage />} />

        <Route path="/enterprise-identity" element={<EnterpriseIdentityPage />} />

        <Route
          path="/settings"
          element={<SettingsPage />}
        />

        <Route
          path="*"
          element={
            <Navigate
              to="/dashboard"
              replace
            />
          }
        />
      </Route>
    </Routes>
  )
}
