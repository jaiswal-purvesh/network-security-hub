import { confirmIdentity } from "@/lib/confirm";

import type { components } from "./schema";

type Schemas = components["schemas"];
export type Me = Schemas["Me"];
export type User = Schemas["UserOut"];
export type UserDetail = Schemas["UserDetail"];
export type RoleMatrix = Schemas["RoleMatrix"];
export type Integration = Schemas["IntegrationOut"];
export type IntegrationType = Schemas["TypeOut"];
export type Job = Schemas["JobOut"];
export type AuditEvent = Schemas["AuditOut"];
export type ChainResult = Schemas["ChainOut"];
export type Setting = Schemas["SettingOut"];
export type SystemStatus = Schemas["SystemStatus"];
export type Notification = Schemas["NotificationOut"];
export type Dashboard = Schemas["DashboardOut"];
export type SearchResult = Schemas["SearchOut"];
export type AuthConfig = Schemas["AuthConfig"];
export type Firewall = Schemas["FirewallOut"];
export type FirewallDetail = Schemas["FirewallDetail"];
export type FirewallSummary = Schemas["SummaryOut"];
export type HealthSample = Schemas["SampleOut"];
export type Scope = Schemas["ScopeOut"];
export type Rule = Schemas["RuleOut"];
export type RuleDetail = Schemas["RuleDetail"];
export type RuleEvent = Schemas["EventOut"];
export type RuleSummary = Schemas["RuleSummary"];
export type PolicyObject = Schemas["ObjectOut"];
export type PolicyTemplate = Schemas["TemplateOut"];
export type PolicySnapshot = Schemas["SnapshotOut"];
export type ImportResult = Schemas["ImportOut"];
export type Finding = Schemas["FindingOut"];
export type FindingEvent = Schemas["FindingEventOut"];
export type AssessmentSummary = Schemas["AssessmentSummary"];
export type TrendPoint = Schemas["TrendPoint"];
export type SecurityCheck = Schemas["CheckOut"];
export type UsageSummary = Schemas["UsageSummary"];
export type UsageRow = Schemas["UsageRow"];
export type RuleUsage = Schemas["RuleUsage"];
export type UsageDay = Schemas["UsageOut"];
export type Person = Schemas["PersonOut"];
export type Access = Schemas["AccessOut"];
export type AccessRule = Schemas["AccessRuleOut"];
export type EmergencyAccounts = Schemas["EmergencyOut"];
export type Change = Schemas["ChangeOut"];
export type ChangePerson = Schemas["ChangePerson"];
export type ChangeRow = Schemas["ChangeRow"];
export type ChangeStage = Schemas["StageOut"];
export type ChangeDeployment = Schemas["DeploymentOut"];
export type ChangeEvent = Schemas["ChangeEventOut"];
export type ChangeCheck = Schemas["CheckResult"];
export type ChangeValidation = Schemas["ValidationOut"];
export type ChangeStageSetting = Schemas["StageSettingOut"];
export type BusinessApplication = Schemas["ApplicationOut"];
export type Ticket = Schemas["TicketOut"];
export type TicketRow = Schemas["TicketRow"];
export type TicketRule = Schemas["TicketRuleOut"];
export type TicketEvent = Schemas["TicketEventOut"];
export type TicketSummary = Schemas["TicketSummary"];
export type TicketImport = Schemas["ImportedOut"];
export type TicketFile = Schemas["FileOut"];
export type TicketFields = Schemas["FieldMapOut"];
export type ServiceNowConnection = Schemas["ConnectionOut"];
export type RuleReport = Schemas["RuleReportOut"];
export type NetworkPath = Schemas["PathOut"];
export type NetworkSegmentRow = Schemas["SegmentRow"];
export type NetworkSegment = Schemas["SegmentOut"];
export type NetworkFile = Schemas["MapFileOut"];
export type FirewallNetwork = Schemas["FirewallNetworkOut"];
export type StandardsState = Schemas["StandardsOut"];
export type StandardsVersion = Schemas["StandardsVersionOut"];
export type NetworkStandards = Schemas["Standards"];
export type Page<T> = { items: T[]; next_cursor: string | null };

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly requestId: string | null = null,
    readonly fields: { field: string; message: string }[] = [],
  ) {
    super(message);
  }
}

type Options = { method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE"; body?: unknown; version?: number };

/** One call to the API. A sensitive action first asks who is there, and then runs again by itself. */
export async function api<T>(path: string, options: Options = {}): Promise<T> {
  try {
    return await call<T>(path, options);
  } catch (e) {
    if (e instanceof ApiError && e.code === "mfa_required" && (await confirmIdentity())) return call<T>(path, options);
    throw e;
  }
}

async function call<T>(path: string, { method = "GET", body, version }: Options): Promise<T> {
  const headers: Record<string, string> = { "X-Requested-With": "nsh" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (version !== undefined) headers["If-Match"] = `"${version}"`;
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method, headers, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "offline", "The server cannot be reached. Check your connection and try again.");
  }
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    throw new ApiError(
      response.status, data?.code ?? "unknown",
      data?.detail ?? "The server gave an unexpected answer. Try again in a moment.",
      data?.request_id ?? null, data?.errors ?? [],
    );
  }
  return data as T;
}

/** Message for a person, with the first field problem when there is one. */
export function errorText(error: unknown): string {
  if (error instanceof ApiError) {
    const first = error.fields[0];
    if (!first) return error.message;
    const field = first.field.split(".").at(-1)!.replaceAll("_", " ");
    return `${field[0]?.toUpperCase() ?? ""}${field.slice(1)}: ${first.message.replace("Value error, ", "")}`;
  }
  return "Something went wrong in this page. Reload and try again.";
}
