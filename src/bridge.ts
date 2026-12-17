import type { StoredTicket } from "./store.ts";
import { sanitizeLinkageId, scrubPii } from "./telemetry.ts";
import type { StoredTelemetryEvent, TraceRecord } from "./telemetry.ts";
import type { RouteAction, TicketCategory, TicketSeverity } from "./triage.ts";

export interface OpcOsBridgeConfig {
  opcOsUrl: string;
  opcOsToken?: string;
}

export interface DataAnalysisBridgeConfig {
  dataAnalysisUrl: string;
  sessionId?: string;
  datasetName?: string;
}

export interface ActivationBridgeEvent {
  product: string;
  customerId: string;
  eventId: string;
  at: string;
  reference?: string;
}

export interface TicketBridgeInput {
  ticketId: string;
  product: string;
  project?: string;
  category: TicketCategory;
  severity: TicketSeverity;
  routeAction: RouteAction;
  subject: string;
  body: string;
  suggestedReply: string;
  crashFingerprint?: string | null;
  traceId?: string | null;
}

export interface OpcOsActivationSyncResult {
  synced: boolean;
  eventId: string;
  response: unknown;
}

export interface OpcOsTicketSyncResult {
  synced: boolean;
  routeAction: RouteAction;
  externalRef: string | null;
  response?: unknown;
  taskResponse?: unknown;
  messageResponse?: unknown;
}

export interface DataAnalysisSyncResult {
  synced: boolean;
  sessionId: string;
  datasetName: string;
  count: number;
  response: unknown;
}

function normalizeBaseUrl(rawUrl: string): string {
  return rawUrl.trim().replace(/\/+$/, "");
}

async function postJson(
  url: string,
  payload: unknown,
  token?: string,
): Promise<unknown> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (token && token.trim().length > 0) {
    headers.Authorization = `Bearer ${token.trim()}`;
  }

  const response = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify(payload),
  });

  const rawText = await response.text();
  let parsed: unknown = rawText;
  if (rawText.length > 0) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      parsed = rawText;
    }
  }

  if (!response.ok) {
    throw new Error(
      `Bridge POST ${url} failed with HTTP ${response.status}: ${typeof parsed === "string" ? parsed : JSON.stringify(parsed)}`,
    );
  }

  return parsed;
}

function extractId(data: unknown, nestedKey?: string): string | null {
  if (!data || typeof data !== "object") {
    return null;
  }
  const obj = data as Record<string, unknown>;
  if (typeof obj.id === "string" && obj.id.length > 0) {
    return obj.id;
  }
  if (typeof obj.id === "number") {
    return String(obj.id);
  }
  if (nestedKey && obj[nestedKey] && typeof obj[nestedKey] === "object") {
    const nested = obj[nestedKey] as Record<string, unknown>;
    if (typeof nested.id === "string" && nested.id.length > 0) {
      return nested.id;
    }
    if (typeof nested.id === "number") {
      return String(nested.id);
    }
  }
  return null;
}

/**
 * Reports an activated customer lifecycle event to `opc-os` Growth Funnel (`/api/zoom/growth/events`).
 */
export async function syncActivationToOpcOs(
  event: ActivationBridgeEvent | StoredTelemetryEvent,
  config: OpcOsBridgeConfig,
): Promise<OpcOsActivationSyncResult> {
  const baseUrl = normalizeBaseUrl(config.opcOsUrl);
  const growthEventId = `ops-act-${event.eventId}`;

  const payload: Record<string, unknown> = {
    product: event.product,
    customerId: event.customerId,
    eventId: growthEventId,
    kind: "activated",
    at: event.at,
    reference: event.reference,
  };

  const response = await postJson(
    `${baseUrl}/api/zoom/growth/events`,
    payload,
    config.opcOsToken,
  );

  return {
    synced: true,
    eventId: growthEventId,
    response,
  };
}

/**
 * Escalates triaged tickets into `opc-os`:
 * - `escalate_rd_opportunity` -> `POST /api/opc/opportunities`
 * - `escalate_zoom_approval` -> `POST /api/zoom/tasks` + `POST /api/zoom/tasks/:id/messages`
 */
export async function syncTicketToOpcOs(
  ticket: TicketBridgeInput | StoredTicket,
  config: OpcOsBridgeConfig,
): Promise<OpcOsTicketSyncResult> {
  const baseUrl = normalizeBaseUrl(config.opcOsUrl);

  if (ticket.routeAction === "escalate_rd_opportunity") {
    const impact =
      ticket.severity === "p0" ? 5 : ticket.severity === "p1" ? 4 : 3;
    const evidence = [`ops-ticket://${ticket.ticketId}`];
    const crashFingerprint = sanitizeLinkageId(ticket.crashFingerprint);
    const traceId = sanitizeLinkageId(ticket.traceId);
    if (crashFingerprint) {
      evidence.push(`ops-crash://${crashFingerprint}`);
    }
    if (traceId) {
      evidence.push(traceId);
    }
    const opportunityPayload = {
      kind: ticket.category === "bug" ? "issue" : "feature",
      project: ticket.project || ticket.product,
      sourceId: `ops-ticket/${ticket.ticketId}`,
      title: `[${ticket.category.toUpperCase()}] ${ticket.subject}`,
      rationale: ticket.body.slice(0, 800),
      evidence,
      impact,
      confidence: 4,
      effort: 3,
    };

    const response = await postJson(
      `${baseUrl}/api/opc/opportunities`,
      opportunityPayload,
      config.opcOsToken,
    );
    const externalRef =
      extractId(response, "opportunity") ?? `ops-opp-${ticket.ticketId}`;

    return {
      synced: true,
      routeAction: ticket.routeAction,
      externalRef,
      response,
    };
  }

  if (ticket.routeAction === "escalate_zoom_approval") {
    const taskPayload = {
      source: "OPC Ops CRM",
      externalId: `ticket-${ticket.ticketId}`,
      folder: `${ticket.product}/客服与售后`,
      stage: "operations",
      title: ticket.subject,
      context: ticket.body,
    };

    const taskResponse = await postJson(
      `${baseUrl}/api/zoom/tasks`,
      taskPayload,
      config.opcOsToken,
    );

    const taskId = extractId(taskResponse, "task");
    if (!taskId) {
      throw new Error(
        `opc-os /api/zoom/tasks response did not contain a task id for ticket ${ticket.ticketId}`,
      );
    }

    const messagePayload = {
      eventId: `approval-${ticket.ticketId}`,
      kind: "question",
      requiresApproval: true,
      choices: ["批准退款/补偿", "仅回复说明", "转人工跟进"],
      body: scrubPii(ticket.suggestedReply),
    };

    const messageResponse = await postJson(
      `${baseUrl}/api/zoom/tasks/${encodeURIComponent(taskId)}/messages`,
      messagePayload,
      config.opcOsToken,
    );

    return {
      synced: true,
      routeAction: ticket.routeAction,
      externalRef: taskId,
      taskResponse,
      messageResponse,
    };
  }

  return {
    synced: false,
    routeAction: ticket.routeAction,
    externalRef: null,
  };
}

/**
 * Pushes canonical 17-column trace records into `data_analysis` (`/api/v1/import/traces`)
 * for activation funnel, cohort retention, and crash rate analysis.
 */
export async function syncTracesToDataAnalysis(
  records: readonly TraceRecord[],
  config: DataAnalysisBridgeConfig,
): Promise<DataAnalysisSyncResult> {
  const baseUrl = normalizeBaseUrl(config.dataAnalysisUrl);
  const sessionId = config.sessionId || "opc_commercial";
  const datasetName = config.datasetName || "opc_ops_traces";

  const response = await postJson(`${baseUrl}/api/v1/import/traces`, {
    session_id: sessionId,
    dataset_name: datasetName,
    records: records.map((r) => ({ ...r, status_code: String(r.status_code) })),
  });

  return {
    synced: true,
    sessionId,
    datasetName,
    count: records.length,
    response,
  };
}
