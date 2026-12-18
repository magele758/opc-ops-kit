import { createHash, randomUUID } from "node:crypto";

export const CLIENT_EVENT_NAMES = [
  "app_open",
  "first_meaningful_action",
  "feature_used",
  "license_verified",
  "session_end",
] as const;

export type ClientEventName = (typeof CLIENT_EVENT_NAMES)[number];

export const TRACE_COLUMNS = [
  "event_id",
  "trace_id",
  "span_id",
  "parent_span_id",
  "session_id",
  "user_id",
  "event_type",
  "event_name",
  "service_name",
  "page_path",
  "page_url",
  "page_title",
  "status_code",
  "duration_ms",
  "created_at",
  "timestamp_ms",
  "properties",
] as const;

export type TraceColumn = (typeof TRACE_COLUMNS)[number];

export interface TraceRecord {
  event_id: string;
  trace_id: string;
  span_id: string;
  parent_span_id: string;
  session_id: string;
  user_id: string;
  event_type: string;
  event_name: string;
  service_name: string;
  page_path: string;
  page_url: string;
  page_title: string;
  status_code: number;
  duration_ms: number;
  created_at: string;
  timestamp_ms: number;
  properties: string;
}

export interface TelemetryEventInput {
  eventId?: string;
  product: string;
  customerId: string;
  eventName: ClientEventName | (string & {});
  eventType?: string;
  sessionId?: string;
  traceId?: string;
  spanId?: string;
  parentSpanId?: string;
  pagePath?: string;
  pageUrl?: string;
  pageTitle?: string;
  statusCode?: number;
  durationMs?: number;
  isActivation?: boolean;
  at?: string;
  reference?: string;
  properties?: Record<string, unknown>;
}

export interface StoredTelemetryEvent {
  eventId: string;
  product: string;
  customerId: string;
  eventName: string;
  eventType: string;
  sessionId: string;
  traceId: string;
  spanId: string;
  parentSpanId: string;
  pagePath: string;
  pageUrl: string;
  pageTitle: string;
  statusCode: number;
  durationMs: number;
  isActivation: boolean;
  at: string;
  timestampMs: number;
  reference?: string;
  syncedOpcOs: boolean;
  properties: Record<string, unknown>;
}

export interface CrashReportInput {
  crashId?: string;
  product: string;
  customerId?: string;
  sessionId?: string;
  errorName: string;
  message: string;
  stack: string;
  appVersion: string;
  os: string;
  at?: string;
}

export interface StoredCrashGroup {
  fingerprint: string;
  product: string;
  errorName: string;
  message: string;
  stack: string;
  os: string;
  latestVersion: string;
  versions: string[];
  affectedCustomers: number;
  count: number;
  firstSeenAt: string;
  lastSeenAt: string;
}

/**
 * Redacts emails, bearer/API/license/URL-query tokens, and local user filesystem paths
 * from arbitrary strings before persistence or external sync.
 */
export function scrubPii(text: string): string {
  if (!text) {
    return "";
  }

  let out = text;

  // 1. Authorization Bearer tokens
  out = out.replace(
    /\bBearer\s+[A-Za-z0-9._~+/=-]*[A-Za-z0-9_~+/=-]/gi,
    "[REDACTED_TOKEN]",
  );

  // 2. URL query & fragment secret parameters (?api_key=..., &token=..., &access_token=..., etc.)
  out = out.replace(
    /([?&#](?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|session[_-]?token|client[_-]?secret|api[_-]?secret|license[_-]?key|token|secret|password)=)(?!\[REDACTED_TOKEN\](?:$|[&#\s"'`<>|()[\]{},;]))([^&#\s"'`<>|()[\]{},;]+)/gi,
    "$1[REDACTED_TOKEN]",
  );

  // 3. API keys & license tokens (sk-..., cgk_..., OPCL1...., ghp_..., github_pat_...)
  out = out.replace(/\bsk-[A-Za-z0-9_-]{6,}\b/g, "[REDACTED_TOKEN]");
  out = out.replace(/\bcgk_[A-Za-z0-9_-]{4,}\b/g, "[REDACTED_TOKEN]");
  out = out.replace(
    /\bOPCL1\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_~+/=-]*[A-Za-z0-9_~+/=-])?/g,
    "[REDACTED_TOKEN]",
  );
  out = out.replace(
    /\b(?:ghp|github_pat|rk_live|sk_live)_[A-Za-z0-9_]{8,}\b/g,
    "[REDACTED_TOKEN]",
  );

  // 4. Emails
  out = out.replace(
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    "[REDACTED_EMAIL]",
  );

  // 5. Local user directories (macOS /Users/<name>/, Windows C:\Users\<name>\ or C:/Users/<name>/, Linux /home/<name>/)
  out = out.replace(
    /[A-Za-z]:\\+Users\\+(?!\[USER\](?:\\|$))[^\\\s"':;<>|()[\]/]+\\+/gi,
    "/Users/[USER]/",
  );
  out = out.replace(
    /(?:\/)?[A-Za-z]:\/Users\/(?!\[USER\](?:\/|$))[^/\s"':;<>|()[\]\\]+\//gi,
    "/Users/[USER]/",
  );
  out = out.replace(
    /\/Users\/(?!\[USER\](?:\/|$))[^/\s"':;<>|()[\]\\]+\//g,
    "/Users/[USER]/",
  );
  out = out.replace(
    /\/Users\/(?!\[USER\](?:$|[/\s"':;,`<>|()[\]\\]))[^/\s"':;,`<>|()[\]\\]+(?=$|[\s"':;,`<>|()[\]])/g,
    "/Users/[USER]",
  );
  out = out.replace(
    /\/home\/(?!\[USER\](?:\/|$))[^/\s"':;<>|()[\]\\]+\//g,
    "/home/[USER]/",
  );
  out = out.replace(
    /\/home\/(?!\[USER\](?:$|[/\s"':;,`<>|()[\]\\]))[^/\s"':;,`<>|()[\]\\]+(?=$|[\s"':;,`<>|()[\]])/g,
    "/home/[USER]",
  );

  return out;
}

/**
 * Recursively scrubs PII from JSON-compatible telemetry property payloads.
 */
export function scrubPiiValue<T>(value: T): T {
  if (typeof value === "string") {
    return scrubPii(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubPiiValue(item)) as T;
  }
  if (value !== null && typeof value === "object") {
    const cleaned: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (
        /^(authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|client[_-]?secret|api[_-]?secret|token|secret|password|license[_-]?key)$/i.test(
          key,
        )
      ) {
        cleaned[key] = "[REDACTED_TOKEN]";
      } else {
        cleaned[key] = scrubPiiValue(val);
      }
    }
    return cleaned as T;
  }
  return value;
}

function normalizeStackFrame(rawFrame: string): string {
  let frame = scrubPii(rawFrame.trim());
  frame = frame.replace(/\\+/g, "/");
  frame = frame.replace(/file:\/\/+/gi, "/");
  frame = frame.replace(
    /\/[A-Za-z]:\/Users\/(?!\[USER\](?:\/|$))[^/\s"':;<>|()[\]]+\//gi,
    "/Users/[USER]/",
  );
  frame = frame.replace(
    /(chrome|moz)-extension:\/\/[A-Za-z0-9_-]+\//gi,
    "$1-extension://[EXT]/",
  );

  // Strip query parameters before line numbers or frame closing parens
  frame = frame.replace(/\?[^)\s:]+(?=:\d+|\)|$)/g, "");

  // Strip :line:col and :line suffixes
  frame = frame.replace(/:\d+(?::\d+)?(?=[)\s]|$)/g, "");

  // Collapse absolute filesystem prefixes ahead of standard project roots
  frame = frame.replace(
    /(?:\/[^\s()]+)?\/(src|dist|lib|build|packages|extension)\/([^\s():]+)/g,
    "$1/$2",
  );

  // Collapse remaining variable subdirectories under /Users/[USER]/ or /home/[USER]/ to keep filename stable
  frame = frame.replace(
    /\/(Users|home)\/\[USER\]\/(?:[^\s()/]+\/)*([^\s()/]+)/g,
    "/$1/[USER]/$2",
  );

  // Normalize whitespace
  frame = frame.replace(/\s+/g, " ").trim();
  return frame;
}

/**
 * Computes a deterministic 16-char SHA-256 hex crash fingerprint from product,
 * errorName, and the normalized top 3 stack frames (ignoring line/column drift
 * and machine-specific paths).
 */
export function computeCrashFingerprint(
  product: string,
  errorName: string,
  stack: string,
): string {
  const cleanProduct = product.trim().toLowerCase();
  const cleanError = errorName.trim();
  const lines = (stack || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  const frameCandidates = lines.filter(
    (line) =>
      /^at\s+/i.test(line) ||
      /[A-Za-z0-9_$<>]+@[^\s]+/.test(line) ||
      /:\d+(?::\d+)?\)?$/.test(line),
  );

  const selectedFrames = (
    frameCandidates.length > 0
      ? frameCandidates
      : lines.filter((line) => !line.startsWith(`${cleanError}:`))
  )
    .slice(0, 3)
    .map(normalizeStackFrame);

  const canonical = `${cleanProduct}|${cleanError}|${selectedFrames.join("\n")}`;
  return createHash("sha256").update(canonical).digest("hex").slice(0, 16);
}

function shortHexId(seed: string, length: number): string {
  return createHash("sha256").update(seed).digest("hex").slice(0, length);
}

const EXPORT_USER_ID_RE = /^cust_[0-9a-f]{16}$/;

/**
 * Stable export user id: `cust_` + first 16 lowercase hex chars of
 * SHA-256(product + "\\n" + customerId). Same product reproduces the hash;
 * a different product does not.
 */
export function customerExportUserId(product: string, customerId: string): string {
  return `cust_${shortHexId(`${product}\n${customerId}`, 16)}`;
}

/**
 * Scrubs PII from a ticket `trace_id` / `crash_fingerprint` while leaving
 * legitimate hex fingerprints, hex trace ids, and UUIDs unchanged.
 */
export function sanitizeLinkageId(value: string | null | undefined): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  if (/^[0-9a-f]{8,128}$/i.test(trimmed)) {
    return trimmed;
  }
  if (
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
      trimmed,
    )
  ) {
    return trimmed;
  }
  return scrubPii(trimmed);
}

/**
 * Doctor sample: at most 20 exported trace rows. Telemetry rows that had a
 * non-empty customerId must use a `cust_` hash and must not echo the raw id.
 */
export function exportedTraceUserIdsAreSafe(
  records: readonly TraceRecord[],
  events: readonly { eventId: string; customerId: string }[],
): boolean {
  const customerByEvent = new Map(
    events.map((event) => [event.eventId, event.customerId]),
  );
  for (const record of records.slice(0, 20)) {
    const customerId = customerByEvent.get(record.event_id);
    if (typeof customerId !== "string" || customerId.trim() === "") {
      continue;
    }
    const raw = customerId.trim();
    if (!EXPORT_USER_ID_RE.test(record.user_id)) {
      return false;
    }
    if (record.user_id.includes("@") || record.user_id === raw) {
      return false;
    }
    if (raw.includes("@") && JSON.stringify(record).includes(raw)) {
      return false;
    }
  }
  return true;
}

/**
 * Converts a stored telemetry event into the canonical 17-column `data_analysis`
 * trace schema (`TRACE_COLUMNS`).
 */
export function telemetryEventToTraceRecord(
  event: StoredTelemetryEvent,
): TraceRecord {
  const traceId =
    event.traceId || shortHexId(`trace:${event.sessionId}:${event.eventId}`, 32);
  const spanId = event.spanId || shortHexId(`span:${event.eventId}`, 16);
  const propsPayload: Record<string, unknown> = {
    ...event.properties,
    isActivation: event.isActivation,
  };
  if (event.reference) {
    propsPayload.reference = event.reference;
  }
  const rawCustomerId = event.customerId.trim();
  const userId = rawCustomerId
    ? customerExportUserId(event.product.trim(), rawCustomerId)
    : "";

  return {
    event_id: event.eventId,
    trace_id: traceId,
    span_id: spanId,
    parent_span_id: event.parentSpanId || "",
    session_id: event.sessionId,
    user_id: userId,
    event_type: event.eventType || "telemetry",
    event_name: event.eventName,
    service_name: event.product,
    page_path: event.pagePath || `/${event.eventName}`,
    page_url: event.pageUrl || `app://${event.product}/${event.eventName}`,
    page_title: event.pageTitle || event.product,
    status_code: event.statusCode,
    duration_ms: event.durationMs,
    created_at: event.at,
    timestamp_ms: event.timestampMs,
    properties: JSON.stringify(scrubPiiValue(propsPayload)),
  };
}

/**
 * Converts a stored aggregated crash group into a canonical 17-column trace record
 * (`status_code: 500`, `event_type: "crash"`) for error-rate analysis in `data_analysis`.
 */
export function crashGroupToTraceRecord(crash: StoredCrashGroup): TraceRecord {
  const eventId = `crash_${crash.fingerprint}`;
  const timestampMs = Number.isFinite(Date.parse(crash.lastSeenAt))
    ? Date.parse(crash.lastSeenAt)
    : Date.now();

  return {
    event_id: eventId,
    trace_id: shortHexId(`crash-trace:${crash.fingerprint}`, 32),
    span_id: crash.fingerprint,
    parent_span_id: "",
    session_id: `crash_session_${crash.fingerprint}`,
    user_id: `affected_${crash.affectedCustomers}`,
    event_type: "crash",
    event_name: crash.errorName,
    service_name: crash.product,
    page_path: "/crash",
    page_url: `app://${crash.product}/crash/${crash.fingerprint}`,
    page_title: `${crash.errorName}: ${crash.message.slice(0, 80)}`,
    status_code: 500,
    duration_ms: 0,
    created_at: crash.lastSeenAt,
    timestamp_ms: timestampMs,
    properties: JSON.stringify({
      fingerprint: crash.fingerprint,
      errorName: crash.errorName,
      message: scrubPii(crash.message),
      count: crash.count,
      affectedCustomers: crash.affectedCustomers,
      latestVersion: crash.latestVersion,
      versions: crash.versions,
      os: scrubPii(crash.os),
    }),
  };
}

function escapeCsvCell(value: unknown): string {
  const str = String(value ?? "");
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Serializes canonical 17-column trace records as RFC 4180 CSV with `TRACE_COLUMNS` header.
 */
export function formatTracesAsCsv(records: readonly TraceRecord[]): string {
  const header = TRACE_COLUMNS.join(",");
  const rows = records.map((record) =>
    TRACE_COLUMNS.map((col) => escapeCsvCell(record[col])).join(","),
  );
  return [header, ...rows].join("\n");
}

export function generateTelemetryIds(seed?: string): {
  eventId: string;
  traceId: string;
  spanId: string;
} {
  const base = seed || randomUUID();
  return {
    eventId: seed ? `evt_${shortHexId(seed, 16)}` : `evt_${randomUUID().replace(/-/g, "").slice(0, 16)}`,
    traceId: shortHexId(`trace:${base}`, 32),
    spanId: shortHexId(`span:${base}`, 16),
  };
}
