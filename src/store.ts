import { createHash, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

import { buildWeeklyDigest } from "./digest.ts";
import type { WeeklyDigest } from "./digest.ts";
import {
  computeCrashFingerprint,
  crashGroupToTraceRecord,
  generateTelemetryIds,
  sanitizeLinkageId,
  scrubPii,
  scrubPiiValue,
  telemetryEventToTraceRecord,
} from "./telemetry.ts";
import type {
  CrashReportInput,
  StoredCrashGroup,
  StoredTelemetryEvent,
  TelemetryEventInput,
  TraceRecord,
} from "./telemetry.ts";
import {
  DEFAULT_KB_ARTICLES,
  TICKET_CATEGORIES,
  triageTicket,
} from "./triage.ts";
import type {
  KbArticle,
  KbArticleInput,
  RouteAction,
  TicketCategory,
  TicketChannel,
  TicketSeverity,
} from "./triage.ts";

export const TICKET_STATUSES = [
  "open",
  "triaged",
  "escalated",
  "resolved",
] as const;

export type TicketStatus = (typeof TICKET_STATUSES)[number];

export interface CreateTicketInput {
  ticketId?: string;
  product: string;
  project?: string;
  channel: TicketChannel;
  customerId: string;
  subject: string;
  body: string;
  externalRef?: string;
  createdAt?: string;
  traceId?: string;
  crashFingerprint?: string;
}

export interface StoredTicket {
  ticketId: string;
  product: string;
  project: string;
  channel: TicketChannel;
  customerId: string;
  subject: string;
  body: string;
  category: TicketCategory;
  severity: TicketSeverity;
  routeAction: RouteAction;
  matchedKbId: string | null;
  suggestedReply: string;
  status: TicketStatus;
  externalRef: string | null;
  resolutionNote: string | null;
  fixedInVersion: string | null;
  createdAt: string;
  updatedAt: string;
  resolvedAt: string | null;
  traceId: string | null;
  crashFingerprint: string | null;
}

export interface ReleaseFollowup {
  followupId: string;
  product: string;
  version: string;
  ticketId: string;
  customerId: string;
  channel: TicketChannel;
  category: TicketCategory;
  subject: string;
  message: string;
  status: "pending" | "sent";
  createdAt: string;
}

export interface OpsSummary {
  products: string[];
  product: string | null;
  tickets: {
    total: number;
    open: number;
    byCategory: Record<string, number>;
    pendingFollowups: number;
  };
  telemetry: {
    totalEvents: number;
    uniqueUsers: number;
    activatedUsers: number;
    totalCrashes: number;
    uniqueCrashFingerprints: number;
    crashFreeSessionRate: number | null;
    topCrashes: Array<{
      fingerprint: string;
      errorName: string;
      message: string;
      count: number;
      latestVersion: string;
    }>;
  };
}

function deterministicId(prefix: string, seed: string, len = 12): string {
  return `${prefix}_${createHash("sha256").update(seed).digest("hex").slice(0, len)}`;
}

function safeJsonParseArray(raw: unknown): string[] {
  if (typeof raw !== "string" || !raw) {
    return [];
  }
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((x): x is string => typeof x === "string")
      : [];
  } catch {
    return [];
  }
}

function safeJsonParseObject(raw: unknown): Record<string, unknown> {
  if (typeof raw !== "string" || !raw) {
    return {};
  }
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

export class OpsStore {
  readonly dbPath: string;
  readonly db: DatabaseSync;

  constructor(dbPath = ":memory:") {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:" && !dbPath.startsWith("file:")) {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.initSchema();
    this.seedDefaultKb();
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS ops_kb_articles (
        id TEXT PRIMARY KEY,
        product TEXT NOT NULL DEFAULT '*',
        category TEXT NOT NULL,
        title TEXT NOT NULL,
        keywords_json TEXT NOT NULL,
        answer TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ops_tickets (
        ticket_id TEXT PRIMARY KEY,
        product TEXT NOT NULL,
        project TEXT NOT NULL,
        channel TEXT NOT NULL,
        customer_id TEXT NOT NULL,
        subject TEXT NOT NULL,
        body TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        route_action TEXT NOT NULL,
        matched_kb_id TEXT,
        suggested_reply TEXT NOT NULL,
        status TEXT NOT NULL,
        external_ref TEXT,
        resolution_note TEXT,
        fixed_in_version TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        resolved_at TEXT,
        trace_id TEXT,
        crash_fingerprint TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_ops_tickets_product_status
        ON ops_tickets(product, status);

      CREATE TABLE IF NOT EXISTS ops_telemetry_events (
        event_id TEXT PRIMARY KEY,
        product TEXT NOT NULL,
        customer_id TEXT NOT NULL,
        event_name TEXT NOT NULL,
        event_type TEXT NOT NULL,
        session_id TEXT NOT NULL,
        trace_id TEXT NOT NULL,
        span_id TEXT NOT NULL,
        parent_span_id TEXT NOT NULL,
        page_path TEXT NOT NULL,
        page_url TEXT NOT NULL,
        page_title TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        duration_ms INTEGER NOT NULL,
        is_activation INTEGER NOT NULL DEFAULT 0,
        at TEXT NOT NULL,
        timestamp_ms INTEGER NOT NULL,
        reference TEXT,
        synced_opc_os INTEGER NOT NULL DEFAULT 0,
        properties_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_ops_telemetry_product
        ON ops_telemetry_events(product, is_activation);

      CREATE TABLE IF NOT EXISTS ops_crashes (
        fingerprint TEXT PRIMARY KEY,
        product TEXT NOT NULL,
        error_name TEXT NOT NULL,
        message TEXT NOT NULL,
        stack TEXT NOT NULL,
        os TEXT NOT NULL,
        latest_version TEXT NOT NULL,
        versions_json TEXT NOT NULL,
        customers_json TEXT NOT NULL,
        affected_customers INTEGER NOT NULL DEFAULT 0,
        sessions_json TEXT NOT NULL DEFAULT '[]',
        untracked_session_crashes INTEGER NOT NULL DEFAULT 0,
        crash_ids_json TEXT NOT NULL DEFAULT '[]',
        count INTEGER NOT NULL DEFAULT 1,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_ops_crashes_product
        ON ops_crashes(product, count DESC);

      CREATE TABLE IF NOT EXISTS ops_release_followups (
        followup_id TEXT PRIMARY KEY,
        product TEXT NOT NULL,
        version TEXT NOT NULL,
        ticket_id TEXT NOT NULL,
        customer_id TEXT NOT NULL,
        channel TEXT NOT NULL,
        category TEXT NOT NULL,
        subject TEXT NOT NULL,
        message TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        created_at TEXT NOT NULL,
        UNIQUE(product, version, ticket_id)
      );

      CREATE INDEX IF NOT EXISTS idx_ops_followups_product_status
        ON ops_release_followups(product, status);
    `);
    this.ensureTicketLinkageColumns();
  }

  private ensureTicketLinkageColumns(): void {
    const rows = this.db
      .prepare(`PRAGMA table_info(ops_tickets)`)
      .all() as Array<{ name: string }>;
    const names = new Set(rows.map((row) => row.name));
    if (!names.has("trace_id")) {
      this.db.exec(`ALTER TABLE ops_tickets ADD COLUMN trace_id TEXT`);
    }
    if (!names.has("crash_fingerprint")) {
      this.db.exec(`ALTER TABLE ops_tickets ADD COLUMN crash_fingerprint TEXT`);
    }
  }

  private seedDefaultKb(): void {
    const stmt = this.db.prepare(`
      INSERT OR IGNORE INTO ops_kb_articles (
        id, product, category, title, keywords_json, answer, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    const now = new Date().toISOString();
    for (const article of DEFAULT_KB_ARTICLES) {
      stmt.run(
        article.id,
        article.product,
        article.category,
        article.title,
        JSON.stringify(article.keywords),
        article.answer,
        article.updatedAt ?? now,
      );
    }
  }

  close(): void {
    this.db.close();
  }

  listKbArticles(product?: string): KbArticle[] {
    const rows = product
      ? (this.db
          .prepare(
            `SELECT * FROM ops_kb_articles WHERE product = '*' OR lower(product) = lower(?) ORDER BY id ASC`,
          )
          .all(product) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(`SELECT * FROM ops_kb_articles ORDER BY id ASC`)
          .all() as Array<Record<string, unknown>>);

    return rows.map((row) => ({
      id: String(row.id),
      product: String(row.product),
      category: String(row.category) as TicketCategory,
      title: String(row.title),
      keywords: safeJsonParseArray(row.keywords_json),
      answer: String(row.answer),
      updatedAt: String(row.updated_at),
    }));
  }

  upsertKbArticle(input: KbArticleInput): KbArticle {
    const id =
      input.id?.trim() ||
      deterministicId("kb", `${input.product || "*"}|${input.title}`, 10);
    const product = input.product?.trim() || "*";
    const updatedAt = new Date().toISOString();
    const keywords = input.keywords.map((k) => k.trim()).filter(Boolean);
    const cleanAnswer = scrubPii(input.answer.trim());
    const cleanTitle = scrubPii(input.title.trim());

    this.db
      .prepare(
        `
        INSERT INTO ops_kb_articles (id, product, category, title, keywords_json, answer, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          product = excluded.product,
          category = excluded.category,
          title = excluded.title,
          keywords_json = excluded.keywords_json,
          answer = excluded.answer,
          updated_at = excluded.updated_at
      `,
      )
      .run(
        id,
        product,
        input.category,
        cleanTitle,
        JSON.stringify(keywords),
        cleanAnswer,
        updatedAt,
      );

    return {
      id,
      product,
      category: input.category,
      title: cleanTitle,
      keywords,
      answer: cleanAnswer,
      updatedAt,
    };
  }

  private mapTicketRow(row: Record<string, unknown>): StoredTicket {
    return {
      ticketId: String(row.ticket_id),
      product: String(row.product),
      project: String(row.project),
      channel: String(row.channel) as TicketChannel,
      customerId: String(row.customer_id),
      subject: String(row.subject),
      body: String(row.body),
      category: String(row.category) as TicketCategory,
      severity: String(row.severity) as TicketSeverity,
      routeAction: String(row.route_action) as RouteAction,
      matchedKbId: row.matched_kb_id !== null ? String(row.matched_kb_id) : null,
      suggestedReply: String(row.suggested_reply),
      status: String(row.status) as TicketStatus,
      externalRef: row.external_ref !== null ? String(row.external_ref) : null,
      resolutionNote:
        row.resolution_note !== null ? String(row.resolution_note) : null,
      fixedInVersion:
        row.fixed_in_version !== null ? String(row.fixed_in_version) : null,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      resolvedAt: row.resolved_at !== null ? String(row.resolved_at) : null,
      traceId:
        row.trace_id !== null && row.trace_id !== undefined && String(row.trace_id) !== ""
          ? String(row.trace_id)
          : null,
      crashFingerprint:
        row.crash_fingerprint !== null &&
        row.crash_fingerprint !== undefined &&
        String(row.crash_fingerprint) !== ""
          ? String(row.crash_fingerprint)
          : null,
    };
  }

  getTicket(ticketId: string): StoredTicket | null {
    const row = this.db
      .prepare(`SELECT * FROM ops_tickets WHERE ticket_id = ?`)
      .get(ticketId) as Record<string, unknown> | undefined;
    return row ? this.mapTicketRow(row) : null;
  }

  createTicket(input: CreateTicketInput): StoredTicket {
    const kbArticles = this.listKbArticles(input.product);
    const triaged = triageTicket({
      product: input.product,
      project: input.project,
      channel: input.channel,
      customerId: input.customerId,
      subject: input.subject,
      body: input.body,
      kbArticles,
    });

    const ticketId =
      input.ticketId?.trim() ||
      deterministicId(
        "tkt",
        `${triaged.product}|${triaged.channel}|${triaged.customerId}|${triaged.subject}|${triaged.body}`,
      );

    const existing = this.getTicket(ticketId);
    if (existing) {
      return existing;
    }

    const now = input.createdAt || new Date().toISOString();
    const externalRef = input.externalRef?.trim() || null;
    const traceId = sanitizeLinkageId(input.traceId);
    const crashFingerprint = sanitizeLinkageId(input.crashFingerprint);
    const status: TicketStatus = externalRef
      ? "escalated"
      : triaged.routeAction === "manual_review"
        ? "open"
        : "triaged";

    this.db
      .prepare(
        `
        INSERT INTO ops_tickets (
          ticket_id, product, project, channel, customer_id,
          subject, body, category, severity, route_action,
          matched_kb_id, suggested_reply, status, external_ref,
          resolution_note, fixed_in_version, created_at, updated_at, resolved_at,
          trace_id, crash_fingerprint
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, NULL, ?, ?)
      `,
      )
      .run(
        ticketId,
        triaged.product,
        triaged.project,
        triaged.channel,
        triaged.customerId,
        triaged.subject,
        triaged.body,
        triaged.category,
        triaged.severity,
        triaged.routeAction,
        triaged.matchedKbId,
        triaged.suggestedReply,
        status,
        externalRef,
        now,
        now,
        traceId,
        crashFingerprint,
      );

    return this.getTicket(ticketId)!;
  }

  listTickets(filter?: { product?: string; status?: string }): StoredTicket[] {
    const clauses: string[] = [];
    const params: Array<string | number | null> = [];

    if (filter?.product) {
      clauses.push(`product = ?`);
      params.push(filter.product);
    }
    if (filter?.status) {
      clauses.push(`status = ?`);
      params.push(filter.status);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this.db
      .prepare(
        `SELECT * FROM ops_tickets ${where} ORDER BY created_at DESC, ticket_id ASC`,
      )
      .all(...params) as Array<Record<string, unknown>>;

    return rows.map((row) => this.mapTicketRow(row));
  }

  markTicketEscalated(ticketId: string, externalRef: string): StoredTicket {
    const existing = this.getTicket(ticketId);
    if (!existing) {
      throw new Error(`Ticket not found: ${ticketId}`);
    }
    const nextStatus: TicketStatus =
      existing.status === "resolved" ? "resolved" : "escalated";
    const now = new Date().toISOString();

    this.db
      .prepare(
        `UPDATE ops_tickets SET status = ?, external_ref = ?, updated_at = ? WHERE ticket_id = ?`,
      )
      .run(nextStatus, externalRef, now, ticketId);

    return this.getTicket(ticketId)!;
  }

  listUnsyncedEscalatableTickets(product?: string): StoredTicket[] {
    const rows = product
      ? (this.db
          .prepare(
            `SELECT * FROM ops_tickets
             WHERE product = ?
               AND external_ref IS NULL
               AND route_action IN ('escalate_rd_opportunity', 'escalate_zoom_approval')
             ORDER BY created_at ASC`,
          )
          .all(product) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(
            `SELECT * FROM ops_tickets
             WHERE external_ref IS NULL
               AND route_action IN ('escalate_rd_opportunity', 'escalate_zoom_approval')
             ORDER BY created_at ASC`,
          )
          .all() as Array<Record<string, unknown>>);

    return rows.map((row) => this.mapTicketRow(row));
  }

  resolveTicket(
    ticketId: string,
    resolution: { resolutionNote: string; fixedInVersion?: string },
  ): StoredTicket {
    const existing = this.getTicket(ticketId);
    if (!existing) {
      throw new Error(`Ticket not found: ${ticketId}`);
    }

    const now = new Date().toISOString();
    const cleanNote = scrubPii(resolution.resolutionNote.trim());
    const cleanVersion = resolution.fixedInVersion?.trim() || null;

    this.db
      .prepare(
        `
        UPDATE ops_tickets
        SET status = 'resolved',
            resolution_note = ?,
            fixed_in_version = ?,
            updated_at = ?,
            resolved_at = ?
        WHERE ticket_id = ?
      `,
      )
      .run(cleanNote, cleanVersion, now, now, ticketId);

    return this.getTicket(ticketId)!;
  }

  prepareReleaseFollowups(input: {
    product: string;
    version: string;
    ticketIds?: string[];
  }): ReleaseFollowup[] {
    const product = input.product.trim();
    const version = input.version.trim();
    const explicitIds = (input.ticketIds ?? []).map((id) => id.trim()).filter(Boolean);

    const matchedMap = new Map<string, StoredTicket>();

    // 1. Tickets resolved for this product with fixedInVersion === version (bug / feature_request)
    const byVersionRows = this.db
      .prepare(
        `SELECT * FROM ops_tickets
         WHERE product = ?
           AND fixed_in_version = ?
           AND category IN ('bug', 'feature_request')
         ORDER BY created_at ASC`,
      )
      .all(product, version) as Array<Record<string, unknown>>;

    for (const row of byVersionRows) {
      const ticket = this.mapTicketRow(row);
      matchedMap.set(ticket.ticketId, ticket);
    }

    // 2. Explicitly linked ticketIds for this product
    if (explicitIds.length > 0) {
      const placeholders = explicitIds.map(() => "?").join(", ");
      const byIdRows = this.db
        .prepare(
          `SELECT * FROM ops_tickets
           WHERE product = ?
             AND ticket_id IN (${placeholders})
           ORDER BY created_at ASC`,
        )
        .all(product, ...explicitIds) as Array<Record<string, unknown>>;
      for (const row of byIdRows) {
        const ticket = this.mapTicketRow(row);
        matchedMap.set(ticket.ticketId, ticket);
      }
    }

    const insertStmt = this.db.prepare(`
      INSERT OR IGNORE INTO ops_release_followups (
        followup_id, product, version, ticket_id, customer_id,
        channel, category, subject, message, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
    `);

    const selectStmt = this.db.prepare(`
      SELECT * FROM ops_release_followups
      WHERE product = ? AND version = ? AND ticket_id = ?
    `);

    const now = new Date().toISOString();
    const followups: ReleaseFollowup[] = [];

    for (const ticket of matchedMap.values()) {
      const followupId = deterministicId(
        "flw",
        `${product}|${version}|${ticket.ticketId}`,
      );
      const kindLabel =
        ticket.category === "bug" ? "issue fix" : "requested improvement";
      const noteLine = ticket.resolutionNote
        ? `\nRelease note: ${ticket.resolutionNote}`
        : "";
      const message =
        `Hi! Good news — ${product} v${version} is now live and includes the ${kindLabel} you reported ("${ticket.subject}", ref ${ticket.ticketId}).${noteLine}\n\n` +
        `Thank you for helping make ${product} better! Please update to v${version} and let us know how it works for you.\n` +
        `您好！${product} v${version} 已正式发布，包含了您此前反馈的「${ticket.subject}」更新，欢迎升级体验！`;

      insertStmt.run(
        followupId,
        product,
        version,
        ticket.ticketId,
        ticket.customerId,
        ticket.channel,
        ticket.category,
        ticket.subject,
        message,
        now,
      );

      const stored = selectStmt.get(product, version, ticket.ticketId) as
        | Record<string, unknown>
        | undefined;
      if (stored) {
        followups.push(this.mapFollowupRow(stored));
      }
    }

    return followups;
  }

  private mapFollowupRow(row: Record<string, unknown>): ReleaseFollowup {
    return {
      followupId: String(row.followup_id),
      product: String(row.product),
      version: String(row.version),
      ticketId: String(row.ticket_id),
      customerId: String(row.customer_id),
      channel: String(row.channel) as TicketChannel,
      category: String(row.category) as TicketCategory,
      subject: String(row.subject),
      message: String(row.message),
      status: String(row.status) as "pending" | "sent",
      createdAt: String(row.created_at),
    };
  }

  listReleaseFollowups(filter?: {
    product?: string;
    version?: string;
    status?: string;
  }): ReleaseFollowup[] {
    const clauses: string[] = [];
    const params: Array<string | number | null> = [];
    if (filter?.product) {
      clauses.push(`product = ?`);
      params.push(filter.product);
    }
    if (filter?.version) {
      clauses.push(`version = ?`);
      params.push(filter.version);
    }
    if (filter?.status) {
      clauses.push(`status = ?`);
      params.push(filter.status);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this.db
      .prepare(
        `SELECT * FROM ops_release_followups ${where} ORDER BY created_at DESC`,
      )
      .all(...params) as Array<Record<string, unknown>>;
    return rows.map((row) => this.mapFollowupRow(row));
  }

  private mapTelemetryRow(row: Record<string, unknown>): StoredTelemetryEvent {
    return {
      eventId: String(row.event_id),
      product: String(row.product),
      customerId: String(row.customer_id),
      eventName: String(row.event_name),
      eventType: String(row.event_type),
      sessionId: String(row.session_id),
      traceId: String(row.trace_id),
      spanId: String(row.span_id),
      parentSpanId: String(row.parent_span_id),
      pagePath: String(row.page_path),
      pageUrl: String(row.page_url),
      pageTitle: String(row.page_title),
      statusCode: Number(row.status_code),
      durationMs: Number(row.duration_ms),
      isActivation: Number(row.is_activation) === 1,
      at: String(row.at),
      timestampMs: Number(row.timestamp_ms),
      reference: row.reference !== null ? String(row.reference) : undefined,
      syncedOpcOs: Number(row.synced_opc_os) === 1,
      properties: safeJsonParseObject(row.properties_json),
    };
  }

  recordTelemetryEvent(input: TelemetryEventInput): StoredTelemetryEvent {
    const product = input.product.trim();
    const customerId = input.customerId.trim();
    const eventName = input.eventName.trim();

    const deterministicSeed =
      !input.eventId && input.at
        ? `${product}|${customerId}|${eventName}|${input.at}|${input.sessionId || ""}`
        : undefined;
    const generated = generateTelemetryIds(deterministicSeed);
    const eventId = input.eventId?.trim() || generated.eventId;

    const existingRow = this.db
      .prepare(`SELECT * FROM ops_telemetry_events WHERE event_id = ?`)
      .get(eventId) as Record<string, unknown> | undefined;
    if (existingRow) {
      return this.mapTelemetryRow(existingRow);
    }

    const at = input.at || new Date().toISOString();
    const parsedTs = Date.parse(at);
    const timestampMs = Number.isFinite(parsedTs) ? parsedTs : Date.now();
    const sessionId = input.sessionId?.trim() || `sess_${eventId}`;
    const traceId = input.traceId?.trim() || generated.traceId;
    const spanId = input.spanId?.trim() || generated.spanId;
    const parentSpanId = input.parentSpanId?.trim() || "";
    const eventType = input.eventType?.trim() || "telemetry";
    const pagePath = scrubPii(input.pagePath?.trim() || `/${eventName}`);
    const pageUrl = scrubPii(
      input.pageUrl?.trim() || `app://${product}${pagePath}`,
    );
    const pageTitle = scrubPii(input.pageTitle?.trim() || product);
    const statusCode = input.statusCode ?? 200;
    const durationMs = input.durationMs ?? 0;
    const isActivation =
      Boolean(input.isActivation) || eventName === "first_meaningful_action";
    const cleanProps = scrubPiiValue(input.properties ?? {});
    const cleanRef = input.reference ? scrubPii(input.reference.trim()) : null;

    this.db
      .prepare(
        `
        INSERT INTO ops_telemetry_events (
          event_id, product, customer_id, event_name, event_type,
          session_id, trace_id, span_id, parent_span_id,
          page_path, page_url, page_title, status_code, duration_ms,
          is_activation, at, timestamp_ms, reference, synced_opc_os, properties_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
      `,
      )
      .run(
        eventId,
        product,
        customerId,
        eventName,
        eventType,
        sessionId,
        traceId,
        spanId,
        parentSpanId,
        pagePath,
        pageUrl,
        pageTitle,
        statusCode,
        durationMs,
        isActivation ? 1 : 0,
        at,
        timestampMs,
        cleanRef,
        JSON.stringify(cleanProps),
      );

    const inserted = this.db
      .prepare(`SELECT * FROM ops_telemetry_events WHERE event_id = ?`)
      .get(eventId) as Record<string, unknown>;
    return this.mapTelemetryRow(inserted);
  }

  markActivationSynced(eventId: string): void {
    this.db
      .prepare(
        `UPDATE ops_telemetry_events SET synced_opc_os = 1 WHERE event_id = ?`,
      )
      .run(eventId);
  }

  listUnsyncedActivations(product?: string): StoredTelemetryEvent[] {
    const rows = product
      ? (this.db
          .prepare(
            `SELECT * FROM ops_telemetry_events
             WHERE product = ? AND is_activation = 1 AND synced_opc_os = 0
             ORDER BY timestamp_ms ASC`,
          )
          .all(product) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(
            `SELECT * FROM ops_telemetry_events
             WHERE is_activation = 1 AND synced_opc_os = 0
             ORDER BY timestamp_ms ASC`,
          )
          .all() as Array<Record<string, unknown>>);

    return rows.map((row) => this.mapTelemetryRow(row));
  }

  listTelemetryEvents(product?: string): StoredTelemetryEvent[] {
    const rows = product
      ? (this.db
          .prepare(
            `SELECT * FROM ops_telemetry_events WHERE product = ? ORDER BY timestamp_ms ASC`,
          )
          .all(product) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(`SELECT * FROM ops_telemetry_events ORDER BY timestamp_ms ASC`)
          .all() as Array<Record<string, unknown>>);

    return rows.map((row) => this.mapTelemetryRow(row));
  }

  private mapCrashRow(row: Record<string, unknown>): StoredCrashGroup {
    return {
      fingerprint: String(row.fingerprint),
      product: String(row.product),
      errorName: String(row.error_name),
      message: String(row.message),
      stack: String(row.stack),
      os: String(row.os),
      latestVersion: String(row.latest_version),
      versions: safeJsonParseArray(row.versions_json),
      affectedCustomers: Number(row.affected_customers),
      count: Number(row.count),
      firstSeenAt: String(row.first_seen_at),
      lastSeenAt: String(row.last_seen_at),
    };
  }

  recordCrash(input: CrashReportInput): StoredCrashGroup {
    const product = input.product.trim();
    const errorName = input.errorName.trim();
    const cleanMessage = scrubPii(input.message.trim());
    const cleanStack = scrubPii(input.stack.trim());
    const appVersion = input.appVersion.trim();
    const os = scrubPii(input.os.trim());
    const customerId = input.customerId?.trim() || "";
    const sessionId = input.sessionId?.trim() || "";
    const now = input.at || new Date().toISOString();

    const fingerprint = computeCrashFingerprint(product, errorName, input.stack);
    const crashId =
      input.crashId?.trim() ||
      (input.at
        ? deterministicId("crs", `${product}|${customerId}|${fingerprint}|${input.at}`)
        : `crs_${randomUUID().replace(/-/g, "").slice(0, 16)}`);

    const existingRow = this.db
      .prepare(`SELECT * FROM ops_crashes WHERE fingerprint = ?`)
      .get(fingerprint) as Record<string, unknown> | undefined;

    if (!existingRow) {
      const customers = customerId ? [customerId] : [];
      const versions = appVersion ? [appVersion] : [];
      const sessions = sessionId ? [sessionId] : [];
      const untrackedSessionCrashes = sessionId ? 0 : 1;

      this.db
        .prepare(
          `
          INSERT INTO ops_crashes (
            fingerprint, product, error_name, message, stack, os,
            latest_version, versions_json, customers_json, affected_customers,
            sessions_json, untracked_session_crashes, crash_ids_json,
            count, first_seen_at, last_seen_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
        `,
        )
        .run(
          fingerprint,
          product,
          errorName,
          cleanMessage,
          cleanStack,
          os,
          appVersion,
          JSON.stringify(versions),
          JSON.stringify(customers),
          customers.length,
          JSON.stringify(sessions),
          untrackedSessionCrashes,
          JSON.stringify([crashId]),
          now,
          now,
        );

      const created = this.db
        .prepare(`SELECT * FROM ops_crashes WHERE fingerprint = ?`)
        .get(fingerprint) as Record<string, unknown>;
      return this.mapCrashRow(created);
    }

    const seenCrashIds = safeJsonParseArray(existingRow.crash_ids_json);
    if (seenCrashIds.includes(crashId)) {
      return this.mapCrashRow(existingRow);
    }

    seenCrashIds.push(crashId);
    const customers = safeJsonParseArray(existingRow.customers_json);
    if (customerId && !customers.includes(customerId)) {
      customers.push(customerId);
    }

    const versions = safeJsonParseArray(existingRow.versions_json);
    if (appVersion && !versions.includes(appVersion)) {
      versions.push(appVersion);
    }

    const sessions = safeJsonParseArray(existingRow.sessions_json);
    let untrackedSessionCrashes = Number(existingRow.untracked_session_crashes);
    if (sessionId) {
      if (!sessions.includes(sessionId)) {
        sessions.push(sessionId);
      }
    } else {
      untrackedSessionCrashes += 1;
    }

    const nextCount = Number(existingRow.count) + 1;

    this.db
      .prepare(
        `
        UPDATE ops_crashes
        SET message = ?,
            stack = ?,
            os = ?,
            latest_version = ?,
            versions_json = ?,
            customers_json = ?,
            affected_customers = ?,
            sessions_json = ?,
            untracked_session_crashes = ?,
            crash_ids_json = ?,
            count = ?,
            last_seen_at = ?
        WHERE fingerprint = ?
      `,
      )
      .run(
        cleanMessage,
        cleanStack,
        os,
        appVersion || String(existingRow.latest_version),
        JSON.stringify(versions),
        JSON.stringify(customers),
        customers.length,
        JSON.stringify(sessions),
        untrackedSessionCrashes,
        JSON.stringify(seenCrashIds),
        nextCount,
        now,
        fingerprint,
      );

    const updated = this.db
      .prepare(`SELECT * FROM ops_crashes WHERE fingerprint = ?`)
      .get(fingerprint) as Record<string, unknown>;
    return this.mapCrashRow(updated);
  }

  listCrashes(product?: string): StoredCrashGroup[] {
    const rows = product
      ? (this.db
          .prepare(
            `SELECT * FROM ops_crashes WHERE product = ? ORDER BY count DESC, last_seen_at DESC`,
          )
          .all(product) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(
            `SELECT * FROM ops_crashes ORDER BY count DESC, last_seen_at DESC`,
          )
          .all() as Array<Record<string, unknown>>);

    return rows.map((row) => this.mapCrashRow(row));
  }

  exportTraces(options?: {
    product?: string;
    includeCrashes?: boolean;
  }): TraceRecord[] {
    const events = this.listTelemetryEvents(options?.product);
    const records = events.map(telemetryEventToTraceRecord);

    if (options?.includeCrashes !== false) {
      const crashes = this.listCrashes(options?.product);
      for (const crash of crashes) {
        records.push(crashGroupToTraceRecord(crash));
      }
    }

    records.sort((a, b) => a.timestamp_ms - b.timestamp_ms);
    return records;
  }

  summary(product?: string): OpsSummary {
    const filterProduct = product?.trim() || null;

    // Discover all distinct products across tables
    const productRows = this.db
      .prepare(
        `
        SELECT DISTINCT product FROM (
          SELECT product FROM ops_tickets
          UNION
          SELECT product FROM ops_telemetry_events
          UNION
          SELECT product FROM ops_crashes
          UNION
          SELECT product FROM ops_release_followups
        )
        WHERE product IS NOT NULL AND product != ''
        ORDER BY product ASC
      `,
      )
      .all() as Array<Record<string, unknown>>;
    const products = productRows.map((r) => String(r.product));

    // Tickets aggregation
    const ticketRows = filterProduct
      ? (this.db
          .prepare(
            `SELECT category, status, COUNT(*) AS cnt FROM ops_tickets WHERE product = ? GROUP BY category, status`,
          )
          .all(filterProduct) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(
            `SELECT category, status, COUNT(*) AS cnt FROM ops_tickets GROUP BY category, status`,
          )
          .all() as Array<Record<string, unknown>>);

    const byCategory: Record<string, number> = {};
    for (const cat of TICKET_CATEGORIES) {
      byCategory[cat] = 0;
    }

    let totalTickets = 0;
    let openTickets = 0;
    for (const row of ticketRows) {
      const cat = String(row.category);
      const st = String(row.status);
      const cnt = Number(row.cnt);
      totalTickets += cnt;
      if (st !== "resolved") {
        openTickets += cnt;
      }
      byCategory[cat] = (byCategory[cat] ?? 0) + cnt;
    }

    const followupRow = filterProduct
      ? (this.db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM ops_release_followups WHERE product = ? AND status = 'pending'`,
          )
          .get(filterProduct) as Record<string, unknown>)
      : (this.db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM ops_release_followups WHERE status = 'pending'`,
          )
          .get() as Record<string, unknown>);
    const pendingFollowups = Number(followupRow?.cnt ?? 0);

    // Telemetry aggregation
    const totalEventsRow = filterProduct
      ? (this.db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM ops_telemetry_events WHERE product = ?`,
          )
          .get(filterProduct) as Record<string, unknown>)
      : (this.db
          .prepare(`SELECT COUNT(*) AS cnt FROM ops_telemetry_events`)
          .get() as Record<string, unknown>);
    const totalEvents = Number(totalEventsRow?.cnt ?? 0);

    const eventUsersRows = filterProduct
      ? (this.db
          .prepare(
            `SELECT DISTINCT customer_id FROM ops_telemetry_events WHERE product = ? AND customer_id != ''`,
          )
          .all(filterProduct) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(
            `SELECT DISTINCT customer_id FROM ops_telemetry_events WHERE customer_id != ''`,
          )
          .all() as Array<Record<string, unknown>>);

    const uniqueUserSet = new Set<string>(
      eventUsersRows.map((r) => String(r.customer_id)),
    );

    const activatedRow = filterProduct
      ? (this.db
          .prepare(
            `SELECT COUNT(DISTINCT customer_id) AS cnt FROM ops_telemetry_events WHERE product = ? AND is_activation = 1 AND customer_id != ''`,
          )
          .get(filterProduct) as Record<string, unknown>)
      : (this.db
          .prepare(
            `SELECT COUNT(DISTINCT customer_id) AS cnt FROM ops_telemetry_events WHERE is_activation = 1 AND customer_id != ''`,
          )
          .get() as Record<string, unknown>);
    const activatedUsers = Number(activatedRow?.cnt ?? 0);

    const sessionRows = filterProduct
      ? (this.db
          .prepare(
            `SELECT DISTINCT session_id FROM ops_telemetry_events WHERE product = ? AND session_id != ''`,
          )
          .all(filterProduct) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(
            `SELECT DISTINCT session_id FROM ops_telemetry_events WHERE session_id != ''`,
          )
          .all() as Array<Record<string, unknown>>);
    const sessionSet = new Set<string>(
      sessionRows.map((r) => String(r.session_id)),
    );

    const crashRows = filterProduct
      ? (this.db
          .prepare(
            `SELECT * FROM ops_crashes WHERE product = ? ORDER BY count DESC, last_seen_at DESC`,
          )
          .all(filterProduct) as Array<Record<string, unknown>>)
      : (this.db
          .prepare(
            `SELECT * FROM ops_crashes ORDER BY count DESC, last_seen_at DESC`,
          )
          .all() as Array<Record<string, unknown>>);

    let totalCrashes = 0;
    const crashedSessionSet = new Set<string>();
    let untrackedCrashes = 0;

    for (const row of crashRows) {
      totalCrashes += Number(row.count);
      untrackedCrashes += Number(row.untracked_session_crashes);
      for (const cid of safeJsonParseArray(row.customers_json)) {
        if (cid) uniqueUserSet.add(cid);
      }
      for (const sid of safeJsonParseArray(row.sessions_json)) {
        if (sid) {
          crashedSessionSet.add(sid);
          sessionSet.add(sid);
        }
      }
    }

    const uniqueCrashFingerprints = crashRows.length;

    let crashFreeSessionRate: number | null = null;
    const trackedSessions = sessionSet.size;
    if (trackedSessions > 0) {
      const crashedCount = Math.min(
        trackedSessions,
        crashedSessionSet.size + untrackedCrashes,
      );
      crashFreeSessionRate = Number(
        ((trackedSessions - crashedCount) / trackedSessions).toFixed(4),
      );
    } else if (totalCrashes > 0) {
      crashFreeSessionRate = 0;
    }

    const topCrashes = crashRows.slice(0, 5).map((row) => ({
      fingerprint: String(row.fingerprint),
      errorName: String(row.error_name),
      message: String(row.message),
      count: Number(row.count),
      latestVersion: String(row.latest_version),
    }));

    return {
      products,
      product: filterProduct,
      tickets: {
        total: totalTickets,
        open: openTickets,
        byCategory,
        pendingFollowups,
      },
      telemetry: {
        totalEvents,
        uniqueUsers: uniqueUserSet.size,
        activatedUsers,
        totalCrashes,
        uniqueCrashFingerprints,
        crashFreeSessionRate,
        topCrashes,
      },
    };
  }

  digest(options?: {
    product?: string;
    since?: string;
    generatedAt?: string;
    windowDays?: number;
    topCrashLimit?: number;
  }): WeeklyDigest {
    const filterProduct = options?.product?.trim() || undefined;
    return buildWeeklyDigest({
      product: filterProduct,
      since: options?.since,
      generatedAt: options?.generatedAt,
      windowDays: options?.windowDays,
      topCrashLimit: options?.topCrashLimit,
      tickets: this.listTickets({ product: filterProduct }),
      crashes: this.listCrashes(filterProduct),
      followups: this.listReleaseFollowups({
        product: filterProduct,
        status: "pending",
      }),
    });
  }
}
