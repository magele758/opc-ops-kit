import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { resolve } from "node:path";

import {
  syncActivationToOpcOs,
  syncTicketToOpcOs,
  syncTracesToDataAnalysis,
} from "./bridge.ts";
import { OpsStore } from "./store.ts";
import type { StoredTicket } from "./store.ts";
import { formatTracesAsCsv, TRACE_COLUMNS } from "./telemetry.ts";
import type { StoredTelemetryEvent, TelemetryEventInput } from "./telemetry.ts";
import { TICKET_CATEGORIES, TICKET_CHANNELS } from "./triage.ts";
import type { TicketCategory, TicketChannel } from "./triage.ts";

export const VERSION = "0.1.0";
export const DEFAULT_HOST = "127.0.0.1";
export const DEFAULT_PORT = 52333;

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const LOCAL_ORIGIN_REGEX = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;

export interface OpsServerOptions {
  store?: OpsStore;
  dbPath?: string;
  host?: string;
  port?: number;
  opcOsUrl?: string;
  opcOsToken?: string;
  dataAnalysisUrl?: string;
}

export interface OpsServerInstance {
  readonly server: Server;
  readonly store: OpsStore;
  readonly host: string;
  readonly defaultPort: number;
  listen(
    port?: number,
    host?: string,
  ): Promise<{ host: string; port: number; url: string }>;
  close(): Promise<void>;
}

class HttpError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

function applyCorsHeaders(req: IncomingMessage, res: ServerResponse): void {
  const origin = req.headers.origin;
  if (origin && LOCAL_ORIGIN_REGEX.test(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  } else if (!origin) {
    res.setHeader("Access-Control-Allow-Origin", "http://127.0.0.1:52333");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

async function readJsonBody(
  req: IncomingMessage,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_BODY_BYTES) {
      throw new HttpError(413, "Request payload exceeds 2MB limit");
    }
    chunks.push(buf);
  }

  if (chunks.length === 0) {
    return {};
  }

  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) {
    return {};
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new HttpError(400, "Invalid JSON request body");
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "Request body must be a JSON object");
  }

  return parsed as Record<string, unknown>;
}

function requireNonEmptyString(
  obj: Record<string, unknown>,
  field: string,
): string {
  const val = obj[field];
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new HttpError(400, `Missing or invalid string field: ${field}`);
  }
  return val.trim();
}

function optionalString(
  obj: Record<string, unknown>,
  field: string,
): string | undefined {
  const val = obj[field];
  if (val === undefined || val === null) {
    return undefined;
  }
  if (typeof val !== "string") {
    throw new HttpError(400, `Field '${field}' must be a string`);
  }
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export function createOpsServer(options: OpsServerOptions = {}): OpsServerInstance {
  const ownsStore = !options.store;
  const resolvedDbPath =
    options.dbPath ||
    process.env.OPS_DB_PATH ||
    resolve(process.cwd(), "data", "opc-ops.db");
  const store = options.store ?? new OpsStore(resolvedDbPath);

  const defaultHost = options.host || process.env.HOST || DEFAULT_HOST;
  const defaultPort =
    options.port ?? (Number(process.env.PORT) || DEFAULT_PORT);

  const getOpcOsConfig = (overrideBody?: Record<string, unknown>) => {
    const opcOsUrl =
      (typeof overrideBody?.opcOsUrl === "string" && overrideBody.opcOsUrl.trim()) ||
      options.opcOsUrl ||
      process.env.OPC_OS_URL ||
      "";
    const opcOsToken =
      (typeof overrideBody?.opcOsToken === "string"
        ? overrideBody.opcOsToken.trim()
        : undefined) ??
      options.opcOsToken ??
      process.env.OPC_OS_TOKEN ??
      "";
    return { opcOsUrl, opcOsToken };
  };

  const getDataAnalysisUrl = (overrideBody?: Record<string, unknown>) =>
    (typeof overrideBody?.dataAnalysisUrl === "string" &&
      overrideBody.dataAnalysisUrl.trim()) ||
    options.dataAnalysisUrl ||
    process.env.DATA_ANALYSIS_URL ||
    "";

  async function maybeSyncTicket(
    ticket: StoredTicket,
    opcOsUrl: string,
    opcOsToken: string,
  ): Promise<{ ticket: StoredTicket; sync: Record<string, unknown> | null }> {
    if (
      !opcOsUrl ||
      ticket.externalRef ||
      (ticket.routeAction !== "escalate_rd_opportunity" &&
        ticket.routeAction !== "escalate_zoom_approval")
    ) {
      return { ticket, sync: null };
    }

    try {
      const syncRes = await syncTicketToOpcOs(ticket, { opcOsUrl, opcOsToken });
      if (syncRes.synced && syncRes.externalRef) {
        const updated = store.markTicketEscalated(
          ticket.ticketId,
          syncRes.externalRef,
        );
        return {
          ticket: updated,
          sync: {
            synced: true,
            routeAction: syncRes.routeAction,
            externalRef: syncRes.externalRef,
          },
        };
      }
      return {
        ticket,
        sync: { synced: false, routeAction: syncRes.routeAction },
      };
    } catch (err) {
      return {
        ticket,
        sync: {
          synced: false,
          error: err instanceof Error ? err.message : String(err),
        },
      };
    }
  }

  async function maybeSyncActivation(
    event: StoredTelemetryEvent,
    opcOsUrl: string,
    opcOsToken: string,
  ): Promise<Record<string, unknown> | null> {
    if (!opcOsUrl || !event.isActivation || event.syncedOpcOs) {
      return null;
    }

    try {
      const syncRes = await syncActivationToOpcOs(event, {
        opcOsUrl,
        opcOsToken,
      });
      store.markActivationSynced(event.eventId);
      return {
        eventId: event.eventId,
        growthEventId: syncRes.eventId,
        synced: true,
      };
    } catch (err) {
      return {
        eventId: event.eventId,
        synced: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  const server = createServer(async (req, res) => {
    applyCorsHeaders(req, res);

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      const method = req.method || "GET";
      const parsedUrl = new URL(
        req.url || "/",
        `http://${req.headers.host || "127.0.0.1"}`,
      );
      const pathname = parsedUrl.pathname.replace(/\/+$/, "") || "/";

      // 1. Health check
      if (method === "GET" && pathname === "/api/health") {
        sendJson(res, 200, {
          ok: true,
          service: "opc-ops-kit",
          version: VERSION,
          stats: store.summary(),
        });
        return;
      }

      // 2. Summary
      if (method === "GET" && pathname === "/api/v1/summary") {
        const product = parsedUrl.searchParams.get("product") || undefined;
        sendJson(res, 200, {
          ok: true,
          ...store.summary(product),
        });
        return;
      }

      // 3. List or Create Tickets
      if (pathname === "/api/v1/tickets") {
        if (method === "GET") {
          const product = parsedUrl.searchParams.get("product") || undefined;
          const status = parsedUrl.searchParams.get("status") || undefined;
          const tickets = store.listTickets({ product, status });
          sendJson(res, 200, { ok: true, count: tickets.length, tickets });
          return;
        }

        if (method === "POST") {
          const body = await readJsonBody(req);
          const product = requireNonEmptyString(body, "product");
          const channelRaw = requireNonEmptyString(body, "channel");
          if (
            !TICKET_CHANNELS.includes(channelRaw as TicketChannel)
          ) {
            throw new HttpError(
              400,
              `Unsupported channel '${channelRaw}'. Expected one of: ${TICKET_CHANNELS.join(", ")}`,
            );
          }
          const customerId = requireNonEmptyString(body, "customerId");
          const subject = requireNonEmptyString(body, "subject");
          const ticketBody = requireNonEmptyString(body, "body");

          const created = store.createTicket({
            ticketId: optionalString(body, "ticketId"),
            product,
            project: optionalString(body, "project"),
            channel: channelRaw as TicketChannel,
            customerId,
            subject,
            body: ticketBody,
            externalRef: optionalString(body, "externalRef"),
            traceId: optionalString(body, "traceId") ?? optionalString(body, "trace_id"),
            crashFingerprint:
              optionalString(body, "crashFingerprint") ??
              optionalString(body, "crash_fingerprint"),
          });

          const { opcOsUrl, opcOsToken } = getOpcOsConfig();
          const synced = await maybeSyncTicket(created, opcOsUrl, opcOsToken);
          const refreshed = store.getTicket(created.ticketId) ?? synced.ticket;

          sendJson(res, 201, {
            ok: true,
            ticket: refreshed,
            sync: synced.sync,
          });
          return;
        }
      }

      // 4. Resolve Ticket: POST /api/v1/tickets/:id/resolve
      const resolveMatch = /^\/api\/v1\/tickets\/([^/]+)\/resolve$/.exec(
        pathname,
      );
      if (method === "POST" && resolveMatch) {
        const ticketId = decodeURIComponent(resolveMatch[1]);
        const existing = store.getTicket(ticketId);
        if (!existing) {
          throw new HttpError(404, `Ticket not found: ${ticketId}`);
        }
        const body = await readJsonBody(req);
        const resolutionNote =
          optionalString(body, "resolutionNote") ?? "Resolved";
        const fixedInVersion = optionalString(body, "fixedInVersion");

        const resolved = store.resolveTicket(ticketId, {
          resolutionNote,
          fixedInVersion,
        });
        sendJson(res, 200, { ok: true, ticket: resolved });
        return;
      }

      // 5. Release Follow-ups: POST /api/v1/releases/followup
      if (method === "POST" && pathname === "/api/v1/releases/followup") {
        const body = await readJsonBody(req);
        const product = requireNonEmptyString(body, "product");
        const version = requireNonEmptyString(body, "version");
        let ticketIds: string[] | undefined;
        if (body.ticketIds !== undefined) {
          if (!Array.isArray(body.ticketIds)) {
            throw new HttpError(400, "Field 'ticketIds' must be an array of strings");
          }
          ticketIds = body.ticketIds.filter(
            (id): id is string => typeof id === "string" && id.trim().length > 0,
          );
        }

        const followups = store.prepareReleaseFollowups({
          product,
          version,
          ticketIds,
        });
        sendJson(res, 200, {
          ok: true,
          product,
          version,
          count: followups.length,
          followups,
        });
        return;
      }

      // 6. Knowledge Base: GET / POST /api/v1/kb
      if (pathname === "/api/v1/kb") {
        if (method === "GET") {
          const product = parsedUrl.searchParams.get("product") || undefined;
          const articles = store.listKbArticles(product);
          sendJson(res, 200, { ok: true, count: articles.length, articles });
          return;
        }

        if (method === "POST") {
          const body = await readJsonBody(req);
          const categoryRaw = requireNonEmptyString(body, "category");
          if (!TICKET_CATEGORIES.includes(categoryRaw as TicketCategory)) {
            throw new HttpError(
              400,
              `Unsupported category '${categoryRaw}'. Expected one of: ${TICKET_CATEGORIES.join(", ")}`,
            );
          }
          const title = requireNonEmptyString(body, "title");
          const answer = requireNonEmptyString(body, "answer");
          if (!Array.isArray(body.keywords) || body.keywords.length === 0) {
            throw new HttpError(
              400,
              "Field 'keywords' must be a non-empty array of strings",
            );
          }
          const keywords = body.keywords
            .filter((k): k is string => typeof k === "string")
            .map((k) => k.trim())
            .filter(Boolean);

          const article = store.upsertKbArticle({
            id: optionalString(body, "id"),
            product: optionalString(body, "product"),
            category: categoryRaw as TicketCategory,
            title,
            keywords,
            answer,
          });
          sendJson(res, 201, { ok: true, article });
          return;
        }
      }

      // 7. Telemetry Events: POST /api/v1/telemetry/events (single or batch)
      if (method === "POST" && pathname === "/api/v1/telemetry/events") {
        const body = await readJsonBody(req);
        const rawItems: Array<Record<string, unknown>> = Array.isArray(
          body.events,
        )
          ? body.events.map((item) => {
              if (!item || typeof item !== "object" || Array.isArray(item)) {
                throw new HttpError(400, "Each entry in 'events' must be an object");
              }
              return item as Record<string, unknown>;
            })
          : [body];

        const { opcOsUrl, opcOsToken } = getOpcOsConfig();
        const recorded: StoredTelemetryEvent[] = [];
        const syncResults: Array<Record<string, unknown>> = [];

        for (const item of rawItems) {
          const eventInput: TelemetryEventInput = {
            eventId: optionalString(item, "eventId"),
            product: requireNonEmptyString(item, "product"),
            customerId: requireNonEmptyString(item, "customerId"),
            eventName: requireNonEmptyString(item, "eventName"),
            eventType: optionalString(item, "eventType"),
            sessionId: optionalString(item, "sessionId"),
            traceId: optionalString(item, "traceId"),
            spanId: optionalString(item, "spanId"),
            parentSpanId: optionalString(item, "parentSpanId"),
            pagePath: optionalString(item, "pagePath"),
            pageUrl: optionalString(item, "pageUrl"),
            pageTitle: optionalString(item, "pageTitle"),
            statusCode:
              typeof item.statusCode === "number" ? item.statusCode : undefined,
            durationMs:
              typeof item.durationMs === "number" ? item.durationMs : undefined,
            isActivation:
              typeof item.isActivation === "boolean"
                ? item.isActivation
                : undefined,
            at: optionalString(item, "at"),
            reference: optionalString(item, "reference"),
            properties:
              item.properties &&
              typeof item.properties === "object" &&
              !Array.isArray(item.properties)
                ? (item.properties as Record<string, unknown>)
                : undefined,
          };

          const storedEvent = store.recordTelemetryEvent(eventInput);
          const syncRes = await maybeSyncActivation(
            storedEvent,
            opcOsUrl,
            opcOsToken,
          );
          if (syncRes) {
            syncResults.push(syncRes);
          }
          recorded.push(
            syncRes?.synced
              ? { ...storedEvent, syncedOpcOs: true }
              : storedEvent,
          );
        }

        sendJson(res, 201, {
          ok: true,
          count: recorded.length,
          event: recorded[0] ?? null,
          events: recorded,
          syncResults,
        });
        return;
      }

      // 8. Crashes: GET / POST /api/v1/telemetry/crashes
      if (pathname === "/api/v1/telemetry/crashes") {
        if (method === "GET") {
          const product = parsedUrl.searchParams.get("product") || undefined;
          const crashes = store.listCrashes(product);
          sendJson(res, 200, { ok: true, count: crashes.length, crashes });
          return;
        }

        if (method === "POST") {
          const body = await readJsonBody(req);
          const crash = store.recordCrash({
            crashId: optionalString(body, "crashId"),
            product: requireNonEmptyString(body, "product"),
            customerId: optionalString(body, "customerId"),
            sessionId: optionalString(body, "sessionId"),
            errorName: requireNonEmptyString(body, "errorName"),
            message: requireNonEmptyString(body, "message"),
            stack: requireNonEmptyString(body, "stack"),
            appVersion: requireNonEmptyString(body, "appVersion"),
            os: requireNonEmptyString(body, "os"),
            at: optionalString(body, "at"),
          });
          sendJson(res, 201, { ok: true, crash });
          return;
        }
      }

      // 9. Export Traces: GET /api/v1/export/traces
      if (method === "GET" && pathname === "/api/v1/export/traces") {
        const product = parsedUrl.searchParams.get("product") || undefined;
        const format = (parsedUrl.searchParams.get("format") || "json").toLowerCase();
        const includeCrashesParam = parsedUrl.searchParams.get("includeCrashes");
        const includeCrashes = includeCrashesParam !== "false";

        const records = store.exportTraces({ product, includeCrashes });
        if (format === "csv") {
          const csv = formatTracesAsCsv(records);
          res.writeHead(200, {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Length": Buffer.byteLength(csv),
          });
          res.end(csv);
          return;
        }

        sendJson(res, 200, {
          ok: true,
          columns: TRACE_COLUMNS,
          count: records.length,
          records,
        });
        return;
      }

      // 10. Manual / Batch Sync to opc-os: POST /api/v1/sync/opc-os
      if (method === "POST" && pathname === "/api/v1/sync/opc-os") {
        const body = await readJsonBody(req);
        const { opcOsUrl, opcOsToken } = getOpcOsConfig(body);
        if (!opcOsUrl) {
          throw new HttpError(
            400,
            "OPC_OS_URL is not configured (pass opcOsUrl in body or set OPC_OS_URL)",
          );
        }
        const product = optionalString(body, "product");

        const unsyncedTickets = store.listUnsyncedEscalatableTickets(product);
        const syncedTickets: Array<Record<string, unknown>> = [];
        for (const tkt of unsyncedTickets) {
          const resSync = await syncTicketToOpcOs(tkt, { opcOsUrl, opcOsToken });
          if (resSync.synced && resSync.externalRef) {
            store.markTicketEscalated(tkt.ticketId, resSync.externalRef);
          }
          syncedTickets.push({
            ticketId: tkt.ticketId,
            routeAction: resSync.routeAction,
            externalRef: resSync.externalRef,
            synced: resSync.synced,
          });
        }

        const unsyncedActivations = store.listUnsyncedActivations(product);
        const syncedActivations: Array<Record<string, unknown>> = [];
        for (const act of unsyncedActivations) {
          const resAct = await syncActivationToOpcOs(act, {
            opcOsUrl,
            opcOsToken,
          });
          store.markActivationSynced(act.eventId);
          syncedActivations.push({
            eventId: act.eventId,
            growthEventId: resAct.eventId,
            synced: true,
          });
        }

        sendJson(res, 200, {
          ok: true,
          syncedTicketsCount: syncedTickets.length,
          syncedActivationsCount: syncedActivations.length,
          syncedTickets,
          syncedActivations,
        });
        return;
      }

      // 11. Sync Traces to data_analysis: POST /api/v1/sync/data-analysis
      if (method === "POST" && pathname === "/api/v1/sync/data-analysis") {
        const body = await readJsonBody(req);
        const dataAnalysisUrl = getDataAnalysisUrl(body);
        if (!dataAnalysisUrl) {
          throw new HttpError(
            400,
            "DATA_ANALYSIS_URL is not configured (pass dataAnalysisUrl in body or set DATA_ANALYSIS_URL)",
          );
        }
        const product = optionalString(body, "product");
        const sessionId = optionalString(body, "sessionId");
        const datasetName = optionalString(body, "datasetName");

        const records = store.exportTraces({ product });
        const result = await syncTracesToDataAnalysis(records, {
          dataAnalysisUrl,
          sessionId,
          datasetName,
        });
        sendJson(res, 200, { ok: true, ...result });
        return;
      }

      sendJson(res, 404, {
        ok: false,
        error: `Route not found: ${method} ${pathname}`,
      });
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.statusCode, { ok: false, error: err.message });
        return;
      }
      sendJson(res, 500, {
        ok: false,
        error: err instanceof Error ? err.message : "Internal server error",
      });
    }
  });

  return {
    server,
    store,
    host: defaultHost,
    defaultPort,
    listen(port = defaultPort, host = defaultHost) {
      return new Promise((resolvePromise, rejectPromise) => {
        const onError = (err: Error) => {
          server.off("listening", onListening);
          rejectPromise(err);
        };
        const onListening = () => {
          server.off("error", onError);
          const addr = server.address() as AddressInfo;
          const boundHost = addr.address || host;
          const boundPort = addr.port;
          resolvePromise({
            host: boundHost,
            port: boundPort,
            url: `http://${boundHost}:${boundPort}`,
          });
        };
        server.once("error", onError);
        server.once("listening", onListening);
        server.listen(port, host);
      });
    },
    close() {
      return new Promise((resolvePromise, rejectPromise) => {
        if (!server.listening) {
          if (ownsStore) {
            store.close();
          }
          resolvePromise();
          return;
        }
        server.close((err) => {
          if (ownsStore) {
            store.close();
          }
          if (err) {
            rejectPromise(err);
          } else {
            resolvePromise();
          }
        });
      });
    },
  };
}
