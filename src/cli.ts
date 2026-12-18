#!/usr/bin/env node
import { realpathSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import {
  syncActivationToOpcOs,
  syncTicketToOpcOs,
  syncTracesToDataAnalysis,
} from "./bridge.ts";
import { DIGEST_FORMATS, formatDigestAsMarkdown } from "./digest.ts";
import type { DigestFormat } from "./digest.ts";
import { createOpsServer, DEFAULT_HOST, DEFAULT_PORT } from "./server.ts";
import { OpsStore } from "./store.ts";
import {
  exportedTraceUserIdsAreSafe,
  formatTracesAsCsv,
  TRACE_COLUMNS,
} from "./telemetry.ts";
import { DEFAULT_KB_ARTICLES, TICKET_CHANNELS } from "./triage.ts";
import type { TicketChannel } from "./triage.ts";

export const USAGE = `opc-ops-kit v0.1.0 — Unified Support CRM, Telemetry & Bridges for OPC

Usage:
  opc-ops <command> [options]

Commands:
  serve           Start the local HTTP API server (default 127.0.0.1:52333)
  doctor          Run health diagnostics (opc-ops doctor [--db <path>])
  ticket          Create and deterministically L1-triage a support ticket
                  [--trace-id <id>] [--crash-fingerprint <fp>]
  resolve         Mark a support ticket as resolved (optionally linked to version)
  followup        Prepare idempotent release follow-up messages for resolved tickets
  event           Record a privacy-scrubbed client telemetry event
  crash           Record and fingerprint a crash report
  summary         Inspect cross-product or per-product support & telemetry health
  digest          Generate privacy-scrubbed weekly support & crash digest (json|md)
  export-traces   Export canonical 17-column traces (JSON or CSV)
  sync            Sync pending escalations/activations to opc-os or traces to data_analysis

Digest Usage:
  opc-ops digest [--db <path>] [--product <slug>] [--format json|md]

Common Options:
  --db <path>     SQLite database file (default: $OPS_DB_PATH or ./data/opc-ops.db)
  --help, -h      Show help
`;

function resolveDefaultDbPath(dbFlag?: string): string {
  return (
    dbFlag ||
    process.env.OPS_DB_PATH ||
    resolve(process.cwd(), "data", "opc-ops.db")
  );
}

export async function runCli(
  argv: string[],
  io: { log: (msg: string) => void; error: (msg: string) => void } = console,
): Promise<number> {
  const command = argv[0];
  if (!command || command === "help" || command === "--help" || command === "-h") {
    io.log(USAGE);
    return 0;
  }

  const restArgs = argv.slice(1);

  try {
    if (command === "serve") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          host: { type: "string" },
          port: { type: "string", short: "p" },
          "opc-os-url": { type: "string" },
          "opc-os-token": { type: "string" },
          "data-analysis-url": { type: "string" },
          help: { type: "boolean", short: "h" },
        },
        strict: false,
      });
      if (values.help) {
        io.log(USAGE);
        return 0;
      }

      const host =
        (typeof values.host === "string" ? values.host : undefined) ||
        process.env.HOST ||
        DEFAULT_HOST;
      const port =
        typeof values.port === "string"
          ? Number(values.port)
          : Number(process.env.PORT) || DEFAULT_PORT;
      const dbPath = resolveDefaultDbPath(
        typeof values.db === "string" ? values.db : undefined,
      );

      const app = createOpsServer({
        dbPath,
        host,
        port,
        opcOsUrl:
          typeof values["opc-os-url"] === "string"
            ? values["opc-os-url"]
            : undefined,
        opcOsToken:
          typeof values["opc-os-token"] === "string"
            ? values["opc-os-token"]
            : undefined,
        dataAnalysisUrl:
          typeof values["data-analysis-url"] === "string"
            ? values["data-analysis-url"]
            : undefined,
      });

      const info = await app.listen(port, host);
      io.log(`[opc-ops-kit] listening on ${info.url} (db: ${dbPath})`);

      const shutdown = async () => {
        await app.close();
        process.exit(0);
      };
      process.once("SIGINT", shutdown);
      process.once("SIGTERM", shutdown);
      return 0;
    }

    if (command === "doctor") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          help: { type: "boolean", short: "h" },
        },
        strict: false,
      });
      if (values.help) {
        io.log(USAGE);
        return 0;
      }

      const dbPath = resolveDefaultDbPath(
        typeof values.db === "string" ? values.db : undefined,
      );
      const store = new OpsStore(dbPath);
      try {
        const probe = store.db
          .prepare("SELECT 1 AS ready")
          .get() as { ready?: number } | undefined;
        const dbReady = probe?.ready === 1;
        const kbArticlesCount = store.listKbArticles().length;
        const stats = store.summary();
        const openTicketsCount = stats.tickets.open;
        const crashGroupsCount = stats.telemetry.uniqueCrashFingerprints;
        const traceColumnsCount = TRACE_COLUMNS.length;
        const exportUserIdSampleOk = exportedTraceUserIdsAreSafe(
          store.exportTraces().slice(0, 20),
          store.listTelemetryEvents(),
        );
        const ok =
          dbReady &&
          kbArticlesCount >= DEFAULT_KB_ARTICLES.length &&
          traceColumnsCount === 17 &&
          exportUserIdSampleOk;

        io.log(
          JSON.stringify(
            {
              ok,
              command: "doctor",
              nodeVersion: process.version,
              dbPath,
              kbArticlesCount,
              openTicketsCount,
              crashGroupsCount,
              traceColumnsCount,
              exportUserIdSampleOk,
            },
            null,
            2,
          ),
        );
        return ok ? 0 : 1;
      } finally {
        store.close();
      }
    }

    if (command === "ticket") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          id: { type: "string" },
          product: { type: "string" },
          project: { type: "string" },
          channel: { type: "string" },
          customer: { type: "string" },
          subject: { type: "string" },
          body: { type: "string" },
          "trace-id": { type: "string" },
          "crash-fingerprint": { type: "string" },
        },
        strict: false,
      });

      const product = String(values.product || "").trim();
      const channel = String(values.channel || "email").trim() as TicketChannel;
      const customerId = String(values.customer || "").trim();
      const subject = String(values.subject || "").trim();
      const body = String(values.body || "").trim();

      if (!product || !customerId || !subject || !body) {
        throw new Error(
          "Required flags: --product <slug> --customer <id> --subject <text> --body <text> [--channel email|chrome_web_store|github_issue|feishu|in_app]",
        );
      }
      if (!TICKET_CHANNELS.includes(channel)) {
        throw new Error(
          `Invalid --channel '${channel}'. Expected one of: ${TICKET_CHANNELS.join(", ")}`,
        );
      }

      const store = new OpsStore(
        resolveDefaultDbPath(
          typeof values.db === "string" ? values.db : undefined,
        ),
      );
      try {
        const ticket = store.createTicket({
          ticketId: typeof values.id === "string" ? values.id : undefined,
          product,
          project:
            typeof values.project === "string" ? values.project : undefined,
          channel,
          customerId,
          subject,
          body,
          traceId:
            typeof values["trace-id"] === "string" ? values["trace-id"] : undefined,
          crashFingerprint:
            typeof values["crash-fingerprint"] === "string"
              ? values["crash-fingerprint"]
              : undefined,
        });
        io.log(JSON.stringify(ticket, null, 2));
      } finally {
        store.close();
      }
      return 0;
    }

    if (command === "resolve") {
      const { values, positionals } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          id: { type: "string" },
          note: { type: "string" },
          version: { type: "string" },
        },
        allowPositionals: true,
        strict: false,
      });

      const ticketId = String(values.id || positionals[0] || "").trim();
      const resolutionNote = String(values.note || "Resolved").trim();
      if (!ticketId) {
        throw new Error(
          "Required: opc-ops resolve <ticketId> --note <text> [--version <semver>]",
        );
      }

      const store = new OpsStore(
        resolveDefaultDbPath(
          typeof values.db === "string" ? values.db : undefined,
        ),
      );
      try {
        const resolved = store.resolveTicket(ticketId, {
          resolutionNote,
          fixedInVersion:
            typeof values.version === "string" ? values.version : undefined,
        });
        io.log(JSON.stringify(resolved, null, 2));
      } finally {
        store.close();
      }
      return 0;
    }

    if (command === "followup") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          product: { type: "string" },
          version: { type: "string" },
          tickets: { type: "string" },
        },
        strict: false,
      });

      const product = String(values.product || "").trim();
      const version = String(values.version || "").trim();
      if (!product || !version) {
        throw new Error(
          "Required: opc-ops followup --product <slug> --version <semver> [--tickets id1,id2]",
        );
      }

      const ticketIds =
        typeof values.tickets === "string"
          ? values.tickets
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : undefined;

      const store = new OpsStore(
        resolveDefaultDbPath(
          typeof values.db === "string" ? values.db : undefined,
        ),
      );
      try {
        const followups = store.prepareReleaseFollowups({
          product,
          version,
          ticketIds,
        });
        io.log(JSON.stringify({ product, version, count: followups.length, followups }, null, 2));
      } finally {
        store.close();
      }
      return 0;
    }

    if (command === "event") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          id: { type: "string" },
          product: { type: "string" },
          customer: { type: "string" },
          name: { type: "string" },
          session: { type: "string" },
          activate: { type: "boolean" },
          ref: { type: "string" },
          props: { type: "string" },
        },
        strict: false,
      });

      const product = String(values.product || "").trim();
      const customerId = String(values.customer || "").trim();
      const eventName = String(values.name || "").trim();
      if (!product || !customerId || !eventName) {
        throw new Error(
          "Required: opc-ops event --product <slug> --customer <id> --name <event_name> [--activate] [--props '{...}']",
        );
      }

      let properties: Record<string, unknown> | undefined;
      if (typeof values.props === "string" && values.props.trim()) {
        properties = JSON.parse(values.props) as Record<string, unknown>;
      }

      const store = new OpsStore(
        resolveDefaultDbPath(
          typeof values.db === "string" ? values.db : undefined,
        ),
      );
      try {
        const event = store.recordTelemetryEvent({
          eventId: typeof values.id === "string" ? values.id : undefined,
          product,
          customerId,
          eventName,
          sessionId:
            typeof values.session === "string" ? values.session : undefined,
          isActivation: Boolean(values.activate),
          reference: typeof values.ref === "string" ? values.ref : undefined,
          properties,
        });
        io.log(JSON.stringify(event, null, 2));
      } finally {
        store.close();
      }
      return 0;
    }

    if (command === "crash") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          id: { type: "string" },
          product: { type: "string" },
          customer: { type: "string" },
          session: { type: "string" },
          error: { type: "string" },
          message: { type: "string" },
          stack: { type: "string" },
          version: { type: "string" },
          os: { type: "string" },
        },
        strict: false,
      });

      const product = String(values.product || "").trim();
      const errorName = String(values.error || "Error").trim();
      const message = String(values.message || "").trim();
      const stack = String(values.stack || `${errorName}: ${message}`).trim();
      const appVersion = String(values.version || "0.1.0").trim();
      const os = String(values.os || process.platform).trim();

      if (!product || !message) {
        throw new Error(
          "Required: opc-ops crash --product <slug> --error <ErrorName> --message <msg> --stack <stack> [--version 1.0.0] [--os macOS]",
        );
      }

      const store = new OpsStore(
        resolveDefaultDbPath(
          typeof values.db === "string" ? values.db : undefined,
        ),
      );
      try {
        const crash = store.recordCrash({
          crashId: typeof values.id === "string" ? values.id : undefined,
          product,
          customerId:
            typeof values.customer === "string" ? values.customer : undefined,
          sessionId:
            typeof values.session === "string" ? values.session : undefined,
          errorName,
          message,
          stack,
          appVersion,
          os,
        });
        io.log(JSON.stringify(crash, null, 2));
      } finally {
        store.close();
      }
      return 0;
    }

    if (command === "summary") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          product: { type: "string" },
        },
        strict: false,
      });

      const store = new OpsStore(
        resolveDefaultDbPath(
          typeof values.db === "string" ? values.db : undefined,
        ),
      );
      try {
        const result = store.summary(
          typeof values.product === "string" ? values.product : undefined,
        );
        io.log(JSON.stringify(result, null, 2));
      } finally {
        store.close();
      }
      return 0;
    }

    if (command === "digest") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          product: { type: "string" },
          format: { type: "string" },
          since: { type: "string" },
          top: { type: "string" },
          out: { type: "string" },
          help: { type: "boolean", short: "h" },
        },
        strict: false,
      });
      if (values.help) {
        io.log(USAGE);
        return 0;
      }

      const format = String(values.format || "json")
        .trim()
        .toLowerCase() as DigestFormat;
      if (!DIGEST_FORMATS.includes(format)) {
        throw new Error(
          `Invalid --format '${format}'. Expected one of: ${DIGEST_FORMATS.join(", ")}`,
        );
      }

      const topCrashLimit =
        typeof values.top === "string" && values.top.trim()
          ? Number(values.top)
          : undefined;

      const store = new OpsStore(
        resolveDefaultDbPath(
          typeof values.db === "string" ? values.db : undefined,
        ),
      );
      try {
        const digest = store.digest({
          product:
            typeof values.product === "string" ? values.product : undefined,
          since: typeof values.since === "string" ? values.since : undefined,
          topCrashLimit:
            typeof topCrashLimit === "number" && Number.isFinite(topCrashLimit)
              ? topCrashLimit
              : undefined,
        });
        const output =
          format === "md"
            ? formatDigestAsMarkdown(digest)
            : JSON.stringify(digest, null, 2);
        if (typeof values.out === "string" && values.out.trim()) {
          writeFileSync(values.out.trim(), output, "utf8");
          io.log(`Wrote weekly digest (${format}) to ${values.out.trim()}`);
        } else {
          io.log(output);
        }
      } finally {
        store.close();
      }
      return 0;
    }

    if (command === "export-traces") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          product: { type: "string" },
          format: { type: "string" },
          out: { type: "string" },
          "no-crashes": { type: "boolean" },
        },
        strict: false,
      });

      const format = String(values.format || "json").toLowerCase();
      const store = new OpsStore(
        resolveDefaultDbPath(
          typeof values.db === "string" ? values.db : undefined,
        ),
      );
      try {
        const records = store.exportTraces({
          product:
            typeof values.product === "string" ? values.product : undefined,
          includeCrashes: !values["no-crashes"],
        });
        const output =
          format === "csv"
            ? formatTracesAsCsv(records)
            : JSON.stringify(records, null, 2);
        if (typeof values.out === "string" && values.out.trim()) {
          writeFileSync(values.out.trim(), output, "utf8");
          io.log(`Exported ${records.length} trace records to ${values.out.trim()}`);
        } else {
          io.log(output);
        }
      } finally {
        store.close();
      }
      return 0;
    }

    if (command === "sync") {
      const { values } = parseArgs({
        args: restArgs,
        options: {
          db: { type: "string" },
          target: { type: "string" },
          product: { type: "string" },
          "opc-os-url": { type: "string" },
          "opc-os-token": { type: "string" },
          "data-analysis-url": { type: "string" },
          "session-id": { type: "string" },
          dataset: { type: "string" },
        },
        strict: false,
      });

      const target = String(values.target || "all").toLowerCase();
      const product =
        typeof values.product === "string" ? values.product : undefined;
      const opcOsUrl =
        (typeof values["opc-os-url"] === "string"
          ? values["opc-os-url"]
          : undefined) ||
        process.env.OPC_OS_URL ||
        "";
      const opcOsToken =
        (typeof values["opc-os-token"] === "string"
          ? values["opc-os-token"]
          : undefined) ??
        process.env.OPC_OS_TOKEN ??
        "";
      const dataAnalysisUrl =
        (typeof values["data-analysis-url"] === "string"
          ? values["data-analysis-url"]
          : undefined) ||
        process.env.DATA_ANALYSIS_URL ||
        "";

      const store = new OpsStore(
        resolveDefaultDbPath(
          typeof values.db === "string" ? values.db : undefined,
        ),
      );
      try {
        const report: Record<string, unknown> = {};

        if (target === "all" || target === "opc-os") {
          if (!opcOsUrl) {
            if (target === "opc-os") {
              throw new Error("Missing --opc-os-url or OPC_OS_URL");
            }
          } else {
            const tickets = store.listUnsyncedEscalatableTickets(product);
            let syncedTickets = 0;
            for (const tkt of tickets) {
              const res = await syncTicketToOpcOs(tkt, { opcOsUrl, opcOsToken });
              if (res.synced && res.externalRef) {
                store.markTicketEscalated(tkt.ticketId, res.externalRef);
                syncedTickets += 1;
              }
            }

            const activations = store.listUnsyncedActivations(product);
            let syncedActivations = 0;
            for (const act of activations) {
              await syncActivationToOpcOs(act, { opcOsUrl, opcOsToken });
              store.markActivationSynced(act.eventId);
              syncedActivations += 1;
            }
            report.opcOs = { syncedTickets, syncedActivations };
          }
        }

        if (target === "all" || target === "data-analysis") {
          if (!dataAnalysisUrl) {
            if (target === "data-analysis") {
              throw new Error("Missing --data-analysis-url or DATA_ANALYSIS_URL");
            }
          } else {
            const records = store.exportTraces({ product });
            report.dataAnalysis = await syncTracesToDataAnalysis(records, {
              dataAnalysisUrl,
              sessionId:
                typeof values["session-id"] === "string"
                  ? values["session-id"]
                  : undefined,
              datasetName:
                typeof values.dataset === "string" ? values.dataset : undefined,
            });
          }
        }

        io.log(JSON.stringify({ ok: true, ...report }, null, 2));
      } finally {
        store.close();
      }
      return 0;
    }

    throw new Error(`Unknown command '${command}'. Run 'opc-ops --help' for usage.`);
  } catch (err) {
    io.error(
      `[opc-ops-kit] error: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }
}

const invokedPath = process.argv[1];
if (invokedPath) {
  try {
    const resolvedEntry = pathToFileURL(realpathSync(invokedPath)).href;
    if (import.meta.url === resolvedEntry) {
      runCli(process.argv.slice(2)).then((code) => {
        if (code !== 0) {
          process.exitCode = code;
        }
      });
    }
  } catch {
    // Ignore when imported synthetically
  }
}
