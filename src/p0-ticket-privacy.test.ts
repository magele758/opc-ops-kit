import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";

import { runCli } from "./cli.ts";
import { syncTicketToOpcOs } from "./bridge.ts";
import {
  buildWeeklyDigest,
  customerExportUserId,
  formatDigestAsMarkdown,
  TRACE_COLUMNS,
} from "./index.ts";
import { createOpsServer } from "./server.ts";
import { OpsStore } from "./store.ts";

function expectedUserId(product: string, customerId: string): string {
  return `cust_${createHash("sha256")
    .update(`${product}\n${customerId}`)
    .digest("hex")
    .slice(0, 16)}`;
}

const CRASH_STACK_A =
  "TypeError: boom\n    at render (/Users/alice/app/src/render.ts:10:2)";
const CRASH_STACK_B =
  "TypeError: boom\n    at render (C:\\Users\\bob\\app\\src\\render.ts:88:4)";

describe("P0 ticket crash linkage and export user-id hashing", () => {
  it("links open tickets to crash fingerprints without opening a second ticket", async () => {
    const store = new OpsStore(":memory:");
    const tempDir = mkdtempSync(join(tmpdir(), "opc-ops-p0-link-"));
    try {
      const first = store.recordCrash({
        crashId: "crs_link_1",
        product: "clip-pro",
        customerId: "user@example.com",
        sessionId: "sess_link",
        errorName: "TypeError",
        message: "boom for user@example.com OPCL1.secret.token",
        stack: CRASH_STACK_A,
        appVersion: "1.2.0",
        os: "macOS",
        at: "2026-11-20T00:00:00.000Z",
      });
      const traceId = "0123456789abcdef0123456789abcdef";
      const ticket = store.createTicket({
        ticketId: "tkt_crash_link",
        product: "clip-pro",
        channel: "github_issue",
        customerId: "user@example.com",
        subject: "TypeError crash while rendering",
        body: "App crashes with TypeError at render().",
        traceId,
        crashFingerprint: first.fingerprint,
      });
      assert.equal(ticket.traceId, traceId);
      assert.equal(ticket.crashFingerprint, first.fingerprint);
      assert.equal(ticket.routeAction, "escalate_rd_opportunity");

      const resolved = store.createTicket({
        ticketId: "tkt_crash_resolved",
        product: "clip-pro",
        channel: "email",
        customerId: "other@example.com",
        subject: "TypeError crash already fixed",
        body: "App crashes with TypeError at render().",
        crashFingerprint: first.fingerprint,
        traceId: "fedcba9876543210fedcba9876543210",
      });
      store.resolveTicket(resolved.ticketId, { resolutionNote: "shipped" });

      store.createTicket({
        ticketId: "tkt_other_product",
        product: "other-app",
        channel: "email",
        customerId: "user@example.com",
        subject: "TypeError crash on the other app",
        body: "App crashes with TypeError at render().",
        crashFingerprint: first.fingerprint,
      });

      const before = store.listTickets({ product: "clip-pro" }).length;
      const second = store.recordCrash({
        crashId: "crs_link_2",
        product: "clip-pro",
        customerId: "second@example.com",
        errorName: "TypeError",
        message: "boom again",
        stack: CRASH_STACK_B,
        appVersion: "1.2.1",
        os: "Windows",
        at: "2026-11-21T00:00:00.000Z",
      });
      assert.equal(second.fingerprint, first.fingerprint);
      assert.equal(second.count, 2);
      assert.equal(store.listTickets({ product: "clip-pro" }).length, before);

      const digest = buildWeeklyDigest({
        product: "clip-pro",
        tickets: store.listTickets(),
        crashes: store.listCrashes("clip-pro"),
        generatedAt: "2026-11-22T00:00:00.000Z",
      });
      assert.equal(digest.crashes.topFingerprints.length, 1);
      assert.deepEqual(digest.crashes.topFingerprints[0].openTicketIds, [
        "tkt_crash_link",
      ]);

      const md = formatDigestAsMarkdown(digest);
      assert.ok(md.includes("tkt_crash_link"));
      assert.ok(!md.includes("user@example.com"));
      assert.ok(!md.includes("second@example.com"));
      assert.ok(!md.includes("OPCL1."));
      assert.ok(!JSON.stringify(digest).includes("user@example.com"));
      assert.ok(!JSON.stringify(digest).includes("OPCL1."));

      const crashTrace = store
        .exportTraces({ product: "clip-pro" })
        .find((row) => row.event_type === "crash");
      assert.ok(crashTrace);
      assert.equal(crashTrace.user_id, `affected_${second.affectedCustomers}`);
      assert.equal(crashTrace.user_id.startsWith("affected_"), true);
      assert.ok(!crashTrace.properties.includes("customers_json"));
      assert.ok(!crashTrace.properties.includes("user@example.com"));
      assert.ok(!crashTrace.properties.includes("OPCL1."));

      const received: Array<Record<string, unknown>> = [];
      const zoomBodies: string[] = [];
      const mock = createServer(async (req, res) => {
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        const payload = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<
          string,
          unknown
        >;
        if (req.url?.includes("/messages")) {
          zoomBodies.push(String(payload.body ?? ""));
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ id: "zmsg_1" }));
          return;
        }
        received.push(payload);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ id: "opp_link_1" }));
      });
      await new Promise<void>((resolve) => mock.listen(0, "127.0.0.1", resolve));
      const addr = mock.address() as AddressInfo;
      try {
        const sync = await syncTicketToOpcOs(ticket, {
          opcOsUrl: `http://127.0.0.1:${addr.port}`,
        });
        assert.equal(sync.synced, true);
        assert.equal(received.length, 1);
        const evidence = received[0].evidence as string[];
        assert.ok(evidence.includes("ops-ticket://tkt_crash_link"));
        assert.ok(evidence.includes(`ops-crash://${first.fingerprint}`));
        assert.ok(evidence.includes(traceId));

        const zoomTicket = store.createTicket({
          ticketId: "tkt_zoom_stack",
          product: "clip-pro",
          channel: "email",
          customerId: "billing@example.com",
          subject: "Duplicate charge refund",
          body: "Please refund. RAW_STACK_FRAME at /Users/alice/app/src/pay.ts:9 should not ship.",
          traceId,
          crashFingerprint: first.fingerprint,
        });
        assert.equal(zoomTicket.routeAction, "escalate_zoom_approval");
        await syncTicketToOpcOs(zoomTicket, {
          opcOsUrl: `http://127.0.0.1:${addr.port}`,
        });
        assert.equal(zoomBodies.length, 1);
        assert.equal(zoomBodies[0], zoomTicket.suggestedReply);
        assert.ok(!zoomBodies[0].includes("RAW_STACK_FRAME"));
        assert.ok(!zoomBodies[0].includes("/Users/alice/"));
      } finally {
        await new Promise<void>((resolve, reject) => {
          mock.close((err) => (err ? reject(err) : resolve()));
        });
      }

      const dbFile = join(tempDir, "cli.db");
      const logs: string[] = [];
      const io = {
        log: (message: string) => logs.push(message),
        error: (message: string) => logs.push(message),
      };
      assert.equal(
        await runCli(
          [
            "ticket",
            "--db",
            dbFile,
            "--id",
            "tkt_cli_fp",
            "--product",
            "clip-pro",
            "--customer",
            "cli@example.com",
            "--subject",
            "TypeError crash from CLI",
            "--body",
            "App crashes with TypeError.",
            "--trace-id",
            traceId,
            "--crash-fingerprint",
            first.fingerprint,
          ],
          io,
        ),
        0,
      );
      const cliTicket = JSON.parse(logs[0]) as {
        traceId: string;
        crashFingerprint: string;
      };
      assert.equal(cliTicket.traceId, traceId);
      assert.equal(cliTicket.crashFingerprint, first.fingerprint);
    } finally {
      store.close();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("hashes export user ids and keeps the raw customer id locally", async () => {
    const store = new OpsStore(":memory:");
    const tempDir = mkdtempSync(join(tmpdir(), "opc-ops-p0-hash-"));
    try {
      const customerId = "user@example.com";
      store.recordTelemetryEvent({
        eventId: "evt_hash_a",
        product: "clip-pro",
        customerId,
        eventName: "app_open",
        at: "2026-11-20T01:00:00.000Z",
      });
      store.recordTelemetryEvent({
        eventId: "evt_hash_b",
        product: "other-app",
        customerId,
        eventName: "app_open",
        at: "2026-11-20T01:01:00.000Z",
      });
      store.createTicket({
        ticketId: "tkt_hash_local",
        product: "clip-pro",
        channel: "email",
        customerId,
        subject: "How do I export notes?",
        body: "Need the how-to for local export.",
      });

      const first = store.exportTraces({ product: "clip-pro", includeCrashes: false });
      const second = store.exportTraces({ product: "clip-pro", includeCrashes: false });
      assert.equal(first.length, 1);
      assert.equal(TRACE_COLUMNS.length, 17);
      assert.deepEqual(Object.keys(first[0]), [...TRACE_COLUMNS]);
      const userId = first[0].user_id;
      assert.match(userId, /^cust_[0-9a-f]{16}$/);
      assert.equal(userId, second[0].user_id);
      assert.equal(userId, expectedUserId("clip-pro", customerId));
      assert.equal(userId, customerExportUserId("clip-pro", customerId));
      assert.ok(!userId.includes("@"));
      assert.ok(!JSON.stringify(first[0]).includes(customerId));

      const other = store.exportTraces({
        product: "other-app",
        includeCrashes: false,
      });
      assert.match(other[0].user_id, /^cust_[0-9a-f]{16}$/);
      assert.notEqual(other[0].user_id, userId);
      assert.equal(other[0].user_id, expectedUserId("other-app", customerId));

      const ticketRow = store.db
        .prepare(`SELECT customer_id FROM ops_tickets WHERE customer_id = ?`)
        .get(customerId) as { customer_id: string };
      assert.equal(ticketRow.customer_id, customerId);
      const eventRow = store.db
        .prepare(
          `SELECT customer_id FROM ops_telemetry_events WHERE event_id = ?`,
        )
        .get("evt_hash_a") as { customer_id: string };
      assert.equal(eventRow.customer_id, customerId);

      const piiTicket = store.createTicket({
        ticketId: "tkt_scrub_link",
        product: "clip-pro",
        channel: "in_app",
        customerId,
        subject: "Feature request: hashed linkage",
        body: "Please add a stable export id.",
        traceId: "prefix-user@example.com-OPCL1.live.secret",
        crashFingerprint: "abcdef0123456789",
      });
      assert.equal(piiTicket.crashFingerprint, "abcdef0123456789");
      assert.ok(piiTicket.traceId?.includes("[REDACTED_EMAIL]"));
      assert.ok(piiTicket.traceId?.includes("[REDACTED_TOKEN]"));
      assert.ok(!piiTicket.traceId?.includes("user@example.com"));
      assert.ok(!piiTicket.traceId?.includes("OPCL1."));

      const preserved = store.createTicket({
        ticketId: "tkt_uuid_link",
        product: "clip-pro",
        channel: "in_app",
        customerId: "plain-user",
        subject: "Feature request: uuid trace",
        body: "Please keep uuid trace ids.",
        traceId: "550e8400-e29b-41d4-a716-446655440000",
        crashFingerprint: "ABCDEF0123456789",
      });
      assert.equal(preserved.traceId, "550e8400-e29b-41d4-a716-446655440000");
      assert.equal(preserved.crashFingerprint, "ABCDEF0123456789");

      const dbFile = join(tempDir, "doctor.db");
      const doctorStore = new OpsStore(dbFile);
      doctorStore.recordTelemetryEvent({
        eventId: "evt_doc_mail",
        product: "clip-pro",
        customerId,
        eventName: "app_open",
      });
      doctorStore.close();

      const logs: string[] = [];
      const io = {
        log: (message: string) => logs.push(message),
        error: (message: string) => logs.push(message),
      };
      assert.equal(await runCli(["doctor", "--db", dbFile], io), 0);
      const diag = JSON.parse(logs[0]) as {
        ok: boolean;
        traceColumnsCount: number;
        exportUserIdSampleOk: boolean;
      };
      assert.equal(diag.ok, true);
      assert.equal(diag.traceColumnsCount, 17);
      assert.equal(diag.exportUserIdSampleOk, true);
      assert.ok(!logs[0].includes(customerId));
      assert.ok(!logs[0].includes("OPCL1."));

      const app = createOpsServer({ dbPath: ":memory:", host: "127.0.0.1", port: 0 });
      const { url } = await app.listen();
      try {
        const res = await fetch(`${url}/api/v1/tickets`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ticketId: "tkt_http_fp",
            product: "clip-pro",
            channel: "in_app",
            customerId,
            subject: "Feature request from HTTP",
            body: "Please persist snake_case linkage fields.",
            trace_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            crash_fingerprint: "bbbbbbbbbbbbbbbb",
          }),
        });
        assert.equal(res.status, 201);
        const json = (await res.json()) as {
          ticket: { traceId: string; crashFingerprint: string; customerId: string };
        };
        assert.equal(json.ticket.traceId, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert.equal(json.ticket.crashFingerprint, "bbbbbbbbbbbbbbbb");
        assert.equal(json.ticket.customerId, customerId);
      } finally {
        await app.close();
      }
    } finally {
      store.close();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("alters legacy ops_tickets databases to add nullable linkage columns", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "opc-ops-p0-migrate-"));
    const dbPath = join(tempDir, "legacy.db");
    const legacy = new DatabaseSync(dbPath);
    legacy.exec(`
      CREATE TABLE ops_tickets (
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
        resolved_at TEXT
      );
    `);
    legacy.close();

    const store = new OpsStore(dbPath);
    try {
      const cols = store.db
        .prepare(`PRAGMA table_info(ops_tickets)`)
        .all() as Array<{ name: string; notnull: number }>;
      const trace = cols.find((col) => col.name === "trace_id");
      const fingerprint = cols.find((col) => col.name === "crash_fingerprint");
      assert.ok(trace);
      assert.ok(fingerprint);
      assert.equal(trace.notnull, 0);
      assert.equal(fingerprint.notnull, 0);

      const ticket = store.createTicket({
        ticketId: "tkt_migrated",
        product: "clip-pro",
        channel: "email",
        customerId: "legacy@example.com",
        subject: "How to activate offline?",
        body: "Need offline activation steps.",
        traceId: "cccccccccccccccccccccccccccccccc",
        crashFingerprint: "dddddddddddddddd",
      });
      assert.equal(ticket.traceId, "cccccccccccccccccccccccccccccccc");
      assert.equal(ticket.crashFingerprint, "dddddddddddddddd");
    } finally {
      store.close();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
