import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { runCli, USAGE } from "./cli.ts";
import {
  buildWeeklyDigest,
  computeCrashFingerprint,
  createOpsServer,
  formatDigestAsMarkdown,
  OpsStore,
  scrubPii,
  scrubPiiValue,
  TRACE_COLUMNS,
  triageTicket,
} from "./index.ts";
import type { WeeklyDigest } from "./index.ts";

describe("Privacy-First PII Scrubber & Crash Fingerprinting", () => {
  it("scrubs emails, bearer/API/license tokens, and macOS/Windows local user paths", () => {
    const raw = [
      "Reporter: customer.jane+vip@example.com",
      "Auth: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
      "OpenAI: sk-proj-AbCdEfGhIjKlMnOpQrStUv123456",
      "Gateway: cgk_live_998877665544",
      "License: OPCL1.v1.a1b2c3d4e5f6",
      "Stack macOS: /Users/alice/Projects/reader/src/main.ts:44:12",
      "Stack Windows: C:\\Users\\bob\\AppData\\Local\\Reader\\main.js:19:4",
    ].join("\n");

    const cleaned = scrubPii(raw);

    assert.ok(!cleaned.includes("customer.jane+vip@example.com"));
    assert.ok(!cleaned.includes("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
    assert.ok(!cleaned.includes("sk-proj-AbCdEfGhIjKlMnOpQrStUv123456"));
    assert.ok(!cleaned.includes("cgk_live_998877665544"));
    assert.ok(!cleaned.includes("OPCL1.v1.a1b2c3d4e5f6"));
    assert.ok(!cleaned.includes("/Users/alice/"));
    assert.ok(!cleaned.includes("C:\\Users\\bob\\"));

    assert.ok(cleaned.includes("[REDACTED_EMAIL]"));
    assert.ok(cleaned.includes("[REDACTED_TOKEN]"));
    assert.ok(cleaned.includes("/Users/[USER]/Projects/reader/src/main.ts:44:12"));
    assert.ok(cleaned.includes("/Users/[USER]/AppData\\Local\\Reader\\main.js:19:4"));

    // Idempotency check
    assert.equal(scrubPii(cleaned), cleaned);

    // Nested object scrubbing
    const objCleaned = scrubPiiValue({
      note: "Contact bob@example.org at /Users/alice/notes.md",
      apiKey: "plain-secret-value",
      nested: ["Bearer tok_12345678"],
    });
    assert.equal(
      objCleaned.note,
      "Contact [REDACTED_EMAIL] at /Users/[USER]/notes.md",
    );
    assert.equal(objCleaned.apiKey, "[REDACTED_TOKEN]");
    assert.deepEqual(objCleaned.nested, ["[REDACTED_TOKEN]"]);
  });

  it("scrubs Linux home paths and URL query/fragment secrets idempotently", () => {
    const raw = [
      "Stack Linux: /home/ubuntu/workspace/reader/src/main.ts:88:12",
      "Env HOME=/home/deploy_bot",
      "Webhook: https://api.example.com/v1/notify?api_key=raw_key_998877&env=prod&token=jwt_secret_12345&access_token=ya29.a0AfH6SMB_xyz#refresh_token=rt_556677",
      "OpenAI URL: https://gateway.example.org/chat?api_key=sk-proj-AbCdEfGhIjKl123456&stream=true",
    ].join("\n");

    const cleaned = scrubPii(raw);

    assert.ok(!cleaned.includes("/home/ubuntu/"));
    assert.ok(!cleaned.includes("/home/deploy_bot"));
    assert.ok(!cleaned.includes("raw_key_998877"));
    assert.ok(!cleaned.includes("jwt_secret_12345"));
    assert.ok(!cleaned.includes("ya29.a0AfH6SMB_xyz"));
    assert.ok(!cleaned.includes("rt_556677"));
    assert.ok(!cleaned.includes("sk-proj-AbCdEfGhIjKl123456"));

    assert.ok(
      cleaned.includes("/home/[USER]/workspace/reader/src/main.ts:88:12"),
    );
    assert.ok(cleaned.includes("Env HOME=/home/[USER]"));
    assert.ok(
      cleaned.includes(
        "https://api.example.com/v1/notify?api_key=[REDACTED_TOKEN]&env=prod&token=[REDACTED_TOKEN]&access_token=[REDACTED_TOKEN]#refresh_token=[REDACTED_TOKEN]",
      ),
    );
    assert.ok(
      cleaned.includes(
        "https://gateway.example.org/chat?api_key=[REDACTED_TOKEN]&stream=true",
      ),
    );

    // Idempotency across multiple passes
    assert.equal(scrubPii(cleaned), cleaned);
    assert.equal(scrubPii(scrubPii(cleaned)), cleaned);
  });

  it("computes stable 16-char SHA-256 crash fingerprints across line drift and user paths", () => {
    const stackMac = [
      "TypeError: Cannot read properties of undefined (reading 'voice')",
      "    at synthesizeChunk (/Users/alice/dev/tts-companion/src/audio/engine.ts:42:17)",
      "    at processQueue (/Users/alice/dev/tts-companion/src/audio/queue.ts:108:9)",
      "    at MessagePort.<anonymous> (/Users/alice/dev/tts-companion/src/worker.ts:19:5)",
      "    at NodeInternal (/Users/alice/dev/tts-companion/src/boot.ts:3:1)",
    ].join("\n");

    const stackWinPatched = [
      "TypeError: Cannot read properties of undefined (reading 'voice')",
      "    at synthesizeChunk (C:\\Users\\charlie\\Desktop\\tts-companion\\src\\audio\\engine.ts:199:4)",
      "    at processQueue (C:\\Users\\charlie\\Desktop\\tts-companion\\src\\audio\\queue.ts:310:22)",
      "    at MessagePort.<anonymous> (C:\\Users\\charlie\\Desktop\\tts-companion\\src\\worker.ts:88:11)",
      "    at DifferentCallerFrame (C:\\Users\\charlie\\Desktop\\tts-companion\\src\\cli.ts:77:2)",
    ].join("\n");

    const fp1 = computeCrashFingerprint("tts-companion", "TypeError", stackMac);
    const fp2 = computeCrashFingerprint(
      "tts-companion",
      "TypeError",
      stackWinPatched,
    );

    assert.match(fp1, /^[0-9a-f]{16}$/);
    assert.equal(fp1, fp2);

    const fpDifferentError = computeCrashFingerprint(
      "tts-companion",
      "RangeError",
      stackMac,
    );
    const fpDifferentProduct = computeCrashFingerprint(
      "tab-clipper",
      "TypeError",
      stackMac,
    );
    assert.notEqual(fp1, fpDifferentError);
    assert.notEqual(fp1, fpDifferentProduct);
  });
});

describe("Deterministic L1 Ticket Auto-Triage", () => {
  it("classifies how_to FAQ tickets and generates auto_reply_ready responses", () => {
    const offlineLicense = triageTicket({
      product: "focus-writer",
      channel: "email",
      customerId: "cust_01",
      subject: "How to activate license offline on air-gapped Mac?",
      body: "Hi, I purchased OPCL1.pro.secret999 and need offline activation steps.",
    });
    assert.equal(offlineLicense.category, "how_to");
    assert.equal(offlineLicense.severity, "p2");
    assert.equal(offlineLicense.routeAction, "auto_reply_ready");
    assert.equal(offlineLicense.matchedKbId, "kb-offline-license");
    assert.ok(!offlineLicense.body.includes("secret999"));
    assert.ok(offlineLicense.suggestedReply.includes("Offline Activation"));

    const mv3Perm = triageTicket({
      product: "tab-scribe",
      channel: "chrome_web_store",
      customerId: "cust_02",
      subject: "浏览器插件标签页录音权限怎么开启",
      body: "安装了 Chrome MV3 扩展之后，不知道怎么开启 tabCapture 音频权限。",
    });
    assert.equal(mv3Perm.category, "how_to");
    assert.equal(mv3Perm.severity, "p2");
    assert.equal(mv3Perm.routeAction, "auto_reply_ready");
    assert.equal(mv3Perm.matchedKbId, "kb-chrome-mv3-permissions");

    const byok = triageTicket({
      product: "code-pilot",
      channel: "in_app",
      customerId: "cust_03",
      subject: "BYOK API key setup with custom OpenAI endpoint",
      body: "Where do I configure my sk-test12345678 API key and base URL?",
    });
    assert.equal(byok.category, "how_to");
    assert.equal(byok.routeAction, "auto_reply_ready");
    assert.equal(byok.matchedKbId, "kb-byok-api-key");

    const gatekeeper = triageTicket({
      product: "voice-bar",
      channel: "feishu",
      customerId: "cust_04",
      subject: "macOS Gatekeeper 提示无法验证开发者 & TTS 语音安装",
      body: "macOS says developer cannot be verified, plus how to add Siri TTS voice?",
    });
    assert.equal(gatekeeper.category, "how_to");
    assert.equal(gatekeeper.severity, "p2");
    assert.equal(gatekeeper.routeAction, "auto_reply_ready");
    assert.equal(gatekeeper.matchedKbId, "kb-macos-gatekeeper-tts");
  });

  it("classifies bug (p1/p0), billing_refund, and feature_request with exact routeActions", () => {
    const bugP1 = triageTicket({
      product: "focus-writer",
      channel: "github_issue",
      customerId: "cust_05",
      subject: "App crashes when opening large Markdown file",
      body: "TypeError thrown at /Users/alice/app/src/editor.ts:12:3 and window freezes.",
    });
    assert.equal(bugP1.category, "bug");
    assert.equal(bugP1.severity, "p1");
    assert.equal(bugP1.routeAction, "escalate_rd_opportunity");
    assert.ok(bugP1.body.includes("/Users/[USER]/app/src/editor.ts"));

    const bugP0 = triageTicket({
      product: "focus-writer",
      channel: "email",
      customerId: "cust_06",
      subject: "URGENT: Corrupted database and data loss after sync",
      body: "Lost all my data when upgrading from 1.1 to 1.2!",
    });
    assert.equal(bugP0.category, "bug");
    assert.equal(bugP0.severity, "p0");
    assert.equal(bugP0.routeAction, "escalate_zoom_approval");

    const refund = triageTicket({
      product: "focus-writer",
      channel: "email",
      customerId: "cust_07",
      subject: "重复扣费申请退款并开发票",
      body: "您好，刚才不小心被重复扣款两次，麻烦帮我处理一笔退款并提供电子发票。",
    });
    assert.equal(refund.category, "billing_refund");
    assert.equal(refund.severity, "p1");
    assert.equal(refund.routeAction, "escalate_zoom_approval");
    assert.equal(refund.matchedKbId, "kb-refund-policy");

    const feature = triageTicket({
      product: "focus-writer",
      channel: "feishu",
      customerId: "cust_08",
      subject: "希望建议支持导出为 EPUB 电子书",
      body: "Feature request: please support exporting multi-chapter notes to EPUB.",
    });
    assert.equal(feature.category, "feature_request");
    assert.equal(feature.severity, "p3");
    assert.equal(feature.routeAction, "escalate_rd_opportunity");
  });
});

describe("OpsStore SQLite Persistence, Idempotency, Follow-ups & Summary", () => {
  it("handles ticket lifecycle, idempotent release follow-ups, telemetry, crashes, and 17-column trace export", () => {
    const store = new OpsStore(":memory:");
    try {
      // Idempotent ticket creation
      const bugTicket = store.createTicket({
        product: "clip-pro",
        channel: "github_issue",
        customerId: "reporter_bug",
        subject: "Crash on Retina external monitor",
        body: "App crashes at /Users/alice/clip-pro/src/display.ts:55:2 for user alice@example.com",
      });
      const bugTicketDup = store.createTicket({
        product: "clip-pro",
        channel: "github_issue",
        customerId: "reporter_bug",
        subject: "Crash on Retina external monitor",
        body: "App crashes at /Users/alice/clip-pro/src/display.ts:55:2 for user alice@example.com",
      });
      assert.equal(bugTicket.ticketId, bugTicketDup.ticketId);
      assert.ok(bugTicket.body.includes("[REDACTED_EMAIL]"));
      assert.ok(bugTicket.body.includes("/Users/[USER]/clip-pro/src/display.ts"));

      const featTicket = store.createTicket({
        product: "clip-pro",
        channel: "in_app",
        customerId: "reporter_feat",
        subject: "Please support WebP lossless export",
        body: "Would love to export screenshots directly in lossless WebP.",
      });
      assert.equal(featTicket.category, "feature_request");

      // Resolve bug with fixedInVersion
      const resolvedBug = store.resolveTicket(bugTicket.ticketId, {
        resolutionNote: "Fixed multi-display scale factor bounds check",
        fixedInVersion: "1.4.0",
      });
      assert.equal(resolvedBug.status, "resolved");
      assert.equal(resolvedBug.fixedInVersion, "1.4.0");

      // Prepare release followups (auto-matched fixedInVersion + explicit ticketIds)
      const followups1 = store.prepareReleaseFollowups({
        product: "clip-pro",
        version: "1.4.0",
        ticketIds: [featTicket.ticketId],
      });
      assert.equal(followups1.length, 2);
      assert.ok(followups1.some((f) => f.customerId === "reporter_bug" && f.message.includes("v1.4.0")));
      assert.ok(followups1.some((f) => f.customerId === "reporter_feat" && f.message.includes("v1.4.0")));

      // Calling prepareReleaseFollowups again is idempotent
      const followups2 = store.prepareReleaseFollowups({
        product: "clip-pro",
        version: "1.4.0",
        ticketIds: [featTicket.ticketId],
      });
      assert.equal(followups2.length, 2);

      // Telemetry events (idempotent on eventId + activation detection)
      const evOpen = store.recordTelemetryEvent({
        eventId: "evt_fixed_open_1",
        product: "clip-pro",
        customerId: "user_1",
        sessionId: "sess_1",
        eventName: "app_open",
      });
      const evOpenDup = store.recordTelemetryEvent({
        eventId: "evt_fixed_open_1",
        product: "clip-pro",
        customerId: "user_1",
        sessionId: "sess_1",
        eventName: "app_open",
      });
      assert.equal(evOpen.eventId, evOpenDup.eventId);

      store.recordTelemetryEvent({
        eventId: "evt_fixed_act_1",
        product: "clip-pro",
        customerId: "user_1",
        sessionId: "sess_1",
        eventName: "first_meaningful_action",
        properties: { token: "sk-secret99999999" },
      });
      store.recordTelemetryEvent({
        eventId: "evt_fixed_s2",
        product: "clip-pro",
        customerId: "user_2",
        sessionId: "sess_2",
        eventName: "app_open",
      });

      // Crashes (fingerprinted aggregation + crashId idempotency)
      const c1 = store.recordCrash({
        crashId: "crash_1",
        product: "clip-pro",
        customerId: "user_2",
        sessionId: "sess_2",
        errorName: "ReferenceError",
        message: "captureRect is not defined for bob@example.com",
        stack: "ReferenceError: captureRect\n    at snap (/Users/alice/app/src/snap.ts:10:4)",
        appVersion: "1.3.8",
        os: "macOS 15.2",
      });
      // Duplicate crashId should not increment count
      const c1Dup = store.recordCrash({
        crashId: "crash_1",
        product: "clip-pro",
        customerId: "user_2",
        sessionId: "sess_2",
        errorName: "ReferenceError",
        message: "captureRect is not defined",
        stack: "ReferenceError: captureRect\n    at snap (/Users/alice/app/src/snap.ts:10:4)",
        appVersion: "1.3.8",
        os: "macOS 15.2",
      });
      assert.equal(c1Dup.count, 1);

      // New occurrence with different line number & user aggregates under same fingerprint
      const c2 = store.recordCrash({
        crashId: "crash_2",
        product: "clip-pro",
        customerId: "user_3",
        sessionId: "sess_3",
        errorName: "ReferenceError",
        message: "captureRect is not defined",
        stack: "ReferenceError: captureRect\n    at snap (C:\\Users\\dave\\app\\src\\snap.ts:88:12)",
        appVersion: "1.3.9",
        os: "Windows 11",
      });
      assert.equal(c2.fingerprint, c1.fingerprint);
      assert.equal(c2.count, 2);
      assert.equal(c2.affectedCustomers, 2);
      assert.equal(c2.latestVersion, "1.3.9");

      const sum = store.summary("clip-pro");
      assert.deepEqual(sum.products, ["clip-pro"]);
      assert.equal(sum.product, "clip-pro");
      assert.equal(sum.tickets.total, 2);
      assert.equal(sum.tickets.open, 1); // bugTicket resolved, featTicket open
      assert.equal(sum.tickets.byCategory.bug, 1);
      assert.equal(sum.tickets.byCategory.feature_request, 1);
      assert.equal(sum.tickets.pendingFollowups, 2);

      assert.equal(sum.telemetry.totalEvents, 3);
      assert.equal(sum.telemetry.uniqueUsers, 3); // user_1, user_2, user_3
      assert.equal(sum.telemetry.activatedUsers, 1);
      assert.equal(sum.telemetry.totalCrashes, 2);
      assert.equal(sum.telemetry.uniqueCrashFingerprints, 1);
      // 3 sessions total (sess_1, sess_2, sess_3), 2 crashed (sess_2, sess_3) -> 1/3 = 0.3333
      assert.equal(sum.telemetry.crashFreeSessionRate, 0.3333);
      assert.equal(sum.telemetry.topCrashes.length, 1);
      assert.equal(sum.telemetry.topCrashes[0].count, 2);

      // Verify exact 5 SQLite table names
      const tableRows = store.db
        .prepare(
          `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'ops_%' ORDER BY name ASC`,
        )
        .all() as Array<{ name: string }>;
      assert.deepEqual(
        tableRows.map((r) => r.name),
        [
          "ops_crashes",
          "ops_kb_articles",
          "ops_release_followups",
          "ops_telemetry_events",
          "ops_tickets",
        ],
      );

      // Verify 17-column trace export
      const traces = store.exportTraces({ product: "clip-pro" });
      assert.equal(traces.length, 4); // 3 events + 1 crash group
      for (const record of traces) {
        assert.deepEqual(Object.keys(record), [...TRACE_COLUMNS]);
        assert.ok(!record.properties.includes("sk-secret99999999"));
        assert.ok(!record.properties.includes("bob@example.com"));
      }
    } finally {
      store.close();
    }
  });
});

describe("HTTP Server & Out-of-the-Box Bridges to opc-os and data_analysis", () => {
  it("auto-syncs activations, R&D opportunities, Zoom approval tasks, and 17-col traces end-to-end", async () => {
    const receivedGrowthEvents: Array<Record<string, unknown>> = [];
    const receivedOpportunities: Array<Record<string, unknown>> = [];
    const receivedZoomTasks: Array<Record<string, unknown>> = [];
    const receivedZoomMessages: Array<{
      taskId: string;
      body: Record<string, unknown>;
    }> = [];
    const receivedTraceImports: Array<Record<string, unknown>> = [];
    const authHeaders: string[] = [];

    const mockDownstream = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const payload = JSON.parse(
        Buffer.concat(chunks).toString("utf8") || "{}",
      ) as Record<string, unknown>;
      if (req.headers.authorization) {
        authHeaders.push(req.headers.authorization);
      }

      const url = req.url || "/";
      if (req.method === "POST" && url === "/api/zoom/growth/events") {
        receivedGrowthEvents.push(payload);
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, id: `growth_${receivedGrowthEvents.length}` }));
        return;
      }

      if (req.method === "POST" && url === "/api/opc/opportunities") {
        receivedOpportunities.push(payload);
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            opportunity: { id: `opp_${receivedOpportunities.length}` },
          }),
        );
        return;
      }

      if (req.method === "POST" && url === "/api/zoom/tasks") {
        const taskId = `ztask_${receivedZoomTasks.length + 1}`;
        receivedZoomTasks.push({ ...payload, id: taskId });
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, task: { id: taskId } }));
        return;
      }

      const msgMatch = /^\/api\/zoom\/tasks\/([^/]+)\/messages$/.exec(url);
      if (req.method === "POST" && msgMatch) {
        receivedZoomMessages.push({
          taskId: decodeURIComponent(msgMatch[1]),
          body: payload,
        });
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, messageId: "zmsg_1" }));
        return;
      }

      if (req.method === "POST" && url === "/api/v1/import/traces") {
        receivedTraceImports.push(payload);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, imported: Array.isArray(payload.records) ? payload.records.length : 0 }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolvePromise) => {
      mockDownstream.listen(0, "127.0.0.1", () => resolvePromise());
    });
    const downstreamPort = (mockDownstream.address() as AddressInfo).port;
    const downstreamUrl = `http://127.0.0.1:${downstreamPort}`;

    const opsServer = createOpsServer({
      dbPath: ":memory:",
      host: "127.0.0.1",
      port: 0,
      opcOsUrl: downstreamUrl,
      opcOsToken: "synthetic-test-token",
      dataAnalysisUrl: downstreamUrl,
    });

    const { url: opsUrl } = await opsServer.listen();

    try {
      // 1. Health endpoint + CORS check
      const healthRes = await fetch(`${opsUrl}/api/health`, {
        headers: { Origin: "http://localhost:3000" },
      });
      assert.equal(healthRes.status, 200);
      assert.equal(
        healthRes.headers.get("access-control-allow-origin"),
        "http://localhost:3000",
      );
      const healthData = (await healthRes.json()) as Record<string, unknown>;
      assert.equal(healthData.ok, true);
      assert.equal(healthData.service, "opc-ops-kit");

      // 2. Add custom KB article & verify GET /api/v1/kb
      const kbCreateRes = await fetch(`${opsUrl}/api/v1/kb`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          id: "kb-custom-hotkey",
          product: "snap-desk",
          category: "how_to",
          title: "Custom Global Hotkey Setup",
          keywords: ["hotkey", "global shortcut", "快捷键"],
          answer: "Configure global hotkeys in Preferences -> Shortcuts.",
        }),
      });
      assert.equal(kbCreateRes.status, 201);

      // 3. Submit Bug Ticket -> escalates to /api/opc/opportunities
      const bugRes = await fetch(`${opsUrl}/api/v1/tickets`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ticketId: "tkt_bug_100",
          product: "snap-desk",
          project: "snap-desk-core",
          channel: "github_issue",
          customerId: "cust_bug_1",
          subject: "App crashes when switching audio output",
          body: "Unhandled TypeError at /Users/alice/snap-desk/src/audio.ts:77:9",
        }),
      });
      assert.equal(bugRes.status, 201);
      const bugJson = (await bugRes.json()) as {
        ticket: { status: string; externalRef: string; routeAction: string };
      };
      assert.equal(bugJson.ticket.routeAction, "escalate_rd_opportunity");
      assert.equal(bugJson.ticket.status, "escalated");
      assert.equal(bugJson.ticket.externalRef, "opp_1");

      assert.equal(receivedOpportunities.length, 1);
      assert.equal(receivedOpportunities[0].kind, "issue");
      assert.equal(receivedOpportunities[0].project, "snap-desk-core");
      assert.equal(receivedOpportunities[0].sourceId, "ops-ticket/tkt_bug_100");
      assert.deepEqual(receivedOpportunities[0].evidence, [
        "ops-ticket://tkt_bug_100",
      ]);
      assert.equal(receivedOpportunities[0].impact, 4);

      // 4. Submit Billing Refund Ticket -> escalates to /api/zoom/tasks + /messages
      const refundRes = await fetch(`${opsUrl}/api/v1/tickets`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ticketId: "tkt_refund_200",
          product: "snap-desk",
          channel: "email",
          customerId: "cust_ref_1",
          subject: "Duplicate charge refund request",
          body: "I was charged twice on my card, please refund one charge.",
        }),
      });
      assert.equal(refundRes.status, 201);
      const refundJson = (await refundRes.json()) as {
        ticket: { status: string; externalRef: string; routeAction: string };
      };
      assert.equal(refundJson.ticket.routeAction, "escalate_zoom_approval");
      assert.equal(refundJson.ticket.status, "escalated");
      assert.equal(refundJson.ticket.externalRef, "ztask_1");

      assert.equal(receivedZoomTasks.length, 1);
      assert.equal(receivedZoomTasks[0].source, "OPC Ops CRM");
      assert.equal(receivedZoomTasks[0].externalId, "ticket-tkt_refund_200");
      assert.equal(receivedZoomTasks[0].folder, "snap-desk/客服与售后");
      assert.equal(receivedZoomTasks[0].stage, "operations");

      assert.equal(receivedZoomMessages.length, 1);
      assert.equal(receivedZoomMessages[0].taskId, "ztask_1");
      assert.equal(
        receivedZoomMessages[0].body.eventId,
        "approval-tkt_refund_200",
      );
      assert.equal(receivedZoomMessages[0].body.kind, "question");
      assert.equal(receivedZoomMessages[0].body.requiresApproval, true);
      assert.deepEqual(receivedZoomMessages[0].body.choices, [
        "批准退款/补偿",
        "仅回复说明",
        "转人工跟进",
      ]);

      // 5. Resolve bug ticket & prepare release follow-ups
      const resolveRes = await fetch(
        `${opsUrl}/api/v1/tickets/tkt_bug_100/resolve`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            resolutionNote: "Guarded CoreAudio device hot-swap listener",
            fixedInVersion: "2.1.0",
          }),
        },
      );
      assert.equal(resolveRes.status, 200);

      const followupRes = await fetch(`${opsUrl}/api/v1/releases/followup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          product: "snap-desk",
          version: "2.1.0",
        }),
      });
      assert.equal(followupRes.status, 200);
      const followupJson = (await followupRes.json()) as {
        count: number;
        followups: Array<{ ticketId: string; message: string }>;
      };
      assert.equal(followupJson.count, 1);
      assert.equal(followupJson.followups[0].ticketId, "tkt_bug_100");
      assert.ok(followupJson.followups[0].message.includes("v2.1.0"));

      // 6. Batch Telemetry Events -> auto-syncs activation to /api/zoom/growth/events
      const evRes = await fetch(`${opsUrl}/api/v1/telemetry/events`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          events: [
            {
              eventId: "ev_open_900",
              product: "snap-desk",
              customerId: "cust_growth_1",
              sessionId: "sess_900",
              eventName: "app_open",
              at: "2026-11-20T10:00:00.000Z",
            },
            {
              eventId: "ev_act_901",
              product: "snap-desk",
              customerId: "cust_growth_1",
              sessionId: "sess_900",
              eventName: "first_meaningful_action",
              at: "2026-11-20T10:01:00.000Z",
              reference: "first_clip_saved",
            },
          ],
        }),
      });
      assert.equal(evRes.status, 201);
      assert.equal(receivedGrowthEvents.length, 1);
      assert.deepEqual(receivedGrowthEvents[0], {
        product: "snap-desk",
        customerId: "cust_growth_1",
        eventId: "ops-act-ev_act_901",
        kind: "activated",
        at: "2026-11-20T10:01:00.000Z",
        reference: "first_clip_saved",
      });

      // 7. Record Crash via HTTP & inspect CSV export + sync to data_analysis
      const crashRes = await fetch(`${opsUrl}/api/v1/telemetry/crashes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          product: "snap-desk",
          customerId: "cust_growth_1",
          sessionId: "sess_900",
          errorName: "Error",
          message: "Failed encoding at /Users/alice/snap-desk/src/enc.ts",
          stack: "Error: Failed\n    at encode (/Users/alice/snap-desk/src/enc.ts:22:5)",
          appVersion: "2.0.9",
          os: "macOS",
        }),
      });
      assert.equal(crashRes.status, 201);

      const csvRes = await fetch(
        `${opsUrl}/api/v1/export/traces?product=snap-desk&format=csv`,
      );
      assert.equal(csvRes.status, 200);
      const csvText = await csvRes.text();
      assert.ok(csvText.startsWith(TRACE_COLUMNS.join(",")));

      const syncDaRes = await fetch(`${opsUrl}/api/v1/sync/data-analysis`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ product: "snap-desk" }),
      });
      assert.equal(syncDaRes.status, 200);
      assert.equal(receivedTraceImports.length, 1);
      assert.equal(receivedTraceImports[0].session_id, "opc_commercial");
      assert.equal(receivedTraceImports[0].dataset_name, "opc_ops_traces");
      const importedRecords = receivedTraceImports[0].records as Array<
        Record<string, unknown>
      >;
      assert.equal(importedRecords.length, 3);
      assert.deepEqual(Object.keys(importedRecords[0]), [...TRACE_COLUMNS]);

      assert.ok(authHeaders.includes("Bearer synthetic-test-token"));

      // 8. Verify GET /api/v1/tickets, /api/v1/kb, /api/v1/telemetry/crashes, /api/v1/summary, /api/v1/export/traces (JSON)
      const listTicketsRes = await fetch(
        `${opsUrl}/api/v1/tickets?product=snap-desk&status=resolved`,
      );
      const listTicketsJson = (await listTicketsRes.json()) as {
        tickets: Array<{ ticketId: string }>;
      };
      assert.equal(listTicketsJson.tickets.length, 1);
      assert.equal(listTicketsJson.tickets[0].ticketId, "tkt_bug_100");

      const listKbRes = await fetch(`${opsUrl}/api/v1/kb?product=snap-desk`);
      const listKbJson = (await listKbRes.json()) as {
        articles: Array<{ id: string }>;
      };
      assert.ok(listKbJson.articles.some((a) => a.id === "kb-custom-hotkey"));

      const listCrashesRes = await fetch(
        `${opsUrl}/api/v1/telemetry/crashes?product=snap-desk`,
      );
      const listCrashesJson = (await listCrashesRes.json()) as {
        crashes: Array<{ count: number }>;
      };
      assert.equal(listCrashesJson.crashes.length, 1);

      const summaryRes = await fetch(
        `${opsUrl}/api/v1/summary?product=snap-desk`,
      );
      const summaryJson = (await summaryRes.json()) as {
        tickets: { total: number };
        telemetry: { activatedUsers: number };
      };
      assert.equal(summaryJson.tickets.total, 2);
      assert.equal(summaryJson.telemetry.activatedUsers, 1);

      const jsonTracesRes = await fetch(
        `${opsUrl}/api/v1/export/traces?product=snap-desk`,
      );
      const jsonTraces = (await jsonTracesRes.json()) as {
        columns: string[];
        count: number;
      };
      assert.deepEqual(jsonTraces.columns, [...TRACE_COLUMNS]);
      assert.equal(jsonTraces.count, 3);

      // 9. Verify offline catch-up batch sync via POST /api/v1/sync/opc-os
      const offlineServer = createOpsServer({
        dbPath: ":memory:",
        host: "127.0.0.1",
        port: 0,
      });
      const { url: offlineUrl } = await offlineServer.listen();
      try {
        await fetch(`${offlineUrl}/api/v1/tickets`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ticketId: "tkt_offline_feat",
            product: "offline-app",
            channel: "feishu",
            customerId: "cust_offline_1",
            subject: "Feature request: keyboard navigation",
            body: "Please support Vim-style j/k navigation in list view.",
          }),
        });
        await fetch(`${offlineUrl}/api/v1/telemetry/events`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            eventId: "ev_offline_act",
            product: "offline-app",
            customerId: "cust_offline_1",
            eventName: "license_verified",
            isActivation: true,
            at: "2026-11-20T12:00:00.000Z",
          }),
        });

        const catchupRes = await fetch(`${offlineUrl}/api/v1/sync/opc-os`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            opcOsUrl: downstreamUrl,
            opcOsToken: "synthetic-test-token",
            product: "offline-app",
          }),
        });
        assert.equal(catchupRes.status, 200);
        const catchupJson = (await catchupRes.json()) as {
          syncedTicketsCount: number;
          syncedActivationsCount: number;
        };
        assert.equal(catchupJson.syncedTicketsCount, 1);
        assert.equal(catchupJson.syncedActivationsCount, 1);
        assert.equal(receivedOpportunities.length, 2);
        assert.equal(receivedOpportunities[1].kind, "feature");
        assert.equal(receivedGrowthEvents.length, 2);
      } finally {
        await offlineServer.close();
      }
    } finally {
      await opsServer.close();
      await new Promise<void>((resolvePromise) =>
        mockDownstream.close(() => resolvePromise()),
      );
    }
  });
});

describe("CLI Commands", () => {
  it("runs ticket, resolve, followup, event, crash, summary, and export-traces via CLI", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "opc-ops-cli-test-"));
    const dbFile = join(tempDir, "test-ops.db");
    const logs: string[] = [];
    const errors: string[] = [];
    const io = {
      log: (m: string) => logs.push(m),
      error: (m: string) => errors.push(m),
    };

    try {
      assert.equal(
        await runCli(
          [
            "ticket",
            "--db",
            dbFile,
            "--id",
            "tkt_cli_1",
            "--product",
            "cli-app",
            "--channel",
            "github_issue",
            "--customer",
            "cli_user_1",
            "--subject",
            "Crash on launch",
            "--body",
            "Crashes immediately on startup",
          ],
          io,
        ),
        0,
      );

      assert.equal(
        await runCli(
          [
            "resolve",
            "tkt_cli_1",
            "--db",
            dbFile,
            "--note",
            "Patched config loader",
            "--version",
            "0.2.0",
          ],
          io,
        ),
        0,
      );

      assert.equal(
        await runCli(
          ["followup", "--db", dbFile, "--product", "cli-app", "--version", "0.2.0"],
          io,
        ),
        0,
      );

      assert.equal(
        await runCli(
          [
            "event",
            "--db",
            dbFile,
            "--product",
            "cli-app",
            "--customer",
            "cli_user_1",
            "--name",
            "first_meaningful_action",
          ],
          io,
        ),
        0,
      );

      assert.equal(
        await runCli(
          [
            "crash",
            "--db",
            dbFile,
            "--product",
            "cli-app",
            "--error",
            "TypeError",
            "--message",
            "Nil ref",
            "--stack",
            "TypeError: Nil ref\n    at boot (/Users/alice/cli/src/main.ts:9:1)",
            "--version",
            "0.1.9",
            "--os",
            "macOS",
          ],
          io,
        ),
        0,
      );

      logs.length = 0;
      assert.equal(
        await runCli(["summary", "--db", dbFile, "--product", "cli-app"], io),
        0,
      );
      const parsedSummary = JSON.parse(logs[0]) as {
        tickets: { total: number; open: number; pendingFollowups: number };
        telemetry: { activatedUsers: number; totalCrashes: number };
      };
      assert.equal(parsedSummary.tickets.total, 1);
      assert.equal(parsedSummary.tickets.open, 0);
      assert.equal(parsedSummary.tickets.pendingFollowups, 1);
      assert.equal(parsedSummary.telemetry.activatedUsers, 1);
      assert.equal(parsedSummary.telemetry.totalCrashes, 1);

      logs.length = 0;
      assert.equal(
        await runCli(
          ["export-traces", "--db", dbFile, "--product", "cli-app", "--format", "csv"],
          io,
        ),
        0,
      );
      assert.ok(logs[0].startsWith(TRACE_COLUMNS.join(",")));
      assert.equal(errors.length, 0);

      // Verify USAGE documents digest subcommand
      assert.ok(
        USAGE.includes(
          "opc-ops digest [--db <path>] [--product <slug>] [--format json|md]",
        ),
      );
      logs.length = 0;
      assert.equal(await runCli(["--help"], io), 0);
      assert.ok(
        logs[0].includes(
          "opc-ops digest [--db <path>] [--product <slug>] [--format json|md]",
        ),
      );

      // Seed an auto_reply_ready ticket + recurring crash with raw PII for CLI digest checks
      assert.equal(
        await runCli(
          [
            "ticket",
            "--db",
            dbFile,
            "--id",
            "tkt_cli_2",
            "--product",
            "cli-app",
            "--channel",
            "email",
            "--customer",
            "cli.leak@example.com",
            "--subject",
            "How to activate license offline?",
            "--body",
            "Need offline activation for OPCL1.cli.secret777 on /Users/alice/mac",
          ],
          io,
        ),
        0,
      );

      for (const cid of ["crs_cli_r1", "crs_cli_r2"]) {
        assert.equal(
          await runCli(
            [
              "crash",
              "--db",
              dbFile,
              "--id",
              cid,
              "--product",
              "cli-app",
              "--customer",
              "cli.leak@example.com",
              "--error",
              "RangeError",
              "--message",
              "Index out of bounds for cli.leak@example.com with sk-cliSecret999999",
              "--stack",
              "RangeError: Index out of bounds\n    at decode (/Users/bob/cli/src/codec.ts:27:4)",
              "--version",
              "0.2.0",
              "--os",
              "macOS 15",
            ],
            io,
          ),
          0,
        );
      }

      // CLI digest --format json
      logs.length = 0;
      assert.equal(
        await runCli(
          ["digest", "--db", dbFile, "--product", "cli-app", "--format", "json"],
          io,
        ),
        0,
      );
      const cliDigestJson = JSON.parse(logs[0]) as WeeklyDigest;
      assert.equal(cliDigestJson.product, "cli-app");
      assert.equal(cliDigestJson.tickets.total, 2);
      assert.equal(cliDigestJson.tickets.open, 1);
      assert.equal(cliDigestJson.tickets.resolved, 1);
      assert.equal(cliDigestJson.tickets.autoReplyReady, 1);
      assert.equal(cliDigestJson.tickets.autoReplyHitRate, 50);
      assert.equal(cliDigestJson.tickets.byCategory.bug, 1);
      assert.equal(cliDigestJson.tickets.byCategory.how_to, 1);
      assert.equal(cliDigestJson.tickets.bySeverity.p1, 1);
      assert.equal(cliDigestJson.tickets.bySeverity.p2, 1);
      assert.equal(cliDigestJson.crashes.totalOccurrences, 3);
      assert.equal(cliDigestJson.crashes.uniqueFingerprints, 2);
      assert.equal(cliDigestJson.crashes.topFingerprints[0].errorName, "RangeError");
      assert.equal(cliDigestJson.crashes.topFingerprints[0].count, 2);
      assert.equal(cliDigestJson.crashes.topFingerprints[1].errorName, "TypeError");
      assert.equal(cliDigestJson.crashes.topFingerprints[1].count, 1);
      assert.equal(cliDigestJson.pendingFollowups.total, 1);
      assert.equal(cliDigestJson.pendingFollowups.items[0].ticketId, "tkt_cli_1");
      assert.ok(!logs[0].includes("cli.leak@example.com"));
      assert.ok(!logs[0].includes("OPCL1.cli.secret777"));
      assert.ok(!logs[0].includes("sk-cliSecret999999"));
      assert.ok(!logs[0].includes("/Users/bob/"));

      // CLI digest --format md
      logs.length = 0;
      assert.equal(
        await runCli(
          ["digest", "--db", dbFile, "--product", "cli-app", "--format", "md"],
          io,
        ),
        0,
      );
      const cliDigestMd = logs[0];
      assert.ok(cliDigestMd.includes("# Weekly Support & Crash Digest — cli-app"));
      assert.ok(cliDigestMd.includes("2 total (1 open, 1 resolved)"));
      assert.ok(cliDigestMd.includes("50% (1/2)"));
      assert.ok(cliDigestMd.indexOf("RangeError") < cliDigestMd.indexOf("TypeError"));
      assert.ok(cliDigestMd.includes("Pending Release Follow-ups (1)"));
      assert.ok(cliDigestMd.includes("tkt_cli_1"));
      assert.ok(!cliDigestMd.includes("cli.leak@example.com"));
      assert.ok(!cliDigestMd.includes("OPCL1.cli.secret777"));
      assert.ok(!cliDigestMd.includes("sk-cliSecret999999"));
      assert.ok(!cliDigestMd.includes("/Users/alice/"));
      assert.ok(!cliDigestMd.includes("/Users/bob/"));
      assert.equal(errors.length, 0);

      // Invalid --format returns non-zero exit code
      assert.equal(
        await runCli(["digest", "--db", dbFile, "--format", "xml"], io),
        1,
      );
      assert.equal(errors.length, 1);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("runs doctor command and outputs deterministic health diagnostics JSON", async () => {
    const tempDir = mkdtempSync(join(tmpdir(), "opc-ops-doctor-test-"));
    const tempDb = join(tempDir, "doctor-ops.db");
    const logs: string[] = [];
    const errors: string[] = [];
    const io = {
      log: (m: string) => logs.push(m),
      error: (m: string) => errors.push(m),
    };

    try {
      // Verify help output documents doctor
      assert.equal(await runCli(["--help"], io), 0);
      assert.ok(logs[0].includes("doctor"));

      // Fresh DB diagnostics
      logs.length = 0;
      assert.equal(await runCli(["doctor", "--db", tempDb], io), 0);
      const firstOutput = logs[0];
      const diag = JSON.parse(firstOutput) as {
        ok: boolean;
        command: string;
        nodeVersion: string;
        dbPath: string;
        kbArticlesCount: number;
        openTicketsCount: number;
        crashGroupsCount: number;
        traceColumnsCount: number;
      };

      assert.equal(diag.ok, true);
      assert.equal(diag.command, "doctor");
      assert.equal(diag.nodeVersion, process.version);
      assert.equal(diag.dbPath, tempDb);
      assert.equal(diag.kbArticlesCount, 5);
      assert.equal(diag.openTicketsCount, 0);
      assert.equal(diag.crashGroupsCount, 0);
      assert.equal(diag.traceColumnsCount, 17);

      // Deterministic across repeated runs
      logs.length = 0;
      assert.equal(await runCli(["doctor", "--db", tempDb], io), 0);
      assert.equal(logs[0], firstOutput);

      // Reflects open tickets and crash groups after activity
      await runCli(
        [
          "ticket",
          "--db",
          tempDb,
          "--product",
          "doc-app",
          "--channel",
          "email",
          "--customer",
          "doc_cust_1",
          "--subject",
          "Crash when exporting PDF",
          "--body",
          "App crashes at /home/ubuntu/doc-app/src/pdf.ts:14:2?token=sec_999",
        ],
        io,
      );
      await runCli(
        [
          "crash",
          "--db",
          tempDb,
          "--product",
          "doc-app",
          "--error",
          "RangeError",
          "--message",
          "Out of bounds",
          "--stack",
          "RangeError: Out of bounds\n    at exportPdf (/home/ubuntu/doc-app/src/pdf.ts:14:2)",
          "--version",
          "1.0.0",
          "--os",
          "linux",
        ],
        io,
      );

      logs.length = 0;
      assert.equal(await runCli(["doctor", "--db", tempDb], io), 0);
      const updatedDiag = JSON.parse(logs[0]) as {
        ok: boolean;
        openTicketsCount: number;
        crashGroupsCount: number;
        traceColumnsCount: number;
      };
      assert.equal(updatedDiag.ok, true);
      assert.equal(updatedDiag.openTicketsCount, 1);
      assert.equal(updatedDiag.crashGroupsCount, 1);
      assert.equal(updatedDiag.traceColumnsCount, 17);
      assert.equal(errors.length, 0);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe("Weekly Support & Crash Digest Builder (Pure JSON & Markdown)", () => {
  it("summarizes tickets, categories, severities, auto-reply hit rate, sorted crashes, and pending follow-ups with zero raw PII", () => {
    const store = new OpsStore(":memory:");
    try {
      // 1. Seed 6 focus-pro tickets across p0..p3, categories, open/resolved, and auto_reply_ready
      store.createTicket({
        ticketId: "tkt_dig_p0",
        product: "focus-pro",
        channel: "email",
        customerId: "vip.reporter@example.com",
        subject: "URGENT: Corrupted database and data loss",
        body: "Lost all my data with sk-proj-SecretKey999999 at /Users/alice/vault.db",
      });

      const bugP1 = store.createTicket({
        ticketId: "tkt_dig_p1_bug",
        product: "focus-pro",
        channel: "github_issue",
        customerId: "alice.dev@example.org",
        subject: "TypeError crash at /Users/alice/focus-pro/src/editor.ts",
        body: "App crashes with TypeError when opening large Markdown file.",
      });
      store.resolveTicket(bugP1.ticketId, {
        resolutionNote: "Fixed editor buffer bounds for alice.dev@example.org",
        fixedInVersion: "1.5.0",
      });

      store.createTicket({
        ticketId: "tkt_dig_refund",
        product: "focus-pro",
        channel: "email",
        customerId: "billing.user@example.net",
        subject: "Duplicate charge refund request",
        body: "Charged twice on card, please refund one charge.",
      });

      const howToOffline = store.createTicket({
        ticketId: "tkt_dig_howto_1",
        product: "focus-pro",
        channel: "email",
        customerId: "offline.user@example.com",
        subject: "How to activate license offline?",
        body: "Need offline steps for OPCL1.vip.secret888",
      });
      store.resolveTicket(howToOffline.ticketId, {
        resolutionNote: "Guided offline license import",
      });

      store.createTicket({
        ticketId: "tkt_dig_howto_2",
        product: "focus-pro",
        channel: "in_app",
        customerId: "byok.user@example.com",
        subject: "BYOK API key setup with custom OpenAI endpoint",
        body: "Where do I paste Bearer eyJSuperSecretToken999?",
      });

      const featEpub = store.createTicket({
        ticketId: "tkt_dig_feat",
        product: "focus-pro",
        channel: "feishu",
        customerId: "feat.user@example.com",
        subject: "Feature request: please support EPUB export",
        body: "Would love to export multi-chapter notes to EPUB.",
      });

      // Unrelated product ticket to confirm product scoping
      store.createTicket({
        ticketId: "tkt_other_prod",
        product: "other-app",
        channel: "email",
        customerId: "other@example.com",
        subject: "Crash on launch",
        body: "App crashes immediately",
      });

      // 2. Seed 3 crash fingerprints out-of-order with occurrence counts 1, 3, and 2
      store.recordCrash({
        crashId: "crs_syntax_1",
        product: "focus-pro",
        customerId: "alice.dev@example.org",
        errorName: "SyntaxError",
        message: "Unexpected token in /Users/alice/focus-pro/config.json",
        stack: "SyntaxError: Unexpected token\n    at loadCfg (/Users/alice/focus-pro/src/cfg.ts:14:3)",
        appVersion: "1.4.8",
        os: "macOS 15.1",
      });

      for (const idx of [1, 2, 3]) {
        store.recordCrash({
          crashId: `crs_range_${idx}`,
          product: "focus-pro",
          customerId: `bob${idx}@example.com`,
          errorName: "RangeError",
          message: "Offset out of bounds for bob.pii@example.com with sk-liveSecretKey123456",
          stack: `RangeError: Offset out of bounds\n    at renderPage (/Users/bob/focus-pro/src/render.ts:${80 + idx}:4)`,
          appVersion: "1.4.9",
          os: "macOS 15.2",
        });
      }

      for (const idx of [1, 2]) {
        store.recordCrash({
          crashId: `crs_type_${idx}`,
          product: "focus-pro",
          customerId: `charlie${idx}@example.com`,
          errorName: "TypeError",
          message: "Nil font with Bearer eyJCrashToken777",
          stack: `TypeError: Nil font\n    at layout (C:\\Users\\charlie\\focus-pro\\src\\layout.ts:${30 + idx}:9)`,
          appVersion: "1.4.9",
          os: "Windows 11",
        });
      }

      // 3. Prepare release follow-ups (2 pending) + add 1 synthetic sent follow-up to test filtering
      const pendingFollowups = store.prepareReleaseFollowups({
        product: "focus-pro",
        version: "1.5.0",
        ticketIds: [featEpub.ticketId],
      });
      assert.equal(pendingFollowups.length, 2);

      const digest = buildWeeklyDigest({
        product: "focus-pro",
        generatedAt: "2026-11-22T02:00:00.000Z",
        tickets: store.listTickets(),
        crashes: [
          ...store.listCrashes(),
          // Also pass raw unscrubbed crash input directly to verify pure builder PII scrubbing
          {
            fingerprint: "0011223344556677",
            product: "other-app",
            errorName: "Error",
            message: "Unrelated product crash for raw@example.com",
            count: 99,
            affectedCustomers: 1,
            latestVersion: "9.9.9",
            os: "Linux",
          },
        ],
        followups: [
          ...pendingFollowups,
          {
            followupId: "flw_already_sent",
            product: "focus-pro",
            version: "1.4.0",
            ticketId: "tkt_old",
            channel: "email",
            category: "bug",
            subject: "Already notified bug",
            status: "sent",
            createdAt: "2026-11-10T00:00:00.000Z",
          },
        ],
      });

      assert.equal(digest.generatedAt, "2026-11-22T02:00:00.000Z");
      assert.equal(digest.product, "focus-pro");
      assert.deepEqual(digest.products, ["focus-pro"]);

      assert.equal(digest.tickets.total, 6);
      assert.equal(digest.tickets.open, 4);
      assert.equal(digest.tickets.resolved, 2);
      assert.equal(digest.tickets.autoReplyReady, 2);
      assert.equal(digest.tickets.autoReplyHitRate, 33.33);
      assert.deepEqual(digest.tickets.byCategory, {
        bug: 2,
        billing_refund: 1,
        feature_request: 1,
        how_to: 2,
        other: 0,
      });
      assert.deepEqual(digest.tickets.bySeverity, {
        p0: 1,
        p1: 2,
        p2: 2,
        p3: 1,
      });

      assert.equal(digest.crashes.totalOccurrences, 6);
      assert.equal(digest.crashes.uniqueFingerprints, 3);
      assert.deepEqual(
        digest.crashes.topFingerprints.map((c) => ({
          errorName: c.errorName,
          count: c.count,
        })),
        [
          { errorName: "RangeError", count: 3 },
          { errorName: "TypeError", count: 2 },
          { errorName: "SyntaxError", count: 1 },
        ],
      );

      assert.equal(digest.pendingFollowups.total, 2);
      assert.deepEqual(
        digest.pendingFollowups.items.map((f) => f.ticketId).sort(),
        ["tkt_dig_feat", "tkt_dig_p1_bug"],
      );

      const md = formatDigestAsMarkdown(digest);
      const jsonStr = JSON.stringify(digest);

      // Markdown readability & structure checks
      assert.ok(md.includes("# Weekly Support & Crash Digest — focus-pro"));
      assert.ok(md.includes("6 total (4 open, 2 resolved)"));
      assert.ok(md.includes("Auto-Reply Hit Rate (`auto_reply_ready`)**: 33.33% (2/6)"));
      assert.ok(md.includes("| `bug` | 2 |"));
      assert.ok(md.includes("| `billing_refund` | 1 |"));
      assert.ok(md.includes("| `p0` | 1 |"));
      assert.ok(md.indexOf("RangeError") < md.indexOf("TypeError"));
      assert.ok(md.indexOf("TypeError") < md.indexOf("SyntaxError"));
      assert.ok(md.includes("## Pending Release Follow-ups (2)"));
      assert.ok(!md.includes("flw_already_sent"));

      // Strict zero-raw-PII verification across both JSON and Markdown outputs
      const rawPiiSamples = [
        "vip.reporter@example.com",
        "alice.dev@example.org",
        "billing.user@example.net",
        "offline.user@example.com",
        "byok.user@example.com",
        "feat.user@example.com",
        "bob.pii@example.com",
        "sk-proj-SecretKey999999",
        "sk-liveSecretKey123456",
        "OPCL1.vip.secret888",
        "eyJSuperSecretToken999",
        "eyJCrashToken777",
        "/Users/alice/",
        "/Users/bob/",
        "C:\\Users\\charlie\\",
      ];
      for (const secret of rawPiiSamples) {
        assert.ok(!md.includes(secret), `Markdown leaked PII: ${secret}`);
        assert.ok(!jsonStr.includes(secret), `JSON leaked PII: ${secret}`);
      }
    } finally {
      store.close();
    }
  });
});
