# OPC-Ops-Kit — 一个人守着多款软件，60 秒内把重复售后收成可回访的一条结论

60 秒内抹掉用户日志里的邮箱和密钥，把同一类崩溃收成一个指纹，并在发版当天列出该回访的人。先跑仓库自带测试，再决定要不要留下。

## 90 秒快速体验

需要本机已有 Node.js 22.6 或更新版本。不需要 `npm install`，命令与 `package.json` 里的 `test` 脚本以及 `src/cli.ts` 的 `ticket` 子命令一致。

```bash
git clone --depth 1 https://github.com/magele758/opc-ops-kit.git
cd opc-ops-kit
node --test src/*.test.ts
node src/cli.ts ticket --product my-mac-app --channel email --customer cust_101 --subject "How to activate license offline?" --body "Need offline steps for my air-gapped workstation."
```

测试会断言邮箱、令牌和本机用户目录已被抹掉，同一类栈收成同一个指纹。`ticket` 会在 `data/opc-ops.db` 写入一条工单，并在终端打印类别、严重程度和建议回复。

## 诚实对比（/vs）

| 维度 | 本项目 | 常见替代方案 / 旧工作流 |
| --- | --- | --- |
| 重复的安装与授权提问 | 对上现成说明并起草回复 | 手工逐条回复相同问题 |
| 用户日志里的密钥 | 写入本地库之前抹掉邮箱、令牌和用户目录 | 原样保存，或转发给第三方后台 |
| 修好发版之后 | 按版本列出提过该问题的人，生成可重复发送的回访 | 发版后忘记当初是谁提的 |
| 多人客服、电话和排班 | 只有本机数据库，没有坐席和计费 | 商业客服系统在排班、电话和计费上仍然更合适 |
| 性能与全量错误监控 | 只做栈顶指纹和本地汇总 | 专业错误监控在采样、性能和告警上仍然更合适 |

## 不适用边界（When Not to Use）

- 不适合已经有专职客服、需要多人排班、电话和在线坐席的团队。
- 不适合要求工单默认上云，并要现成移动端应用的人。
- 不适合把本仓库当成支付、退款打款或发票系统。它只整理待处理事项，不划款。
- Limitations: 说明匹配是关键词规则，不是开放式对话。下游服务需要你自己先启动，本仓库不会替你部署它们。
- When not to use: 主任务若是全链路性能监控或合规级客服质检，请继续用专门的监控和客服产品。

## 实机演示与验证

仓库里没有截图或 GIF。60 秒体验：在克隆下来的仓库根目录执行上一节的 `node --test src/*.test.ts`。隐私用例检查脱敏，崩溃用例检查指纹稳定。接着执行 `ticket` 命令，终端会打印这条工单的分诊结果。这是可复现的 demo，不依赖外网。

## 唯一出口

桥接尖刀：`opc-ops-kit`

## 技术架构与使用说明

**Zero-Dependency Unified Support CRM, Deterministic L1 Auto-Triage, Privacy-First Telemetry, Crash Fingerprinting, and `opc-os` / `data_analysis` Bridges for One-Person Companies (OPC).**

**面向一人公司（OPC / 独立开发者）的零依赖商业化售后工单分诊、隐私优先遥测、崩溃指纹聚合与 `opc-os` / `data_analysis` 原生桥接套件。**

---

## Why `opc-ops-kit`? / 为什么需要它？

Shipping a product is half the battle; running multiple commercial apps, Chrome extensions, and macOS tools solo requires automated post-launch operations without SaaS bloat or privacy leaks:

1. **Unified Support CRM & Deterministic L1 Triage (`src/triage.ts`)** — Ingests tickets from Email, Chrome Web Store, GitHub Issues, Feishu, and In-App widgets; deterministically classifies category (`bug`, `billing_refund`, `feature_request`, `how_to`, `other`) & severity (`p0`–`p3`); matches extensible bilingual Knowledge Base / FAQ articles (offline `OPCL1.*` license activation, Chrome MV3 `tabCapture`/audio permissions, BYOK API keys, macOS Gatekeeper & TTS setup, refund policy); and drafts instant replies.
2. **Privacy-First Telemetry & Crash Fingerprinting (`src/telemetry.ts`)** — Built-in `scrubPii()` automatically strips email addresses, `Bearer` / `sk-*` / `cgk_*` / `OPCL1.*` tokens, and macOS/Windows/Linux user home directories before anything hits SQLite or downstream APIs. `computeCrashFingerprint()` normalizes top-3 stack frames across line/column drift and machine paths into a stable 16-char SHA-256 fingerprint.
3. **Closed-Loop Release Follow-ups (`src/store.ts`)** — Backed by built-in `node:sqlite` (`DatabaseSync`). When a bug or feature request ships in `vX.Y.Z`, `prepareReleaseFollowups()` generates idempotent, personalized release notifications for every user who reported it.
4. **Out-of-the-Box Ecosystem Bridges (`src/bridge.ts`)**:
   - **`opc-os` Bridge**: Auto-pushes customer activation events to `/api/zoom/growth/events`, escalates bugs & high-signal feature requests to `/api/opc/opportunities`, and routes refunds & P0 incidents into `/api/zoom/tasks` with interactive approval buttons (`批准退款/补偿` / `仅回复说明` / `转人工跟进`).
   - **`data_analysis` Bridge**: Exports and syncs canonical 17-column `TRACE_COLUMNS` datasets directly to `/api/v1/import/traces`.
5. **Zero External Runtime Dependencies** — Runs out of the box on modern Node.js (`node src/cli.ts serve` & `node --test src/*.test.ts`) with **zero `npm install`**.

---

## Quick Start / 快速开始

```bash
# Run the full test suite immediately (no npm install needed!)
node --test src/*.test.ts

# Start the local Ops API server on http://127.0.0.1:52333
node src/cli.ts serve

# Or configure downstream bridges via environment variables
OPC_OS_URL="http://127.0.0.1:4318" \
OPC_OS_TOKEN="your-local-bridge-token" \
DATA_ANALYSIS_URL="http://127.0.0.1:8000" \
node src/cli.ts serve
```

---

## HTTP API Reference / HTTP 接口一览

Default bind: `http://127.0.0.1:52333` (CORS enabled for `localhost` / `127.0.0.1`).

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health check + global `summary()` stats |
| `GET` | `/api/v1/summary?product=...` | Cross-product or single-product support & telemetry summary |
| `GET` | `/api/v1/tickets?product=...&status=...` | List tickets (`open`, `triaged`, `escalated`, `resolved`) |
| `POST` | `/api/v1/tickets` | Create & auto-triage ticket; auto-syncs escalations to `OPC_OS_URL` |
| `POST` | `/api/v1/tickets/:id/resolve` | Resolve ticket with `{ resolutionNote, fixedInVersion? }` |
| `POST` | `/api/v1/releases/followup` | Generate idempotent release follow-up messages `{ product, version, ticketIds? }` |
| `GET` | `/api/v1/kb?product=...` | List built-in and custom FAQ / Knowledge Base articles |
| `POST` | `/api/v1/kb` | Create or update a Knowledge Base article |
| `POST` | `/api/v1/telemetry/events` | Ingest single event or `{ events: [...] }` batch; auto-syncs activations |
| `POST` | `/api/v1/telemetry/crashes` | Ingest & fingerprint crash report (`errorName`, `message`, `stack`, `appVersion`, `os`) |
| `GET` | `/api/v1/telemetry/crashes?product=...` | List aggregated crash groups ordered by frequency |
| `GET` | `/api/v1/export/traces?product=...` | Export 17-column `TRACE_COLUMNS` (`?format=json` or `?format=csv`) |
| `POST` | `/api/v1/sync/opc-os` | Batch-sync pending ticket escalations & user activations to `opc-os` |
| `POST` | `/api/v1/sync/data-analysis` | Push 17-column trace records to `data_analysis` (`/api/v1/import/traces`) |

---

## CLI Reference / 命令行工具

```bash
# 1. Triage a new customer ticket
node src/cli.ts ticket \
  --product my-mac-app \
  --channel email \
  --customer cust_101 \
  --subject "How to activate license offline?" \
  --body "Need offline steps for my air-gapped workstation."

# 2. Resolve a bug ticket linked to an upcoming release
node src/cli.ts resolve tkt_123456abcdef \
  --note "Fixed retina scaling crash" \
  --version 1.2.0

# 3. Prepare release follow-ups for reporters when v1.2.0 ships
node src/cli.ts followup --product my-mac-app --version 1.2.0

# 4. Record client telemetry & crash reports
node src/cli.ts event --product my-mac-app --customer cust_101 --name first_meaningful_action
node src/cli.ts crash --product my-mac-app --error TypeError --message "Nil ref" --stack "TypeError: Nil ref\n  at run (src/app.ts:10:2)" --version 1.1.9 --os macOS

# 5. View summary, generate weekly JSON/Markdown digest & export 17-column traces
node src/cli.ts summary --product my-mac-app
node src/cli.ts digest --product my-mac-app --format md
node src/cli.ts export-traces --product my-mac-app --format csv --out ./data/traces.csv

# 6. Sync with opc-os and data_analysis
node src/cli.ts sync --target all --opc-os-url http://127.0.0.1:4318 --data-analysis-url http://127.0.0.1:8000
```

---

## Programmatic Usage / SDK 调用示例

```ts
import {
  OpsStore,
  computeCrashFingerprint,
  scrubPii,
  triageTicket,
} from "opc-ops-kit";

const clean = scrubPii("Token Bearer sk-12345678 from user@example.com at /Users/alice/app/main.ts");
// -> "Token [REDACTED_TOKEN] from [REDACTED_EMAIL] at /Users/[USER]/app/main.ts"

const fp = computeCrashFingerprint("my-app", "TypeError", stackTrace);

const store = new OpsStore("./data/opc-ops.db");
const ticket = store.createTicket({
  product: "my-app",
  channel: "github_issue",
  customerId: "gh_user_42",
  subject: "Crash when importing large PDF",
  body: "App crashes with RangeError during page indexing.",
});
// ticket.category === "bug", ticket.severity === "p1", ticket.routeAction === "escalate_rd_opportunity"
```

---

## Deterministic L1 Routing Matrix / 自动分诊路由矩阵

| Signal / Keywords | Category | Severity | Route Action | Downstream Action |
| :--- | :--- | :--- | :--- | :--- |
| Data loss / DB corruption / outage / 数据丢失 | `bug` | `p0` | `escalate_zoom_approval` | `opc-os` Zoom Task + Approval Card |
| Crash / freeze / cannot open / 闪退 / 报错 | `bug` | `p1` | `escalate_rd_opportunity` | `opc-os` R&D Issue Opportunity |
| Refund / duplicate charge / invoice / 退款 / 发票 | `billing_refund` | `p1` | `escalate_zoom_approval` | `opc-os` Zoom Task + Refund Approval |
| License / MV3 perms / BYOK / Gatekeeper / TTS | `how_to` | `p2` | `auto_reply_ready` | Matched KB `suggestedReply` ready |
| Feature / integration / 希望 / 建议 / 支持 | `feature_request` | `p3` | `escalate_rd_opportunity` | `opc-os` R&D Feature Opportunity |

---

## License

MIT © magele758
