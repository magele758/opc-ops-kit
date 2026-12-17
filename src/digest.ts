import type { TicketStatus } from "./store.ts";
import { scrubPii } from "./telemetry.ts";
import { TICKET_CATEGORIES, TICKET_SEVERITIES } from "./triage.ts";
import type {
  RouteAction,
  TicketCategory,
  TicketChannel,
  TicketSeverity,
} from "./triage.ts";

export const DIGEST_FORMATS = ["json", "md"] as const;

export type DigestFormat = (typeof DIGEST_FORMATS)[number];

export interface DigestTicketInput {
  ticketId: string;
  product: string;
  category: TicketCategory;
  severity: TicketSeverity;
  routeAction: RouteAction;
  status: TicketStatus;
  createdAt?: string;
  crashFingerprint?: string | null;
}

export interface DigestCrashInput {
  fingerprint: string;
  product: string;
  errorName: string;
  message: string;
  count: number;
  affectedCustomers?: number;
  latestVersion: string;
  os?: string;
  lastSeenAt?: string;
}

export interface DigestFollowupInput {
  followupId: string;
  product: string;
  version: string;
  ticketId: string;
  channel: TicketChannel;
  category: TicketCategory;
  subject: string;
  status?: "pending" | "sent";
  createdAt?: string;
}

export interface WeeklyDigestInput {
  tickets: readonly DigestTicketInput[];
  crashes: readonly DigestCrashInput[];
  followups?: readonly DigestFollowupInput[];
  product?: string;
  since?: string;
  generatedAt?: string;
  windowDays?: number;
  topCrashLimit?: number;
}

export interface DigestCrashItem {
  fingerprint: string;
  product: string;
  errorName: string;
  message: string;
  count: number;
  affectedCustomers: number;
  latestVersion: string;
  os: string;
  lastSeenAt: string;
  openTicketIds: string[];
}

export interface DigestFollowupItem {
  followupId: string;
  product: string;
  version: string;
  ticketId: string;
  channel: TicketChannel;
  category: TicketCategory;
  subject: string;
  createdAt: string;
}

export interface WeeklyDigest {
  generatedAt: string;
  windowDays: number;
  product: string | null;
  products: string[];
  tickets: {
    total: number;
    open: number;
    resolved: number;
    autoReplyReady: number;
    autoReplyHitRate: number;
    byCategory: Record<TicketCategory, number>;
    bySeverity: Record<TicketSeverity, number>;
  };
  crashes: {
    totalOccurrences: number;
    uniqueFingerprints: number;
    topFingerprints: DigestCrashItem[];
  };
  pendingFollowups: {
    total: number;
    items: DigestFollowupItem[];
  };
}

function escapeMarkdownCell(text: string): string {
  return scrubPii(text)
    .replace(/\r?\n+/g, " ")
    .replace(/\|/g, "\\|")
    .trim();
}

/**
 * Pure weekly support & crash digest builder.
 * Summarizes support load, L1 auto-reply hit rate, recurring crash fingerprints,
 * and pending release follow-ups while scrubbing all raw PII.
 */
export function buildWeeklyDigest(input: WeeklyDigestInput): WeeklyDigest {
  const rawProduct = input.product?.trim() || null;
  const cleanProduct = rawProduct ? scrubPii(rawProduct) : null;

  const sinceRaw = input.since?.trim() || "";
  const parsedSince = sinceRaw ? Date.parse(sinceRaw) : Number.NaN;
  const hasValidSince = Number.isFinite(parsedSince);

  const matchedTickets = input.tickets.filter((ticket) => {
    if (rawProduct && ticket.product.trim() !== rawProduct) {
      return false;
    }
    if (hasValidSince && ticket.createdAt) {
      const ts = Date.parse(ticket.createdAt);
      if (Number.isFinite(ts) && ts < parsedSince) {
        return false;
      }
    }
    return true;
  });

  const matchedCrashes = input.crashes.filter((crash) => {
    if (rawProduct && crash.product.trim() !== rawProduct) {
      return false;
    }
    if (hasValidSince && crash.lastSeenAt) {
      const ts = Date.parse(crash.lastSeenAt);
      if (Number.isFinite(ts) && ts < parsedSince) {
        return false;
      }
    }
    return true;
  });

  const matchedFollowups = (input.followups ?? []).filter((followup) => {
    if (rawProduct && followup.product.trim() !== rawProduct) {
      return false;
    }
    if (followup.status && followup.status !== "pending") {
      return false;
    }
    return true;
  });

  const productSet = new Set<string>();
  if (cleanProduct) {
    productSet.add(cleanProduct);
  }
  for (const ticket of matchedTickets) {
    const p = ticket.product.trim();
    if (p) productSet.add(scrubPii(p));
  }
  for (const crash of matchedCrashes) {
    const p = crash.product.trim();
    if (p) productSet.add(scrubPii(p));
  }
  for (const followup of matchedFollowups) {
    const p = followup.product.trim();
    if (p) productSet.add(scrubPii(p));
  }
  const products = [...productSet].sort((a, b) => a.localeCompare(b));

  const byCategory: Record<TicketCategory, number> = {
    bug: 0,
    billing_refund: 0,
    feature_request: 0,
    how_to: 0,
    other: 0,
  };
  const bySeverity: Record<TicketSeverity, number> = {
    p0: 0,
    p1: 0,
    p2: 0,
    p3: 0,
  };

  let open = 0;
  let resolved = 0;
  let autoReplyReady = 0;

  for (const ticket of matchedTickets) {
    if (ticket.status === "resolved") {
      resolved += 1;
    } else {
      open += 1;
    }

    if (ticket.routeAction === "auto_reply_ready") {
      autoReplyReady += 1;
    }

    if (TICKET_CATEGORIES.includes(ticket.category)) {
      byCategory[ticket.category] += 1;
    } else {
      byCategory.other += 1;
    }

    if (TICKET_SEVERITIES.includes(ticket.severity)) {
      bySeverity[ticket.severity] += 1;
    }
  }

  const totalTickets = matchedTickets.length;
  const autoReplyHitRate =
    totalTickets > 0
      ? Number(((autoReplyReady / totalTickets) * 100).toFixed(2))
      : 0;

  let totalOccurrences = 0;
  for (const crash of matchedCrashes) {
    totalOccurrences += crash.count;
  }

  const topLimit =
    typeof input.topCrashLimit === "number" && input.topCrashLimit >= 0
      ? Math.floor(input.topCrashLimit)
      : 5;

  const sortedCrashes = [...matchedCrashes].sort((a, b) => {
    if (b.count !== a.count) {
      return b.count - a.count;
    }
    const aLast = a.lastSeenAt || "";
    const bLast = b.lastSeenAt || "";
    if (bLast !== aLast) {
      return bLast.localeCompare(aLast);
    }
    return a.fingerprint.localeCompare(b.fingerprint);
  });

  const linkageTickets = input.tickets.filter((ticket) => {
    if (rawProduct && ticket.product.trim() !== rawProduct) {
      return false;
    }
    return true;
  });

  const topFingerprints: DigestCrashItem[] = sortedCrashes
    .slice(0, topLimit)
    .map((crash) => {
      const fingerprintKey = crash.fingerprint.trim();
      const productKey = crash.product.trim();
      const openTicketIds =
        fingerprintKey.length === 0
          ? []
          : linkageTickets
              .filter((ticket) => {
                const ticketFp = (ticket.crashFingerprint ?? "").trim();
                return (
                  ticketFp === fingerprintKey &&
                  ticket.product.trim() === productKey &&
                  ticket.status !== "resolved"
                );
              })
              .map((ticket) => scrubPii(ticket.ticketId.trim()));

      return {
        fingerprint: scrubPii(fingerprintKey),
        product: scrubPii(productKey),
        errorName: scrubPii(crash.errorName.trim()),
        message: scrubPii(crash.message.trim()),
        count: crash.count,
        affectedCustomers: crash.affectedCustomers ?? 0,
        latestVersion: scrubPii(crash.latestVersion.trim()),
        os: scrubPii((crash.os || "unknown").trim()),
        lastSeenAt: scrubPii((crash.lastSeenAt || "").trim()),
        openTicketIds,
      };
    });

  const sortedFollowups = [...matchedFollowups].sort((a, b) => {
    const aCreated = a.createdAt || "";
    const bCreated = b.createdAt || "";
    if (aCreated !== bCreated) {
      return aCreated.localeCompare(bCreated);
    }
    return a.followupId.localeCompare(b.followupId);
  });

  const followupItems: DigestFollowupItem[] = sortedFollowups.map(
    (followup) => ({
      followupId: scrubPii(followup.followupId.trim()),
      product: scrubPii(followup.product.trim()),
      version: scrubPii(followup.version.trim()),
      ticketId: scrubPii(followup.ticketId.trim()),
      channel: followup.channel,
      category: followup.category,
      subject: scrubPii(followup.subject.trim()),
      createdAt: scrubPii((followup.createdAt || "").trim()),
    }),
  );

  const windowDays =
    typeof input.windowDays === "number" && input.windowDays > 0
      ? Math.floor(input.windowDays)
      : 7;
  const generatedAt = scrubPii(
    (input.generatedAt || new Date().toISOString()).trim(),
  );

  return {
    generatedAt,
    windowDays,
    product: cleanProduct,
    products,
    tickets: {
      total: totalTickets,
      open,
      resolved,
      autoReplyReady,
      autoReplyHitRate,
      byCategory,
      bySeverity,
    },
    crashes: {
      totalOccurrences,
      uniqueFingerprints: matchedCrashes.length,
      topFingerprints,
    },
    pendingFollowups: {
      total: followupItems.length,
      items: followupItems,
    },
  };
}

/**
 * Formats a `WeeklyDigest` into a crisp, zero-PII Markdown report for solo founders.
 */
export function formatDigestAsMarkdown(digest: WeeklyDigest): string {
  const scopeTitle = digest.product ? digest.product : "All Products";
  const scopeDetail = digest.product
    ? `\`${escapeMarkdownCell(digest.product)}\``
    : digest.products.length > 0
      ? `All products (${digest.products.map((p) => `\`${escapeMarkdownCell(p)}\``).join(", ")})`
      : "All products (none)";

  const lines: string[] = [
    `# Weekly Support & Crash Digest — ${escapeMarkdownCell(scopeTitle)}`,
    "",
    `- **Scope**: ${scopeDetail}`,
    `- **Window**: ${digest.windowDays}d`,
    `- **Generated At**: ${escapeMarkdownCell(digest.generatedAt)}`,
    "",
    "## Support Load",
    "",
    `- **Tickets**: ${digest.tickets.total} total (${digest.tickets.open} open, ${digest.tickets.resolved} resolved)`,
    `- **Auto-Reply Hit Rate (\`auto_reply_ready\`)**: ${digest.tickets.autoReplyHitRate}% (${digest.tickets.autoReplyReady}/${digest.tickets.total})`,
    "",
    "### Breakdown by Category",
    "",
    "| Category | Count |",
    "| :--- | ---: |",
    ...TICKET_CATEGORIES.map(
      (cat) => `| \`${cat}\` | ${digest.tickets.byCategory[cat] ?? 0} |`,
    ),
    "",
    "### Breakdown by Severity",
    "",
    "| Severity | Count |",
    "| :--- | ---: |",
    ...TICKET_SEVERITIES.map(
      (sev) => `| \`${sev}\` | ${digest.tickets.bySeverity[sev] ?? 0} |`,
    ),
    "",
    "## Top Crash Fingerprints",
    "",
    `- **Total Crash Occurrences**: ${digest.crashes.totalOccurrences} across ${digest.crashes.uniqueFingerprints} unique fingerprint(s)`,
    "",
  ];

  if (digest.crashes.topFingerprints.length === 0) {
    lines.push("_No crashes recorded._", "");
  } else {
    lines.push(
      "| Fingerprint | Error | Count | Affected Users | Latest Version | OS | Message | Open Tickets |",
      "| :--- | :--- | ---: | ---: | :--- | :--- | :--- | :--- |",
    );
    for (const crash of digest.crashes.topFingerprints) {
      const openIds = (crash.openTicketIds ?? [])
        .map((id) => `\`${escapeMarkdownCell(id)}\``)
        .join(", ");
      lines.push(
        `| \`${escapeMarkdownCell(crash.fingerprint)}\` | \`${escapeMarkdownCell(crash.errorName)}\` | ${crash.count} | ${crash.affectedCustomers} | \`${escapeMarkdownCell(crash.latestVersion)}\` | ${escapeMarkdownCell(crash.os)} | ${escapeMarkdownCell(crash.message)} | ${openIds || "-"} |`,
      );
    }
    lines.push("");
  }

  lines.push(`## Pending Release Follow-ups (${digest.pendingFollowups.total})`, "");

  if (digest.pendingFollowups.items.length === 0) {
    lines.push("_No pending release follow-ups._");
  } else {
    for (const item of digest.pendingFollowups.items) {
      lines.push(
        `- \`v${escapeMarkdownCell(item.version)}\` · \`${escapeMarkdownCell(item.ticketId)}\` (\`${escapeMarkdownCell(item.channel)}\` / \`${escapeMarkdownCell(item.category)}\`): ${escapeMarkdownCell(item.subject)}`,
      );
    }
  }

  return scrubPii(lines.join("\n"));
}
