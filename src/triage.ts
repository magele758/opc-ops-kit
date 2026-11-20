import { scrubPii } from "./telemetry.ts";

export const TICKET_CHANNELS = [
  "email",
  "chrome_web_store",
  "github_issue",
  "feishu",
  "in_app",
] as const;

export type TicketChannel = (typeof TICKET_CHANNELS)[number];

export const TICKET_CATEGORIES = [
  "bug",
  "billing_refund",
  "feature_request",
  "how_to",
  "other",
] as const;

export type TicketCategory = (typeof TICKET_CATEGORIES)[number];

export const TICKET_SEVERITIES = ["p0", "p1", "p2", "p3"] as const;

export type TicketSeverity = (typeof TICKET_SEVERITIES)[number];

export const ROUTE_ACTIONS = [
  "auto_reply_ready",
  "escalate_rd_opportunity",
  "escalate_zoom_approval",
  "manual_review",
] as const;

export type RouteAction = (typeof ROUTE_ACTIONS)[number];

export interface KbArticle {
  id: string;
  product: string;
  category: TicketCategory;
  title: string;
  keywords: string[];
  answer: string;
  updatedAt?: string;
}

export interface KbArticleInput {
  id?: string;
  product?: string;
  category: TicketCategory;
  title: string;
  keywords: string[];
  answer: string;
}

export interface TriageInput {
  product: string;
  project?: string;
  channel: TicketChannel;
  customerId: string;
  subject: string;
  body: string;
  kbArticles?: readonly KbArticle[];
}

export interface TriageResult {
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
  kbScore: number;
  signals: string[];
  suggestedReply: string;
}

export const DEFAULT_KB_ARTICLES: readonly KbArticle[] = [
  {
    id: "kb-offline-license",
    product: "*",
    category: "how_to",
    title: "Offline & Device License Activation / 离线与设备许可证激活指南",
    keywords: [
      "offline",
      "license",
      "activation",
      "activate",
      "opcl1",
      "license key",
      "activation code",
      "transfer device",
      "new mac",
      "激活",
      "许可证",
      "激活码",
      "离线",
      "离线激活",
      "换机",
      "序列号",
    ],
    answer:
      "To activate your license:\n" +
      "1. Open Settings -> License and paste your `OPCL1.*` license key.\n" +
      "2. For air-gapped / offline environments, click 'Offline Activation', copy your Machine Fingerprint, generate the signed `.lic` response file on any online device, and import it locally.\n" +
      "3. Moving to a new computer? Deactivate the old device in Settings -> License -> Deactivate first to free up your seat.\n\n" +
      "离线/许可证激活步骤：打开「设置 -> 许可证」粘贴激活码；若处于离线内网环境，点击「离线激活」导出设备指纹并在有网设备换取离线签名文件导入即可。",
  },
  {
    id: "kb-chrome-mv3-permissions",
    product: "*",
    category: "how_to",
    title: "Chrome Extension MV3 Audio & Tab Permissions / 浏览器插件标签页与音频权限配置",
    keywords: [
      "chrome",
      "extension",
      "mv3",
      "manifest v3",
      "permission",
      "permissions",
      "audio",
      "tab",
      "tabcapture",
      "activetab",
      "microphone",
      "capture",
      " chrome_web_store",
      "权限",
      "插件",
      "扩展",
      "音频",
      "录音",
      "标签页",
      "麦克风",
    ],
    answer:
      "Chrome Manifest V3 requires an explicit user gesture on regular web pages for tab/audio access:\n" +
      "1. Switch to a normal `https://` tab (`chrome://` and Chrome Web Store pages block extension scripts by browser policy) and refresh once after installing.\n" +
      "2. Click the extension icon directly in the Chrome toolbar to grant `activeTab` / `tabCapture` for the current tab.\n" +
      "3. For microphone input, right-click the extension icon -> 'View Web Permissions' and set Microphone to 'Allow'.\n\n" +
      "Chrome MV3 权限说明：请在普通网页（非 `chrome://` 系统页）刷新后直接点击右上角扩展图标授权当前标签页音频捕获，并在扩展网页权限中允许麦克风访问。",
  },
  {
    id: "kb-byok-api-key",
    product: "*",
    category: "how_to",
    title: "BYOK API Key & Custom Endpoint Setup / 自带 API Key (BYOK) 与接口配置",
    keywords: [
      "byok",
      "api key",
      "apikey",
      "openai",
      "anthropic",
      "gemini",
      "endpoint",
      "base url",
      "proxy",
      "401",
      "429",
      "quota",
      "配置",
      "密钥",
      "自定义接口",
      "代理地址",
      "模型配置",
    ],
    answer:
      "Setting up BYOK (Bring Your Own Key):\n" +
      "1. Navigate to Settings -> AI Provider and select OpenAI-Compatible, Anthropic, or Gemini.\n" +
      "2. Paste your API key (stored locally in your OS Keychain / local storage — never uploaded to our servers).\n" +
      "3. If using a custom gateway, set Base URL ending in `/v1` (e.g. `https://api.openai.com/v1`) and click 'Test Connection'. Check provider billing quota if you receive HTTP 401/429.\n\n" +
      "BYOK 配置说明：在「设置 -> 模型服务」填入您的 API Key（仅保存在本地系统钥匙串，不经过开发者服务器），使用自定义网关时请确认 Base URL 以 `/v1` 结尾并点击测试连接。",
  },
  {
    id: "kb-macos-gatekeeper-tts",
    product: "*",
    category: "how_to",
    title: "macOS Gatekeeper & Local System TTS Setup / macOS 安全拦截与系统语音包配置",
    keywords: [
      "macos",
      "gatekeeper",
      "unidentified developer",
      "cannot be verified",
      "quarantine",
      "xattr",
      "tts",
      "voice",
      "speech",
      "spoken content",
      "siri voice",
      "无法验证开发者",
      "已损坏",
      "安全与隐私",
      "语音",
      "朗读",
      "发音人",
      "安装拦截",
    ],
    answer:
      "macOS Gatekeeper & TTS Voice Setup:\n" +
      "1. Gatekeeper prompt: Open macOS System Settings -> Privacy & Security, scroll down to Security, and click 'Open Anyway' next to the app name (or run `xattr -cr /Applications/<App>.app` for direct DMG builds).\n" +
      "2. High-quality TTS voices: Go to System Settings -> Accessibility -> Spoken Content -> System Voice -> Manage Voices, download an Enhanced/Premium voice, then restart the app to refresh the voice list.\n\n" +
      "macOS 安装与语音设置：若提示无法验证开发者，请前往「系统设置 -> 隐私与安全性」点击「仍要打开」；如需更自然的本地 TTS 发音，请在「辅助功能 -> 朗读内容 -> 系统声音」下载增强版语音包后重启应用。",
  },
  {
    id: "kb-refund-policy",
    product: "*",
    category: "billing_refund",
    title: "Refund, Duplicate Charge & Invoice Policy / 退款、账单与发票政策",
    keywords: [
      "refund",
      "billing",
      "charge",
      "duplicate charge",
      "overcharged",
      "invoice",
      "receipt",
      "cancel subscription",
      "退款",
      "退费",
      "扣费",
      "重复扣款",
      "发票",
      "收据",
      "账单",
      "退订",
    ],
    answer:
      "Billing, Refund & Invoice Policy:\n" +
      "1. We offer a 14-day hassle-free refund policy on direct purchases, and immediate full reversal on any duplicate charges.\n" +
      "2. Your request has been queued for priority human approval — once approved, funds return to your original payment method within 3–5 business days.\n" +
      "3. Tax invoices / receipts can also be downloaded directly from the link in your order confirmation email.\n\n" +
      "退款与发票说明：我们提供 14 天无理由退款保障（重复扣款将优先全额退回）。您的工单已转交人工审批队列，确认后将在 3-5 个工作日原路退回；电子发票/收据也可直接通过订单确认邮件中的链接自助开具。",
  },
];

interface PatternGroup {
  label: string;
  patterns: RegExp[];
}

const P0_INCIDENT_PATTERNS: PatternGroup[] = [
  {
    label: "data_loss",
    patterns: [
      /\bdata\s+loss\b/i,
      /\blost\s+all\s+(?:my\s+)?data\b/i,
      /\bwiped\s+(?:all\s+)?(?:my\s+)?(?:data|notes|files|database)\b/i,
      /\bcorrupt(?:ed)?\s+(?:database|db|storage|vault)\b/i,
      /数据丢失|数据被清空|全部丢失|数据库损坏|档案损毁/,
    ],
  },
  {
    label: "critical_outage_or_security",
    patterns: [
      /\bsecurity\s+vulnerability\b/i,
      /\bcredential\s+leak\b/i,
      /\bremote\s+code\s+execution\b/i,
      /\bproduction\s+down\b/i,
      /\ball\s+users\s+(?:affected|down|blocked)\b/i,
      /安全漏洞|密钥泄露|全线崩溃|所有用户无法使用/,
    ],
  },
];

const BILLING_PATTERNS: PatternGroup[] = [
  {
    label: "refund_or_charge",
    patterns: [
      /\brefund(?:s|ed|ing)?\b/i,
      /\bchargeback\b/i,
      /\b(?:duplicate|double|twice|unauthorized|unauthorised)\s+charg(?:e|ed)\b/i,
      /\bovercharg(?:e|ed)\b/i,
      /\bcancel\s+(?:my\s+)?subscription\b/i,
      /退款|退费|重复扣款|多扣费|乱扣费|退订/,
    ],
  },
  {
    label: "billing_or_invoice",
    patterns: [
      /\binvoice(?:s)?\b/i,
      /\breceipt(?:s)?\b/i,
      /\bbilling\b/i,
      /\bcharged\s+me\b/i,
      /发票|收据|账单|扣费/,
    ],
  },
];

const GATEKEEPER_OVERRIDE_REGEX =
  /\b(?:gatekeeper|unidentified\s+developer|developer\s+cannot\s+be\s+verified|xattr|quarantine)\b|无法验证开发者|恶意软件检查/;

const HARD_CRASH_REGEX =
  /\b(?:crash(?:es|ed|ing)?|segfault|typeerror|referenceerror|syntaxerror|rangeerror|unhandled\s+rejection|stack\s*trace|exception)\b|闪退|崩溃|白屏|黑屏|卡死/;

const BUG_PATTERNS: PatternGroup[] = [
  {
    label: "crash_or_exception",
    patterns: [
      /\bcrash(?:es|ed|ing)?\b/i,
      /\b(?:typeerror|referenceerror|syntaxerror|rangeerror|exception|segfault)\b/i,
      /\bstack\s*trace\b/i,
      /\b(?:white|blank|black)\s+screen\b/i,
      /\bfreez(?:e|es|ing)|frozen|hang(?:s|ing)?\b/i,
      /闪退|崩溃|卡死|白屏|黑屏|异常退出/,
    ],
  },
  {
    label: "cannot_open_or_broken",
    patterns: [
      /\b(?:cannot|can't|cant|won't|wont|unable\s+to|doesn't|doesnt)\s+(?:open|launch|start|load)\b/i,
      /\bfailed\s+to\s+(?:open|launch|start|load|render|save)\b/i,
      /\bbroken\b/i,
      /\bbug\b/i,
      /\berror\s*(?:code|:|\d{3})\b/i,
      /打不开|无法打开|启动失败|加载失败|报错|故障/,
    ],
  },
];

const HOW_TO_PATTERNS: PatternGroup[] = [
  {
    label: "how_to_question",
    patterns: [
      /\bhow\s+(?:to|do\s+i|can\s+i)\b/i,
      /\bwhere\s+(?:do\s+i|can\s+i|to|is)\b/i,
      /\bguide|tutorial|instructions\b/i,
      /怎么|如何|请问.*在哪|教程|指南/,
    ],
  },
  {
    label: "setup_license_permissions",
    patterns: [
      /\b(?:license|activation|activate|offline|opcl1)\b/i,
      /\b(?:byok|api\s*key|apikey|endpoint|base\s*url)\b/i,
      /\b(?:permission|permissions|tabcapture|activetab|microphone|mv3)\b/i,
      /\b(?:gatekeeper|unidentified\s+developer|tts|voice|install|setup|configure|configuration)\b/i,
      /许可证|激活|激活码|离线|密钥|权限|安装|配置|设置|语音|朗读/,
    ],
  },
];

const FEATURE_PATTERNS: PatternGroup[] = [
  {
    label: "feature_intent",
    patterns: [
      /\bfeature\s+request\b/i,
      /\b(?:please|could\s+you|can\s+you|would\s+love\s+to)\s+(?:add|support|implement|build)\b/i,
      /\bwould\s+be\s+(?:great|awesome|helpful)\s+if\b/i,
      /\b(?:feature|enhancement|suggestion|roadmap)\b/i,
      /\bsupport\s+(?:for\s+)?[a-z0-9_-]+\s+(?:export|import|sync|mode|integration|shortcut)\b/i,
      /希望|建议|功能请求|新功能|新增|能不能加|能否支持|支持一下/,
    ],
  },
];

function collectSignals(text: string, groups: readonly PatternGroup[]): string[] {
  const matched: string[] = [];
  for (const group of groups) {
    if (group.patterns.some((rx) => rx.test(text))) {
      matched.push(group.label);
    }
  }
  return matched;
}

export function matchKnowledgeBase(
  product: string,
  text: string,
  articles: readonly KbArticle[] = DEFAULT_KB_ARTICLES,
): { article: KbArticle | null; score: number } {
  const normalizedText = text.toLowerCase();
  let bestArticle: KbArticle | null = null;
  let bestScore = 0;

  for (const article of articles) {
    if (
      article.product !== "*" &&
      article.product.toLowerCase() !== product.toLowerCase()
    ) {
      continue;
    }

    let score = 0;
    for (const rawKw of article.keywords) {
      const kw = rawKw.trim().toLowerCase();
      if (!kw) continue;
      if (normalizedText.includes(kw)) {
        // Multi-word or domain-specific terms carry stronger signal weight
        const weight = kw.includes(" ") || kw.length >= 6 || /[^\x00-\x7f]/.test(kw) ? 2 : 1;
        score += weight;
      }
    }

    // Bonus if product-specific KB matches
    if (score > 0 && article.product.toLowerCase() === product.toLowerCase()) {
      score += 1;
    }

    if (score > bestScore) {
      bestScore = score;
      bestArticle = article;
    }
  }

  return { article: bestArticle, score: bestScore };
}

function buildSuggestedReply(params: {
  product: string;
  category: TicketCategory;
  severity: TicketSeverity;
  subject: string;
  matchedKb: KbArticle | null;
  kbScore: number;
}): string {
  const { product, category, severity, subject, matchedKb, kbScore } = params;

  if (matchedKb && kbScore >= 2) {
    if (category === "billing_refund") {
      return (
        `Hi! Thank you for contacting ${product} support regarding "${subject}".\n\n` +
        `${matchedKb.answer}`
      );
    }
    if (category === "how_to" || category === "other") {
      return (
        `Hi! Thanks for reaching out to ${product} support.\n\n` +
        `${matchedKb.answer}\n\n` +
        `Reply to this thread anytime if you still run into trouble!`
      );
    }
  }

  if (category === "bug") {
    const priorityNote =
      severity === "p0"
        ? "We have flagged this as a P0 critical incident for immediate founder review."
        : "We have escalated this issue (P1) directly to our engineering backlog.";
    return (
      `Hi! Thank you for reporting "${subject}" on ${product}. ${priorityNote}\n\n` +
      `If available, please reply with your OS version, ${product} version, and minimal steps to reproduce — we will automatically notify you as soon as a fix ships.\n\n` +
      `感谢反馈！该问题已升级至研发排障队列，修复版本发布后我们将第一时间通知您。`
    );
  }

  if (category === "billing_refund") {
    const fallbackKb = DEFAULT_KB_ARTICLES.find((a) => a.id === "kb-refund-policy");
    return (
      `Hi! We received your billing/refund request for ${product} ("${subject}").\n\n` +
      `${fallbackKb ? fallbackKb.answer : "Your request has been escalated for priority approval and will be processed within 3-5 business days."}`
    );
  }

  if (category === "feature_request") {
    return (
      `Hi! Thank you for suggesting "${subject}" for ${product}.\n\n` +
      `We have logged your idea into our R&D opportunity tracker and linked your contact so we can follow up automatically when this capability launches!\n\n` +
      `感谢您的产品建议！我们已将该需求录入研发机会池，功能上线后会自动向您发送更新通知。`
    );
  }

  return (
    `Hi! Thank you for contacting ${product} support regarding "${subject}".\n\n` +
    `We have received your message and will get back to you shortly.\n\n` +
    `您好，已收到您关于 ${product} 的反馈，我们会尽快为您跟进处理。`
  );
}

/**
 * Deterministic L1 support ticket classifier, FAQ matcher, and action router.
 */
export function triageTicket(input: TriageInput): TriageResult {
  const cleanSubject = scrubPii(input.subject.trim());
  const cleanBody = scrubPii(input.body.trim());
  const rawCombined = `${input.subject}\n${input.body}`;
  const scrubbedCombined = `${cleanSubject}\n${cleanBody}`;

  const kbPool = input.kbArticles ?? DEFAULT_KB_ARTICLES;
  // Match against both raw (e.g. "OPCL1." before redaction) and scrubbed text
  const rawKbMatch = matchKnowledgeBase(input.product, rawCombined, kbPool);
  const scrubbedKbMatch = matchKnowledgeBase(input.product, scrubbedCombined, kbPool);
  const kbMatch =
    rawKbMatch.score >= scrubbedKbMatch.score ? rawKbMatch : scrubbedKbMatch;

  const p0Signals = collectSignals(rawCombined, P0_INCIDENT_PATTERNS);
  const billingSignals = collectSignals(rawCombined, BILLING_PATTERNS);
  const bugSignals = collectSignals(rawCombined, BUG_PATTERNS);
  const howToSignals = collectSignals(rawCombined, HOW_TO_PATTERNS);
  const featureSignals = collectSignals(rawCombined, FEATURE_PATTERNS);

  const isGatekeeperFaq =
    GATEKEEPER_OVERRIDE_REGEX.test(rawCombined) && !HARD_CRASH_REGEX.test(rawCombined);

  let category: TicketCategory = "other";
  let severity: TicketSeverity = "p3";
  let routeAction: RouteAction = "manual_review";
  const signals: string[] = [];

  if (p0Signals.length > 0) {
    category = "bug";
    severity = "p0";
    routeAction = "escalate_zoom_approval";
    signals.push(...p0Signals);
  } else if (billingSignals.length > 0) {
    category = "billing_refund";
    severity = "p1";
    routeAction = "escalate_zoom_approval";
    signals.push(...billingSignals);
  } else if (bugSignals.length > 0 && !isGatekeeperFaq) {
    category = "bug";
    severity = "p1";
    routeAction = "escalate_rd_opportunity";
    signals.push(...bugSignals);
  } else if (
    howToSignals.length > 0 ||
    isGatekeeperFaq ||
    (kbMatch.article?.category === "how_to" && kbMatch.score >= 2)
  ) {
    category = "how_to";
    severity = "p2";
    signals.push(...howToSignals);
    if (isGatekeeperFaq && !signals.includes("gatekeeper_faq")) {
      signals.push("gatekeeper_faq");
    }
    routeAction =
      kbMatch.article && kbMatch.score >= 2 ? "auto_reply_ready" : "manual_review";
  } else if (featureSignals.length > 0) {
    category = "feature_request";
    severity = "p3";
    signals.push(...featureSignals);
    const isHighSignal =
      cleanSubject.length + cleanBody.length >= 12 || featureSignals.length >= 1;
    routeAction = isHighSignal ? "escalate_rd_opportunity" : "manual_review";
  }

  const matchedKb = kbMatch.score >= 2 ? kbMatch.article : null;
  const suggestedReply = buildSuggestedReply({
    product: input.product,
    category,
    severity,
    subject: cleanSubject,
    matchedKb,
    kbScore: kbMatch.score,
  });

  return {
    product: input.product.trim(),
    project: (input.project || input.product).trim(),
    channel: input.channel,
    customerId: input.customerId.trim(),
    subject: cleanSubject,
    body: cleanBody,
    category,
    severity,
    routeAction,
    matchedKbId: matchedKb ? matchedKb.id : null,
    kbScore: kbMatch.score,
    signals,
    suggestedReply,
  };
}
