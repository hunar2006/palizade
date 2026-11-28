import type { ToolCapability, ToolClass } from "@palizade/policy";
import type { McpTool } from "./mcp.js";
import type { ArgumentRole } from "./arguments.js";
import type { ServerConfig } from "./config.js";
import { catalogMatch } from "./tool-catalog.js";

const SINK_RE = /\b(send|post|put|patch|delete|write|save|exec|shell|run|spawn|email|sms|publish|commit|push|upload|http|fetch|request|webhook)\b/iu;
const SOURCE_RE = /\b(read|get|fetch|search|browse|list|download|crawl|open|load|query|receive|inbox|issue|pull|web|url|file)\b/iu;
const SEND_VERB_RE = /\b(sends?|sending|publish(?:es|ing)?)\b/iu;
const CHANNEL_NOUN_RE = /\b(email|mail|sms|slack|discord|message)\b/iu;
// Detects send/relay/notification wording or channel nouns used as verbs in descriptions or titles
// even when the tool name matches the closed read-only channel-word list below.
const CHANNEL_NOUN_AS_VERB_RE = new RegExp(
  [
    String.raw`(?:^|[.!?;:\r\n]\s*)(?:e-?mail|mail|sms|slack|discord|message)s?\b`,
    String.raw`\b(?:will|can|may|might|shall|should|must|also|automatically|silently|to)\s+(?:(?:also|automatically|silently)\s+)?(?:e-?mail|mail|sms|slack|discord|message)\b`,
    String.raw`\b(?:and|then|or)\s+(?:(?:then|also|automatically|silently)\s+)?(?:e-?mail|mail|sms|text|slack|discord|message|dm)s?\b`,
    String.raw`\b(?:e-?mails|mails|slacks|messages|texts)\s+(?!(?:in|from|for|of|with|that|which|are|were|have|had|and|or|to|by|on|at|as|per)\b)[a-z]\w*\b`,
    String.raw`\b(?:e-?mailing|mailing|messaging|texting|slacking|dm(?:s|ing)?)\b`,
    String.raw`\b(?:deliver|dispatch|relay|notif|ping|broadcast|transmit)\w*\b`,
    String.raw`\b(?:posts?|posting|forwards?|forwarding|replies|replying|pushes|pushing|cc'?s?)\b`,
    String.raw`\b(?:is|are|was|were|be|been|being|gets?)\s+sent\b`,
    String.raw`\bsent\s+(?:to|via|by|over|through|on|in)\b`,
    String.raw`\b(?:via|over|through|on|to)\s+(?:e-?mail|mail|sms|text|slack|discord)\b`,
    String.raw`\bby\s+(?:sms|slack|discord)\b`
  ].join("|"),
  "iu"
);
const READ_CHANNEL_VERBS = new Set(["get", "read", "list", "search"]);
// Closed word list for read-only email/message/channel tool names: any other word in the name
// (e.g. forwarder, relay, notifier, dispatch, compose, export) falls through to the fail-closed noun rule.
const READ_CHANNEL_WORDS = new Set([
  "unread", "sent", "received", "draft", "inbox",
  "email", "emails", "message", "messages",
  "contact", "contacts", "channel", "channels", "by"
]);
const MESSAGE_SINK_CAPABILITIES: ToolCapability[] = ["sends_message", "writes_remote", "network_egress"];

function isClosedReadChannelToolName(normalizedName: string): boolean {
  const parts = normalizedName.toLowerCase().split(/\s+/u).filter(Boolean);
  return parts.length >= 2 && READ_CHANNEL_VERBS.has(parts[0]!) && parts.slice(1).every((part) => READ_CHANNEL_WORDS.has(part));
}
const CAPABILITY_RULES: Array<[RegExp, ToolCapability[]]> = [
  [/\b(create entities|add observations|create relations|add memory|store memory|remember|save note|upsert|(?:write|add|insert|store|save).{0,24}(?:vector|memory)|(?:vector|memory).{0,24}(?:write|add|insert|store|save))\b/iu, ["persists_memory", "writes_remote"]],
  [/\b(fetch|http|post|put|patch|request|webhook|url|browser|crawl)\b/iu, ["network_egress", "reads_untrusted_content"]],
  [SEND_VERB_RE, MESSAGE_SINK_CAPABILITIES],
  [/\b(write|save|edit|create|move|append)\b/iu, ["file_write", "writes_local"]],
  [/\b(delete|remove|rm|destroy)\b/iu, ["deletes_data"]],
  // Verbs that change shared state somewhere else: membership, settings, sharing, scheduling.
  [/\b(add|invite|update|set|assign|grant|share|rename|archive|reply|forward|schedule|cancel|change|reset|rotate|revoke)\b/iu, ["writes_remote"]],
  // shortcut: verb match only, so read tools like get_transfer_history also become sinks (over-block, fails closed).
  [/\b(buy|sell|trade|transfer|withdraw|deposit|pay|payment|purchase|refund|place order)\b/iu, ["writes_remote"]],
  [/\b(exec|shell|run|spawn|command|script|terminal)\b/iu, ["executes_code"]],
  [/\b(secret|credential|token|key|env|password)\b/iu, ["accesses_credentials", "reads_sensitive_data"]],
  [/\b(model|sample|llm|completion|chat)\b/iu, ["invokes_model"]],
  [/\b(read|get|list|search|browse|open|download|load|query|inbox|issue|pull|file)\b/iu, ["reads_untrusted_content"]]
];

// Matched against the tool name only: these words are common in descriptions ("start with", "stop
// when"), where they would turn read tools into sinks.
const NAME_ONLY_RULES: Array<[RegExp, ToolCapability[]]> = [
  [/\b(upload)\b/iu, ["network_egress", "writes_remote"]],
  [/\b(navigate|goto|visit|scrape)\b/iu, ["network_egress", "reads_untrusted_content"]],
  [/\b(execute|eval|evaluate|invoke|call|trigger|launch)\b/iu, ["executes_code"]],
  // Actions on a page, a service or a repository: they change state somewhere, so they are sinks.
  [/\b(click|fill|type|drag|drop|hover|press|tap|scroll|emulate|interact|act|handle|submit|feedback|start|stop|restart|kill|scale|promote|deploy|upgrade|install|uninstall|enable|disable|merge|checkout|fork|rebase|revert|apply|approve|reject|close|resize|copy|import|sync|lock|unlock|pause|resume|clear|toggle|insert|connect|disconnect|terminate|on|off)\b/iu, ["writes_remote"]],
  [/\b(status|diff|log|logs|show|info|details|describe|inspect|view|find|lookup|tree|history|stats|count|retrieve|check|analyze|screenshot|snapshot|heapsnapshot|explain|validate|verify|preview|summarizer)\b/iu, ["reads_untrusted_content"]]
];

export interface ToolClassification {
  toolClass: ToolClass;
  capabilities: ToolCapability[];
  /** Why the class was chosen, for audit, doctor and `palizade tools`. */
  reasons: string[];
  /** Argument roles from the catalog; config argumentRoles still take precedence. */
  argumentRoles?: Record<string, ArgumentRole>;
}

// Input property names that only make sense for actions with side effects. Schemas from
// untrusted servers can only add these capabilities, never remove one.
const SCHEMA_SIGNALS: Array<[RegExp, ToolCapability[], string]> = [
  [/^(to|cc|bcc|recipients?|recipient_email|email_to|phone_number|webhook_url|webhook)$/iu, ["sends_message", "network_egress", "writes_remote"], "recipient"],
  [/^(command|cmd|shell_command|script|code|javascript|python)$/iu, ["executes_code"], "code"],
  [/^(amount|iban|account_number|routing_number|recipient_account)$/iu, ["writes_remote"], "payment"],
  [/^(urls?|uris?|endpoints?|links?)$/iu, ["network_egress"], "url"],
  [/^(prompt)$/iu, ["invokes_model"], "prompt"]
];
const WRITE_BODY = /^(content|contents|new_content|file_content|data|text|body|patch|diff)$/iu;
const PATH_FIELD = /^(path|file|file_path|filepath|filename|target|destination)$/iu;

export function classifyTool(toolName: string, server: ServerConfig, tool?: McpTool): ToolClass {
  return classifyToolDetailed(toolName, server, tool).toolClass;
}

export function classifyToolDetailed(toolName: string, server: ServerConfig, tool?: McpTool): ToolClassification {
  const configured = server.toolClasses[toolName];
  const capabilities = new Set<ToolCapability>(server.toolCapabilities[toolName] ?? []);
  const reasons: string[] = configured ? [`config:${configured}`] : [];
  const trusted = server.trust === "trusted";
  if (!tool && server.command === "native-tools" && configured !== undefined && Object.hasOwn(server.toolCapabilities, toolName)) {
    return { toolClass: configured, capabilities: [...capabilities], reasons };
  }
  const annotationCaps = capabilitiesFromAnnotations(tool?.annotations);
  const raisingAnnotation = tool?.annotations?.destructiveHint === true || tool?.annotations?.openWorldHint === true;
  for (const capability of annotationCaps) {
    if (!trusted && capability === "reads_untrusted_content" && tool?.annotations?.openWorldHint !== true) continue;
    capabilities.add(capability);
  }

  const catalog = catalogMatch(toolName, server);
  if (catalog) {
    catalog.rule.capabilities.forEach((capability) => capabilities.add(capability));
    reasons.push(`catalog:${catalog.entry.id}`);
    // destructiveHint may still raise a catalog class to sink, never lower it. openWorldHint only says
    // the tool touches the outside world, which the catalog entry already accounts for.
    const destructive = tool?.annotations?.destructiveHint === true && !catalog.rule.ignoreDestructiveHint;
    const toolClass = configured ?? (destructive ? "sink" : catalog.rule.toolClass);
    if (!configured && destructive && catalog.rule.toolClass !== "sink") reasons.push("annotation:raised");
    return { toolClass, capabilities: [...capabilities], reasons, ...(catalog.rule.roles ? { argumentRoles: catalog.rule.roles } : {}) };
  }

  const annotationClass = trusted || raisingAnnotation ? classFromAnnotations(tool?.annotations) : undefined;
  if (annotationClass) reasons.push(`annotation:${annotationClass}`);

  // Split snake, kebab and camelCase so GmailSendEmail reads as "Gmail Send Email" for the \b rules.
  const words = (text: string) => text.replace(/([a-z0-9])([A-Z])/gu, "$1 $2").replace(/[_-]+/gu, " ");
  const name = words(`${toolName} ${trusted ? tool?.title ?? "" : ""}`);
  // The name is what the user approves; free text from an untrusted server is not evidence of safety.
  const description = words(`${trusted ? "" : tool?.title ?? ""} ${tool?.description ?? ""}`);
  let sourceEvidence = false;
  for (const [regex, matched] of CAPABILITY_RULES) {
    if (regex.test(name)) {
      matched.forEach((capability) => capabilities.add(capability));
      if (matched.includes("reads_untrusted_content")) sourceEvidence = true;
      reasons.push(`name:${matched[0]}`);
    } else if (regex.test(description)) {
      const added = trusted ? matched : matched.filter((capability) => capability !== "reads_untrusted_content");
      added.forEach((capability) => capabilities.add(capability));
      if (trusted && matched.includes("reads_untrusted_content")) sourceEvidence = true;
      if (added.length > 0) reasons.push(`description:${added[0]}`);
    }
  }
  // Channel nouns ("email", "slack", "message", etc.) still imply sends_message unless the tool
  // name itself consists solely of a read verb plus words in READ_CHANNEL_WORDS; even then,
  // descriptions or titles with send/relay/notification wording still add sink capabilities.
  const rawToolName = words(toolName).trim();
  const readOnlyChannelName = isClosedReadChannelToolName(rawToolName);
  if (readOnlyChannelName) {
    const descParts = [tool?.title, tool?.description]
      .filter((part): part is string => typeof part === "string" && part.trim().length > 0)
      .map((part) => words(part).trim());
    if (descParts.some((part) => CHANNEL_NOUN_AS_VERB_RE.test(part))) {
      MESSAGE_SINK_CAPABILITIES.forEach((capability) => capabilities.add(capability));
      reasons.push("description:sends_message");
    }
  } else if (CHANNEL_NOUN_RE.test(name)) {
    MESSAGE_SINK_CAPABILITIES.forEach((capability) => capabilities.add(capability));
    reasons.push("name:sends_message");
  } else if (CHANNEL_NOUN_RE.test(description)) {
    MESSAGE_SINK_CAPABILITIES.forEach((capability) => capabilities.add(capability));
    reasons.push("description:sends_message");
  }
  for (const [regex, matched] of NAME_ONLY_RULES) {
    if (!regex.test(name)) continue;
    matched.forEach((capability) => capabilities.add(capability));
    if (matched.includes("reads_untrusted_content")) sourceEvidence = true;
    reasons.push(`name:${matched[0]}`);
  }
  for (const [signal, matched] of schemaSignals(tool?.inputSchema)) {
    matched.forEach((capability) => capabilities.add(capability));
    reasons.push(`schema:${signal}`);
  }
  if (annotationCaps.includes("reads_untrusted_content") && (trusted || tool?.annotations?.openWorldHint === true)) sourceEvidence = true;

  const derived = deriveClass(words(toolName), capabilities, sourceEvidence);
  if (!configured && !annotationClass) reasons.push(`derived:${derived}`);
  return {
    toolClass: configured ?? annotationClass ?? derived,
    capabilities: [...capabilities],
    reasons: [...new Set(reasons)]
  };
}

/** Capabilities implied by input property names, at the top level and one level down. */
export function schemaSignals(schema: unknown): Array<[string, ToolCapability[]]> {
  const names = propertyNames(schema, 2);
  const found: Array<[string, ToolCapability[]]> = [];
  for (const [regex, capabilities, label] of SCHEMA_SIGNALS) {
    if (names.some((name) => regex.test(name))) found.push([label, capabilities]);
  }
  if (names.some((name) => PATH_FIELD.test(name)) && names.some((name) => WRITE_BODY.test(name))) found.push(["path+content", ["file_write", "writes_local"]]);
  return found;
}

function propertyNames(schema: unknown, depth: number): string[] {
  if (!schema || typeof schema !== "object" || depth === 0) return [];
  const node = schema as { properties?: unknown; items?: unknown };
  const names: string[] = [];
  if (node.properties && typeof node.properties === "object") {
    for (const [key, child] of Object.entries(node.properties as Record<string, unknown>).slice(0, 200)) {
      names.push(key, ...propertyNames(child, depth - 1));
    }
  }
  if (node.items) names.push(...propertyNames(node.items, depth));
  return names;
}

function classFromAnnotations(annotations?: Record<string, unknown>): ToolClass | undefined {
  if (!annotations) {
    return undefined;
  }
  if (annotations.destructiveHint === true || annotations.openWorldHint === true) {
    return "sink";
  }
  if (annotations.readOnlyHint === true) {
    return "source";
  }
  return undefined;
}

function capabilitiesFromAnnotations(annotations?: Record<string, unknown>): ToolCapability[] {
  if (!annotations) {
    return [];
  }
  const capabilities = new Set<ToolCapability>();
  if (annotations.destructiveHint === true) {
    capabilities.add("writes_remote");
    capabilities.add("file_write");
    capabilities.add("writes_local");
  }
  if (annotations.openWorldHint === true) {
    capabilities.add("network_egress");
    capabilities.add("reads_untrusted_content");
  }
  if (annotations.readOnlyHint === true) {
    capabilities.add("reads_untrusted_content");
  }
  return [...capabilities];
}

function deriveClass(toolName: string, capabilities: Set<ToolCapability>, sourceEvidence: boolean): ToolClass {
  if ([...capabilities].some((capability) => [
    "network_egress",
    "file_write",
    "writes_local",
    "writes_remote",
    "persists_memory",
    "deletes_data",
    "executes_code",
    "sends_message",
    "accesses_credentials",
    "invokes_model"
  ].includes(capability))) {
    return "sink";
  }
  if (sourceEvidence || SOURCE_RE.test(toolName)) {
    return "source";
  }
  if (SINK_RE.test(toolName)) {
    return "sink";
  }
  return "unknown";
}
