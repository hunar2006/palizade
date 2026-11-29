import { randomUUID } from "node:crypto";
import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import type { ApprovalDecision, ApprovalDefault, ApprovalProvider, ApprovalRequest } from "./types.js";

export interface TerminalApprovalOptions {
  defaultDecision: ApprovalDefault;
}

export class TerminalApprovalProvider implements ApprovalProvider {
  constructor(private readonly options: TerminalApprovalOptions = { defaultDecision: "deny" }) {}

  async requestApproval(request: ApprovalRequest): Promise<ApprovalDecision> {
    const fallback = request.requireHuman ? "deny" : this.options.defaultDecision;
    if (!process.stdin.isTTY || !process.stdout.isTTY) {
      return {
        approved: fallback === "allow",
        reason: `non-interactive terminal defaulted to ${fallback}`
      };
    }

    const rl = readline.createInterface({ input, output });
    const prompt = formatApprovalPrompt(request);

    try {
      const answer = await withTimeout(rl.question(prompt), request.timeoutMs);
      const normalized = answer.trim().toLowerCase();
      const remember = request.details?.allowAlways === true && normalized === "always" ? "always" : request.details?.allowSession === true && normalized === "session" ? "session" : "once";
      const approved = normalized === "y" || normalized === "yes" || remember !== "once";
      return {
        remember,
        approved,
        reason: approved ? "approved in terminal" : "denied in terminal",
        approver: "terminal"
      };
    } catch {
      return {
        approved: fallback === "allow",
        reason: `approval timed out; defaulted to ${fallback}`
      };
    } finally {
      rl.close();
    }
  }
}

export class StaticApprovalProvider implements ApprovalProvider {
  constructor(private readonly approved: boolean, private readonly reason = "static approval provider") {}

  async requestApproval(request: ApprovalRequest): Promise<ApprovalDecision> {
    if (request.requireHuman && this.approved) return { approved: false, reason: "human approval unavailable", approver: "static" };
    return {
      approved: this.approved,
      reason: this.reason,
      approver: "static"
    };
  }
}

export function createApprovalRequest(input: Omit<ApprovalRequest, "id">): ApprovalRequest {
  return {
    id: `approval_${randomUUID()}`,
    ...input
  };
}

function formatApprovalPrompt(request: ApprovalRequest): string {
  const lines = [
    "",
    "Palizade approval required",
    `Session: ${request.sessionId}`,
    request.server ? `Server: ${request.server}` : undefined,
    request.tool ? `Tool: ${request.tool}` : undefined,
    request.method ? `Method: ${request.method}` : undefined,
    `Reason: ${request.reason}`,
    request.taintIds.length > 0 ? `Taint matches: ${request.taintIds.length}` : undefined,
    `Summary: ${request.summary}`,
    typeof request.details?.diff === "string" ? request.details.diff : undefined,
    request.details?.allowSession === true ? "Type session to trust this destination for this session." : undefined,
    request.details?.allowAlways === true ? "Allow once [y], allow always [always], or deny [N]? " : "Allow this operation? [y/N] "
  ].filter(Boolean);
  return `${lines.join("\n")}`;
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timeout: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timeout = setTimeout(() => reject(new Error("approval timed out")), timeoutMs);
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timeout) {
      clearTimeout(timeout);
    }
  }
}
