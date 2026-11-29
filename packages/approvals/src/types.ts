export interface ApprovalRequest {
  id: string;
  sessionId: string;
  server?: string | undefined;
  tool?: string | undefined;
  method?: string | undefined;
  reason: string;
  requireHuman?: boolean;
  taintIds: string[];
  summary: string;
  details?: Record<string, unknown> | undefined;
  timeoutMs: number;
}

export interface ApprovalDecision {
  remember?: "once" | "always" | "session" | undefined;
  approved: boolean;
  reason: string;
  approver?: string | undefined;
  approvalUrl?: string | undefined;
  approvalFile?: string | undefined;
}

export interface ApprovalProvider {
  requestApproval(request: ApprovalRequest): Promise<ApprovalDecision>;
}

export type ApprovalDefault = "allow" | "deny";
