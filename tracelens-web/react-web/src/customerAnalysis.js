import { analysisDelivery } from "./analysis.js";

// The customer multi-host pilot reuses the stage 5 replica/profile delivery headers.
export { analysisDelivery };

export function customerAnalysisMode(mode) {
  return mode === "fusion" || mode === "agent";
}

export function customerAnalysisPolicy(data) {
  if (data?.customerAnalysis !== true) return null;
  if (data?.analysisProfile !== "candidate" && data?.analysisProfile !== "compatibility") return null;
  return { writable: data.analysisProfile === "candidate", replica: data.analysisReplica };
}

export function customerAnalysisId(value) {
  return Number.isSafeInteger(value) && value > 0;
}

// Revoked history stays listed as metadata so an operator can see it still exists, but its
// detail endpoint re-authorizes the saved members and answers 403.
export function customerHistoryRow(row) {
  const revoked = !row || row.readable === false;
  return { openable: !revoked, revokedLabel: revoked ? "成员已变更" : null };
}
