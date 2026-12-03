export function analysisPolicy(data) {
  if (data?.analysisProfile !== "candidate" && data?.analysisProfile !== "compatibility") return null;
  return { writable: data.analysisProfile === "candidate", replica: data.analysisReplica };
}

export function analysisBatchId(value) {
  return typeof value === "string" && /^[a-z\d-]{1,64}$/i.test(value);
}

export function tieredAnalysisMode(mode) {
  return mode === "tier1" || mode === "tier2";
}

export function analysisDelivery(response) {
  return {
    replica: response.headers.get("X-TraceLens-Analysis-Replica") ?? response.headers.get("X-TraceLens-Pilot-Replica"),
    profile: response.headers.get("X-TraceLens-Analysis-Profile"),
  };
}

export function analysisRunStatus(receipt) {
  const status = receipt?.status ?? receipt?.state;
  if (status === "succeeded" || status === "completed") return "done";
  if (status === "canceled") return "cancelled";
  if (status === "disconnected") return "abandoned";
  if (["accepted", "pending", "queued", "running", "reserved", "finishing"].includes(status)) return "recovering";
  return ["done", "cancelled", "local_fallback", "failed", "abandoned", "revoked", "lost"].includes(status) ? status : null;
}
