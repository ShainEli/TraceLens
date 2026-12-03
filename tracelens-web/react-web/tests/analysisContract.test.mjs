import assert from "node:assert/strict";
import test from "node:test";
import { analysisDelivery, analysisPolicy } from "../src/analysis.js";
import { customerAnalysisPolicy } from "../src/customerAnalysis.js";

test("analysis policy reads stage-free health fields and rejects legacy-only fields", () => {
  assert.deepEqual(analysisPolicy({ analysisProfile: "candidate", analysisReplica: "a" }),
    { writable: true, replica: "a" });
  assert.deepEqual(analysisPolicy({ analysisProfile: "compatibility", analysisReplica: "r" }),
    { writable: false, replica: "r" });
  assert.equal(analysisPolicy({ stage5Profile: "candidate", stage5Replica: "legacy" }), null);
});

test("analysis delivery reads stage-free replica headers", () => {
  const response = new Response(null, { headers: {
    "X-TraceLens-Analysis-Replica": "b",
    "X-TraceLens-Analysis-Profile": "candidate",
  } });
  assert.deepEqual(analysisDelivery(response), { replica: "b", profile: "candidate" });
});

test("customer analysis policy requires the stage-free capability and profile", () => {
  assert.deepEqual(customerAnalysisPolicy({
    customerAnalysis: true, analysisProfile: "candidate", analysisReplica: "a",
  }), { writable: true, replica: "a" });
  assert.equal(customerAnalysisPolicy({ stage5Customer: true, analysisProfile: "candidate" }), null);
});
