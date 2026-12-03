import assert from "node:assert/strict";
import test from "node:test";
import { searchSampleTimeLabel } from "../src/cross.js";
import { aggregateHours24 } from "../src/entityHelpers.js";
import { eventParams, eventPreset, normalizeEventQuery } from "../src/investigation.js";

test("TLSC-04(web): aggregateHours24 drops hour<=0 and folds unix buckets into 0..23", () => {
  const h10 = 1700000000 - (1700000000 % 86400) + 10 * 3600;
  const hourOf = (ts) => Math.floor((ts % 86400) / 3600);
  const out = aggregateHours24([
    { hour: 0, count: 12 },
    { hour: h10, count: 3 },
    { hour: h10 + 86400, count: 2 },
  ], hourOf);
  assert.equal(out.datedTotal, 5);
  assert.equal(out.buckets[10].count, 5);
  assert.equal(out.buckets[0].count, 0);
});

test("TLSC-03(web): timeMode round-trips through investigation URL params without polluting default", () => {
  const preset = eventPreset(new URLSearchParams("timeMode=undated&ip=10.0.0.8"), "windows");
  assert.equal(preset.filters.timeMode, "undated");
  assert.equal(eventParams("windows", preset).timeMode, "undated");

  const def = normalizeEventQuery({ filters: { timeMode: "all" } }, "linux");
  assert.equal(def.filters.timeMode, null);
  assert.equal(eventParams("linux", def).timeMode, undefined);

  const bad = normalizeEventQuery({ filters: { timeMode: "evil" } }, "database");
  assert.equal(bad.filters.timeMode, null);
});

test("TLSC-05(web): searchSampleTimeLabel renders formatted time for positive unix seconds and 未知时间 for undated", () => {
  assert.equal(searchSampleTimeLabel(1700000000, () => "2023-11-15 06:13:20"), "2023-11-15 06:13:20");
  assert.equal(searchSampleTimeLabel(0, () => "—"), "未知时间");
  assert.equal(searchSampleTimeLabel(-1, () => "—"), "未知时间");
  assert.equal(searchSampleTimeLabel(null, () => "—"), "未知时间");
  assert.equal(searchSampleTimeLabel(undefined, () => "—"), "未知时间");
});
