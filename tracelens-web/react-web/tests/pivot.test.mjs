import assert from "node:assert/strict";
import test from "node:test";
import { pivotActions } from "../src/pivot.js";

const features = { search: true, timeline: true, collaboration: true };
const keys = (actions) => actions.map(({ key }) => key);
const noop = () => {};

test("an IP inside a batch exposes every action", () => {
  const actions = pivotActions({ value: " 10.0.0.8 ", kind: "ip", module: "windows", batch: "b1", anchor: 1700000000,
    onFilter: noop, onSlice: noop, features, copy: noop });
  assert.deepEqual(keys(actions), ["filter", "search", "entity", "ioc", "trace", "timeline", "slice", "copy"]);
  assert.equal(actions[0].run(), undefined);
  assert.equal(actions.find(({ key }) => key === "search").href, "/search/?q=10.0.0.8");
  assert.equal(actions.find(({ key }) => key === "entity").href, "/collaboration/?tab=entity&kind=ip&value=10.0.0.8");
  assert.equal(actions.find(({ key }) => key === "ioc").href, "/collaboration/?tab=ioc&ioc=10.0.0.8");
  assert.equal(actions.find(({ key }) => key === "trace").href, "/collaboration/?tab=trace&module=windows&batch=b1&anchor=1700000000&ip=10.0.0.8");
  assert.equal(actions.find(({ key }) => key === "timeline").href, "/timeline/?ip=10.0.0.8");
});

test("actions follow the kind of value", () => {
  const of = (options) => keys(pivotActions({ features, copy: noop, ...options }));
  assert.deepEqual(of({ value: "bob", kind: "user" }), ["search", "entity", "timeline", "copy"]);
  assert.deepEqual(of({ value: "DC01", kind: "host" }), ["search", "entity", "copy"]);
  assert.deepEqual(of({ value: "evil.example.com", kind: "domain" }), ["search", "ioc", "copy"]);
  assert.deepEqual(of({ value: "5d41402abc4b2a76b9719d911017c592" }), ["search", "ioc", "copy"]);
  assert.deepEqual(of({ value: "C:\\temp\\a.exe" }), ["search", "copy"]);
  // 溯源锚点只对 IP 开放，且需要批次与模块
  const ip = { value: "10.0.0.8", kind: "ip", anchor: 1 };
  assert.equal(of(ip).includes("trace"), false);
  assert.equal(of({ ...ip, batch: "b1" }).includes("trace"), false);
  assert.equal(of({ ...ip, module: "windows" }).includes("trace"), false);
  assert.equal(of({ ...ip, module: "bogus", batch: "b1" }).includes("trace"), false);
  assert.equal(of({ ...ip, module: "windows", batch: "b1" }).includes("trace"), true);
  // 主机不做批次内过滤
  assert.equal(of({ value: "DC01", kind: "host", onFilter: noop }).includes("filter"), false);
  // 没有锚点时间就没有时间片
  assert.equal(of({ value: "10.0.0.8", kind: "ip", onSlice: noop }).includes("slice"), false);
  assert.equal(of({ ...ip, onSlice: noop }).includes("slice"), true);
});

test("targets missing from the current build do not appear", () => {
  assert.deepEqual(keys(pivotActions({ value: "10.0.0.8", kind: "ip", module: "windows", batch: "b1", features: {}, copy: noop })), ["copy"]);
  assert.deepEqual(keys(pivotActions({ value: "10.0.0.8", kind: "ip", features: { search: true }, copy: noop })), ["search", "copy"]);
  assert.deepEqual(keys(pivotActions({ value: "10.0.0.8", kind: "ip", features: { collaboration: true }, copy: noop })), ["entity", "ioc", "copy"]);
  const legacy = pivotActions({ value: "bob", kind: "user", features: { search: true, timeline: true }, copy: noop });
  assert.deepEqual(keys(legacy), ["search", "timeline", "copy"]);
});

test("filter and slice run the callbacks supplied by the event table", () => {
  const seen = [];
  const actions = pivotActions({ value: "bob", kind: "user", anchor: 1700000000, features: {},
    onFilter: (...args) => seen.push(["filter", ...args]), onSlice: (...args) => seen.push(["slice", ...args]), copy: noop });
  actions.find(({ key }) => key === "filter").run();
  actions.find(({ key }) => key === "slice").run();
  assert.deepEqual(seen, [["filter", "bob", "user"], ["slice", 1700000000]]);
});

test("empty values produce no actions and copy receives the trimmed value", () => {
  assert.deepEqual(pivotActions({ value: "   ", features, copy: noop }), []);
  assert.deepEqual(pivotActions({ value: null, features, copy: noop }), []);
  const copied = [];
  pivotActions({ value: " x ", features: {}, copy: (text) => copied.push(text) })[0].run();
  assert.deepEqual(copied, ["x"]);
});
