import assert from "node:assert/strict";
import test from "node:test";

// 统一构建：会话与调查现场都放在 sessionStorage。必须在加载 session.js 之前声明构建开关。
globalThis.TL_UNIFIED = true;
globalThis.TL_PILOT_CROSS = true;
globalThis.TL_PILOT_COLLAB = true;

const PREFIX = "tracelens.web.investigation.v1:";
const store = new Map();
globalThis.sessionStorage = {
  get length() { return store.size; },
  key: (index) => [...store.keys()][index] ?? null,
  getItem: (key) => store.get(key) ?? null,
  setItem: (key, value) => { store.set(key, String(value)); },
  removeItem: (key) => { store.delete(key); },
};

const { writeSession } = await import("../src/session.js");

test("signing out clears the investigation scene together with the session", (context) => {
  store.set("tl_token", "token");
  store.set("tl_role", "responder");
  store.set("tl_refresh_token", "refresh");
  store.set(`${PREFIX}timeline`, '{"ip":"10.0.0.8"}');
  store.set(`${PREFIX}events:windows:b1`, '{"page":3}');
  store.set("unrelated", "keep");
  context.after(() => store.clear());

  writeSession(null);

  assert.equal(store.get("tl_token"), undefined);
  assert.equal(store.get("tl_refresh_token"), undefined);
  assert.equal(store.has(`${PREFIX}timeline`), false, "调查现场随会话清除");
  assert.equal(store.has(`${PREFIX}events:windows:b1`), false);
  assert.equal(store.get("unrelated"), "keep", "不碰其他键");
});

test("signing in does not disturb an existing scene and stores the session keys", (context) => {
  store.set(`${PREFIX}search`, '{"q":"x"}');
  context.after(() => store.clear());

  writeSession({ token: "t", role: "viewer", refreshToken: "r" });

  assert.equal(store.get("tl_token"), "t");
  assert.equal(store.get("tl_role"), "viewer");
  assert.equal(store.get(`${PREFIX}search`), '{"q":"x"}');
});
