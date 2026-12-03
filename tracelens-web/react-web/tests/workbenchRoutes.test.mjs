import assert from "node:assert/strict";
import test from "node:test";
import { goToLogin, goToWorkbench, legacyLink, returnTarget, searchResultHref, workbenchModule } from "../src/session.js";

test("workbench paths resolve by complete module segment", () => {
  assert.equal(workbenchModule("/windows/user/login/"), "windows");
  assert.equal(workbenchModule("/linux"), "linux");
  assert.equal(workbenchModule("/middleware/"), "middleware");
  assert.equal(workbenchModule("/middleware/user/login/"), "middleware");
  assert.equal(workbenchModule("/middleware-other/"), "windows");
  assert.equal(workbenchModule("/database"), "database");
  assert.equal(workbenchModule("/database/user/login/"), "database");
  assert.equal(workbenchModule("/database-other/"), "windows");
  assert.equal(workbenchModule("/edr/user/login/"), "edr");
  assert.equal(workbenchModule("/edr-other/"), "windows");
  assert.equal(workbenchModule("/search/user/login/"), "search");
});

test("global search jumps to each supported React workbench and encodes batch IDs", () => {
  for (const module of ["windows", "linux", "middleware", "database", "edr"]) {
    assert.equal(searchResultHref(module, "batch/id?"), `/${module}/?batch=batch%2Fid%3F`);
  }
  assert.equal(searchResultHref("scanner", "batch"), null);
  assert.equal(searchResultHref("search", "batch"), null);
  assert.equal(searchResultHref("windows", ""), null);
});

for (const [module, classic] of [
  ["middleware", "/middleware?batch=batch%2Fid"],
  ["database", "/database?batch=batch%2Fid"],
  ["edr", "/windows"],
]) {
  test(`${module} session redirects preserve the selected batch and use the correct classic link`, (context) => {
    const previous = globalThis.location;
    const redirects = [];
    globalThis.location = {
      origin: "http://localhost",
      pathname: `/${module}/`,
      search: "?batch=batch%2Fid",
      replace: (next) => redirects.push(next.href),
    };
    context.after(() => {
      if (previous === undefined) delete globalThis.location;
      else globalThis.location = previous;
    });

    goToLogin(true);
    globalThis.location.pathname = `/${module}/user/login/`;
    goToWorkbench();

    // 登录页带上原链接，登录后回到原地；批次参数照旧保留。
    const next = encodeURIComponent(`/${module}/?batch=batch%2Fid`);
    assert.deepEqual(redirects, [
      `http://localhost/${module}/user/login/?batch=batch%2Fid&next=${next}&expired=1`,
      `http://localhost/${module}/?batch=batch%2Fid`,
    ]);
    assert.equal(legacyLink(module, "batch/id"), classic);
  });
}

test("login carries only same-site module links back after signing in", () => {
  assert.equal(returnTarget(new URLSearchParams({ next: "/timeline/?ip=10.0.0.8&page=2" })), "/timeline/?ip=10.0.0.8&page=2");
  for (const bad of ["https://evil.example/", "//evil.example/", "/windows/user/login/", "/scanner/", "/windows/deeper/path"]) {
    assert.equal(returnTarget(new URLSearchParams({ next: bad })), null, bad);
  }
  assert.equal(returnTarget(new URLSearchParams("")), null);
});

test("signing out deliberately does not carry the previous scene back to the next login", (context) => {
  const previous = globalThis.location;
  const redirects = [];
  globalThis.location = {
    origin: "http://localhost",
    pathname: "/linux/",
    search: "?batch=b1&user=root&timeStart=1700000000&timeEnd=1700003600",
    replace: (next) => redirects.push(next.href),
  };
  context.after(() => {
    if (previous === undefined) delete globalThis.location;
    else globalThis.location = previous;
  });

  // 会话失效：带回跳目标，重新登录后回到原地
  goToLogin(true);
  // 主动退出：不带上一位用户的筛选条件
  goToLogin(false, false);

  const next = encodeURIComponent("/linux/?batch=b1&user=root&timeStart=1700000000&timeEnd=1700003600");
  assert.equal(redirects[0], `http://localhost/linux/user/login/?batch=b1&next=${next}&expired=1`);
  assert.equal(redirects[1], "http://localhost/linux/user/login/?batch=b1");
});
