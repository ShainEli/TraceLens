import { readAnalysisStream } from "./analysisStream.mjs";
import { validCrossReference } from "./cross.js";
import { collabCommand, viewCommand } from "./collab.js";
import { analysisBatchId, analysisDelivery, tieredAnalysisMode } from "./analysis.js";
import { customerAnalysisId, customerAnalysisMode } from "./customerAnalysis.js";
import { settingsCommandEnabled } from "./settingsApi.js";

export const TOKEN_KEY = "tl_token";
export const ROLE_KEY = "tl_role";

class HttpError extends Error {
  constructor(status, message) {
    super(message || `请求失败（HTTP ${status}）`);
    this.status = status;
  }
}

function errorMessage(body) {
  if (body.trimStart().startsWith("<")) return "";
  try {
    const result = JSON.parse(body);
    return result.message || result.error || "";
  } catch {
    return body;
  }
}

function responseError(status, body, unauthorized) {
  if (status === 401 && unauthorized) {
    unauthorized();
    return new HttpError(status, "登录已失效，请重新登录");
  }
  return new HttpError(status, errorMessage(body));
}

async function send(path, { bearer, unauthorized, json, body, method = json || body ? "POST" : "GET", stream, signal } = {}) {
  const headers = {};
  if (bearer) headers.Authorization = `Bearer ${bearer}`;
  if (json) headers["Content-Type"] = "application/json";
  if (stream) headers.Accept = "text/event-stream";
  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: json ? JSON.stringify(json) : body,
      signal,
      cache: "no-store",
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new HttpError(0, "无法连接 TraceLens 服务");
  }
  if (!response.ok) {
    throw responseError(response.status, await response.text(), unauthorized);
  }
  return response;
}

async function request(path, options) {
  const response = await send(path, options);
  try {
    return await response.json();
  } catch (error) {
    if (options?.signal?.aborted) throw error;
    throw new Error("TraceLens 服务返回了无法读取的结果");
  }
}

export async function login(username, password) {
  try {
    const data = await request("/api/auth/login", { json: { username, password } });
    if (!data.accessToken || !["admin", "responder", "viewer"].includes(data.role)) {
      throw new Error("登录响应缺少有效的角色或访问凭据");
    }
    return { token: data.accessToken, refreshToken: data.refreshToken, role: data.role };
  } catch (error) {
    if (error.status === 401) throw new Error("用户名或口令错误");
    throw error;
  }
}

const pilotCommands = new Map([
  ["windows", new Set(["windows_get_file_list", "windows_get_log", "windows_fuzzy_search", "windows_get_event_detail"])],
  ["linux", new Set(["linux_get_file_list", "linux_get_log", "linux_fuzzy_search"])],
  ["middleware", new Set(["middleware_get_file_list", "middleware_get_log", "middleware_fuzzy_search", "middleware_get_errors"])],
  ["database", new Set(["database_get_file_list", "database_get_log", "database_fuzzy_search"])],
  ["edr", new Set(["edr_get_file_list", "edr_get_tables", "edr_get_log"])],
]);
const inspectionCommands = new Map([
  ["windows", new Set(["windows_stats", "windows_host_summary", "windows_get_artifact", "windows_get_process_tree"])],
  ["linux", new Set(["linux_stats", "linux_host_summary", "linux_get_process_tree"])],
  ["middleware", new Set(["middleware_time_range_analysis", "middleware_dashboard_stats", "middleware_sessions",
    "middleware_list_rules", "middleware_compile_template", "middleware_save_rule", "middleware_toggle_rule"])],
  ["database", new Set(["database_stats"])],
  ["edr", new Set(["edr_dns_records", "edr_net_connections", "edr_get_process_tree"])],
]);

export function createPilotApi(readSession, writeSession, unauthorized, {
  module = "windows", uploads = false, inspection = false, supplements = false, governance = false, exports = false,
  cross = false, collab = false, analysisFlag = false, analysisFusion = false, analysisTiered = false, customerAnalysisFlag = false,
  settings = false, unified = false,
} = {}) {
  let pendingRefresh;
  const commands = pilotCommands.get(module);
  const inspectionReads = inspection ? inspectionCommands.get(module) : undefined;
  const supplementEnabled = supplements && inspection && (module === "windows" || module === "linux");
  const exportEnabled = exports && Boolean(inspectionReads);
  const crossEnabled = cross && (module === "search" || module === "timeline");
  const collabEnabled = cross && collab && module === "collaboration";
  const viewsEnabled = cross && collab;
  const analysisEnabled = analysisFlag && (module === "windows" || module === "linux" || module === "edr"
    || module === "middleware" || module === "database");
  const tieredEnabled = analysisEnabled && analysisTiered && module === "windows";
  const fusionEnabled = analysisEnabled && (analysisFusion || analysisTiered) && module === "windows";
  const analysisRoute = `/api/${module}/analysis`;
  const validMode = (mode) => mode === "single" || (fusionEnabled && mode === "fusion")
    || (tieredEnabled && tieredAnalysisMode(mode));
  const analysisScope = (path, batchId, mode) => {
    if (!analysisBatchId(batchId)) throw new Error("无效的批次编号");
    const query = new URLSearchParams(mode ? { batchId, mode } : { batchId });
    return `${analysisRoute}${path}?${query}`;
  };
  const settingsEnabled = settings && module === "settings";
  const customerEnabled = customerAnalysisFlag && module === "customer";
  const customerAnalysisRoute = "/api/customer/analysis";
  const customerScope = (path, customerId, mode) => {
    if (!customerAnalysisId(customerId)) throw new Error("无效的客户编号");
    const query = new URLSearchParams(mode ? { customerId, mode } : { customerId });
    return `${customerAnalysisRoute}${path}?${query}`;
  };

  async function refresh(session) {
    const current = readSession();
    if (current.refreshToken !== session.refreshToken || !current.token) throw new HttpError(401);
    if (current.token !== session.token) return current.token;
    if (!current.refreshToken) {
      unauthorized();
      throw new HttpError(401, "登录已失效，请重新登录");
    }
    if (pendingRefresh?.token !== current.token) {
      const entry = { token: current.token, promise: refreshAccess(current) };
      pendingRefresh = entry;
    }
    const entry = pendingRefresh;
    try {
      return await entry.promise;
    } finally {
      if (pendingRefresh === entry) pendingRefresh = undefined;
    }
  }

  async function refreshAccess(session) {
    const stillCurrent = () => readSession().token === session.token;
    try {
      const { accessToken } = await request("/api/auth/refresh", { json: { refresh_token: session.refreshToken } });
      if (!stillCurrent()) throw new HttpError(401);
      if (typeof accessToken !== "string" || !accessToken) throw new HttpError(401);
      writeSession({ ...session, token: accessToken });
      return accessToken;
    } catch (error) {
      if (error.status === 401 && stillCurrent()) unauthorized();
      throw error;
    }
  }

  async function authorized(perform, signal) {
    const session = readSession();
    try {
      return await perform(session.token);
    } catch (error) {
      if (error.status !== 401 || signal?.aborted) throw error;
    }
    const bearer = await refresh(session);
    signal?.throwIfAborted();
    return perform(bearer, () => {
      if (readSession().token === bearer) unauthorized();
    });
  }

  return {
    async command(command, json, signal) {
      let scopedEvidence = command === "evidence_get_reference" && inspectionReads && json?.module === module;
      if (scopedEvidence && module === "edr") {
        scopedEvidence = json.kind === "edr_row" && typeof json.table === "string" && json.table.trim() && Number.isSafeInteger(json.id);
      }
      if (scopedEvidence && (json.kind === "fileline" || json.kind === "diff")) {
        scopedEvidence = supplementEnabled && typeof json.itemKey === "string" && json.itemKey.length > 0
          && (json.kind === "fileline" || ((json.side === "a" || json.side === "b") && json[json.side] === json.file));
      }
      const scopedSupplement = supplementEnabled && (command === `${module}_get_ransom_notes` || command === `${module}_diff_batches`
        || (command === "file_first_seen" && json?.module === module));
      const scopedGovernance = governance && inspectionReads && (
        (["batch_health", "batch_set_remark", "risk_rescan"].includes(command)
          && json?.module === module && typeof json.batchId === "string" && json.batchId.trim())
        || (command === `${module}_delete_batch` && typeof json?.file === "string" && json.file.trim())
      );
      const scopedExport = exportEnabled && command === "batch_export_create" && json?.module === module
        && typeof json.batchId === "string" && json.batchId.trim() && ["excel", "package"].includes(json.kind);
      const scopedCross = crossEnabled && (
        (command === "global_search" && module === "search" && json?.workbenchesOnly === true)
        || (command === "unified_timeline" && module === "timeline")
        || (command === "cross_evidence_open" && validCrossReference(json?.source) && validCrossReference(json?.target))
      );
      const scopedCollab = collabEnabled && (collabCommand(command)
        || (command === "cross_evidence_open" && validCrossReference(json?.source) && validCrossReference(json?.target)));
      const scopedViews = viewsEnabled && viewCommand(command);
      const scopedSettings = settingsEnabled && settingsCommandEnabled(command);
      if (!commands?.has(command) && !inspectionReads?.has(command) && !scopedEvidence && !scopedSupplement
          && !scopedGovernance && !scopedExport && !scopedCross && !scopedCollab && !scopedViews && !scopedSettings) {
        throw new Error("此查询不在试点范围内");
      }
      return authorized((bearer, unauthorized) =>
        request(`/api/cmd/${command}`, { bearer, unauthorized, json, signal }), signal);
    },
    ...((crossEnabled || collabEnabled) && { crossMode: (signal) => request("/api/healthz", { signal }) }),
    ...(analysisEnabled && {
      analysisMode: (signal) => request("/api/healthz", { signal }),
      ...(tieredEnabled && { tieredAnalysis: true }),
      analysisModels: (signal) => authorized((bearer, unauthorized) =>
        request(`${analysisRoute}/models`, { bearer, unauthorized, signal }), signal),
      analysisConfig: (signal) => authorized((bearer, unauthorized) =>
        request(`${analysisRoute}/config`, { bearer, unauthorized, signal }), signal),
      saveAnalysisConfig: (json, signal) => authorized((bearer, unauthorized) =>
        request(`${analysisRoute}/config`, { bearer, unauthorized, method: "PUT", json, signal }), signal),
      async analysisHistory(batchId, mode, signal) {
        if (!validMode(mode)) throw new Error("试点暂未开放此研判模式");
        return authorized((bearer, unauthorized) =>
          request(analysisScope("/history", batchId, mode), { bearer, unauthorized, signal }), signal);
      },
      async analysisReport(batchId, id, mode, signal) {
        if (!validMode(mode) || !validArtifactId(id)) throw new Error("无效的研判编号或模式");
        return authorized((bearer, unauthorized) =>
          request(analysisScope(`/history/${encodeURIComponent(id)}`, batchId, mode), { bearer, unauthorized, signal }), signal);
      },
      async startAnalysis(json, { onReady, onDelta, onEvent, signal }) {
        if (!validMode(json?.mode) || !validArtifactId(json.runId) || !analysisBatchId(json.batchId)) {
          throw new Error("无效的研判请求");
        }
        const tiered = tieredAnalysisMode(json.mode);
        if (tiered && json.leads != null && (typeof json.leads !== "string" || json.leads.length > 1000
            || json.leads.includes("\u0000"))) {
          throw new Error("研判线索格式无效或超过 1000 个字符");
        }
        const response = await authorized((bearer, unauthorized) =>
          send(`${analysisRoute}/runs`, { bearer, unauthorized, json, stream: true, signal }), signal);
        if (!response.headers.get("content-type")?.startsWith("text/event-stream")) {
          throw new Error("服务未返回可读取的研判流");
        }
        onReady(analysisDelivery(response));
        const outcome = await readAnalysisStream(response, onDelta, onEvent);
        if (json.mode === "fusion" && outcome.status === "done"
            && (outcome.report.mode !== "fusion" || !Array.isArray(outcome.report.coverage?.sources))) {
          throw Object.assign(new Error("服务未返回有效的融合研判覆盖"), { terminal: true });
        }
        if (tiered && outcome.status === "done" && (outcome.report.mode !== json.mode
            || !Array.isArray(outcome.report.coverage?.sources) || !Array.isArray(outcome.report.turns))) {
          throw Object.assign(new Error("服务未返回有效的分级研判记录"), { terminal: true });
        }
        if ((json.mode === "fusion" || json.mode === "tier2" || module === "middleware" || module === "database")
            && outcome.status === "local_fallback") {
          throw Object.assign(new Error(
            json.mode === "fusion" ? "融合研判服务返回了无效终态" :
              json.mode === "tier2" ? "Tier2 研判服务返回了无效终态" :
              module === "database" ? "数据库日志研判服务返回了无效终态" : "中间件研判服务返回了无效终态",
          ), { terminal: true });
        }
        return outcome;
      },
      async stopAnalysis(batchId, id, signal, mode = "single") {
        if (!validMode(mode) || !validArtifactId(id)) throw new Error("无效的研判编号或模式");
        const response = await authorized((bearer, unauthorized) => send(analysisScope(
          `/runs/${encodeURIComponent(id)}`, batchId, mode !== "single" ? mode : undefined),
          { bearer, unauthorized, method: "DELETE", signal }), signal);
        return analysisDelivery(response);
      },
      async analysisStatus(batchId, id, signal, mode = "single") {
        if (!validMode(mode) || !validArtifactId(id)) throw new Error("无效的研判编号或模式");
        return authorized((bearer, unauthorized) => request(analysisScope(
          `/runs/${encodeURIComponent(id)}`, batchId, mode !== "single" ? mode : undefined),
          { bearer, unauthorized, signal }), signal);
      },
    }),
    ...(fusionEnabled && {
      async analysisCoverage(batchId, signal, mode = "fusion") {
        if (!validMode(mode) || mode === "single") throw new Error("试点暂未开放此研判模式");
        return authorized((bearer, unauthorized) =>
          request(analysisScope("/coverage", batchId, tieredAnalysisMode(mode) ? mode : undefined),
            { bearer, unauthorized, signal }), signal);
      },
    }),
    ...(customerEnabled && {
      customerMode: (signal) => request("/api/healthz", { signal }),
      customerList: (signal) => authorized((bearer, unauthorized) =>
        request(`${customerAnalysisRoute}/customers`, { bearer, unauthorized, signal }), signal),
      customerModels: (signal) => authorized((bearer, unauthorized) =>
        request(`${customerAnalysisRoute}/models`, { bearer, unauthorized, signal }), signal),
      customerConfig: (signal) => authorized((bearer, unauthorized) =>
        request(`${customerAnalysisRoute}/config`, { bearer, unauthorized, signal }), signal),
      saveCustomerConfig: (json, signal) => authorized((bearer, unauthorized) =>
        request(`${customerAnalysisRoute}/config`, { bearer, unauthorized, method: "PUT", json, signal }), signal),
      async customerHistory(customerId, mode, signal) {
        if (!customerAnalysisMode(mode)) throw new Error("试点暂未开放此研判模式");
        return authorized((bearer, unauthorized) =>
          request(customerScope("/history", customerId, mode), { bearer, unauthorized, signal }), signal);
      },
      async customerReport(customerId, id, mode, signal) {
        if (!customerAnalysisMode(mode) || !validArtifactId(id)) throw new Error("无效的研判编号或模式");
        return authorized((bearer, unauthorized) =>
          request(customerScope(`/history/${encodeURIComponent(id)}`, customerId, mode), { bearer, unauthorized, signal }), signal);
      },
      async startCustomerAnalysis(json, { onReady, onDelta, onEvent, signal }) {
        if (!customerAnalysisMode(json?.mode) || !validArtifactId(json.runId) || !customerAnalysisId(json.customerId)) {
          throw new Error("无效的研判请求");
        }
        if (json.leads != null && (typeof json.leads !== "string" || json.leads.length > 1000
            || json.leads.includes("\u0000"))) {
          throw new Error("研判线索格式无效或超过 1000 个字符");
        }
        const response = await authorized((bearer, unauthorized) =>
          send(`${customerAnalysisRoute}/runs`, { bearer, unauthorized, json, stream: true, signal }), signal);
        if (!response.headers.get("content-type")?.startsWith("text/event-stream")) {
          throw new Error("服务未返回可读取的研判流");
        }
        onReady(analysisDelivery(response));
        const outcome = await readAnalysisStream(response, onDelta, onEvent);
        if (outcome.status === "done") {
          const report = outcome.report;
          if (report.mode !== json.mode || !Array.isArray(report.coverage?.sources)
              || !Number.isSafeInteger(report.sessionRound)
              || (json.mode === "agent" && !Array.isArray(report.turns))) {
            throw Object.assign(new Error("服务未返回有效的多主机研判记录"), { terminal: true });
          }
        }
        // 融合研判允许降级为本地证据结论（不写历史）；智能体调查不应出现本地降级终态。
        if (outcome.status === "local_fallback" && json.mode === "agent") {
          throw Object.assign(new Error("智能体调查服务返回了无效终态"), { terminal: true });
        }
        return outcome;
      },
      async stopCustomerAnalysis(customerId, id, signal, mode) {
        if (!customerAnalysisMode(mode) || !validArtifactId(id)) throw new Error("无效的研判编号或模式");
        const response = await authorized((bearer, unauthorized) => send(customerScope(
          `/runs/${encodeURIComponent(id)}`, customerId, mode), { bearer, unauthorized, method: "DELETE", signal }), signal);
        return analysisDelivery(response);
      },
      async customerStatus(customerId, id, signal, mode) {
        if (!customerAnalysisMode(mode) || !validArtifactId(id)) throw new Error("无效的研判编号或模式");
        return authorized((bearer, unauthorized) => request(customerScope(
          `/runs/${encodeURIComponent(id)}`, customerId, mode), { bearer, unauthorized, signal }), signal);
      },
      customerSession: (customerId, signal) => authorized((bearer, unauthorized) =>
        request(customerScope("/session", customerId), { bearer, unauthorized, signal }), signal),
    }),
    ...(collabEnabled && {
      async downloadReport(id, signal) {
        if (!validArtifactId(id)) throw new Error("无效的报告编号");
        return authorized((bearer, unauthorized) =>
          send(`/api/reports/${encodeURIComponent(id)}`, { bearer, unauthorized, signal }), signal);
      },
    }),
    ...(exportEnabled && {
      exportMode: (signal) => request("/api/healthz", { signal }),
      async downloadExport(artifactId, signal) {
        if (!validArtifactId(artifactId)) throw new Error("请输入有效的导出文件编号");
        return authorized((bearer, unauthorized) =>
          send(`/api/exports/${encodeURIComponent(artifactId)}`, { bearer, unauthorized, signal }), signal);
      },
      async restoreExport(file, signal) {
        const body = new FormData();
        body.append("module", module);
        body.append("file", file, file.name);
        return authorized((bearer, unauthorized) =>
          request("/api/exports/restore", { bearer, unauthorized, body, signal }), signal);
      },
    }),
    // 上传入口：统一实例五个模块都可导入（服务端 TL_UPLOAD_ENABLED 对全部模块生效）；
    // 旧试点的检查类工作台只允许中间件上传，口径不变。
    ...(uploads && commands && (unified || !inspection || module === "middleware") && {
      async upload(uploadModule, file, onProgress, signal, key) {
        if (uploadModule !== module || !key) throw new Error("试点仅接受本模块带提交编号的采集文件");
        return authorized((bearer, unauthorized) =>
          uploadBatch(module, file, onProgress, signal, bearer, unauthorized, key), signal);
      },
      task: (id, signal) => authorized((bearer, unauthorized) =>
        request(`/api/tasks/${encodeURIComponent(id)}`, { bearer, unauthorized, signal }), signal),
      taskEvents: (id, signal) => authorized((bearer, unauthorized) =>
        send(`/api/tasks/${encodeURIComponent(id)}/events`, { bearer, unauthorized, signal, stream: true }), signal),
    }),
  };
}

export function validArtifactId(id) {
  return typeof id === "string" && /^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(id);
}

export function createApi(bearer, unauthorized, module = "windows") {
  const analysisRoute = `/api/${module}/analysis`;
  const scoped = (path, batchId, mode) =>
    `${analysisRoute}${path}?${new URLSearchParams(module === "windows" && mode ? { batchId, mode } : { batchId })}`;
  return {
    command: (command, json, signal) =>
      request(`/api/cmd/${command}`, { bearer, unauthorized, json, signal }),
    task: (id, signal) =>
      request(`/api/tasks/${encodeURIComponent(id)}`, { bearer, unauthorized, signal }),
    analysisModels: (signal) => request(`${analysisRoute}/models`, { bearer, unauthorized, signal }),
    analysisCoverage: (batchId, signal) =>
      request(scoped("/coverage", batchId), { bearer, unauthorized, signal }),
    analysisHistory: (batchId, mode, signal) =>
      request(scoped("/history", batchId, mode), { bearer, unauthorized, signal }),
    analysisReport: (batchId, reportId, mode, signal) =>
      request(scoped(`/history/${encodeURIComponent(reportId)}`, batchId, mode), { bearer, unauthorized, signal }),
    startAnalysis: async (json, { onReady, onDelta, signal }) => {
      const response = await send(`${analysisRoute}/runs`, { bearer, unauthorized, json, stream: true, signal });
      if (!response.headers.get("content-type")?.startsWith("text/event-stream")) {
        throw new Error("服务未返回可读取的研判流");
      }
      onReady();
      return readAnalysisStream(response, onDelta);
    },
    stopAnalysis: (batchId, runId, signal) =>
      send(scoped(`/runs/${encodeURIComponent(runId)}`, batchId), { bearer, unauthorized, method: "DELETE", signal }),
    upload: (module, file, onProgress, signal) => uploadBatch(module, file, onProgress, signal, bearer, unauthorized),
  };
}

function uploadBatch(module, file, onProgress, signal, bearer, unauthorized, key) {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const body = new FormData();
    body.append("module", module);
    body.append("file", file, file.name);
    const xhr = new XMLHttpRequest();
    const abort = () => xhr.abort();
    xhr.upload.addEventListener("progress", (event) => {
      onProgress(event.lengthComputable ? Math.floor(event.loaded * 100 / event.total) : null);
    });
    xhr.addEventListener("loadend", () => signal.removeEventListener("abort", abort));
    xhr.addEventListener("error", () => reject(new HttpError(0, "上传连接中断，请刷新批次清单核对是否已接收")));
    xhr.addEventListener("abort", () => reject(signal.reason));
    xhr.addEventListener("load", () => {
      if (xhr.status < 200 || xhr.status >= 300) {
        reject(responseError(xhr.status, xhr.responseText, unauthorized));
        return;
      }
      try {
        const { taskId } = JSON.parse(xhr.responseText);
        if (typeof taskId !== "string" || !taskId) throw new Error();
        resolve(taskId);
      } catch {
        reject(new HttpError(502, "服务未返回有效的导入任务编号"));
      }
    });
    xhr.open("POST", "/api/batches");
    xhr.setRequestHeader("Authorization", `Bearer ${bearer}`);
    if (key) xhr.setRequestHeader("Idempotency-Key", key);
    signal.addEventListener("abort", abort, { once: true });
    xhr.send(body);
  });
}

function wait(interval, signal) {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const abort = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", abort);
      resolve();
    }, interval);
    signal.addEventListener("abort", abort, { once: true });
  });
}

export async function watchTask(api, taskId, onStatus, signal) {
  let failures = 0;
  for (;;) {
    let task;
    try {
      task = await api.task(taskId, signal);
      failures = 0;
    } catch (error) {
      const transient = error.status === 0 || error.status >= 500;
      if (!transient || ++failures >= 4) throw error;
      onStatus({ status: "reconnecting", message: "任务状态暂不可用，正在重新连接" });
      await wait(1500, signal);
      continue;
    }
    onStatus(task);
    if (task.status === "done" || task.status === "failed") return task;
    await wait(1000, signal);
  }
}

const taskStatuses = new Set(["pending", "running", "done", "failed"]);
const terminalTask = task => task.status === "done" || task.status === "failed";
const transientTaskError = error => error.status === 0 || error.status >= 500;

async function readTaskEvents(response, onStatus) {
  if (!response.body || !response.headers.get("content-type")?.startsWith("text/event-stream")) {
    throw new HttpError(502, "服务未返回任务事件流");
  }
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return undefined;
      buffer += value;
      let boundary;
      while ((boundary = /\r?\n\r?\n/.exec(buffer))) {
        const lines = buffer.slice(0, boundary.index).split(/\r?\n/);
        buffer = buffer.slice(boundary.index + boundary[0].length);
        const event = lines.find(line => line.startsWith("event:"))?.slice(6).trim();
        if (event && event !== "task") continue;
        const data = lines.filter(line => line.startsWith("data:"))
          .map(line => line.slice(5).replace(/^ /, "")).join("\n");
        if (!data) continue;
        const task = JSON.parse(data);
        if (!taskStatuses.has(task?.status)) continue;
        onStatus(task);
        if (terminalTask(task)) return task;
      }
      if (buffer.length > 1024 * 1024) throw new Error("任务事件过大");
    }
  } catch (error) {
    throw new HttpError(0, "任务事件连接中断");
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export async function watchUpload(api, taskId, onStatus, signal) {
  let snapshotFailures = 0;
  let lastProgress;
  function report(task) {
    if (Number.isFinite(task.progress)) lastProgress = task.progress;
    onStatus(task);
  }
  for (;;) {
    signal.throwIfAborted();
    let snapshot;
    try {
      snapshot = await api.task(taskId, signal);
      if (!taskStatuses.has(snapshot?.status)) throw new HttpError(502, "服务返回的任务状态无效");
      snapshotFailures = 0;
    } catch (error) {
      if (!transientTaskError(error) || ++snapshotFailures >= 4) throw error;
    }
    signal.throwIfAborted();
    if (snapshot) {
      report(snapshot);
      if (terminalTask(snapshot)) return snapshot;
      try {
        const terminal = await readTaskEvents(await api.taskEvents(taskId, signal), report);
        if (terminal) return terminal;
      } catch (error) {
        if (!transientTaskError(error)) throw error;
      }
    }
    signal.throwIfAborted();
    onStatus({ status: "reconnecting", progress: lastProgress, message: "任务连接中断，正在重新读取任务状态" });
    await wait(1000, signal);
  }
}
