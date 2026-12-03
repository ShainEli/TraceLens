import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { Alert, Button, Empty, Flex, Progress, Spin, Tabs, Typography } from "antd";
import {
  CloudUploadOutlined, DatabaseOutlined, DashboardOutlined, FileTextOutlined,
  FolderOpenOutlined, ReloadOutlined,
} from "@ant-design/icons";
import { PageContainer, ProCard, ProDescriptions } from "@ant-design/pro-components";
import { watchUpload, watchTask } from "./api.js";
import DatabaseStatistics from "./DatabaseStatistics.jsx";
import { EdrConsole } from "./EdrConsole.jsx";
import { EvidenceReference } from "./EvidenceReference.jsx";
import { dateTime, EventConsole, formatNumber } from "./events.jsx";
import { ArtifactPanel, LinuxHostPanel, ProcessPanel, StatisticsPanel } from "./inspection.jsx";
import { AnalysisPanel } from "./AnalysisPanel.jsx";
import BatchExports from "./BatchExports.jsx";
import BatchGovernance from "./BatchGovernance.jsx";
import MiddlewareRules from "./MiddlewareRules.jsx";
import MiddlewareSessions from "./MiddlewareSessions.jsx";
import { BatchComparison, FilelinePanel, RansomPanel } from "./SupplementPanels.jsx";
import { CopyInvestigationLink } from "./Pivot.jsx";
import { SavedViewsMenu } from "./SavedViews.jsx";
import {
  TAB_KEYS, applyEventFilter, currentParams, eventKeys, eventParams, eventPreset, normalizeEventQuery, normalizeTab,
  readState, workbenchStateKeys, writeState,
} from "./investigation.js";
import { useInvestigationState } from "./useInvestigationState.js";
import {
  legacyLink, pilot, pilotCollab, pilotExports, pilotGovernance, pilotInspection, pilotAnalysis, pilotSupplements, pilotUnified, pilotUploads, sameGovernanceBatchId,
  workbenchModules,
} from "./session.js";

const MiddlewareStatistics = lazy(() => import("./MiddlewareStatistics.jsx"));
const sameBatchId = pilotGovernance ? sameGovernanceBatchId : (first, second) => first === second;

const states = {
  uploading: "正在上传",
  pending: "任务排队中",
  running: "正在导入",
  reconnecting: "正在重新连接",
  done: "导入完成",
  failed: "导入失败",
  interrupted: "任务状态查询中断",
  uploadUncertain: "上传结果待确认",
};

function newUploadId() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

function batchName(batch) {
  return batch.name || batch.fileName || batch.id;
}

function BatchList({ batches, selected, choose, refresh, loading, error, module }) {
  return (
    <ProCard
      title={`${module === "edr" ? "EDR" : "日志"}批次（${batches.length}）`}
      extra={<Button type="text" icon={<ReloadOutlined />} loading={loading} aria-label="刷新批次" onClick={refresh} />}
      style={{ alignSelf: "flex-start", minWidth: 0 }}
    >
      {error && <Alert type="error" showIcon title={error} />}
      {!loading && !error && !batches.length && <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无可见批次" />}
      <Flex vertical gap="small" style={{ maxHeight: "min(64vh, 680px)", overflow: "auto" }}>
        {batches.map((batch) => (
          <Button
            key={batch.id}
            type={selected?.id === batch.id ? "primary" : "default"}
            title={batchName(batch)}
            aria-current={selected?.id === batch.id ? "true" : undefined}
            icon={<FileTextOutlined />}
            onClick={() => choose(batch.id)}
            style={{ width: "100%", minHeight: 44, height: "auto", justifyContent: "start", textAlign: "start", whiteSpace: "normal", overflowWrap: "anywhere" }}
          >
            <span>
              {batchName(batch)}<br />
              <small>{module === "middleware"
                ? `${formatNumber(batch.totalLogs)} 条访问 · ${formatNumber(batch.totalErrors ?? 0)} 条错误`
                : module === "edr" ? `${formatNumber(batch.totalRows)} 行`
                : [batch.hostname, `${formatNumber(batch.totalEvents)} 条事件`].filter(Boolean).join(" · ")}</small>
            </span>
          </Button>
        ))}
      </Flex>
    </ProCard>
  );
}

function BatchOverview({ batch, module }) {
  const [first, last] = batch.timeRange || [];
  const edr = module === "edr";
  return (
    <ProCard title={<Typography.Text title={batchName(batch)} style={{ overflowWrap: "anywhere" }} strong>{batchName(batch)}</Typography.Text>}>
      <ProDescriptions size="small" column={{ xs: 1, sm: 2, lg: 3 }} columns={[
        ...(module === "middleware" ? [
          { title: "访问日志", render: () => formatNumber(batch.totalLogs) },
          { title: "错误事件", render: () => formatNumber(batch.totalErrors ?? 0) },
        ] : edr ? [
          { title: "数据总行数", render: () => formatNumber(batch.totalRows) },
        ] : [
          ...(module === "database" ? [] : [{ title: "主机", render: () => batch.hostname || "—" }]),
          { title: "事件总数", render: () => formatNumber(batch.totalEvents) },
        ]),
        { title: "来源文件", render: () => formatNumber(batch.files?.length || 0) },
        ...(!edr ? [{ title: "事件时间范围", span: 2, render: () => first || last ? `${dateTime(first)} 至 ${dateTime(last)}` : "—" }] : []),
        { title: "导入时间", render: () => dateTime(batch.uploadedAt) },
      ]} />
    </ProCard>
  );
}
function ImportStatus({ job, resume, dismiss }) {
  if (!job) return null;
  const completed = job.status === "done";
  const failed = job.status === "failed";
  const interrupted = job.status === "interrupted";
  const uploadUncertain = job.status === "uploadUncertain";
  return (
    <Alert

      type={completed ? "success" : failed || interrupted ? "error" : uploadUncertain ? "warning" : "info"}
      showIcon
      title={states[job.status]}
      closable={completed || failed || interrupted || uploadUncertain ? { onClose: dismiss } : false}
      description={<>
        <p><strong>{job.name}</strong>{job.message && <> · {job.message}</>}</p>
        {job.taskId && <div>任务 {job.taskId}</div>}
        {Number.isFinite(job.progress) && !failed && !interrupted && (
          <Progress size="small" percent={Math.max(0, Math.min(100, job.progress))} />
        )}
        {interrupted && <Button onClick={resume} size="small">继续查询任务</Button>}
        {uploadUncertain && <Button onClick={resume} size="small">用原提交编号重试上传</Button>}
      </>}
    />
  );
}

function BatchWorkbench({ module, batch, batches, api, view, setView, canRunAnalysis, role, eventQuery, setEventQuery, focus }) {
  const [evidence, setEvidence] = useState(null);
  const onEvidence = pilotInspection ? setEvidence : undefined;
  // 主体值上“过滤本批次”：切到事件查询，并把该值写入筛选。
  const onFilter = (value, kind) => {
    setView("events");
    setEventQuery((previous) => applyEventFilter(previous, module, kind, value));
  };
  const inspection = { module, batchId: batch.id, api, onEvidence, onFilter };
  const drawer = evidence && <EvidenceReference {...inspection} reference={evidence} close={() => setEvidence(null)} />;
  if (module === "edr") {
    return <>
      <EdrConsole batchId={batch.id} api={api} canRunAnalysis={canRunAnalysis} analysis={pilotAnalysis}
        admin={role === "admin"} tableOnly={pilot && !pilotInspection} onEvidence={onEvidence} />
      {drawer}
    </>;
  }
  if (module === "middleware" || module === "database") {
    const middleware = module === "middleware";
    const applyTimeRange = pilotInspection ? (range) => {
      setEventQuery((previous) => ({
        ...previous, mode: "events", page: 1,
        filters: { ...previous.filters, timeStart: range.timeStart, timeEnd: range.timeEnd },
      }));
      setView("events");
    } : undefined;
    return <>
      <Tabs activeKey={view} onChange={setView} items={[
        { key: "events", label: middleware ? "日志查询" : "事件查询", children: <EventConsole module={module} batch={batch}
          api={api} active={view === "events"} onEvidence={onEvidence} query={eventQuery} setQuery={setEventQuery} focus={focus} /> },
        { key: "statistics", label: "统计", children: middleware ? <Suspense fallback={<Spin description="正在加载统计" />}>
          <MiddlewareStatistics {...inspection} active={view === "statistics"} onRange={applyTimeRange} />
        </Suspense> : <DatabaseStatistics {...inspection} active={view === "statistics"} /> },
        ...(pilotInspection && middleware ? [{ key: "sessions", label: "会话还原", children:
          <MiddlewareSessions {...inspection} active={view === "sessions"} /> }] : []),
        ...(!pilotInspection || pilotAnalysis ? [{ key: "analysis", label: "AI 研判",
          children: <AnalysisPanel module={module} batchId={batch.id} api={api} analysis={pilotAnalysis}
            active={view === "analysis"} canRun={canRunAnalysis} admin={role === "admin"} /> }] : []),
      ]} />
      {drawer}
    </>;
  }
  const linux = module === "linux";
  return (
    <Flex vertical gap={16}>
      <Tabs activeKey={view} onChange={setView} items={[
        { key: "events", label: "事件查询", children: <EventConsole module={module} batch={batch} api={api}
          active={view === "events"} onEvidence={onEvidence} query={eventQuery} setQuery={setEventQuery} focus={focus} /> },
        { key: "statistics", label: "统计", children: <StatisticsPanel {...inspection} active={view === "statistics"} /> },
        linux
          ? { key: "artifacts", label: "主机信息", children: <LinuxHostPanel {...inspection} active={view === "artifacts"} /> }
          : { key: "artifacts", label: "主机工件", children: <ArtifactPanel {...inspection} active={view === "artifacts"} /> },
        { key: "processes", label: "进程树", children: <ProcessPanel {...inspection} active={view === "processes"} /> },
        ...(pilotSupplements ? [
          { key: "ransom", label: "勒索信", children: <RansomPanel {...inspection} active={view === "ransom"} /> },
          { key: "fileline", label: "文件落地", children: <FilelinePanel {...inspection} active={view === "fileline"} /> },
          { key: "compare", label: "批次对比", children: <BatchComparison {...inspection} batches={batches} active={view === "compare"} /> },
        ] : []),
        ...(!pilotInspection || pilotAnalysis ? [{ key: "analysis", label: "AI 研判", children: <AnalysisPanel
          module={module} batchId={batch.id} api={api} analysis={pilotAnalysis} active={view === "analysis"}
          canRun={canRunAnalysis} admin={role === "admin"} legacyHref={legacyLink(module, batch.id)} /> }] : []),
      ]} />
      {drawer}
    </Flex>
  );
}

// 批次内现场：事件查询按「模块 + 批次」保存。父级以批次为 key 挂载，切换批次即重置。
function BatchPane(props) {
  const { module, batch } = props;
  const [eventQuery, setEventQuery] = useInvestigationState({
    scope: `events:${module}:${batch.id}`,
    fallback: { mode: module === "middleware" && batch.totalLogs === 0 && batch.totalErrors > 0 ? "errors" : "events" },
    keys: eventKeys(module),
    fromParams: (params) => eventPreset(params, module),
    toParams: (query) => eventParams(module, query),
    normalize: (value) => normalizeEventQuery(value, module),
  });
  const [focus] = useState(() => currentParams().get("focus"));
  return <BatchWorkbench {...props} eventQuery={eventQuery} setEventQuery={setEventQuery} focus={focus} />;
}

export function Workbench({ module, api, role }) {
  const { label, title, extensions } = workbenchModules[module];
  const importLabel = module === "edr" ? "导入 EDR 数据" : "导入日志";
  const fileLabel = module === "edr" ? "选择 EDR 数据文件" : `选择 ${label} 日志文件`;
  const [batches, setBatches] = useState([]);
  const [selectedId, setSelectedId] = useState(() => new URLSearchParams(location.search).get("batch") || "");
  const [tab, setTab] = useInvestigationState({
    scope: `workbench:${module}`,
    fallback: { tab: "events" },
    keys: TAB_KEYS,
    fromParams: (params) => ({ tab: normalizeTab(params.get("tab"), module) }),
    toParams: (state) => ({ tab: state.tab === "events" ? undefined : state.tab }),
    normalize: (state) => ({ tab: normalizeTab(state?.tab, module) }),
  });
  const view = tab.tab;
  const setView = useCallback((next) => setTab((previous) => ({ ...previous, tab: next })), [setTab]);
  const batchScope = `batch:${module}`;
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState("");
  const [job, setJob] = useState(null);
  const [busy, setBusy] = useState(false);
  const [showRules, setShowRules] = useState(false);
  const [showExports, setShowExports] = useState(false);
  const [deletion, setDeletion] = useState(null);
  const [retryingDelete, setRetryingDelete] = useState(false);
  const listRequest = useRef(null);
  const uploadRequest = useRef(null);
  const fileInput = useRef(null);
  const canImport = (!pilot || pilotUploads) && (role === "admin" || role === "responder");
  const canRunAnalysis = pilotAnalysis ? role === "admin" || role === "responder" : canImport;
  const canManageRules = pilotInspection && module === "middleware" && role === "admin";
  const selected = batches.find(({ id }) => sameBatchId(id, selectedId));

  useEffect(() => {
    const onNavigate = () => setSelectedId(new URLSearchParams(location.search).get("batch") || "");
    window.addEventListener("popstate", onNavigate);
    return () => {
      window.removeEventListener("popstate", onNavigate);
      uploadRequest.current?.abort();
    };
  }, []);

  // 记住上次查看的批次：从菜单回到本页（链接不带批次）时优先恢复。
  useEffect(() => {
    writeState(batchScope, { selectedId });
  }, [batchScope, selectedId]);

  function choose(id) {
    setSelectedId(id);
    const url = new URL(location.href);
    // 链接本来就指向这个批次时，它带来的查询条件属于该批次，必须保留（定位、分享链接落地）。
    const sameBatch = sameBatchId(url.searchParams.get("batch"), id);
    url.searchParams.set("batch", id);
    // 真正切换批次时，上一个批次的查询条件随之作废；页签保留。
    if (!sameBatch) {
      for (const key of workbenchStateKeys(module)) url.searchParams.delete(key);
    }
    history.replaceState(history.state, "", url);
  }

  const refresh = useCallback(async (preferred) => {
    listRequest.current?.abort();
    const request = new AbortController();
    listRequest.current = request;
    setLoading(true);
    setListError("");
    try {
      const list = await api.command(`${module}_get_file_list`, {}, request.signal);
      if (request.signal.aborted) return;
      if (!Array.isArray(list)) throw new Error("服务返回的批次清单格式无效");
      setBatches(list);
      const linked = new URLSearchParams(location.search).get("batch");
      let current = preferred ?? linked ?? readState(batchScope, {}).selectedId;
      let knownBatch = list.find(({ id }) => sameBatchId(id, current));
      if (!knownBatch && current != null && current === readState(batchScope, {}).selectedId && current !== linked && list.length) {
        // 上次查看的批次已不可见：回到最新批次。
        current = undefined;
        knownBatch = list[0];
      }
      if (knownBatch || (!current && list.length)) choose(knownBatch?.id ?? list[0].id);
      else setSelectedId(current || "");
    } catch (error) {
      if (!request.signal.aborted) setListError(error.message);
    } finally {
      if (!request.signal.aborted) setLoading(false);
    }
  }, [api, module]);

  useEffect(() => {
    refresh();
    return () => listRequest.current?.abort();
  }, [refresh]);

  function recordDeletion(outcome) {
    const url = new URL(location.href);
    if (sameBatchId(url.searchParams.get("batch"), outcome.batchId)) {
      url.searchParams.delete("batch");
      for (const key of workbenchStateKeys(module)) url.searchParams.delete(key);
      history.replaceState(history.state, "", url);
      setSelectedId("");
    }
    setBatches(current => current.filter(batch => batch.id !== outcome.batchId));
    setDeletion(outcome);
    refresh();
  }

  async function retryDeletion() {
    setRetryingDelete(true);
    try {
      const result = await api.command(`${module}_delete_batch`, { file: deletion.batchId, requestId: deletion.requestId });
      if (!["deleted", "pending"].includes(result?.state)) throw new Error("服务未确认删除状态");
      recordDeletion({ ...deletion, state: result.state, error: null });
    } catch (error) {
      setDeletion({ ...deletion, error: error.message });
    } finally {
      setRetryingDelete(false);
    }
  }

  async function runImport(file, previousJob) {
    if (!canImport || uploadRequest.current) return;
    const name = file?.name ?? previousJob.name;
    if (file && !extensions.some((extension) => name.toLowerCase().endsWith(extension))) {
      setJob({ name, status: "failed", message: `请选择以下格式的文件：${extensions.join("、")}` });
      return;
    }

    const request = new AbortController();
    uploadRequest.current = request;
    setBusy(true);
    let taskId = previousJob?.taskId;
    const selectedFile = file ?? previousJob?.file;
    const key = !taskId && pilotUploads ? previousJob?.key || newUploadId() : undefined;
    try {
      if (!taskId) {
        setJob({ name, status: "uploading", progress: 0 });
        taskId = await api.upload(module, selectedFile, (progress) => setJob({ name, status: "uploading", progress }), request.signal, key);
      }
      if (request.signal.aborted) return;
      setJob({ name, taskId, status: "pending" });
      const watch = pilotUploads ? watchUpload : watchTask;
      const task = await watch(api, taskId, (status) => setJob({
        name, taskId, status: status.status, progress: status.progress, message: status.message,
      }), request.signal);
      if (request.signal.aborted) return;
      if (task.status === "failed") {
        setJob({ name, taskId, status: "failed", message: task.error || task.message || "服务未能完成导入" });
      } else {
        const result = task.result || {};
        setJob({ name, taskId, status: "done", progress: 100,
          message: result.routedTo ? `服务已分发至 ${result.routedTo} 模块` : "批次已发布" });
        await refresh(result.routedTo ? undefined : result.id);
      }
    } catch (error) {
      if (!request.signal.aborted) {
        const uploadUncertain = !taskId && key && (error.status === 0 || error.status >= 500 || [408, 409, 429].includes(error.status));
        if (uploadUncertain) {
          setJob({ name, key, file: selectedFile, status: "uploadUncertain", message: error.message });
        } else {
          const interrupted = taskId && [0, 500, 502, 503, 504].includes(error.status);
          setJob({ name, taskId, status: interrupted ? "interrupted" : "failed", message: error.message });
        }
      }
    } finally {
      if (!request.signal.aborted) setBusy(false);
      if (uploadRequest.current === request) uploadRequest.current = null;
    }
  }

  return (
    <PageContainer
      title={title}
      extra={[
        !pilot && <Button key="legacy" aria-label="经典视图" href={legacyLink(module, selected?.id)} icon={<DashboardOutlined />}>经典视图</Button>,
        canManageRules && <Button key="rules" aria-label="解析规则"
          href={pilotUnified ? "/settings/?tab=middleware" : undefined}
          onClick={() => { if (!pilotUnified) setShowRules(true); }}>解析规则</Button>,
        pilotExports && <Button key="exports" onClick={() => setShowExports(true)}>批次导出与恢复</Button>,
        canImport && <Button key="upload" aria-label={importLabel} type="primary" icon={<CloudUploadOutlined />} loading={busy} onClick={() => fileInput.current?.click()}>{importLabel}</Button>,
        <CopyInvestigationLink key="share" />,
        pilotCollab && <SavedViewsMenu key="views" api={api} role={role} />,
      ].filter(Boolean)}
    >
      {canManageRules && !pilotUnified && showRules && <MiddlewareRules api={api} close={() => setShowRules(false)} />}
      {pilotExports && showExports && <BatchExports api={api} module={module} role={role} batch={selected}
        onRestored={() => refresh()} onClose={() => setShowExports(false)} />}
      {canImport && <input
        ref={fileInput}
        hidden
        type="file"
        aria-label={fileLabel}
        accept={extensions.join(",")}
        onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) runImport(file);
        }}
      />}
      <Flex vertical gap={16}>
        <ImportStatus job={job} resume={() => runImport(null, job)} dismiss={() => setJob(null)} />
        {pilotGovernance && deletion && <Alert
          type={deletion.state === "deleted" ? "success" : "warning"} showIcon
          title={deletion.state === "deleted" ? "批次已删除，证据已保全" : "批次已移出工作台，清理待完成"}
          description={deletion.error ? `${deletion.name} · ${deletion.error}` : deletion.name}
          closable={deletion.state === "deleted" ? { onClose: () => setDeletion(null) } : false}
          action={deletion.state === "pending" && <Button onClick={retryDeletion} loading={retryingDelete}>继续清理</Button>}
        />}
        <ProCard wrap gutter={[16, 16]} ghost>
          <ProCard colSpan={{ xs: 24, lg: 6, xxl: 5 }} ghost>
            <BatchList {...{ batches, selected, choose, refresh: () => refresh(), loading, error: listError, module }} />
          </ProCard>
          <ProCard colSpan={{ xs: 24, lg: 18, xxl: 19 }} ghost>
            {selected ? (
              <Flex key={selected.id} vertical gap={16}>
                <BatchOverview batch={selected} module={module} />
                {pilotGovernance && <BatchGovernance api={api} module={module} batch={selected} role={role}
                  onChanged={refresh} onDelete={recordDeletion} />}
                {pilot && !pilotInspection && module !== "edr" ? <EventConsole module={module} batch={selected} api={api} active /> :
                  // EDR 没有事件查询，不挂事件现场：它的 q 属于表检索，两个钩子会争用同一个地址栏参数。
                  module === "edr" ? <BatchWorkbench module={module} batch={selected} batches={batches} api={api} view={view} setView={setView}
                    canRunAnalysis={canRunAnalysis} role={role} /> :
                  <BatchPane module={module} batch={selected} batches={batches} api={api} view={view} setView={setView}
                    canRunAnalysis={canRunAnalysis} role={role} />}
              </Flex>
            ) : <ProCard>
              {loading ? <Spin description="正在读取批次" /> : <Empty
                image={selectedId ? <FolderOpenOutlined /> : <DatabaseOutlined />}
                description={listError ? "批次清单读取失败" : selectedId ? "指定批次不存在或当前账户无权访问" : "暂无可见批次"}
              >
                {listError && <Button onClick={() => refresh()}>重试</Button>}
                {!listError && selectedId && batches.length > 0 && <Button onClick={() => choose(batches[0].id)}>打开最新批次</Button>}
              </Empty>}
            </ProCard>}
          </ProCard>
        </ProCard>
      </Flex>
    </PageContainer>
  );
}
