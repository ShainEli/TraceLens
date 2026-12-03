import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Alert, Button, Drawer, Empty, Flex, Input, Select, Spin, Tabs, Tag, Typography } from "antd";
import { DashboardOutlined, PlayCircleOutlined, ReloadOutlined, StopOutlined } from "@ant-design/icons";
import { ProCard, ProDescriptions, ProTable } from "@ant-design/pro-components";
import { dateTime, formatNumber } from "./events.jsx";
import { TRUNCATION_MARK, coverageFlags, coverageRows, isTruncated, storageText } from "./coverageDisplay.js";
import ModelConfig from "./ModelConfig.jsx";
import { analysisPolicy, analysisRunStatus, tieredAnalysisMode } from "./analysis.js";
import { pilotUnified } from "./session.js";

export function usePanelData(load, active, revision = 0) {
  const [result, setResult] = useState(null);
  const current = result?.load === load && result.revision === revision ? result : null;

  useEffect(() => {
    if (!active || current) return;
    const request = new AbortController();
    load(request.signal).then((data) => {
      if (!request.signal.aborted) setResult({ load, revision, data });
    }, (error) => {
      if (!request.signal.aborted) setResult({ load, revision, error: error.message });
    });
    return () => request.abort();
  }, [load, active, revision, current]);

  return { loading: !current, ...current };
}

export function newRunId() {
  // The internal HTTP deployment does not expose crypto.randomUUID().
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0"));
  return [hex.slice(0, 4), hex.slice(4, 6), hex.slice(6, 8), hex.slice(8, 10), hex.slice(10)]
    .map((part) => part.join("")).join("-");
}

export function ReportText({ value }) {
  return <pre style={{ margin: 0, maxHeight: "min(56vh, 620px)", overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
    tabIndex={0} aria-label="研判正文">{value}</pre>;
}

const evidenceLabels = {
  windows: "Windows 事件",
  artifacts: "主机工件",
  edr: "EDR",
  middleware: "中间件日志",
  database: "数据库日志",
  process: "进程",
  network: "网络连接",
  service: "服务",
};

const coverageLabels = {
  available: { text: "可用", color: "success" },
  empty: { text: "无记录", color: "default" },
  unavailable: { text: "不可用", color: "warning" },
  not_linked: { text: "未关联", color: "default" },
};

const batchIdStyle = {
  display: "block", maxWidth: 260, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
};

const coverageColumns = [
  { title: "证据源", render: (_, row) => <span style={{ paddingInlineStart: row.nested ? 16 : 0 }}>
    {evidenceLabels[row.module] ?? row.module}
    {row.batchId && <Typography.Text type="secondary" style={batchIdStyle} title={row.batchId}>{row.batchId}</Typography.Text>}
  </span> },
  { title: "状态", render: (_, row) => {
    const label = coverageLabels[row.status];
    return label ? <Tag color={label.color}>{label.text}</Tag> : "—";
  } },
  { title: "记录总数", align: "right", render: (_, row) => formatNumber(row.totalRows) },
  { title: "样本数", align: "right", render: (_, row) => formatNumber(row.sampledRows) },
  { title: "样本上限", align: "right", render: (_, row) => formatNumber(row.maxRows) },
];

const memberColumns = {
  storage: { title: "存储", width: 92, render: (_, row) => storageText(row.storage) },
  truncated: { title: "截断", width: 84, render: (_, row) => isTruncated(row)
    ? <Tag color="warning">{TRUNCATION_MARK}</Tag> : "—" },
};

export function CoverageTable({ coverage }) {
  const rows = coverageRows(coverage);
  const flags = coverageFlags(rows);
  return <ProTable columns={[
    ...coverageColumns,
    ...(flags.storage ? [memberColumns.storage] : []),
    ...(flags.truncated ? [memberColumns.truncated] : []),
  ]} dataSource={rows} rowKey="key"
    search={false} options={false} toolBarRender={false} cardProps={false} size="small"
    pagination={false} scroll={{ x: 470 + (flags.storage ? 92 : 0) + (flags.truncated ? 84 : 0) }} />;
}

function AnalysisCoverage({ api, batchId, mode, active, runCoverage, evidenceRevision }) {
  const [revision, setRevision] = useState(0);
  const load = useCallback((signal) => api.analysisCoverage(batchId, signal, mode), [api, batchId, mode]);
  const { loading, data, error } = usePanelData(load, active && !runCoverage, `${evidenceRevision}/${revision}`);

  if (runCoverage) return <ProCard title="本次研判证据覆盖" variant="outlined" size="small">
    <CoverageTable coverage={runCoverage} />
  </ProCard>;

  return <ProCard title="证据覆盖预览" variant="outlined" size="small"
    extra={<Button type="text" icon={<ReloadOutlined />} loading={loading} aria-label="刷新证据覆盖"
      onClick={() => setRevision((value) => value + 1)} />}>
    {loading ? <Spin description="正在读取证据覆盖" /> : error ? <Alert type="error" showIcon title={error} />
      : Array.isArray(data?.sources) ? <CoverageTable coverage={data} />
        : <Alert type="error" showIcon title="服务未返回有效的证据覆盖" />}
  </ProCard>;
}

export function InvestigationTrace({ turns }) {
  if (!Array.isArray(turns) || !turns.length) return null;
  return <ProCard title="逐轮取证轨迹" variant="outlined" size="small">
    <ProTable
      dataSource={turns.map((turn, index) => ({ ...turn, key: index }))}
      rowKey="key" size="small" search={false} options={false} toolBarRender={false} cardProps={false}
      pagination={false} scroll={{ x: 590, y: 340 }}
      columns={[
        { title: "轮次", dataIndex: "round", width: 62 },
        { title: "工具", dataIndex: "tool", width: 145, ellipsis: true },
        { title: "协议", width: 84, render: (_, turn) => turn.protocol === "text" ? "文本" : "原生" },
        { title: "参数", width: 120, ellipsis: true, render: (_, turn) => turn.args ? JSON.stringify(turn.args) : "—" },
        { title: "结果摘要", dataIndex: "resultHead", ellipsis: true },
      ]}
    />
  </ProCard>;
}

function ReportDetail({ api, batchId, reportId, mode }) {
  const load = useCallback((signal) => api.analysisReport(batchId, reportId, mode, signal), [api, batchId, reportId, mode]);
  const { loading, data, error } = usePanelData(load, true);
  if (loading) return <Spin description="正在读取研判详情" />;
  if (error) return <Alert type="error" showIcon title={error} />;
  return <Flex vertical gap={16}>
    <ProDescriptions size="small" column={{ xs: 1, sm: 2 }} columns={[
      { title: "平台", render: () => data.platformName },
      { title: "模型", render: () => data.model },
      { title: "研判时间", span: 2, render: () => dateTime(data.createdAt) },
    ]} />
    {data.coverage && <ProCard title="本次研判证据覆盖" variant="outlined" size="small">
      <CoverageTable coverage={data.coverage} />
    </ProCard>}
    {mode === "tier2" && <InvestigationTrace turns={data.turns} />}
    <ReportText value={data.markdown} />
  </Flex>;
}

function AnalysisHistory({ api, batchId, mode, active, revision, refresh }) {
  const load = useCallback((signal) => api.analysisHistory(batchId, mode, signal), [api, batchId, mode]);
  const { loading, data, error } = usePanelData(load, active, revision);
  const [reportId, setReportId] = useState(null);
  const rows = data?.items ?? [];
  const showReport = active && rows.some((row) => row.id === reportId);

  return <ProCard title="研判历史" extra={<Button type="text" icon={<ReloadOutlined />} loading={loading}
    aria-label="刷新研判历史" onClick={refresh} />}>
    {error ? <Alert type="error" showIcon title={error} /> : <ProTable dataSource={rows} rowKey="id" loading={loading}
      columns={[
        { title: "研判时间", width: 185, render: (_, row) => dateTime(row.createdAt) },
        { title: "平台", dataIndex: "platformName", ellipsis: true },
        { title: "模型", dataIndex: "model", ellipsis: true },
        { title: "操作", width: 110, render: (_, row) => <Button type="link" onClick={() => setReportId(row.id)}>查看详情</Button> },
      ]}
      search={false} options={false} toolBarRender={false} cardProps={false} size="small"
      pagination={rows.length > 10 ? { pageSize: 10, showSizeChanger: false } : false}
      scroll={{ x: 510 }} tableLayout="fixed"
      locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={mode === "fusion" ? "当前批次暂无你的融合研判历史" : "当前批次暂无你的研判历史"} /> }} />}
    <Drawer open={showReport} onClose={() => setReportId(null)} title="研判详情" size="min(100vw, 736px)">
      {showReport && <ReportDetail key={reportId} api={api} batchId={batchId} reportId={reportId} mode={mode} />}
    </Drawer>
  </ProCard>;
}

const statusLabels = {
  starting: "正在启动研判",
  running: "正在接收研判结果",
  stopping: "正在停止研判",
  done: "研判完成，已保存至历史",
  cancelled: "研判已停止",
  local_fallback: "模型研判失败，已显示本地证据结论",
};

const analysisStatusLabels = {
  recovering: "服务仍在处理此任务，可再次核对状态。",
  abandoned: "研判连接已断开，请核对历史。",
  revoked: "研判权限已撤回。",
  lost: "研判执行副本已失联。",
  failed: "研判未完成。",
};

export function AnalysisDelivery({ delivery }) {
  if (!delivery) return null;
  return <Flex gap={8} wrap>
    {delivery.replica && <Tag>研判副本 {delivery.replica}</Tag>}
    {delivery.cancelReplica && <Tag>停止请求副本 {delivery.cancelReplica}</Tag>}
    {Number.isSafeInteger(delivery.fragments) && delivery.fragments > 0 && <Tag>接收增量 {delivery.fragments} 段</Tag>}
    {Number.isSafeInteger(delivery.firstDeltaMs) && <Tag>浏览器首段 {delivery.firstDeltaMs} 毫秒</Tag>}
    {Number.isSafeInteger(delivery.elapsedMs) && <Tag>浏览器用时 {delivery.elapsedMs} 毫秒</Tag>}
  </Flex>;
}

function AnalysisMode({ api, batchId, active, keepRunning = active, canRun, mode,
  analysis = false, canConfigure = false, compatibility = false }) {
  const modelLabel = useId();
  const leadsLabel = useId();
  const tiered = tieredAnalysisMode(mode);
  const [modelRevision, setModelRevision] = useState(0);
  const [historyRevision, setHistoryRevision] = useState(0);
  const [selectedModel, setSelectedModel] = useState();
  const [status, setStatus] = useState(null);
  const [output, setOutput] = useState("");
  const [runCoverage, setRunCoverage] = useState(null);
  const [leads, setLeads] = useState("");
  const [turns, setTurns] = useState([]);
  const [runError, setRunError] = useState("");
  const [unconfirmed, setUnconfirmed] = useState(null);
  const [delivery, setDelivery] = useState(null);
  const [checking, setChecking] = useState(false);
  const [showConfig, setShowConfig] = useState(false);
  const currentRun = useRef(null);
  const visibleRun = useRef(null);
  const statusRequest = useRef(null);
  const { data: modelData, loading: loadingModels, error: modelError } = usePanelData(api.analysisModels, active && canRun, modelRevision);
  const models = modelData?.models ?? [];
  const modelId = [selectedModel, modelData?.defaultPlatformId, models[0]?.id]
    .find((id) => models.some((model) => model.id === id));
  const busy = ["starting", "running", "stopping"].includes(status);
  const statusLabel = status === "local_fallback" && !output
    ? "任务已降级，当前连接未收到本地证据正文。"
    : statusLabels[status] ?? (analysis ? analysisStatusLabels[status] : null);

  useEffect(() => () => {
    currentRun.current?.controller.abort();
    statusRequest.current?.abort();
    currentRun.current = null;
    visibleRun.current = null;
  }, [api]);

  useEffect(() => {
    if (!analysis || active) return;
    setShowConfig(false);
    statusRequest.current?.abort();
    statusRequest.current = null;
    setChecking(false);
    if (keepRunning) return;
    const abandoned = currentRun.current;
    if (!abandoned) return;
    currentRun.current = null;
    visibleRun.current = null;
    abandoned.controller.abort();
    setStatus("failed");
    setOutput("");
    setTurns([]);
    setRunCoverage(null);
    setDelivery(null);
    setUnconfirmed(abandoned.request);
    setRunError("研判视图已切换。可核对任务状态及历史。");
  }, [analysis, active, keepRunning]);

  function refreshHistory() {
    setHistoryRevision((revision) => revision + 1);
  }

  async function start() {
    if (!canRun || !modelId || currentRun.current || unconfirmed) return;
    const request = { runId: newRunId(), batchId, platformId: modelId, mode, ...(tiered && { leads }) };
    const run = { id: request.runId, request, controller: new AbortController(), stopping: false, started: performance.now() };
    currentRun.current = run;
    visibleRun.current = run.id;
    setUnconfirmed(null);
    setDelivery(null);
    setStatus("starting");
    setRunError("");
    setOutput("");
    setRunCoverage(null);
    setTurns([]);
    const isCurrent = () => currentRun.current === run && !run.controller.signal.aborted;

    try {
      const outcome = await api.startAnalysis(request, {
        signal: run.controller.signal,
        onReady: (header) => {
          if (!isCurrent()) return;
          if (!run.stopping) setStatus("running");
          if (analysis) setDelivery(previous => ({ ...previous, ...header, fragments: 0 }));
        },
        onDelta: (text) => {
          if (!isCurrent() || (analysis && run.stopping)) return;
          setOutput((previous) => previous + text);
          if (analysis) {
            const elapsed = Math.round(performance.now() - run.started);
            setDelivery(previous => ({ ...previous, fragments: (previous?.fragments ?? 0) + 1,
              firstDeltaMs: previous?.firstDeltaMs ?? elapsed }));
          }
        },
        ...(mode === "tier2" && { onEvent: (name, turn) => {
          if (name !== "turn" || !isCurrent() || run.stopping || !Number.isSafeInteger(turn?.round)
              || typeof turn.tool !== "string") return;
          setTurns(previous => [...previous, turn]);
        } }),
      });
      if (!isCurrent()) return;
      if (analysis) setDelivery(previous => ({ ...previous, elapsedMs: Math.round(performance.now() - run.started) }));
      setStatus(outcome.status);
      if (outcome.status === "done") {
        setOutput(outcome.report.markdown);
        setRunCoverage(outcome.report.coverage ?? null);
        if (mode === "tier2") setTurns(outcome.report.turns);
        setRunError("");
        refreshHistory();
      } else if (outcome.status === "local_fallback") {
        setOutput(outcome.markdown);
        setRunError("");
      }
    } catch (error) {
      if (isCurrent()) {
        let terminal = "failed";
        const denied = [401, 403].includes(error.status) || ["authorization_revoked", "revoked"].includes(error.code);
        if (analysis && denied) {
          setOutput("");
          setRunCoverage(null);
          setTurns([]);
        }
        if (analysis && error.terminal) {
          try {
            const confirmed = analysisRunStatus(await api.analysisStatus(batchId, run.id, run.controller.signal, mode));
            if (confirmed && confirmed !== "recovering") terminal = confirmed;
          } catch (stateError) {
            if (stateError.status === 401 || stateError.status === 403) terminal = "revoked";
          }
          if (!isCurrent()) return;
        }
        setStatus(terminal);
        setRunError(error.message);
        if (analysis && (terminal === "revoked" || terminal === "local_fallback" || denied)) {
          setOutput("");
          setRunCoverage(null);
          setTurns([]);
        }
        if (analysis && !error.terminal && (error.status == null || [0, 408, 409, 429].includes(error.status) || error.status >= 500)) {
          setUnconfirmed(request);
        }
        refreshHistory();
      }
    } finally {
      if (currentRun.current === run) currentRun.current = null;
    }
  }

  async function checkStatus(cancel = false) {
    if (!unconfirmed || statusRequest.current) return;
    const target = unconfirmed;
    const request = new AbortController();
    statusRequest.current = request;
    setChecking(true);
    setRunError("");
    try {
      if (cancel) {
        const header = await api.stopAnalysis(batchId, target.runId, request.signal, target.mode);
        if (!request.signal.aborted && header.replica) setDelivery(previous => ({ ...previous, cancelReplica: header.replica }));
      }
      const response = await api.analysisStatus(batchId, target.runId, request.signal, target.mode);
      if (request.signal.aborted) return;
      const next = analysisRunStatus(response);
      if (!next) throw new Error("服务未确认任务状态");
      setStatus(next);
      if (response.replica) setDelivery(previous => ({ ...previous, replica: response.replica }));
      if (next !== "recovering") {
        setUnconfirmed(null);
        refreshHistory();
      }
      if (next === "revoked" || next === "local_fallback") {
        setOutput("");
        setRunCoverage(null);
        setTurns([]);
      }
      if (next === "done" && typeof response.report?.markdown === "string") {
        setOutput(response.report.markdown);
        setRunCoverage(response.report.coverage ?? null);
        if (mode === "tier2") setTurns(response.report.turns ?? []);
      }
    } catch (error) {
      if (!request.signal.aborted) {
        setRunError(error.message);
        if ([401, 403, 404].includes(error.status)) {
          setOutput("");
          setRunCoverage(null);
          setTurns([]);
          setUnconfirmed(null);
          if ([401, 403].includes(error.status)) setStatus("revoked");
          refreshHistory();
        }
      }
    } finally {
      if (!request.signal.aborted) setChecking(false);
      if (statusRequest.current === request) statusRequest.current = null;
    }
  }

  async function stop() {
    const run = currentRun.current;
    if (!(status === "running" || (analysis && status === "starting")) || !run || run.stopping) return;
    run.stopping = true;
    setStatus("stopping");
    setRunError("");
    try {
      const header = await api.stopAnalysis(batchId, run.id, run.controller.signal, mode);
      if (analysis && visibleRun.current === run.id && !run.controller.signal.aborted && header?.replica) {
        setDelivery(previous => ({ ...previous, cancelReplica: header.replica }));
      }
    } catch (error) {
      if (currentRun.current !== run || run.controller.signal.aborted) return;
      run.stopping = false;
      setStatus(status);
      setRunError(error.status === 404 ? "服务未找到可停止的任务，正在等待研判结果" : error.message);
    }
  }

  return <Flex vertical gap={16}>
    <ProCard>
      <Flex vertical gap={16}>
        {(mode === "fusion" || tiered) && <AnalysisCoverage api={api} batchId={batchId} mode={mode} active={active}
          runCoverage={runCoverage} evidenceRevision={historyRevision} />}
        {canRun ? <>
          {tiered && <Flex vertical gap={6}>
            <Typography.Text id={leadsLabel} strong>研判线索（可选）</Typography.Text>
            <Input.TextArea aria-labelledby={leadsLabel} autoSize={{ minRows: 2, maxRows: 6 }}
              maxLength={1000} value={leads} onChange={(event) => setLeads(event.target.value)} disabled={busy}
              placeholder="每行填写一条线索，例如 IP、域名、哈希或时间" />
          </Flex>}
          <Flex wrap align="center" gap={12}>
            <Typography.Text id={modelLabel} strong>研判模型</Typography.Text>
            <Select aria-labelledby={modelLabel} placeholder="选择研判模型" style={{ width: "min(100%, 370px)" }}
              value={modelId} onChange={setSelectedModel} loading={loadingModels} disabled={busy || !models.length}
              options={models.map((model) => ({ value: model.id, label: `${model.name}（${model.model}）` }))} />
            <Button type="primary" icon={<PlayCircleOutlined />} aria-label="开始研判"
              disabled={busy || !modelId || Boolean(unconfirmed)} onClick={() => void start()}>开始研判</Button>
            {analysis && unconfirmed && <Button loading={checking} onClick={() => void checkStatus()}>核对任务状态</Button>}
            {analysis && unconfirmed && status === "recovering" && <Button danger disabled={checking}
              onClick={() => void checkStatus(true)}>停止该任务</Button>}
            {canConfigure && <Button disabled={busy} href={pilotUnified ? "/settings/?tab=models" : undefined}
              onClick={() => { if (!pilotUnified) setShowConfig(true); }}>研判平台设置</Button>}
            {busy && <Button danger icon={<StopOutlined />} loading={status === "stopping"}
              aria-label="停止研判" disabled={status !== "running" && !(analysis && status === "starting")} onClick={stop}>停止研判</Button>}
          </Flex>
          {modelError && <Alert showIcon type="error" title={modelError}
            action={<Button size="small" onClick={() => setModelRevision((revision) => revision + 1)}>重试</Button>} />}
          {!loadingModels && !modelError && !models.length && <Alert showIcon type="info" title="当前未配置可用的研判模型" />}
        </> : <Typography.Text type="secondary">{compatibility
          ? "兼容回退期间可查看已有研判历史。"
          : "开始研判需要管理员或响应人员权限。"}</Typography.Text>}
        {analysis && <AnalysisDelivery delivery={delivery} />}
        {statusLabel && <div role="status"><Typography.Text type={status === "done" ? "success" : "secondary"}>
          {statusLabel}
        </Typography.Text></div>}
        {runError && <Alert showIcon type="error" title={runError} />}
        {mode === "tier2" && <InvestigationTrace turns={turns} />}
        {output && <ProCard title={status === "local_fallback" ? "本地证据结论" : status === "done" ? "本次研判结论" : busy ? "实时研判输出" : "研判中断时的输出"} variant="outlined" size="small">
          <ReportText value={output} />
        </ProCard>}
      </Flex>
    </ProCard>
    <AnalysisHistory api={api} batchId={batchId} mode={mode} active={active} revision={historyRevision} refresh={refreshHistory} />
    {canConfigure && !pilotUnified && showConfig && <ModelConfig api={api} close={() => setShowConfig(false)}
      onSaved={() => setModelRevision(revision => revision + 1)} />}
  </Flex>;
}

function ManagedAnalysis({ api, batchId, canRun, active, admin }) {
  const [revision, setRevision] = useState(0);
  const [mode, setMode] = useState("single");
  const fusion = Boolean(api.analysisCoverage);
  const tiered = api.tieredAnalysis;
  const { data, error, loading } = usePanelData(api.analysisMode, active, revision);
  const policy = analysisPolicy(data);
  if (!active && !policy) return null;
  if (loading) return <Spin description="正在检查研判服务" />;
  if (error || !policy || (tiered && data?.analysisTiered !== true)) return <Alert type="error" showIcon title={error || "服务未返回有效的阶段 5 状态"}
    action={<Button onClick={() => setRevision(value => value + 1)}>重试</Button>} />;
  if (fusion) return <Tabs activeKey={mode} onChange={setMode} destroyOnHidden={false} items={[
    { key: "single", label: "单批次研判" },
    { key: "fusion", label: "融合研判" },
    ...(tiered ? [{ key: "tier1", label: "Tier1 分级研判" }, { key: "tier2", label: "Tier2 调查" }] : []),
  ].map((item) => ({
    ...item,
    children: <AnalysisMode api={api} batchId={batchId} mode={item.key} active={active && mode === item.key}
      keepRunning={active} canRun={canRun && policy.writable} canConfigure={admin && policy.writable}
      analysis compatibility={!policy.writable} />,
  }))} />;
  return <AnalysisMode api={api} batchId={batchId} mode="single" active={active}
    canRun={canRun && policy.writable} canConfigure={admin && policy.writable} analysis compatibility={!policy.writable} />;
}

export function AnalysisPanel({ module, api, batchId, active, canRun, legacyHref, analysis = false, admin = false }) {
  const [mode, setMode] = useState("single");
  if (analysis && (module === "windows" || module === "linux" || module === "edr" || module === "middleware" || module === "database")) {
    return <ManagedAnalysis api={api} batchId={batchId} canRun={canRun} active={active} admin={admin} />;
  }
  if (module !== "windows") {
    return <AnalysisMode api={api} batchId={batchId} mode="single" canRun={canRun} active={active} />;
  }

  const items = [
    { key: "single", label: "单批次研判" },
    { key: "fusion", label: "融合研判" },
  ].map((item) => ({
    ...item,
    children: <AnalysisMode api={api} batchId={batchId} mode={item.key} canRun={canRun}
      active={active && mode === item.key} />,
  }));

  return <Tabs activeKey={mode} onChange={setMode} items={items} destroyOnHidden={false}
    tabBarExtraContent={<Button href={legacyHref} icon={<DashboardOutlined />}
      aria-label="经典视图分级研判">经典视图分级研判</Button>} />;
}
