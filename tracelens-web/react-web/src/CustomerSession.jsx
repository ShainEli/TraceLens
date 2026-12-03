import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Alert, Button, Drawer, Empty, Flex, Input, Select, Spin, Tabs, Tag, Typography } from "antd";
import { PlayCircleOutlined, ReloadOutlined, StopOutlined } from "@ant-design/icons";
import { ProCard, ProDescriptions, ProTable } from "@ant-design/pro-components";
import { dateTime } from "./events.jsx";
import { CoverageTable, InvestigationTrace, ReportText, AnalysisDelivery, newRunId, usePanelData } from "./AnalysisPanel.jsx";
import ModelConfig from "./ModelConfig.jsx";
import { customerHistoryRow, customerAnalysisMode } from "./customerAnalysis.js";
import { analysisRunStatus } from "./analysis.js";
import { pilotUnified } from "./session.js";

const statusLabels = {
  starting: "正在启动研判",
  running: "正在接收研判结果",
  stopping: "正在停止研判",
  done: "研判完成，已保存至历史",
  cancelled: "研判已停止",
  local_fallback: "模型研判失败，已显示本地证据结论",
};

const recoveryStatusLabels = {
  recovering: "服务仍在处理此任务，可再次核对状态。",
  abandoned: "研判连接已断开，请核对历史。",
  revoked: "研判权限已撤回。",
  lost: "研判执行副本已失联。",
  failed: "研判未完成。",
};

function CustomerReportDetail({ api, customerId, reportId, mode }) {
  const load = useCallback((signal) => api.customerReport(customerId, reportId, mode, signal), [api, customerId, reportId, mode]);
  const { loading, data, error } = usePanelData(load, true);
  if (loading) return <Spin description="正在读取研判详情" />;
  if (error) return <Alert type="error" showIcon title={error} />;
  return <Flex vertical gap={16}>
    <ProDescriptions size="small" column={{ xs: 1, sm: 2 }} columns={[
      { title: "平台", render: () => data.platformName },
      { title: "模型", render: () => data.model },
      { title: "会话轮次", render: () => data.sessionRound ?? "—" },
      { title: "研判时间", render: () => dateTime(data.createdAt) },
    ]} />
    {data.coverage && <ProCard title="本次研判证据覆盖" variant="outlined" size="small">
      <CoverageTable coverage={data.coverage} />
    </ProCard>}
    {mode === "agent" && <InvestigationTrace turns={data.turns} />}
    <ReportText value={data.markdown} />
  </Flex>;
}

function CustomerHistory({ api, customerId, mode, active, revision, refresh }) {
  const load = useCallback((signal) => api.customerHistory(customerId, mode, signal), [api, customerId, mode]);
  const { loading, data, error } = usePanelData(load, active && customerId != null, revision);
  const [reportId, setReportId] = useState(null);
  const rows = data?.items ?? [];
  const showReport = active && rows.some((row) => row.id === reportId && customerHistoryRow(row).openable);

  return <ProCard title="研判历史" extra={<Button type="text" icon={<ReloadOutlined />} loading={loading}
    aria-label="刷新研判历史" onClick={refresh} />}>
    {error ? <Alert type="error" showIcon title={error} /> : <ProTable dataSource={rows} rowKey="id" loading={loading}
      columns={[
        { title: "研判时间", width: 185, render: (_, row) => dateTime(row.createdAt) },
        { title: "平台", dataIndex: "platformName", ellipsis: true },
        { title: "模型", dataIndex: "model", ellipsis: true },
        { title: "轮次", width: 70, render: (_, row) => row.sessionRound ?? "—" },
        { title: "操作", width: 110, render: (_, row) => {
          const entry = customerHistoryRow(row);
          return entry.openable
            ? <Button type="link" onClick={() => setReportId(row.id)}>查看详情</Button>
            : <Tag>{entry.revokedLabel}</Tag>;
        } },
      ]}
      search={false} options={false} toolBarRender={false} cardProps={false} size="small"
      pagination={rows.length > 10 ? { pageSize: 10, showSizeChanger: false } : false}
      scroll={{ x: 580 }} tableLayout="fixed"
      locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={mode === "agent" ? "当前客户暂无你的智能体调查历史" : "当前客户暂无你的融合研判历史"} /> }} />}
    <Drawer open={showReport} onClose={() => setReportId(null)} title="研判详情" size="min(100vw, 736px)">
      {showReport && <CustomerReportDetail key={reportId} api={api} customerId={customerId} reportId={reportId} mode={mode} />}
    </Drawer>
  </ProCard>;
}

function CustomerAnalysisMode({ api, customerId, mode, active, canRun, canConfigure = false, compatibility = false,
  leads, setLeads, historyRevision, refreshHistory, onCompleted }) {
  const modelLabel = useId();
  const leadsLabel = useId();
  const agent = mode === "agent";
  const [modelRevision, setModelRevision] = useState(0);
  const [selectedModel, setSelectedModel] = useState();
  const [status, setStatus] = useState(null);
  const [output, setOutput] = useState("");
  const [runCoverage, setRunCoverage] = useState(null);
  const [turns, setTurns] = useState([]);
  const [runError, setRunError] = useState("");
  const [unconfirmed, setUnconfirmed] = useState(null);
  const [delivery, setDelivery] = useState(null);
  const [checking, setChecking] = useState(false);
  const [showConfig, setShowConfig] = useState(false);
  const currentRun = useRef(null);
  const visibleRun = useRef(null);
  const statusRequest = useRef(null);
  const { data: modelData, loading: loadingModels, error: modelError } = usePanelData(api.customerModels, active && canRun, modelRevision);
  const models = (modelData?.platforms ?? modelData?.models ?? []).filter((model) => model.enabled !== false);
  const modelId = [selectedModel, modelData?.defaultPlatformId, models[0]?.id]
    .find((id) => models.some((model) => model.id === id));
  const busy = ["starting", "running", "stopping"].includes(status);
  const statusLabel = status === "local_fallback" && !output
    ? "任务已降级，当前连接未收到本地证据正文。"
    : statusLabels[status] ?? recoveryStatusLabels[status];

  useEffect(() => () => {
    currentRun.current?.controller.abort();
    statusRequest.current?.abort();
    currentRun.current = null;
    visibleRun.current = null;
  }, [api]);

  async function start() {
    if (!canRun || !modelId || currentRun.current || unconfirmed || !customerAnalysisMode(mode)) return;
    const request = { runId: newRunId(), customerId, platformId: modelId, mode, ...(leads ? { leads } : {}) };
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
      const outcome = await api.startCustomerAnalysis(request, {
        signal: run.controller.signal,
        onReady: (header) => {
          if (!isCurrent()) return;
          if (!run.stopping) setStatus("running");
          setDelivery(previous => ({ ...previous, ...header, fragments: 0 }));
        },
        onDelta: (text) => {
          if (!isCurrent() || run.stopping) return;
          setOutput((previous) => previous + text);
          const elapsed = Math.round(performance.now() - run.started);
          setDelivery(previous => ({ ...previous, fragments: (previous?.fragments ?? 0) + 1,
            firstDeltaMs: previous?.firstDeltaMs ?? elapsed }));
        },
        ...(agent && { onEvent: (name, turn) => {
          if (name !== "turn" || !isCurrent() || run.stopping || !Number.isSafeInteger(turn?.round)
              || typeof turn.tool !== "string") return;
          setTurns(previous => [...previous, turn]);
        } }),
      });
      if (!isCurrent()) return;
      setDelivery(previous => ({ ...previous, elapsedMs: Math.round(performance.now() - run.started) }));
      setStatus(outcome.status);
      if (outcome.status === "done") {
        setOutput(outcome.report.markdown);
        setRunCoverage(outcome.report.coverage ?? null);
        if (agent) setTurns(outcome.report.turns);
        setRunError("");
        onCompleted();
      } else if (outcome.status === "local_fallback") {
        setOutput(outcome.markdown);
        setRunError("");
      }
    } catch (error) {
      if (isCurrent()) {
        let terminal = "failed";
        const denied = [401, 403].includes(error.status) || ["authorization_revoked", "revoked"].includes(error.code);
        if (denied) {
          setOutput("");
          setRunCoverage(null);
          setTurns([]);
        }
        if (error.terminal) {
          try {
            const confirmed = analysisRunStatus(await api.customerStatus(customerId, run.id, run.controller.signal, mode));
            if (confirmed && confirmed !== "recovering") terminal = confirmed;
          } catch (stateError) {
            if (stateError.status === 401 || stateError.status === 403) terminal = "revoked";
          }
          if (!isCurrent()) return;
        }
        setStatus(terminal);
        setRunError(error.message);
        if (terminal === "revoked" || terminal === "local_fallback" || denied) {
          setOutput("");
          setRunCoverage(null);
          setTurns([]);
        }
        if (!error.terminal && (error.status == null || [0, 408, 409, 429].includes(error.status) || error.status >= 500)) {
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
        const header = await api.stopCustomerAnalysis(customerId, target.runId, request.signal, target.mode);
        if (!request.signal.aborted && header.replica) setDelivery(previous => ({ ...previous, cancelReplica: header.replica }));
      }
      const response = await api.customerStatus(customerId, target.runId, request.signal, target.mode);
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
        if (agent) setTurns(response.report.turns ?? []);
        onCompleted();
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
    if (!(status === "running" || status === "starting") || !run || run.stopping) return;
    run.stopping = true;
    setStatus("stopping");
    setRunError("");
    try {
      const header = await api.stopCustomerAnalysis(customerId, run.id, run.controller.signal, mode);
      if (visibleRun.current === run.id && !run.controller.signal.aborted && header?.replica) {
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
        {canRun ? <>
          <Flex vertical gap={6}>
            <Typography.Text id={leadsLabel} strong>研判线索（可选）</Typography.Text>
            <Input.TextArea aria-labelledby={leadsLabel} autoSize={{ minRows: 2, maxRows: 6 }}
              maxLength={1000} value={leads} onChange={(event) => setLeads(event.target.value)} disabled={busy}
              placeholder="每行填写一条线索，例如 IP、域名、哈希或时间" />
          </Flex>
          <Flex wrap align="center" gap={12}>
            <Typography.Text id={modelLabel} strong>研判模型</Typography.Text>
            <Select aria-labelledby={modelLabel} placeholder="选择研判模型" style={{ width: "min(100%, 370px)" }}
              value={modelId} onChange={setSelectedModel} loading={loadingModels} disabled={busy || !models.length}
              options={models.map((model) => ({ value: model.id, label: `${model.name}（${model.model}）` }))} />
            <Button type="primary" icon={<PlayCircleOutlined />} aria-label="开始研判"
              disabled={busy || !modelId || Boolean(unconfirmed)} onClick={() => void start()}>开始研判</Button>
            {unconfirmed && <Button loading={checking} onClick={() => void checkStatus()}>核对任务状态</Button>}
            {unconfirmed && status === "recovering" && <Button danger disabled={checking}
              onClick={() => void checkStatus(true)}>停止该任务</Button>}
            {canConfigure && <Button disabled={busy} href={pilotUnified ? "/settings/?tab=models" : undefined}
              onClick={() => { if (!pilotUnified) setShowConfig(true); }}>研判平台设置</Button>}
            {busy && <Button danger icon={<StopOutlined />} loading={status === "stopping"}
              aria-label="停止研判" disabled={status !== "running" && status !== "starting"} onClick={stop}>停止研判</Button>}
          </Flex>
          {modelError && <Alert showIcon type="error" title={modelError}
            action={<Button size="small" onClick={() => setModelRevision((revision) => revision + 1)}>重试</Button>} />}
          {!loadingModels && !modelError && !models.length && <Alert showIcon type="info" title="当前未配置可用的研判模型" />}
        </> : <Typography.Text type="secondary">{compatibility
          ? "兼容回退期间可查看已有研判历史。"
          : "开始研判需要管理员或响应人员权限。"}</Typography.Text>}
        <AnalysisDelivery delivery={delivery} />
        {statusLabel && <div role="status"><Typography.Text type={status === "done" ? "success" : "secondary"}>
          {statusLabel}
        </Typography.Text></div>}
        {status === "local_fallback" && <Alert showIcon type="warning"
          title="模型研判失败，以下为本地证据摘要（未写入历史）" />}
        {runError && <Alert showIcon type="error" title={runError} />}
        {agent && <InvestigationTrace turns={turns} />}
        {runCoverage && <ProCard title="本次研判证据覆盖" variant="outlined" size="small">
          <CoverageTable coverage={runCoverage} />
        </ProCard>}
        {output && <ProCard title={status === "local_fallback" ? "本地证据结论" : status === "done" ? "本次研判结论" : busy ? "实时研判输出" : "研判中断时的输出"} variant="outlined" size="small">
          <ReportText value={output} />
        </ProCard>}
      </Flex>
    </ProCard>
    <CustomerHistory api={api} customerId={customerId} mode={mode} active={active} revision={historyRevision} refresh={refreshHistory} />
    {canConfigure && !pilotUnified && showConfig && <ModelConfig api={api} close={() => setShowConfig(false)}
      load={(signal) => api.customerConfig(signal)} save={(json) => api.saveCustomerConfig(json)}
      onSaved={() => setModelRevision(revision => revision + 1)} />}
  </Flex>;
}

function SessionStatus({ session, loading, error }) {
  if (loading) return <Spin description="正在读取会话" />;
  if (error) return <Alert showIcon type="error" title={error} />;
  if (!session) return <Typography.Text type="secondary">尚无保存的会话，开始研判后将自动保存结论与调查轨迹。</Typography.Text>;
  return <Flex gap={8} wrap>
    <Tag>会话轮次 {session.sessionRound ?? 0}</Tag>
    <Tag>成员批次 {session.members?.length ?? 0}</Tag>
    {session.mode && <Tag>{session.mode === "agent" ? "智能体调查" : "融合研判"}</Tag>}
    {session.updatedAt && <Tag>更新于 {dateTime(session.updatedAt)}</Tag>}
  </Flex>;
}

export default function CustomerSession({ api, canRun, admin = false, compatibility = false, active = true }) {
  const [customerRevision, setCustomerRevision] = useState(0);
  const [customerId, setCustomerId] = useState();
  const [mode, setMode] = useState("fusion");
  const [sessionRevision, setSessionRevision] = useState(0);
  const [historyRevision, setHistoryRevision] = useState(0);
  const [leads, setLeads] = useState("");
  const seededCustomer = useRef(null);
  const customerLoad = useCallback((signal) => api.customerList(signal), [api]);
  const { data: customerData, loading: loadingCustomers, error: customerError } = usePanelData(customerLoad, active, customerRevision);
  const customers = customerData?.customers ?? [];
  const selectedId = [customerId, customers[0]?.id].find((id) => customers.some((customer) => customer.id === id));
  const sessionLoad = useCallback((signal) => api.customerSession(selectedId, signal), [api, selectedId]);
  const { data: session, loading: loadingSession, error: sessionError } = usePanelData(sessionLoad, active && selectedId != null, sessionRevision);

  useEffect(() => {
    if (selectedId == null || loadingSession || seededCustomer.current === selectedId) return;
    seededCustomer.current = selectedId;
    setLeads(session?.leads ?? "");
  }, [selectedId, loadingSession, session]);

  function refreshHistory() {
    setHistoryRevision((revision) => revision + 1);
  }
  function onCompleted() {
    setHistoryRevision((revision) => revision + 1);
    setSessionRevision((revision) => revision + 1);
  }

  return <ProCard title="客户多主机会话">
    <Flex vertical gap={16}>
      <Flex wrap align="center" gap={12}>
        <Typography.Text strong>客户</Typography.Text>
        <Select aria-label="选择客户" placeholder="暂无可见客户" style={{ width: "min(100%, 320px)" }}
          value={selectedId} onChange={setCustomerId} loading={loadingCustomers}
          options={customers.map((customer) => ({ value: customer.id, label: customer.name }))} />
        <Button type="text" icon={<ReloadOutlined />} loading={loadingCustomers} aria-label="刷新客户"
          onClick={() => setCustomerRevision((revision) => revision + 1)} />
      </Flex>
      {customerError && <Alert showIcon type="error" title={customerError}
        action={<Button size="small" onClick={() => setCustomerRevision((revision) => revision + 1)}>重试</Button>} />}
      {selectedId != null ? <>
        <SessionStatus session={session} loading={loadingSession} error={sessionError} />
        {session?.conclusion && <ProCard title="上次会话结论" variant="outlined" size="small">
          <Flex vertical gap={12}>
            {session.llmError && <Alert showIcon type="warning"
              title="上次会话模型研判失败，展示的是本地证据摘要，未写入成功历史" />}
            <ReportText value={session.conclusion} />
          </Flex>
        </ProCard>}
        {Array.isArray(session?.turns) && session.turns.length > 0 && <InvestigationTrace turns={session.turns} />}
        <Tabs activeKey={mode} onChange={setMode} destroyOnHidden={false} items={[
          { key: "fusion", label: "多主机融合研判" },
          { key: "agent", label: "多主机智能体调查" },
        ].map((item) => ({
          ...item,
          children: <CustomerAnalysisMode key={`${selectedId}:${item.key}`} api={api} customerId={selectedId} mode={item.key}
            active={active && mode === item.key} canRun={canRun} canConfigure={admin} compatibility={compatibility}
            leads={leads} setLeads={setLeads} historyRevision={historyRevision} refreshHistory={refreshHistory} onCompleted={onCompleted} />,
        }))} />
      </> : !loadingCustomers && !customerError && <Empty description="暂无可见客户" />}
    </Flex>
  </ProCard>;
}