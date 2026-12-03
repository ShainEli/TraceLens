import { useEffect, useState } from "react";
import { Alert, Button, Drawer, Empty, Flex, Form, Spin, Tabs, Tag } from "antd";
import { ProCard, ProDescriptions, ProForm, ProFormDateTimePicker, ProFormSelect, ProFormText, ProTable } from "@ant-design/pro-components";
import { ClockCircleOutlined, ReloadOutlined } from "@ant-design/icons";
import dayjs from "dayjs";
import { safeEvidencePath } from "./EvidenceReference.jsx";
import { Pivot, pivotColumn, rowPivot, useFocusRowClass, useFocusRowScroll } from "./Pivot.jsx";
import { applyEventFilter, applyEventSlice, formFilterValues } from "./investigation.js";

const numberFormat = new Intl.NumberFormat("zh-CN");
const timeFormat = new Intl.DateTimeFormat("sv-SE", {
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit",
});

export function formatNumber(value) {
  return Number.isFinite(value) ? numberFormat.format(value) : "—";
}

export function dateTime(value) {
  if (!value) return "—";
  const date = new Date(typeof value === "number" ? value * 1000 : value);
  return Number.isNaN(date.getTime()) ? "—" : timeFormat.format(date);
}

function display(value) {
  return value == null || value === "" ? "—" : value;
}

function eventTag(value) {
  return value == null ? "—" : <Tag color="blue">{value}</Tag>;
}

function unix(value) {
  return value ? value.unix() : null;
}

function numericFilter(value, label) {
  const text = value?.trim();
  if (!text) return null;
  const number = Number(text);
  if (!/^\d+$/.test(text) || !Number.isSafeInteger(number)) {
    throw new Error(`${label}必须为非负整数`);
  }
  return number;
}

function timeFilters(values) {
  const timeStart = unix(values.timeStart);
  const timeEnd = unix(values.timeEnd);
  if (Number.isNaN(timeStart) || Number.isNaN(timeEnd)) throw new Error("请输入有效时间");
  if (timeStart != null && timeEnd != null && timeStart > timeEnd) {
    throw new Error("开始时间须早于或等于结束时间");
  }
  return { timeStart, timeEnd };
}

const TIME_MODE_OPTIONS = [
  { value: "all", label: "全部（设时间窗时仅查有时间）" },
  { value: "include_undated", label: "含无时间戳（时间窗内混排）" },
  { value: "undated", label: "仅无时间戳" },
];

function normalizeTimeMode(value) {
  return value === "include_undated" || value === "undated" ? value : null;
}

function toFilters(values, module) {
  if (module === "middleware") {
    return {
      sourceIp: values.sourceIp?.trim() || null,
      method: values.method?.trim() || null,
      status: numericFilter(values.status, "状态码"),
      keyword: values.keyword?.trim() || null,
      ...timeFilters(values),
    };
  }
  const timeMode = normalizeTimeMode(values.timeMode);
  return {
    ...(module === "linux" || module === "database" ? {
      source: values.source?.trim() || null,
      kind: values.kind?.trim() || null,
    } : {
      sourceFile: values.sourceFile?.trim() || null,
      eventId: numericFilter(values.eventId, "事件 ID "),
    }),
    ip: values.ip?.trim() || null,
    user: values.user?.trim() || null,
    keyword: values.keyword?.trim() || null,
    ...(timeMode === "undated" ? { timeStart: null, timeEnd: null } : timeFilters(values)),
    timeMode,
  };
}

// 事件表单位于批次概览与治理卡片之下：表单库默认聚焦首个输入框会把页面滚过去，落地时看不到页头。
const queryFormProps = {
  grid: true,
  rowProps: { gutter: 16 },
  colProps: { xs: 24, sm: 12, xl: 8 },
  dateFormatter: false,
  autoFocusFirstInput: false,
};

function querySubmitter(clear) {
  return {
    searchConfig: { submitText: "查询", resetText: "重置" },
    resetButtonProps: { onClick: clear, "aria-label": "重置" },
    submitButtonProps: { "aria-label": "查询" },
  };
}

function QueryTimeRange({ showTimeMode = false }) {
  return <>
    <ProFormDateTimePicker name="timeStart" label="开始时间" fieldProps={{ "aria-label": "开始时间" }} />
    <ProFormDateTimePicker name="timeEnd" label="结束时间" fieldProps={{ "aria-label": "结束时间" }} />
    {showTimeMode && (
      <ProFormSelect
        name="timeMode"
        label="时间模式"
        options={TIME_MODE_OPTIONS}
        allowClear={false}
        fieldProps={{ "aria-label": "时间模式" }}
      />
    )}
  </>;
}

function StructuredForm({ module, batch, submit, clear, form }) {
  if (module === "middleware") {
    return (
      <ProForm {...queryFormProps} form={form} onFinish={submit} submitter={querySubmitter(clear)}>
        <ProFormText name="sourceIp" label="来源 IP" />
        <ProFormText name="method" label="HTTP 方法" placeholder="例如 GET" />
        <ProFormText name="status" label="状态码" placeholder="例如 200" fieldProps={{ inputMode: "numeric" }} />
        <ProFormText name="keyword" label="URI 关键词" />
        <QueryTimeRange />
      </ProForm>
    );
  }
  const linux = module === "linux";
  const database = module === "database";
  const sources = linux ? (batch.bySource || []).map(({ source }) => source)
    : (batch.files || []).filter(({ events }) => events > 0).map(({ file }) => file);
  const sourceList = linux ? "linux-sources" : "windows-sources";
  return (
    <ProForm
      {...queryFormProps}
      form={form}
      onFinish={submit}
      submitter={querySubmitter(clear)}
    >
      {database ? (
        <ProFormSelect name="source" label="来源" placeholder="全部来源"
          options={Object.keys(batch.bySource || {}).sort().map((source) => ({ label: source, value: source }))}
          fieldProps={{ "aria-label": "来源" }} />
      ) : <>
        <ProFormText name={linux ? "source" : "sourceFile"} label={linux ? "来源" : "来源文件"}
          placeholder={linux ? "例如 UserLoginInfo" : "来源文件全名"} fieldProps={{ list: sourceList }} />
        <datalist id={sourceList}>
          {[...new Set(sources)].map((source) => <option key={source} value={source} />)}
        </datalist>
      </>}
      {linux || database ? <ProFormText name="kind" label="类型" placeholder={database ? "例如 auth_failed" : "例如 publickey"} />
        : <ProFormText name="eventId" label="事件 ID" placeholder="例如 4624" fieldProps={{ inputMode: "numeric" }} />}
      <ProFormText name="ip" label="来源 IP" />
      <ProFormText name="user" label="账户" />
      <ProFormText name="keyword" label={linux ? "摘要关键词" : "关键词"} />
      <QueryTimeRange showTimeMode />
    </ProForm>
  );
}

const errorKinds = [
  { value: "client_error", label: "client_error（访问错误）" },
  { value: "dumpio", label: "dumpio（POST 请求体）" },
  { value: "app_error", label: "app_error（应用异常）" },
];

function ErrorForm({ submit, clear, form }) {
  return (
    <ProForm {...queryFormProps} form={form} onFinish={submit} submitter={querySubmitter(clear)}>
      <ProFormSelect name="kind" label="错误类别" options={errorKinds} placeholder="全部类别"
        fieldProps={{ "aria-label": "错误类别" }} />
      <ProFormText name="ip" label="来源 IP" />
      <ProFormText name="q" label="内容关键词" />
    </ProForm>
  );
}

const sourceColumn = { title: "来源", dataIndex: "source", width: 155, ellipsis: true };
const idColumn = { title: "事件 ID", dataIndex: "eventId", width: 110, render: (_, row) => eventTag(row.eventId) };

// 事件时间：固定两行（日期 / 时间 + ±30 分钟入口），窄列下也不会把日期从中间断行。
function EventTime({ time, pivot }) {
  const text = dateTime(time);
  const space = text.indexOf(" ");
  if (space < 0) return <span style={{ whiteSpace: "nowrap" }}>{text}</span>;
  return (
    <span style={{ display: "inline-flex", flexDirection: "column", maxWidth: "100%", lineHeight: 1.4 }}>
      <span style={{ whiteSpace: "nowrap" }}>{text.slice(0, space)}</span>
      <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <span style={{ whiteSpace: "nowrap" }}>{text.slice(space + 1)}</span>
        {pivot?.onSlice && time > 0 && (
          <Button type="text" size="small" style={{ flex: "none", padding: 0 }} aria-label="前后 30 分钟" title="前后 ±30 分钟"
            icon={<ClockCircleOutlined />} onClick={() => pivot.onSlice(time)} />
        )}
      </span>
    </span>
  );
}

function timeColumn(title, width, pivot) {
  return { title, dataIndex: "time", width, render: (_, row) => <EventTime time={row.time} pivot={pivot} /> };
}

const ipColumn = (pivot) => pivotColumn({ title: "来源 IP", dataIndex: "ip", width: 140, ellipsis: true }, "ip", pivot);
const userColumn = (pivot) => pivotColumn({ title: "账户", dataIndex: "user", width: 120, ellipsis: true }, "user", pivot);

// pivot：整表共用的回调；cell：按行补充上下文（行时间）的函数，主体单元格用。
const databaseColumns = (pivot, cell) => [
  timeColumn("事件时间", 165, pivot),
  sourceColumn,
  { title: "类型", dataIndex: "kind", width: 130, ellipsis: true },
  ipColumn(cell),
  userColumn(cell),
  { title: "程序", dataIndex: "program", width: 155, ellipsis: true },
  { title: "摘要", dataIndex: "summary", ellipsis: true },
];

const databaseExpandable = {
  columnWidth: 90,
  rowExpandable: (row) => Boolean(row.content),
  expandIcon: ({ expandable, expanded, onExpand, record }) => expandable && (
    <Button type="link" size="small" aria-expanded={expanded} onClick={(event) => onExpand(record, event)}>
      {expanded ? "收起内容" : "展开内容"}
    </Button>
  ),
  expandedRowRender: (row) => (
    <pre style={{ maxHeight: "50vh", margin: 0, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
      {row.content}
    </pre>
  ),
};

const sharedGroupColumns = [
  { title: "来源 IP", dataIndex: "ip", width: 145 },
  { title: "相似摘要", dataIndex: "key", ellipsis: true },
  { title: "次数", dataIndex: "count", align: "right", width: 110, render: (_, row) => formatNumber(row.count) },
  { title: "首次出现", dataIndex: "t0", width: 165, render: (_, row) => dateTime(row.t0) },
  { title: "末次出现", dataIndex: "t1", width: 165, render: (_, row) => dateTime(row.t1) },
];

const methodColumn = { title: "HTTP 方法", dataIndex: "method", width: 100, ellipsis: true };
const statusColumn = { title: "状态码", dataIndex: "status", width: 85, render: (_, row) => eventTag(row.status === -1 ? null : row.status) };
// 窄屏（1440 宽时右侧面板约 762px）下的取舍：时间/来源 IP/方法/状态码收窄，URI 保住 250 的最小宽度，
// “查看证据”固定在右侧。前五列合计约 662px，加上操作列 96px 仍落在面板宽度内，
// 即 1440 宽时关键列全部完整可见；User-Agent/Referer/类型靠横向滚动。
const middlewareColumns = (pivot, cell) => [
  timeColumn("访问时间", 120, pivot),
  pivotColumn({ title: "来源 IP", dataIndex: "sourceIp", width: 120, ellipsis: true }, "ip", cell),
  { ...methodColumn, width: 88 },
  { title: "URI", dataIndex: "uri", width: 250, ellipsis: true },
  { ...statusColumn, width: 84 },
  { title: "User-Agent", dataIndex: "userAgent", width: 220, ellipsis: true },
  { title: "Referer", dataIndex: "referer", width: 170, ellipsis: true },
  { title: "中间件类型", dataIndex: "middlewareType", width: 115, ellipsis: true },
];

const middlewareGroupColumns = (pivot) => [
  pivotColumn(sharedGroupColumns[0], "ip", pivot),
  methodColumn,
  statusColumn,
  { ...sharedGroupColumns[1], title: "URI 前缀" },
  ...sharedGroupColumns.slice(2),
];

const errorColumns = (pivot) => [
  { title: "错误类别", dataIndex: "kind", width: 145, ellipsis: true },
  pivotColumn({ title: "来源 IP", dataIndex: "ip", width: 145, ellipsis: true }, "ip", pivot),
  { title: "来源文件", dataIndex: "file", width: 220, ellipsis: true },
  { title: "行号", dataIndex: "lineNo", width: 85, align: "right" },
  { title: "内容", dataIndex: "content", render: (_, row) => (
    <span style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{display(row.content)}</span>
  ) },
];

function eventColumns(linux, openDetail, onEvidence, pivot, cell) {
  // Linux 列多，固定操作列会把摘要整个挡住，维持不固定；Windows 收窄次要列后把“查看详情”固定在右侧，
  // 窄屏下摘要仍有约 130px 可见。
  return [
    timeColumn("事件时间", linux ? 165 : 130, pivot),
    ...(linux ? [sourceColumn, { title: "类型", dataIndex: "kind", width: 120, ellipsis: true }] : [
      { ...idColumn, width: 72 },
      { title: "来源文件", dataIndex: "sourceFile", width: 110, ellipsis: true },
    ]),
    pivotColumn({ title: "来源 IP", dataIndex: "ip", width: linux ? 130 : 120, ellipsis: true }, "ip", cell),
    pivotColumn({ title: "账户", dataIndex: "user", width: linux ? 110 : 100, ellipsis: true }, "user", cell),
    { title: "摘要", dataIndex: "summary", ellipsis: true },
    linux
      ? { title: "路径", dataIndex: "path", width: 180, ellipsis: true }
      : { title: "操作", key: "action", width: 98, align: "center", fixed: "right",
        render: (_, row) => <Button type="link" onClick={() => openDetail(row.id)}>查看详情</Button> },
    ...(linux && onEvidence ? [{ title: "操作", key: "evidence", width: 110,
      render: (_, row) => <Button type="link" onClick={() => onEvidence({ kind: "event", id: row.id })}>查看证据</Button>,
    }] : []),
  ];
}

const detailFields = [
  ["时间（本地）", "time", dateTime], ["事件 ID", "eventId"], ["记录号", "recordId"],
  ["主机", "computer"], ["提供程序", "provider"], ["渠道", "channel"],
  ["来源文件", "sourceFile"], ["证据路径", "sourcePath"], ["来源 IP", "ip"],
  ["账户", "user"], ["级别", "level"], ["登录类型", "loginType"], ["摘要", "summary"],
];

function EventDetail({ api, batchId, id, dismiss, onEvidence, pivot }) {
  const [result, setResult] = useState(null);
  useEffect(() => {
    const request = new AbortController();
    api.command("windows_get_event_detail", { file: batchId, id }, request.signal).then(
      (event) => { if (!request.signal.aborted) setResult({ event }); },
      (error) => { if (!request.signal.aborted) setResult({ error: error.message }); },
    );
    return () => request.abort();
  }, [api, batchId, id]);

  const event = result?.event;
  const subject = { ip: "ip", user: "user" };
  return (
    <Drawer title="事件详情" open onClose={dismiss} size={640} extra={onEvidence && event &&
      <Button onClick={() => onEvidence({ kind: "event", id })}>查看证据</Button>}>
      {!result && <Spin description="正在读取事件详情" />}
      {result?.error && <Alert type="error" title={result.error} showIcon />}
      {event && (
        <Flex vertical gap={16}>
          <ProDescriptions size="small" column={{ xs: 1, sm: 2 }} dataSource={event} columns={
            detailFields.map(([title, dataIndex, format]) => ({
              title, dataIndex, span: ["sourcePath", "summary"].includes(dataIndex) ? 2 : 1,
              render: (_, datum) => {
                const raw = dataIndex === "sourcePath" && onEvidence ? safeEvidencePath(datum[dataIndex]) : datum[dataIndex];
                if (raw == null || raw === "" || (dataIndex === "sourcePath" && !raw)) return "—";
                if (subject[dataIndex] && pivot) return <Pivot value={String(raw)} kind={subject[dataIndex]} {...pivot} />;
                return <span style={{ overflowWrap: "anywhere" }}>{format ? format(raw) : display(raw)}</span>;
              },
            }))
          } />
          <ProCard title="事件数据" variant="outlined">
            {event.data == null ? <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="无附加事件数据" /> : (
              <pre style={{ maxHeight: "50vh", margin: 0, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                {JSON.stringify(event.data, null, 2)}
              </pre>
            )}
          </ProCard>
        </Flex>
      )}
    </Drawer>
  );
}

export function EventConsole({ module, api, batch, active, onEvidence, query: controlledQuery, setQuery: controlQuery, focus }) {
  const linux = module === "linux";
  const middleware = module === "middleware";
  const database = module === "database";
  // 受控时由批次内现场提供查询状态；否则（没有现场恢复的构建）自持。
  const [ownQuery, setOwnQuery] = useState(() => ({
    mode: middleware && batch.totalLogs === 0 && batch.totalErrors > 0 ? "errors" : "events",
    page: 1, perPage: module === "windows" ? 25 : 50, filters: {}, errorFilters: {}, q: "",
  }));
  const query = controlledQuery ?? ownQuery;
  const setQuery = controlQuery ?? setOwnQuery;
  const [result, setResult] = useState(null);
  const [formError, setFormError] = useState("");
  const [detail, setDetail] = useState(null);
  const [structuredForm] = Form.useForm();
  const [errorForm] = Form.useForm();
  const [fuzzyForm] = Form.useForm();

  // 表单回填跟随已提交的筛选：预填链接、现场恢复、趋势图选时段都走这里。
  useEffect(() => {
    structuredForm.setFieldsValue({
      ...formFilterValues(query.filters),
      timeStart: query.filters?.timeStart == null ? undefined : dayjs.unix(query.filters.timeStart),
      timeEnd: query.filters?.timeEnd == null ? undefined : dayjs.unix(query.filters.timeEnd),
      ...(middleware ? {} : { timeMode: query.filters?.timeMode || "all" }),
    });
  }, [structuredForm, query.filters, middleware]);
  // 错误事件表单只有中间件才渲染：其余模块不回填，避免 antd 的开发期警告。
  useEffect(() => {
    if (!middleware) return;
    errorForm.setFieldsValue(formFilterValues(query.errorFilters));
  }, [errorForm, query.errorFilters, middleware]);
  useEffect(() => {
    fuzzyForm.setFieldsValue({ fuzzyTerm: query.q });
  }, [fuzzyForm, query.q]);

  const grouped = query.mode === "group";
  const fuzzy = query.mode === "fuzzy";
  const errors = query.mode === "errors";
  const ready = !fuzzy || Boolean(query.q);
  const current = result?.query === query ? result : null;
  const sameSearch = result?.query.mode === query.mode && result.query.filters === query.filters
    && result.query.errorFilters === query.errorFilters && result.query.q === query.q;
  const total = sameSearch ? result.data?.total : undefined;

  useEffect(() => {
    if (!active || !ready) return undefined;
    const request = new AbortController();
    const args = { file: batch.id, page: query.page, perPage: query.perPage };
    const command = `${module}_${errors ? "get_errors" : fuzzy ? "fuzzy_search" : "get_log"}`;
    Object.assign(args, errors ? query.errorFilters : fuzzy ? { q: query.q } : query.filters);
    if (!database && !errors && !fuzzy) args.group = grouped;
    api.command(command, args, request.signal).then(
      (data) => {
        if (request.signal.aborted) return;
        if (Array.isArray(data?.data) && Number.isFinite(data.total)) setResult({ query, data });
        else setResult({ query, error: "服务返回的事件格式无效" });
      },
      (error) => { if (!request.signal.aborted) setResult({ query, error: error.message }); },
    );
    return () => request.abort();
  }, [active, api, batch.id, database, errors, fuzzy, grouped, module, query, ready]);

  function switchMode(mode) {
    setDetail(null);
    setFormError("");
    setQuery((previous) => ({ ...previous, mode, page: 1 }));
  }

  function applyFilters(values) {
    try {
      const filters = toFilters(values, module);
      setQuery((previous) => ({ ...previous, filters, page: 1 }));
      setFormError("");
    } catch (error) {
      setFormError(error.message);
    }
  }

  function clearFilters() {
    setFormError("");
    const key = errors ? "errorFilters" : "filters";
    setQuery((previous) => ({ ...previous, [key]: {}, page: 1 }));
  }

  function applyErrorFilters(values) {
    const errorFilters = { kind: values.kind || null, ip: values.ip?.trim() || null, q: values.q?.trim() || null };
    setQuery((previous) => ({ ...previous, errorFilters, page: 1 }));
  }

  function submitFuzzy({ fuzzyTerm }) {
    const q = fuzzyTerm?.trim() || "";
    setFormError(q ? "" : "请输入全字段关键词");
    setQuery((previous) => ({ ...previous, q, page: 1 }));
  }

  // 右键与行内操作共用的一组回调：过滤本批次、前后 ±30 分钟。
  const pivot = {
    module, batch: batch.id,
    onFilter: (value, kind) => setQuery((previous) => applyEventFilter(previous, module, kind, value)),
    onSlice: (anchor) => setQuery((previous) => applyEventSlice(previous, anchor)),
  };
  // 行内主体单元格带上行时间，菜单与右键完全一致（含“前后 ±30 分钟”）。
  const cellPivot = (row) => ({ ...pivot, anchor: row.time || 0 });
  const rowClass = useFocusRowClass(focus);
  useFocusRowScroll(focus, Boolean(current?.data?.data));
  // 行级右键兜底：点在非主体单元格上，按行的首要主体（IP 优先于账户）打开菜单。
  function rowContext(row) {
    const address = row.ip || row.sourceIp || "";
    const value = address || row.user || "";
    return value ? { value, kind: address ? "ip" : "user", module, batch: batch.id, anchor: row.time || 0,
      onFilter: pivot.onFilter, onSlice: pivot.onSlice } : null;
  }

  const baseColumns = middleware
    ? errors ? errorColumns(pivot) : grouped ? middlewareGroupColumns(pivot) : middlewareColumns(pivot, cellPivot)
    : database ? databaseColumns(pivot, cellPivot) : grouped ? [linux ? sourceColumn : idColumn,
      pivotColumn(sharedGroupColumns[0], "ip", pivot), ...sharedGroupColumns.slice(1)]
      : eventColumns(linux, setDetail, onEvidence, pivot, cellPivot);
  // “查看证据”只在中间件固定到右侧（URI 仍完整可见）；数据库列更多，固定会把摘要挡住。
  const columns = onEvidence && !grouped && (middleware || database) ? [...baseColumns, {
    title: "操作", key: "evidence", width: middleware && !errors ? 96 : 110,
    ...(middleware && !errors ? { fixed: "right" } : {}),
    render: (_, row) => <Button type="link" onClick={() => onEvidence({ kind: errors ? "error" : "event", id: row.id })}>查看证据</Button>,
  }] : baseColumns;
  const resultTitle = errors ? "错误结果" : grouped ? "聚合结果" : middleware ? "访问结果" : "事件结果";
  const rowKey = (row) => {
    if (!grouped) return row.id;
    if (middleware) return JSON.stringify([row.ip, row.method, row.status, row.key]);
    return JSON.stringify([linux ? row.source : row.eventId, row.ip, row.key]);
  };

  return (
    <>
      <ProCard title={middleware ? "日志查询" : "事件查询"}>
        <Tabs
          activeKey={query.mode}
          onChange={switchMode}
          items={[
            { key: "events", label: middleware ? "访问日志" : "事件明细" },
            ...(database ? [] : [{ key: "group", label: "相似聚合" }]),
            { key: "fuzzy", label: "模糊检索" },
            ...(middleware ? [{ key: "errors", label: "错误事件" }] : []),
          ]}
        />
        <div hidden={fuzzy || errors}>
          <StructuredForm module={module} batch={batch} submit={applyFilters} clear={clearFilters} form={structuredForm} />
        </div>
        {middleware && <div hidden={!errors}>
          <ErrorForm submit={applyErrorFilters} clear={clearFilters} form={errorForm} />
        </div>}
        <div hidden={!fuzzy}>
          <ProForm
            form={fuzzyForm}
            autoFocusFirstInput={false}
            grid
            rowProps={{ gutter: 16 }}
            colProps={{ xs: 24, lg: 12 }}
            onFinish={submitFuzzy}
            submitter={{ searchConfig: { submitText: "检索" }, resetButtonProps: false, submitButtonProps: { "aria-label": "检索" } }}
          >
            <ProFormText name="fuzzyTerm" label="全字段关键词"
              placeholder={database ? "内容、摘要、程序、IP" : middleware ? "URI、来源 IP、User-Agent、Referer" : linux ? "摘要、内容、路径、IP、账户" : "摘要、事件数据、IP、账户"} />
          </ProForm>
        </div>
        {formError && <Alert type="warning" title={formError} showIcon style={{ marginTop: 12 }} />}
      </ProCard>
      <ProCard title={resultTitle}>
        {current?.error && (
          <Alert type="error" title={current.error} showIcon
            action={<Button size="small" icon={<ReloadOutlined />} onClick={() => setQuery((previous) => ({ ...previous }))}>重试</Button>} />
        )}
        {!middleware && !fuzzy && !errors && (current?.data?.undatedCount ?? 0) > 0 && (() => {
          const undated = current.data.undatedCount;
          const mode = query.filters?.timeMode || "all";
          const hasRange = query.filters?.timeStart != null || query.filters?.timeEnd != null;
          if (mode === "undated") {
            return (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 12 }}
                title={`当前仅查看无时间戳事件（共 ${formatNumber(undated)} 条，如自启动项、控制台历史、账户/配置快照等）`}
                action={<Button size="small" onClick={() => setQuery((p) => ({ ...p, page: 1, filters: { ...p.filters, timeMode: null } }))}>恢复全部</Button>}
              />
            );
          }
          if (hasRange && mode !== "include_undated") {
            return (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 12 }}
                title={`当前时间窗未包含 ${formatNumber(undated)} 条无时间戳事件`}
                action={
                  <Flex gap={6}>
                    <Button size="small" onClick={() => setQuery((p) => ({ ...p, page: 1, filters: { ...p.filters, timeMode: "include_undated" } }))}>
                      含无时间戳一起看
                    </Button>
                    <Button size="small" onClick={() => setQuery((p) => ({ ...p, page: 1, filters: { ...p.filters, timeStart: null, timeEnd: null, timeMode: "undated" } }))}>
                      仅看无时间戳
                    </Button>
                  </Flex>
                }
              />
            );
          }
          if (hasRange && mode === "include_undated") {
            return (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 12 }}
                title={`当前时间窗结果已混排包含 ${formatNumber(undated)} 条无时间戳事件`}
                action={<Button size="small" onClick={() => setQuery((p) => ({ ...p, page: 1, filters: { ...p.filters, timeMode: null } }))}>仅看时间窗内</Button>}
              />
            );
          }
          return null;
        })()}
        <ProTable
          columns={columns}
          rowKey={rowKey}
          dataSource={current?.data?.data || []}
          onRow={(row) => rowPivot(() => rowContext(row))}
          rowClassName={rowClass}
          tableLayout="fixed"
          size="small"
          search={false}
          options={false}
          toolBarRender={false}
          cardProps={false}
          // 中间件访问日志的表宽 = 各列宽度之和（含 URI 250 与操作列 96）。
          scroll={{ x: grouped || errors ? 850 : module === "windows" ? 1000 : middleware ? 1263 : 1150 }}
          expandable={database ? databaseExpandable : undefined}
          loading={ready && !current}
          locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={
            current?.error ? "无法读取事件" : !ready ? "输入关键词后开始检索"
              : errors ? "没有匹配的错误事件" : middleware ? "没有匹配的访问日志" : "没有匹配的事件"
          } /> }}
          pagination={total != null ? {
            total,
            current: query.page,
            pageSize: query.perPage,
            pageSizeOptions: [25, 50, 100],
            showSizeChanger: true,
            showTotal: (total) => `共 ${formatNumber(total)} ${grouped ? "组" : "条"}`,
            onChange: (page, perPage) => setQuery((previous) => ({
              ...previous, page: perPage === previous.perPage ? page : 1, perPage,
            })),
          } : false}
        />
      </ProCard>
      {active && detail != null && <EventDetail key={detail} api={api} batchId={batch.id} id={detail}
        dismiss={() => setDetail(null)} onEvidence={onEvidence} pivot={pivot} />}
    </>
  );
}
