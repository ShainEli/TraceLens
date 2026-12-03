import { useEffect, useMemo, useState } from "react";
import { Alert, Button, Collapse, Empty, Form, Select, Spin, Tabs, Typography } from "antd";
import { ProCard, ProForm, ProFormText, ProTable } from "@ant-design/pro-components";
import { AnalysisPanel } from "./AnalysisPanel.jsx";
import { EdrEvidenceAction, safeEvidencePath } from "./EvidenceReference.jsx";
import { formatNumber } from "./events.jsx";
import { ProcessPanel } from "./inspection.jsx";
import { useFocusRowClass, useFocusRowScroll } from "./Pivot.jsx";
import { EDR_KEYS, currentParams, edrParams, edrPreset, normalizeEdrState } from "./investigation.js";
import { useInvestigationState } from "./useInvestigationState.js";

function useEdrQuery(api, command, params, active) {
  const [attempt, setAttempt] = useState(0);
  const [response, setResponse] = useState(null);
  const current = response?.params === params && response.attempt === attempt && response.api === api ? response : null;

  useEffect(() => {
    if (!active || current) return;
    const request = new AbortController();
    api.command(command, params, request.signal).then(
      (data) => {
        if (!request.signal.aborted) setResponse({ api, params, attempt, data });
      },
      (error) => {
        if (!request.signal.aborted) setResponse({ api, params, attempt, error: error.message });
      },
    );
    return () => request.abort();
  }, [active, api, command, params, attempt, current]);

  return { data: current?.data, error: current?.error, loading: !current, retry: () => setAttempt((value) => value + 1) };
}

function QueryError({ error, retry }) {
  return <Alert showIcon type="error" title={error} action={<Button size="small" onClick={retry}>重试</Button>} />;
}

function Cell({ value }) {
  if (value == null) return <Typography.Text type="secondary">NULL</Typography.Text>;
  if (value === "") return <Typography.Text type="secondary">""</Typography.Text>;
  const text = typeof value === "object" ? JSON.stringify(value) : String(value);
  return <Typography.Text ellipsis={{ tooltip: text }} style={{ maxWidth: "100%" }}>{text}</Typography.Text>;
}

function TableStructure({ definitions, columns }) {
  return (
    <Collapse
      size="small"
      style={{ marginBottom: 16 }}
      items={[{
        key: "columns",
        label: "列定义",
        children: (
          <ul style={{ margin: 0, paddingInlineStart: 20, overflowWrap: "anywhere" }}>
            {(definitions ?? columns.map((name) => ({ name }))).map(({ name, type }) => (
              <li key={name}>{name}{type && <Typography.Text type="secondary"> · {type}</Typography.Text>}</li>
            ))}
          </ul>
        ),
      }]}
    />
  );
}

const commonColumns = [["时间", "time", 175]];
const processColumns = [["进程路径", "procPath", 260], ["命令行", "cmdLine", 300]];
const derivedViews = {
  dns: {
    label: "DNS 请求",
    command: "edr_dns_records",
    sourceTable: "dns_operator",
    placeholder: "域名、解析结果、进程路径或命令行",
    columns: [...commonColumns, ["域名", "domain", 240], ["解析结果", "results", 220], ...processColumns],
  },
  net: {
    label: "网络连接",
    command: "edr_net_connections",
    sourceTable: "net_connect_operator",
    placeholder: "源或目标 IP、进程路径或命令行",
    columns: [...commonColumns, ["源", "src", 190], ["目标", "dst", 190], ...processColumns],
  },
};

function EdrRows({ api, batchId, table, view, active, onEvidence, rows: controlledRows, setRows, focus }) {
  // 受控时查询条件由 EDR 现场提供（表浏览 / DNS / 网络连接各存一份）；否则自持。
  const [ownRows, setOwnRows] = useState({ page: 1, perPage: 50, q: "" });
  const query = controlledRows ?? ownRows;
  const setQuery = setRows ?? setOwnRows;
  const rowClass = useFocusRowClass(focus);
  const [form] = Form.useForm();
  // 检索框回填跟随已提交的查询条件：预填链接与现场恢复后，输入框与结果保持一致。
  useEffect(() => {
    form.setFieldsValue({ q: query.q });
  }, [form, query.q]);
  const tableName = table?.table;
  const params = useMemo(() => ({ file: batchId, ...(tableName !== undefined && { table: tableName }), ...query }),
    [batchId, tableName, query]);
  const { data, error, loading, retry } = useEdrQuery(api, view?.command ?? "edr_get_log", params, active);
  useFocusRowScroll(focus, Boolean(data?.data));
  const fields = view?.columns ?? (data?.columns ?? []).map((name) => [name, name, 160]);
  const columns = fields.map(([title, name, width]) => ({
    title,
    key: `column-${name}`,
    width,
    render: (_, row) => {
      const value = row.values[name];
      return view && (value == null || value === "") ? "—" : <Cell value={value} />;
    },
  }));
  if (data?.sourcePaths) columns.push({
    title: "证据相对路径",
    key: "evidence",
    width: 240,
    render: (_, row) => row.sourcePath == null ? "—" : <Cell value={row.sourcePath} />,
  });
  if (onEvidence) columns.push({
    title: "操作", key: "reference", width: 175,
    render: (_, row) => <EdrEvidenceAction table={tableName ?? view.sourceTable} id={row.id} onEvidence={onEvidence} />,
  });
  const rows = (data?.data ?? []).map((values, index) => ({
    key: index,
    id: view ? values.rowId : data.rowIds?.[index],
    values,
    sourcePath: onEvidence ? safeEvidencePath(data.sourcePaths?.[index]) || undefined : data.sourcePaths?.[index],
  }));

  return (
    <>
      <ProForm
        form={form}
        autoFocusFirstInput={false}
        layout="inline"
        style={{ rowGap: 8, marginBottom: 16 }}
        submitter={{ searchConfig: { submitText: "检索", resetText: "清空" } }}
        onFinish={({ q }) => setQuery((previous) => ({ ...previous, q: q ?? "", page: 1 }))}
        onReset={() => setQuery((previous) => ({ ...previous, q: "", page: 1 }))}
      >
        <ProFormText name="q" label={view ? "模糊检索" : "任意列模糊检索"} placeholder={view?.placeholder ?? "输入关键词"}
          fieldProps={{ "aria-label": view ? `${view.label}模糊检索` : "任意列模糊检索" }} />
      </ProForm>
      {error && <QueryError error={error} retry={retry} />}
      {table && data && <TableStructure definitions={data.columnDefs} columns={data.columns} />}
      <ProTable
        rowKey="key"
        dataSource={rows}
        columns={columns}
        loading={loading}
        rowClassName={rowClass}
        search={false}
        options={false}
        toolBarRender={false}
        cardProps={false}
        size="small"
        tableLayout="fixed"
        scroll={{ x: Math.max(480, columns.reduce((width, column) => width + column.width, 0)) }}
        locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={
          error ? "无法读取行数据" : loading ? "正在读取行数据" : table?.rows === 0 ? "此表为空"
            : query.q ? "没有匹配的行" : view ? `暂无${view.label}记录` : "暂无行数据"
        } /> }}
        pagination={data ? {
          current: query.page,
          pageSize: query.perPage,
          total: data.total,
          pageSizeOptions: [10, 25, 50, 100],
          showSizeChanger: true,
          showTotal: (total) => `共 ${formatNumber(total)} 行`,
          onChange: (page, perPage) => setQuery((previous) => ({
            ...previous, page: perPage === previous.perPage ? page : 1, perPage,
          })),
        } : false}
      />
    </>
  );
}

function TableBrowser({ api, batchId, active, onEvidence, table: controlledTable, setTable, rows, setRows, focus }) {
  const params = useMemo(() => ({ file: batchId }), [batchId]);
  const { data, error, loading, retry } = useEdrQuery(api, "edr_get_tables", params, active);
  const [ownTable, setOwnTable] = useState("");
  const selected = controlledTable ?? ownTable;
  const setSelected = setTable ?? setOwnTable;
  const tables = data?.tables ?? [];
  const table = tables.find((entry) => entry.table === selected) ?? tables[0];

  return (
    <>
      {loading && <Spin description="正在读取表清单" />}
      {error && <QueryError error={error} retry={retry} />}
      {data && !table && <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="没有可浏览的表" />}
      {table && (
        <>
          <Select
            aria-label="数据表"
            value={table.table}
            onChange={(next) => {
              setSelected(next);
              // 换表后沿用上一张表的检索词会误导，重置查询。
              setRows?.({ page: 1, perPage: 50, q: "" });
            }}
            options={tables.map(({ table, rows }) => ({ value: table, label: `${table}（${formatNumber(rows)} 行）` }))}
            style={{ width: 320, maxWidth: "100%", marginBottom: 16 }}
          />
          <EdrRows key={table.table} api={api} batchId={batchId} table={table} active={active} onEvidence={onEvidence}
            rows={rows} setRows={setRows} focus={focus} />
        </>
      )}
    </>
  );
}

export function EdrConsole({ api, batchId, canRunAnalysis, tableOnly, onEvidence, analysis = false, admin = false }) {
  // EDR 现场按批次保存：页签、所选表，以及表浏览 / DNS / 网络连接各自的查询条件。
  const [state, setState] = useInvestigationState({
    scope: `edr:${batchId}`, fallback: {}, keys: EDR_KEYS, fromParams: edrPreset, toParams: edrParams, normalize: normalizeEdrState,
  });
  const [focus] = useState(() => currentParams().get("focus"));
  const setTab = (tab) => setState((previous) => ({ ...previous, tab }));
  const setTable = (table) => setState((previous) => ({ ...previous, table }));
  const setRows = (view) => (updater) => setState((previous) => ({
    ...previous,
    queries: { ...previous.queries, [view]: typeof updater === "function" ? updater(previous.queries[view]) : updater },
  }));
  const rows = (view) => ({ rows: state.queries[view], setRows: setRows(view), focus });
  if (tableOnly) return (
    <ProCard title="表浏览" style={{ minWidth: 0 }}>
      <TableBrowser api={api} batchId={batchId} active table={state.table} setTable={setTable} {...rows("table")} />
    </ProCard>
  );
  return (
    <ProCard style={{ minWidth: 0 }}>
      <Tabs activeKey={state.tab} onChange={setTab} items={[
        { key: "table", label: "表浏览", children: <TableBrowser api={api} batchId={batchId} active={state.tab === "table"}
          onEvidence={onEvidence} table={state.table} setTable={setTable} {...rows("table")} /> },
        ...Object.entries(derivedViews).map(([key, view]) => ({
          key, label: view.label, children: <EdrRows api={api} batchId={batchId} view={view} active={state.tab === key}
            onEvidence={onEvidence} {...rows(key)} />,
        })),
        { key: "tree", label: "进程链", children: <ProcessPanel module="edr" api={api} batchId={batchId}
          active={state.tab === "tree"} onEvidence={onEvidence} /> },
        ...(!onEvidence || analysis ? [{ key: "analysis", label: "AI 研判", children: <AnalysisPanel module="edr" api={api} batchId={batchId}
          canRun={canRunAnalysis} active={state.tab === "analysis"} analysis={analysis} admin={admin} /> }] : []),
      ]} />
    </ProCard>
  );
}
