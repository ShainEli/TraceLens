import { useMemo, useState } from "react";
import { Alert, Button, Drawer, Flex, Input, Select, Tag, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { dateTime, formatNumber } from "./events.jsx";
import { EvidenceTable, Result, useInspection } from "./inspection.jsx";
import { comparableCategory, comparisonStatus } from "./supplements.js";

const validRansom = data => Number.isFinite(data?.total) && Array.isArray(data.data);
const validTimeline = data => Array.isArray(data?.items);
const validComparison = data => Array.isArray(data?.kinds);
const kinds = new Map([["process", "进程"], ["service", "服务"], ["account", "账户"], ["task", "计划任务"], ["startup", "启动项"]]);
const evidenceButton = (action) => <Button type="link" onClick={action}>查看证据</Button>;

export function RansomPanel({ api, module, batchId, active, onEvidence }) {
  const [query, setQuery] = useState({ page: 1, perPage: 25, q: "" });
  const [detail, setDetail] = useState(null);
  const args = useMemo(() => ({ file: batchId, ...query }), [batchId, query]);
  const request = useInspection(api, `${module}_get_ransom_notes`, args, active, validRansom);
  const data = request.data;
  const windows = module === "windows";
  const snapshot = () => onEvidence({ kind: "artifact", artifactKind: "ransom" });
  const rows = data?.data.map((row, index) => ({
    key: index,
    path: windows ? row.Path : row.path,
    size: windows ? row.Size : row.size,
    time: windows ? row.Time : row.mtime ?? row.ts,
    hash: windows ? row.Sha256 : row.sha256,
    content: windows ? row.Content : row.content,
  })) ?? [];
  const columns = [
    { title: "采集路径", dataIndex: "path", ellipsis: true },
    { title: "大小（字节）", dataIndex: "size", width: 120 },
    { title: "修改时间", dataIndex: "time", width: 170, render: (_, row) => typeof row.time === "number" ? dateTime(row.time) : row.time || "—" },
    { title: "SHA-256", dataIndex: "hash", width: 170, ellipsis: true },
    { title: "操作", key: "detail", width: 105, render: (_, row) => <Button type="link" onClick={() => setDetail(row)}>查看内容</Button> },
  ];
  return <ProCard title="勒索信">
    <Flex vertical gap={12}>
      <Flex wrap gap={12}>
        <Input.Search aria-label="勒索信关键词" placeholder="搜索路径、哈希或内容" allowClear enterButton="搜索"
          style={{ width: "min(100%, 400px)" }} onSearch={value => {
            setDetail(null);
            setQuery(previous => ({ ...previous, q: value.trim(), page: 1 }));
          }} />
        <Button onClick={snapshot}>查看快照证据</Button>
      </Flex>
      <Result request={request}>
        {data && <EvidenceTable rows={rows} columns={columns} scroll={760} empty="没有匹配的勒索信" pagination={{
          current: query.page, pageSize: query.perPage, total: data.total,
          pageSizeOptions: [10, 25, 50, 100], showSizeChanger: true, showTotal: count => `共 ${formatNumber(count)} 条`,
          onChange: (page, perPage) => setQuery(previous => ({ ...previous, perPage, page: perPage === previous.perPage ? page : 1 })),
        }} />}
      </Result>
    </Flex>
    {active && detail && <Drawer open title="勒索信内容" size="large" onClose={() => setDetail(null)} extra={
      <Button onClick={snapshot}>查看证据</Button>
    }>
      <Typography.Paragraph style={{ overflowWrap: "anywhere" }}>{detail.path}</Typography.Paragraph>
      <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{detail.content || "没有保全的文本内容"}</pre>
    </Drawer>}
  </ProCard>;
}

export function FilelinePanel({ api, module, batchId, active, onEvidence }) {
  const args = useMemo(() => ({ module, batchId }), [module, batchId]);
  const request = useInspection(api, "file_first_seen", args, active, validTimeline);
  const [filter, setFilter] = useState("");
  const [page, setPage] = useState(1);
  const items = request.data?.items ?? [];
  const rows = items.filter(row => !filter || (row.path || row.basename || "").toLowerCase().includes(filter));
  const columns = [
    { title: "文件名", dataIndex: "basename", width: 150, render: (_, row) => row.suspicious ? <Tag color="warning">{row.basename}</Tag> : row.basename },
    { title: "首见时间", dataIndex: "firstSeen", width: 165, render: (_, row) => dateTime(row.firstSeen) },
    { title: "采集路径", dataIndex: "path", ellipsis: true },
    { title: "来源", width: 195, render: (_, row) => row.sources?.join("、") || "—" },
    { title: "操作", width: 105, render: (_, row) => evidenceButton(() => onEvidence({ kind: "fileline", itemKey: row.basename })) },
  ];
  return <ProCard title="文件落地">
    <Input.Search aria-label="落地文件关键词" placeholder="搜索文件名或路径" allowClear enterButton="搜索"
      style={{ width: "min(100%, 400px)", marginBottom: 12 }} onSearch={value => { setFilter(value.trim().toLowerCase()); setPage(1); }} />
    <Result request={request}>
      <EvidenceTable rows={rows} rowKey="basename" columns={columns} scroll={840} empty="没有匹配的首次落地记录"
        pagination={{ current: page, pageSize: 25, showSizeChanger: false, onChange: setPage }} />
    </Result>
  </ProCard>;
}

function ComparisonCategory({ category, args, onEvidence }) {
  const { kind, statusA, statusB, added, removed, addedCount, removedCount, unchanged } = category;
  const comparable = comparableCategory(category);
  const text = `A：${comparisonStatus.get(statusA) || "状态未知"} · B：${comparisonStatus.get(statusB) || "状态未知"}`;
  const rows = comparable ? [
    ...(added ?? []).map(row => ({ ...row, side: "b" })),
    ...(removed ?? []).map(row => ({ ...row, side: "a" })),
  ] : [];
  const columns = [
    { title: "变化", width: 95, render: (_, row) => <Tag color={row.side === "b" ? "green" : "orange"}>{row.side === "b" ? "新增" : "消失"}</Tag> },
    { title: "名称", dataIndex: "key", ellipsis: true },
    { title: "说明", dataIndex: "detail", ellipsis: true },
    { title: "操作", width: 105, render: (_, row) => evidenceButton(() => onEvidence({
      kind: "diff", ...args, file: args[row.side], side: row.side, category: kind, itemKey: row.key,
    })) },
  ];
  return <ProCard title={kinds.get(kind) || kind} variant="outlined">
    {comparable ? <Flex vertical gap={8}>
      <Typography.Text>{text} · 新增 {formatNumber(addedCount)} · 消失 {formatNumber(removedCount)} · 不变 {formatNumber(unchanged)}</Typography.Text>
      <EvidenceTable rows={rows} columns={columns} rowKey={row => `${row.side}:${row.key}`} empty="没有变化" scroll={610}
        pagination={rows.length > 10 ? { pageSize: 10 } : false} />
    </Flex> : <Alert type="warning" showIcon title={`${text}。此类别无法对比。`} />}
  </ProCard>;
}

export function BatchComparison({ api, module, batchId, batches, active, onEvidence }) {
  const [a, setA] = useState(batchId);
  const [b, setB] = useState(null);
  const [selected, setSelected] = useState(null);
  const availableIds = new Set(batches.map(batch => batch.id));
  const ready = Boolean(a && b && a !== b && availableIds.has(a) && availableIds.has(b));
  const request = useInspection(api, `${module}_diff_batches`, selected, active && Boolean(selected) && ready, validComparison);
  const options = batches.map(batch => ({ value: batch.id, label: batch.name || batch.fileName || batch.id }));
  function change(setValue, value) {
    setValue(value);
    setSelected(null);
  }
  return <ProCard title="批次对比">
    <Flex vertical gap={12}>
      <Flex wrap gap={12}>
        <Select value={a} options={options} onChange={value => change(setA, value)} aria-label="基准批次 A"
          placeholder="基准批次 A" style={{ width: "min(280px, 100%)" }} />
        <Select value={b ?? undefined} options={options} onChange={value => change(setB, value)} aria-label="对照批次 B"
          placeholder="对照批次 B" style={{ width: "min(280px, 100%)" }} />
        <Button type="primary" aria-label="比较批次" disabled={!ready} onClick={() => setSelected({ a, b })}>比较批次</Button>
      </Flex>
      {selected && ready && <Result request={request}>
        {request.data?.kinds.map(category => <ComparisonCategory key={category.kind} {...{ category, args: selected, onEvidence }} />)}
      </Result>}
    </Flex>
  </ProCard>;
}
