import { useMemo } from "react";
import { Alert, Tag, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { dateTime, formatNumber } from "./events.jsx";
import { EvidenceTable, Result, useInspection } from "./inspection.jsx";
import { Pivot, pivotColumn } from "./Pivot.jsx";

const split = { xs: 24, lg: 12 };
const countColumn = {
  title: "次数", dataIndex: "count", width: 90, align: "right",
  render: (_, row) => formatNumber(row.count),
};
const sourceColumns = [{ title: "来源", dataIndex: "value", ellipsis: true }, countColumn];
const ipColumns = (pivot) => [pivotColumn({ title: "来源 IP", dataIndex: "value", ellipsis: true }, "ip", pivot), countColumn];
// 数据库日志的主体缺失时原样显示“未知”，有值才可操作。
const knownColumn = ({ title, dataIndex, width }, kind, pivot) => ({
  title, dataIndex, width, ellipsis: true,
  render: (_, row) => (identity(row[dataIndex]) === "未知" ? "未知" : <Pivot value={row[dataIndex]} kind={kind} {...pivot} />),
});
const failedColumns = (pivot) => [
  knownColumn({ title: "账号", dataIndex: "user" }, "user", pivot),
  knownColumn({ title: "来源 IP", dataIndex: "ip", width: 160 }, "ip", pivot),
  countColumn,
];
const dangerColumns = (pivot) => [
  { title: "规则", dataIndex: "rule", width: 180, render: (_, row) =>
    <Tag title={row.title} color="warning" style={{ whiteSpace: "normal", overflowWrap: "anywhere" }}>{row.rule}</Tag> },
  { title: "时间", dataIndex: "time", width: 150, render: (_, row) => row.time === 0 ? "未知" : dateTime(row.time) },
  knownColumn({ title: "来源 IP", dataIndex: "ip", width: 135 }, "ip", pivot),
  { title: "证据片段", dataIndex: "head", render: (_, row) =>
    <Typography.Text code style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{row.head || "—"}</Typography.Text> },
];

function identity(value) {
  return !value || value === "-" ? "未知" : value;
}

function validStatistics(data) {
  return Number.isFinite(data?.total)
    && ["bySource", "topIps", "failedLogins", "dangerousStatements"].every((key) => Array.isArray(data[key]));
}

export default function DatabaseStatistics({ api, batchId, active, onFilter }) {
  const pivot = { module: "database", batch: batchId, onFilter };
  const args = useMemo(() => ({ file: batchId }), [batchId]);
  const request = useInspection(api, "database_stats", args, active, validStatistics);
  const { data } = request;

  if (!data) return <ProCard title="统计概览"><Result request={request} /></ProCard>;

  return <ProCard ghost wrap gutter={[16, 16]}>
    <ProCard title="来源分布" colSpan={split} style={{ minWidth: 0 }}>
      <EvidenceTable rows={data.bySource} columns={sourceColumns} rowKey="value" scroll={240} empty="暂无来源记录" />
    </ProCard>
    <ProCard title="来源 IP 排行" colSpan={split} style={{ minWidth: 0 }}>
      <EvidenceTable rows={data.topIps} columns={ipColumns(pivot)} rowKey="value" scroll={240} empty="暂无来源 IP 记录" />
    </ProCard>
    <ProCard title="认证失败聚合" colSpan={24} style={{ minWidth: 0 }}>
      <EvidenceTable rows={data.failedLogins.map((row, key) => ({ ...row, key }))} columns={failedColumns(pivot)}
        scroll={360} empty="暂无认证失败记录" />
    </ProCard>
    <ProCard title="危险语句清单" colSpan={24} style={{ minWidth: 0 }}>
      {data.tagTruncated && <Alert type="warning" showIcon title="已达到规则扫描上限，危险语句样例可能不完整"
        style={{ marginBottom: 12 }} />}
      <EvidenceTable rows={data.dangerousStatements.map((row, key) => ({ ...row, key }))} columns={dangerColumns(pivot)}
        scroll={700} empty="暂无危险语句样例" />
    </ProCard>
  </ProCard>;
}
