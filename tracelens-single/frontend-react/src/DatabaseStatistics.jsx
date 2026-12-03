import { useMemo } from "react";
import { Alert, Tag, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { dateTime, formatNumber } from "./events.jsx";
import { EvidenceTable, Result, useInspection } from "./inspection.jsx";

const split = { xs: 24, lg: 12 };
const countColumn = {
  title: "次数", dataIndex: "count", width: 90, align: "right",
  render: (_, row) => formatNumber(row.count),
};
const sourceColumns = [{ title: "来源", dataIndex: "value", ellipsis: true }, countColumn];
const ipColumns = [{ title: "来源 IP", dataIndex: "value", ellipsis: true }, countColumn];
const failedColumns = [
  { title: "账号", dataIndex: "user", ellipsis: true, render: (_, row) => identity(row.user) },
  { title: "来源 IP", dataIndex: "ip", width: 160, ellipsis: true, render: (_, row) => identity(row.ip) },
  countColumn,
];
const dangerColumns = [
  { title: "规则", dataIndex: "rule", width: 180, render: (_, row) =>
    <Tag title={row.title} color="warning" style={{ whiteSpace: "normal", overflowWrap: "anywhere" }}>{row.rule}</Tag> },
  { title: "时间", dataIndex: "time", width: 150, render: (_, row) => row.time === 0 ? "未知" : dateTime(row.time) },
  { title: "来源 IP", dataIndex: "ip", width: 135, ellipsis: true, render: (_, row) => identity(row.ip) },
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

export default function DatabaseStatistics({ api, batchId, active }) {
  const args = useMemo(() => ({ file: batchId }), [batchId]);
  const request = useInspection(api, "database_stats", args, active, validStatistics);
  const { data } = request;

  if (!data) return <ProCard title="统计概览"><Result request={request} /></ProCard>;

  return <ProCard ghost wrap gutter={[16, 16]}>
    <ProCard title="来源分布" colSpan={split} style={{ minWidth: 0 }}>
      <EvidenceTable rows={data.bySource} columns={sourceColumns} rowKey="value" scroll={240} empty="暂无来源记录" />
    </ProCard>
    <ProCard title="来源 IP 排行" colSpan={split} style={{ minWidth: 0 }}>
      <EvidenceTable rows={data.topIps} columns={ipColumns} rowKey="value" scroll={240} empty="暂无来源 IP 记录" />
    </ProCard>
    <ProCard title="认证失败聚合" colSpan={24} style={{ minWidth: 0 }}>
      <EvidenceTable rows={data.failedLogins.map((row, key) => ({ ...row, key }))} columns={failedColumns}
        scroll={360} empty="暂无认证失败记录" />
    </ProCard>
    <ProCard title="危险语句清单" colSpan={24} style={{ minWidth: 0 }}>
      {data.tagTruncated && <Alert type="warning" showIcon title="已达到规则扫描上限，危险语句样例可能不完整"
        style={{ marginBottom: 12 }} />}
      <EvidenceTable rows={data.dangerousStatements.map((row, key) => ({ ...row, key }))} columns={dangerColumns}
        scroll={700} empty="暂无危险语句样例" />
    </ProCard>
  </ProCard>;
}
