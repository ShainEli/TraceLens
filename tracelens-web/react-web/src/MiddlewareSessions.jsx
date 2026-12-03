import { useState } from "react";
import { Button, Form, Input, InputNumber, Space, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { dateTime, formatNumber } from "./events.jsx";
import { EvidenceTable, Result, useInspection } from "./inspection.jsx";
import { pivotColumn } from "./Pivot.jsx";

const columns = (pivot) => [
  pivotColumn({ title: "来源 IP", dataIndex: "ip", width: 135 }, "ip", pivot),
  { title: "开始", dataIndex: "t0", width: 162, render: (_, row) => dateTime(row.t0) },
  { title: "结束", dataIndex: "t1", width: 162, render: (_, row) => dateTime(row.t1) },
  { title: "请求量", dataIndex: "requests", width: 84 },
  { title: "错误", dataIndex: "errors", width: 72 },
  { title: "风险分", dataIndex: "score", width: 84, sorter: (left, right) => left.score - right.score },
  { title: "高频 URI", dataIndex: "topUri", ellipsis: true },
];
const validSessions = data => Array.isArray(data?.sessions) && Number.isFinite(data.total);

export default function MiddlewareSessions({ api, batchId, active, onFilter }) {
  const pivot = { module: "middleware", batch: batchId, onFilter };
  const [args, setArgs] = useState(() => ({ file: batchId, gapSec: 300 }));
  const request = useInspection(api, "middleware_sessions", args, active, validSessions);
  const data = request.data;
  return <ProCard title="访问会话">
    <Form layout="inline" initialValues={{ gapSec: 300 }} style={{ rowGap: 12, marginBottom: 16 }}
      onFinish={({ ip, gapSec }) => setArgs({ file: batchId, ip: ip?.trim() || undefined, gapSec })}>
      <Form.Item name="ip" label="来源 IP"><Input aria-label="会话来源 IP" /></Form.Item>
      <Form.Item name="gapSec" label="间隔（秒）" rules={[{ required: true, type: "integer", min: 1, max: 3600 }]}>
        <InputNumber aria-label="会话间隔（秒）" min={1} max={3600} precision={0} />
      </Form.Item>
      <Button htmlType="submit" aria-label="查询会话" type="primary">查询会话</Button>
    </Form>
    <Result request={request}>
      {data && <Space orientation="vertical" style={{ width: "100%" }}>
        <Typography.Text>{formatNumber(data.total)} 个会话</Typography.Text>
        <EvidenceTable rows={data.sessions.map((row, key) => ({ ...row, key }))} columns={columns(pivot)}
          empty="没有匹配的访问会话" scroll={860} pagination={data.sessions.length > 10 ? { pageSize: 10 } : false} />
      </Space>}
    </Result>
  </ProCard>;
}
