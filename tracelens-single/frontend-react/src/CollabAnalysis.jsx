import { useState } from "react";
import { Alert, Button, Descriptions, Empty, Flex, Form, Input, InputNumber, Select, Table, Tag, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { CrossEvidenceDrawer, useCrossEvidence } from "./CrossEvidence.jsx";
import { CollabFeedback, labelOfModule, listRows, moduleChoices, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";
import { dateTime, formatNumber } from "./events.jsx";
import { validCrossReference } from "./cross.js";

function OpenEvidence({ reference, opener }) {
  return validCrossReference(reference) &&
    <Button type="link" onClick={event => opener.open(reference, event)}>打开证据</Button>;
}

export function EntityPanel({ api }) {
  const [result, setResult] = useState(null);
  const operation = useCollabAction();
  const opener = useCrossEvidence();
  function find({ kind, value }) {
    setResult(null);
    operation.run("entity", signal => api.command("entity_profile", { kind, value: value.trim() }, signal), setResult);
  }
  const summaries = [
    { title: "模块", dataIndex: "module", width: 110, render: labelOfModule },
    { title: "批次", render: (_, row) => row.batchName || row.name || row.batchId },
    { title: "数量", dataIndex: "count", width: 100, render: formatNumber },
    { title: "事件样例", render: (_, row) => <Flex vertical gap={4}>
      {(row.samples ?? []).map((sample, index) => <div key={index}>
        <Typography.Text style={{ overflowWrap: "anywhere" }}>{sample.text}</Typography.Text>
        <OpenEvidence reference={sample.reference} opener={opener} />
      </div>)}
    </Flex> },
  ];
  return <Flex vertical gap="middle">
    <ProCard>
      <Form layout="inline" style={{ rowGap: 8 }} initialValues={{ kind: "ip" }} onFinish={find}>
        <Form.Item label="实体类型" name="kind">
          <Select aria-label="实体类型" style={{ width: 105 }} options={[
            { value: "ip", label: "IP" }, { value: "user", label: "账号" }, { value: "host", label: "主机" },
          ]} />
        </Form.Item>
        <Form.Item label="实体值" name="value" rules={[{ required: true, whitespace: true }]}>
          <Input aria-label="实体值" placeholder="IP、账号或主机名" maxLength={512} />
        </Form.Item>
        <Button htmlType="submit" type="primary" loading={operation.action === "entity"}>查询实体</Button>
      </Form>
    </ProCard>
    <CollabFeedback alert={operation.alert} />
    {result && <ProCard title={result.value || "实体档案"}>
      {result.found === false ? <Empty description="可见批次中未找到此实体" /> : <>
        {result.partial && <Alert showIcon type="warning" title="部分可见批次无法读取" />}
        <Descriptions column={{ xs: 1, sm: 3 }} items={[
          { key: "total", label: "关联事件", children: formatNumber(result.total) },
          { key: "first", label: "首见", children: dateTime(result.firstSeen ?? result.host?.firstSeen) },
          { key: "last", label: "末见", children: dateTime(result.lastSeen ?? result.host?.lastSeen) },
        ]} />
        <Flex wrap gap={6} align="center">
          {(result.hosts ?? []).map((host, index) => <Tag key={index}>{typeof host === "string" ? host : host.name}</Tag>)}
          {(result.users ?? []).map((user, index) => <Tag key={`u${index}`}>{user.key} · {formatNumber(user.count)}</Tag>)}
        </Flex>
        <Table size="small" columns={summaries} dataSource={result.modules ?? result.host?.batches ?? []} scroll={{ x: 620 }}
          rowKey={row => `${row.module}:${row.batchId}`} pagination={{ pageSize: 10, showSizeChanger: false }} />
      </>}
    </ProCard>}
    <CrossEvidenceDrawer api={api} {...opener} />
  </Flex>;
}

export function TracePanel({ api }) {
  const [form] = Form.useForm();
  const module = Form.useWatch("module", form) || "windows";
  const batches = useCollabQuery(api, `${module}_get_file_list`, {});
  const [result, setResult] = useState(null);
  const operation = useCollabAction();
  const opener = useCrossEvidence();
  function trace(values) {
    setResult(null);
    operation.run("trace", signal => {
      const attackTime = Math.floor(new Date(values.attackTime).getTime() / 1000);
      if (!Number.isSafeInteger(attackTime) || attackTime <= 0) throw new Error("请输入有效的攻击时间");
      return api.command("trace_analyze", {
        module: values.module, batchId: values.batchId,
        attackTime, windowHours: values.windowHours,
      }, signal);
    }, setResult);
  }
  const evidenceColumns = [
    { title: "时间", dataIndex: "time", width: 165, render: dateTime },
    { title: "模块", dataIndex: "module", width: 100, render: labelOfModule },
    { title: "主体", dataIndex: "actor", width: 115 },
    { title: "证据", render: (_, row) => row.summary ?? row.detail ?? row.desc ?? row.ruleName ?? row.kind ?? "—" },
    { title: "定位", width: 115, render: (_, row) => <OpenEvidence reference={row.reference} opener={opener} /> },
  ];
  return <Flex vertical gap="middle">
    <ProCard>
      <Form form={form} layout="inline" style={{ rowGap: 8 }} initialValues={{ module: "windows", windowHours: 12 }}
        onValuesChange={changed => { if (changed.module) form.setFieldValue("batchId", undefined); }} onFinish={trace}>
        <Form.Item label="溯源模块" name="module"><Select aria-label="溯源模块" options={moduleChoices} style={{ width: 120 }} /></Form.Item>
        <Form.Item label="溯源批次" name="batchId">
          <Select aria-label="溯源批次" style={{ width: 210 }} allowClear placeholder="所有可见批次" loading={batches.loading}
            options={listRows(batches.result).map(row => ({ value: row.id, label: row.name || row.fileName || row.id }))} />
        </Form.Item>
        <Form.Item label="攻击时间" name="attackTime" rules={[{ required: true }]}>
          <Input aria-label="攻击时间" type="datetime-local" step={1} />
        </Form.Item>
        <Form.Item label="窗口小时" name="windowHours" rules={[{ required: true }]}>
          <InputNumber aria-label="窗口小时" min={1} max={72} precision={0} />
        </Form.Item>
        <Button htmlType="submit" type="primary" loading={operation.action === "trace"}>执行本地溯源</Button>
      </Form>
    </ProCard>
    <CollabFeedback error={batches.error} retry={batches.refresh} alert={operation.alert} />
    {result && <ProCard title="本地溯源结果">
      {result.partial && <Alert type="warning" showIcon title="部分可见批次无法读取" />}
      <Flex wrap gap={6} align="center">
        <Typography.Text>证据 {formatNumber((result.evidence ?? []).length)} 条</Typography.Text>
        {(result.types ?? []).map((item, index) => <Tag key={index}>
          {item.name ?? item.label ?? item.type ?? item.id}{item.confidence && ` · ${item.confidence}`}
        </Tag>)}
      </Flex>
      <Table size="small" columns={evidenceColumns} scroll={{ x: 750 }} dataSource={result.evidence ?? []}
        rowKey={(row, index) => `${row.module ?? ""}:${row.reference?.batchId ?? ""}:${row.reference?.id ?? ""}:${index}`}
        pagination={{ pageSize: 10, showSizeChanger: false }} />
    </ProCard>}
    <CrossEvidenceDrawer api={api} {...opener} />
  </Flex>;
}
