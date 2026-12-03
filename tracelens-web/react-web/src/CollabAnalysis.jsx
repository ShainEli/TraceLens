import { useEffect, useState } from "react";
import { Alert, Button, Descriptions, Empty, Flex, Form, Input, InputNumber, Select, Switch, Table, Tag, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import dayjs from "dayjs";
import { CrossEvidenceDrawer, useCrossEvidence } from "./CrossEvidence.jsx";
import { CollabFeedback, labelOfModule, listRows, moduleChoices, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";
import { aggregateHours24 } from "./entityHelpers.js";
import { dateTime, formatNumber } from "./events.jsx";
import { validCrossReference } from "./cross.js";
import { LocateLink, Pivot } from "./Pivot.jsx";
import { kindOf, locateHref } from "./investigation.js";

function OpenEvidence({ reference, opener }) {
  return validCrossReference(reference) &&
    <Button type="link" onClick={event => opener.open(reference, event)}>打开证据</Button>;
}

export function EntityPanel({ api, form: entity, setForm }) {
  const [result, setResult] = useState(null);
  const operation = useCollabAction();
  const opener = useCrossEvidence();
  const [form] = Form.useForm();

  // 表单回填跟随现场：右键“查看实体档案”带来的类型与值只预填，查询由用户触发。
  useEffect(() => {
    form.setFieldsValue({ kind: entity.kind, value: entity.value });
  }, [form, entity.kind, entity.value]);

  function find({ kind, value }) {
    const submitted = { kind, value: value.trim() };
    setForm(submitted);
    setResult(null);
    operation.run("entity", signal => api.command("entity_profile", submitted, signal), setResult);
  }
  const summaries = [
    { title: "模块", dataIndex: "module", width: 110, render: labelOfModule },
    { title: "批次", render: (_, row) => row.batchName || row.name || row.batchId },
    { title: "数量", dataIndex: "count", width: 100, render: formatNumber },
    { title: "定位", width: 130, render: (_, row) => <LocateLink href={locateHref({
      module: row.module, batchId: row.batchId, [entity.kind]: entity.value,
    })}>在批次中查看</LocateLink> },
    { title: "事件样例", render: (_, row) => <Flex vertical gap={4}>
      {(row.samples ?? []).map((sample, index) => <div key={index}>
        <Typography.Text style={{ overflowWrap: "anywhere" }}>{sample.text}</Typography.Text>
        <OpenEvidence reference={sample.reference} opener={opener} />
      </div>)}
    </Flex> },
  ];
  return <Flex vertical gap="middle">
    <ProCard>
      <Form form={form} layout="inline" style={{ rowGap: 8 }} initialValues={{ kind: "ip" }} onFinish={find}>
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
          {(result.hosts ?? []).map((host, index) => <Tag key={index}>
            {typeof host === "string" ? <Pivot value={host} kind="host" /> : host?.name ? <Pivot value={host.name} kind="host" /> : "—"}
          </Tag>)}
          {(result.users ?? []).map((user, index) => <Tag key={`u${index}`}>
            {user?.key ? <Pivot value={String(user.key)} kind="user" /> : "—"} · {formatNumber(user.count)}
          </Tag>)}
        </Flex>
        {result.kind !== "host" && (() => {
          const { buckets, maxCount, datedTotal } = aggregateHours24(result.histogram);
          const undatedCount = Number(result.undatedCount ?? 0);
          return <ProCard
            size="small"
            variant="outlined"
            style={{ marginTop: 12, marginBottom: 12 }}
            title="小时分布（按本地时区 0–23 时）"
            extra={<Flex gap={8} align="center">
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>含有效时间 {formatNumber(datedTotal)} 条</Typography.Text>
              {undatedCount > 0 && <Tag color="orange">另有 {formatNumber(undatedCount)} 条无时间戳事件未计入</Tag>}
            </Flex>}
          >
            {datedTotal === 0 ? (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={undatedCount > 0
                ? `该实体命中的 ${formatNumber(undatedCount)} 条事件均无有效时间戳，不计入小时分布`
                : "暂无带有效时间戳的事件"} />
            ) : (
              <div style={{ display: "flex", alignItems: "flex-end", gap: 2, height: 100 }}>
                {buckets.map(({ hour, count }) => (
                  <div key={hour} style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center" }}
                    title={`${hour}时 · ${formatNumber(count)}`}>
                    <div style={{ width: "100%", height: `${(count / maxCount) * 82}px`, minHeight: count ? 2 : 0, background: "#4f46e5", borderRadius: 2 }} />
                    <span style={{ fontSize: 9, color: "#999" }}>{hour}</span>
                  </div>
                ))}
              </div>
            )}
          </ProCard>;
        })()}
        <Table size="small" columns={summaries} dataSource={result.modules ?? result.host?.batches ?? []} scroll={{ x: 750 }}
          rowKey={row => `${row.module}:${row.batchId}`} pagination={{ pageSize: 10, showSizeChanger: false }} />
      </>}
    </ProCard>}
    <CrossEvidenceDrawer api={api} {...opener} />
  </Flex>;
}

export function TracePanel({ api, form: formState, setForm }) {
  const [form] = Form.useForm();
  const module = Form.useWatch("module", form) || "windows";
  const batches = useCollabQuery(api, `${module}_get_file_list`, {});
  const [result, setResult] = useState(null);
  const [onlyHint, setOnlyHint] = useState(false);
  const operation = useCollabAction();
  const opener = useCrossEvidence();
  const ipHint = formState.ipHint;

  // 表单回填跟随现场：右键“设为溯源锚点”带来的模块、批次、时间与窗口只预填，溯源由用户触发。
  useEffect(() => {
    form.setFieldsValue({
      module: formState.module, batchId: formState.batchId || undefined,
      attackTime: formState.attackTime == null ? undefined : dayjs.unix(formState.attackTime).format("YYYY-MM-DDTHH:mm:ss"),
      windowHours: formState.windowHours,
    });
  }, [form, formState.module, formState.batchId, formState.attackTime, formState.windowHours]);

  function trace(values) {
    setResult(null);
    operation.run("trace", signal => {
      const attackTime = Math.floor(new Date(values.attackTime).getTime() / 1000);
      if (!Number.isSafeInteger(attackTime) || attackTime <= 0) throw new Error("请输入有效的攻击时间");
      setForm((previous) => ({
        ...previous, module: values.module, batchId: values.batchId ?? "", attackTime, windowHours: values.windowHours,
      }));
      return api.command("trace_analyze", {
        module: values.module, batchId: values.batchId,
        attackTime, windowHours: values.windowHours,
      }, signal);
    }, setResult);
  }
  // Web 溯源接口不接收主体：线索 IP 只在结果里按主体筛亮，不改变服务端查询。
  const evidence = (result?.evidence ?? []).filter((row) => !onlyHint || !ipHint || row.actor === ipHint);
  const evidenceColumns = [
    { title: "时间", dataIndex: "time", width: 165, render: dateTime },
    { title: "模块", dataIndex: "module", width: 100, render: labelOfModule },
    { title: "主体", width: 150, render: (_, row) => ipHint && row.actor === ipHint
      ? <Tag color="warning"><Pivot value={row.actor} kind={kindOf(row.actor)} module={row.module}
          batch={row.reference?.batchId} anchor={row.time} /></Tag>
      : <Pivot value={row.actor} kind={kindOf(row.actor)} module={row.module} batch={row.reference?.batchId} anchor={row.time} /> },
    { title: "证据", render: (_, row) => row.summary ?? row.detail ?? row.desc ?? row.ruleName ?? row.kind ?? "—" },
    { title: "定位", width: 170, render: (_, row) => <Flex gap={4}>
      {validCrossReference(row.reference) && <LocateLink href={locateHref({
        time: row.time, ip: row.actor, ...row.reference,
      })} />}
      <OpenEvidence reference={row.reference} opener={opener} />
    </Flex> },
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
      {ipHint && <div style={{ marginTop: 8 }}>
        <Tag color="warning">线索 IP：{ipHint}</Tag>
        <Switch size="small" checked={onlyHint} onChange={setOnlyHint} aria-label="仅看线索 IP" /> 仅看线索 IP
      </div>}
    </ProCard>
    <CollabFeedback error={batches.error} retry={batches.refresh} alert={operation.alert} />
    {result && <ProCard title="本地溯源结果">
      {result.partial && <Alert type="warning" showIcon title="部分可见批次无法读取" />}
      <Flex wrap gap={6} align="center">
        <Typography.Text>证据 {formatNumber(evidence.length)}{onlyHint && ipHint ? ` / ${formatNumber((result.evidence ?? []).length)}` : ""} 条</Typography.Text>
        {(result.types ?? []).map((item, index) => <Tag key={index}>
          {item.name ?? item.label ?? item.type ?? item.id}{item.confidence && ` · ${item.confidence}`}
        </Tag>)}
      </Flex>
      <Table size="small" columns={evidenceColumns} scroll={{ x: 900 }} dataSource={evidence}
        rowKey={(row, index) => `${row.module ?? ""}:${row.reference?.batchId ?? ""}:${row.reference?.id ?? ""}:${index}`}
        pagination={{ pageSize: 10, showSizeChanger: false }} />
    </ProCard>}
    <CrossEvidenceDrawer api={api} {...opener} />
  </Flex>;
}
