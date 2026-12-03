import { useEffect, useState } from "react";
import { Button, Flex, Form, Input, Modal, Popconfirm, Progress, Segmented, Spin, Table, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { createGovernanceRequestId } from "./BatchGovernance.jsx";
import { CollabFeedback, listRows, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";

function RecordContent({ data, label }) {
  return <pre aria-label={label} style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
    {typeof data === "string" ? data : JSON.stringify(data, null, 2)}
  </pre>;
}

function HistoryDetail({ api, id, close }) {
  const record = useCollabQuery(api, "get_ioc_history_detail", { id });
  return <Modal title="IOC 历史详情" open footer={null} onCancel={close} width={700}>
    <CollabFeedback error={record.error} retry={record.refresh} />
    {record.loading ? <Spin description="正在读取 IOC 历史" /> :
      record.result && <RecordContent label="IOC 历史内容" data={record.result} />}
  </Modal>;
}

export default function IOCPanel({ api, writable, form: ioc, setForm }) {
  const [mode, setMode] = useState("single");
  const [page, setPage] = useState(1);
  const [result, setResult] = useState(null);
  const [detail, setDetail] = useState(null);
  const [jobId, setJobId] = useState("");
  const [progress, setProgress] = useState(null);
  const operation = useCollabAction();
  const history = useCollabQuery(api, "get_ioc_history", { page, perPage: 10 });
  const [form] = Form.useForm();
  // 表单回填跟随现场：右键“IOC 查询”带来的值只预填，研判会调用威胁情报与模型，必须由用户触发。
  // 研判表单只对可写角色渲染：实例尚未连接时不回填，避免 antd 的开发期警告。
  useEffect(() => {
    if (!writable) return;
    form.setFieldsValue({ text: ioc.text });
  }, [form, ioc.text, writable]);
  useEffect(() => {
    if (!jobId) return;
    const request = new AbortController();
    let timer;
    async function poll() {
      try {
        const data = await api.command("ioc_progress", { jobId }, request.signal);
        if (!request.signal.aborted) setProgress(data);
      } catch {
        // The job may not be registered until the batch request reaches the server.
      } finally {
        if (!request.signal.aborted) timer = setTimeout(poll, 500);
      }
    }
    timer = setTimeout(poll, 300);
    return () => { request.abort(); clearTimeout(timer); };
  }, [api, jobId]);

  function analyze({ text }) {
    const trimmed = text.trim();
    const iocs = trimmed.split(/[\n,;]+/).map((value) => value.trim()).filter(Boolean);
    setForm({ text: trimmed });
    setResult(null);
    setProgress(null);
    operation.run(mode, async signal => {
      if (mode === "single") return api.command("analyze_ioc", { ioc: trimmed }, signal);
      const requestId = createGovernanceRequestId();
      setJobId(requestId);
      try {
        return await api.command("analyze_ioc_batch", { iocs, requestId }, signal);
      } finally {
        if (!signal.aborted) setJobId("");
      }
    }, data => {
      setResult({ mode, data });
      setPage(1);
      history.refresh();
    });
  }
  function remove(id) {
    operation.run("delete", signal => api.command("delete_ioc_history", { id }, signal), () => {
      history.refresh();
      operation.announce("历史记录已删除");
    });
  }
  function clear() {
    operation.run("clear", signal => api.command("clear_ioc_history", {}, signal), () => {
      setPage(1);
      history.refresh();
      operation.announce("本人 IOC 历史已清空");
    });
  }
  const progressCount = progress?.completed ?? progress?.done;
  return <Flex vertical gap="middle">
    {writable && <ProCard title="IOC 研判">
      <Flex vertical gap="small">
        <Segmented value={mode} options={[{ label: "单条", value: "single" }, { label: "批量", value: "batch" }]}
          aria-label="IOC 研判方式" onChange={setMode} disabled={Boolean(operation.action)} />
        <Form form={form} layout="vertical" onFinish={analyze}>
          <Form.Item label={mode === "batch" ? "批量 IOC" : "IOC"} name="text" rules={[{ required: true, whitespace: true }]}>
            {mode === "batch" ? <Input.TextArea aria-label="批量 IOC" autoSize={{ minRows: 3, maxRows: 8 }}
              placeholder="每行一个 IOC" /> : <Input aria-label="IOC" placeholder="IP、域名或哈希" />}
          </Form.Item>
          <Button htmlType="submit" type="primary" loading={operation.action === mode}>
            {mode === "batch" ? "批量研判" : "研判 IOC"}
          </Button>
        </Form>
        {jobId && <Typography.Text>正在处理 IOC 批次</Typography.Text>}
        {jobId && progress?.total > 0 && Number.isFinite(progressCount) &&
          <Progress percent={Math.round(progressCount * 100 / progress.total)} />}
      </Flex>
    </ProCard>}
    <CollabFeedback alert={operation.alert} />
    {result && <ProCard title="IOC 研判结果">
      {result.mode === "batch" && <Typography.Text>
        总数 {result.data.total} · 成功 {result.data.ok} · 失败 {result.data.failed}
      </Typography.Text>}
      <RecordContent label="IOC 结果内容" data={result.data} />
    </ProCard>}
    <ProCard title="IOC 历史" extra={writable && <Popconfirm title="清空本人 IOC 历史？"
      onConfirm={clear} okText="确认清空" cancelText="返回"><Button danger>清空本人历史</Button></Popconfirm>}>
      <CollabFeedback error={history.error} retry={history.refresh} />
      <Table size="small" rowKey="id" scroll={{ x: 540 }} dataSource={listRows(history.result)} loading={history.loading}
        columns={[
          { title: "IOC", dataIndex: "ioc" },
          { title: "研判类型", render: (_, row) => row.iocType ?? row.kind ?? row.type ?? row.modelType ?? "—" },
          { title: "时间", render: (_, row) => row.createdAt ?? row.created_at ?? row.time ?? "—" },
          { title: "操作", width: 170, render: (_, row) => <Flex gap={2}>
            <Button type="link" onClick={() => setDetail(row.id)}>查看历史</Button>
            {writable && <Popconfirm title="删除此历史记录？" onConfirm={() => remove(row.id)} okText="确认删除" cancelText="返回">
              <Button type="link" danger>删除历史</Button>
            </Popconfirm>}
          </Flex> },
        ]} pagination={{ current: page, pageSize: 10, total: history.result?.total ?? listRows(history.result).length,
          onChange: setPage, showSizeChanger: false }} />
    </ProCard>
    {detail != null && <HistoryDetail api={api} id={detail} close={() => setDetail(null)} />}
  </Flex>;
}
