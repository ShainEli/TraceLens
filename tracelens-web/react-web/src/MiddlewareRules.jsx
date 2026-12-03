import { useState } from "react";
import { Alert, Button, Checkbox, Form, Input, Modal, Popconfirm, Select, Space, Switch, Typography } from "antd";
import { EvidenceTable, Result, useInspection } from "./inspection.jsx";
import { middlewareRevision } from "./settingsApi.js";

const noArgs = {};
const validRuleList = data => Array.isArray(data?.rules);
const lines = value => value?.split(/\r?\n/).filter(line => line.trim()) ?? [];

export default function MiddlewareRules({ api, close, embedded = false }) {
  const list = useInspection(api, "middleware_list_rules", noArgs, true, validRuleList);
  const [form] = Form.useForm();
  const [editForm] = Form.useForm();
  const [working, setWorking] = useState(false);
  const [preview, setPreview] = useState(null);
  const [editing, setEditing] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const sampleRate = preview?.result.sampleParseRate;
  const revision = middlewareRevision(list.data?.version);

  async function run(action) {
    setWorking(true);
    setFeedback(null);
    try {
      await action();
    } catch (error) {
      setFeedback({ type: "error", title: error.message });
    } finally {
      setWorking(false);
    }
  }

  async function compile({ template, family, samples, enabled }) {
    await run(async () => {
      setPreview(null);
      const args = { template, family, sampleLines: lines(samples), enabled: Boolean(enabled) };
      const result = await api.command("middleware_compile_template", { template, family, sampleLines: lines(samples) });
      if (!result?.pattern) throw new Error("服务未返回规则预览");
      setPreview({ result, args });
    });
  }

  async function save() {
    await run(async () => {
      await api.command("middleware_save_rule", preview.args);
      setPreview(null);
      form.resetFields();
      list.reload();
      setFeedback({ type: "success", title: "已保存规则" });
    });
  }

  function openEditor(rule) {
    setEditing(rule);
    editForm.setFieldsValue({
      pattern: rule.pattern, timeFormat: rule.timeFormat, middlewareType: rule.middlewareType,
      enabled: rule.enabled, samples: "",
    });
  }

  async function update(values) {
    await run(async () => {
      const args = { ...values, sampleLines: lines(values.samples) };
      const validation = await api.command("middleware_validate_rule", args);
      if (!validation?.valid) throw new Error(validation?.error || "规则或样例无法解析");
      await api.command("middleware_update_rule", {
        id: editing.id, pattern: values.pattern, timeFormat: values.timeFormat,
        middlewareType: values.middlewareType, enabled: values.enabled, expectedRevision: revision,
      });
      setEditing(null);
      list.reload();
      setFeedback({ type: "success", title: "规则已更新" });
    });
  }

  async function remove(rule) {
    await run(async () => {
      await api.command("middleware_delete_rule", { id: rule.id, expectedRevision: revision });
      list.reload();
      setFeedback({ type: "success", title: "规则已删除" });
    });
  }

  const columns = [
    { title: "规则", dataIndex: "id", width: 115, ellipsis: true },
    { title: "格式", dataIndex: "middlewareType", width: 130 },
    { title: "匹配表达式", dataIndex: "pattern", ellipsis: true },
    { title: "启用", key: "enabled", width: 100, render: (_, rule) => (
      <Switch checked={rule.enabled} disabled={working} aria-label={`启用规则 ${rule.id}`} onChange={enabled => run(async () => {
        await api.command("middleware_toggle_rule", { id: rule.id, enabled });
        list.reload();
        setFeedback({ type: "success", title: enabled ? "已启用规则" : "已停用规则" });
      })} />
    ) },
    ...(embedded ? [{ title: "操作", width: 155, render: (_, rule) => <Space size={2}>
      <Button type="link" onClick={() => openEditor(rule)}>编辑</Button>
      <Popconfirm title={`删除自定义规则 #${rule.id}？`} onConfirm={() => remove(rule)} okText="确认删除" cancelText="返回">
        <Button type="link" danger>删除</Button>
      </Popconfirm>
    </Space> }] : []),
  ];
  const content = <Space orientation="vertical" size="middle" style={{ width: "100%" }}>
    {feedback && <Alert showIcon {...feedback} />}
    <Form form={form} layout="vertical" disabled={working} onFinish={compile} onValuesChange={() => setPreview(null)}>
      <Form.Item name="template" label="日志格式模板" rules={[{ required: true, whitespace: true }]}>
        <Input.TextArea rows={3} aria-label="日志格式模板" />
      </Form.Item>
      <Form.Item name="family" label="格式类别">
        <Select allowClear placeholder="自动识别" options={[{ value: "nginx", label: "Nginx" }, { value: "apache", label: "Apache / Tomcat" }]} />
      </Form.Item>
      <Form.Item name="samples" label="样例行"><Input.TextArea rows={2} aria-label="样例行" /></Form.Item>
      <Form.Item name="enabled" valuePropName="checked"><Checkbox>保存时启用</Checkbox></Form.Item>
      <Space>
        <Button type="primary" htmlType="submit" aria-label="编译预览">编译预览</Button>
        <Button onClick={save} disabled={!preview || working} aria-label="保存规则">保存规则</Button>
      </Space>
    </Form>
    {preview && <Alert showIcon type="info" title={`${preview.result.middlewareType} · ${preview.result.timeFormat}`} description={<>
      <Typography.Text code style={{ overflowWrap: "anywhere" }}>{preview.result.pattern}</Typography.Text>
      {preview.result.warnings?.map((warning, index) => <div key={index}>{warning}</div>)}
      {Number.isFinite(sampleRate?.rate) && <div>样例解析率：{Math.round(sampleRate.rate * 100)}%（{sampleRate.hit}/{sampleRate.total}）</div>}
    </>} />}
    <Result request={list}>
      <Typography.Text>规则版本 {list.data?.version}</Typography.Text>
      <EvidenceTable rows={list.data?.rules ?? []} rowKey="id" columns={columns} empty="暂无自定义规则" scroll={650} />
    </Result>
  </Space>;
  return <>
    {embedded ? content : <Modal title="中间件解析规则" open width={920} footer={null} onCancel={close} maskClosable={!working}
      closable={!working} keyboard={!working}>{content}</Modal>}
    {editing && <Modal title={`编辑自定义规则 #${editing.id}`} open width={760} footer={null}
      onCancel={() => !working && setEditing(null)} closable={!working} maskClosable={!working}>
      <Form form={editForm} layout="vertical" disabled={working} onFinish={update}>
        <Form.Item name="pattern" label="匹配表达式" rules={[{ required: true, whitespace: true }]}>
          <Input.TextArea rows={5} style={{ fontFamily: "monospace" }} />
        </Form.Item>
        <Form.Item name="timeFormat" label="时间格式" rules={[{ required: true, whitespace: true }]}>
          <Input autoCapitalize="none" spellCheck={false} />
        </Form.Item>
        <Form.Item name="middlewareType" label="格式类别" rules={[{ required: true, whitespace: true }]}>
          <Input autoCapitalize="none" spellCheck={false} />
        </Form.Item>
        <Form.Item name="samples" label="样例行（可选，用于实际解析器验证）">
          <Input.TextArea rows={3} />
        </Form.Item>
        <Form.Item name="enabled" label="启用规则" valuePropName="checked"><Switch /></Form.Item>
        <Button type="primary" htmlType="submit" loading={working}>验证并保存</Button>
      </Form>
    </Modal>}
  </>;
}
