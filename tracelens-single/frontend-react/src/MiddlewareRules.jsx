import { useState } from "react";
import { Alert, Button, Checkbox, Form, Input, Modal, Select, Space, Switch, Typography } from "antd";
import { EvidenceTable, Result, useInspection } from "./inspection.jsx";

const noArgs = {};
const validRuleList = data => Array.isArray(data?.rules);

export default function MiddlewareRules({ api, close }) {
  const list = useInspection(api, "middleware_list_rules", noArgs, true, validRuleList);
  const [form] = Form.useForm();
  const [working, setWorking] = useState(false);
  const [preview, setPreview] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const sampleRate = preview?.result.sampleParseRate;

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
      const sampleLines = samples?.split(/\r?\n/).filter(line => line.trim());
      const args = { template, family, sampleLines };
      const result = await api.command("middleware_compile_template", args);
      if (!result?.pattern) throw new Error("服务未返回规则预览");
      setPreview({ result, args: { ...args, enabled: Boolean(enabled) } });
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
  ];
  return <Modal title="中间件解析规则" open width={920} footer={null} onCancel={close} maskClosable={!working}
    closable={!working} keyboard={!working}>
    <Space orientation="vertical" size="middle" style={{ width: "100%" }}>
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
    </Space>
  </Modal>;
}
