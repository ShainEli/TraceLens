import { useState } from "react";
import { Alert, Button, Flex, Form, Input, Modal, Popconfirm, Select, Switch, Table, Tag, Upload } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { CollabFeedback, listRows, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";
import { saveBlob } from "./BatchExports.jsx";
import { validateMatcher, validateRulePackage } from "./settingsValidation.js";

const modules = ["windows", "linux", "middleware", "database", "edr", "forensics"];
const severities = ["严重", "高危", "中危", "低危"];
const blank = { name: "", title: "", module: "windows", attackType: "", killChain: "", severity: "高危",
  mitre: "", matcher: '{"event_id":0,"text_regex":""}', description: "", enabled: true };

export default function SettingsTraceRules({ api }) {
  const [query, setQuery] = useState("");
  const rules = useCollabQuery(api, "settings_trace_list", { q: query });
  const operation = useCollabAction();
  const [editing, setEditing] = useState(null);
  const [validation, setValidation] = useState(null);
  const [importResult, setImportResult] = useState(null);
  const [form] = Form.useForm();
  const revision = rules.result?.revision ?? 0;

  function open(row) {
    setEditing(row || false);
    setValidation(null);
    form.setFieldsValue(row ? {
      name: row.name, title: row.title, module: row.module, attackType: row.attackType || "",
      killChain: row.killChain || "", severity: row.severity, mitre: row.mitre || "", matcher: row.matcher,
      description: row.description || "", enabled: row.enabled,
    } : blank);
  }
  function save(values) {
    const checked = validateMatcher(values.matcher);
    if (!checked.valid) {
      setValidation({ type: "error", message: checked.error });
      return;
    }
    operation.run("save", signal => api.command("settings_trace_save", {
      ...values, id: editing ? editing.id : 0, expectedRevision: revision,
    }, signal), () => {
      setEditing(null);
      rules.refresh();
      operation.announce("规则已保存；后续研判使用新版本，旧批次可重跑风险");
    });
  }
  function validate() {
    const values = form.getFieldsValue();
    operation.run("validate", signal => api.command("settings_trace_validate", values, signal), result => {
      setValidation(result.valid ? { type: "success", message: "matcher 校验通过" }
        : { type: "error", message: result.error || "校验失败" });
    });
  }
  function toggle(row) {
    operation.run("toggle", signal => api.command("settings_trace_toggle", {
      id: row.id, enabled: !row.enabled, expectedRevision: revision,
    }, signal), rules.refresh);
  }
  function remove(row) {
    operation.run("delete", signal => api.command("settings_trace_delete", {
      id: row.id, expectedRevision: revision,
    }, signal), () => {
      rules.refresh();
      operation.announce("自定义规则已删除");
    });
  }
  function exportRules() {
    operation.run("export", signal => api.command("settings_rules_export", {}, signal), data => {
      saveBlob(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }), "tracelens-rules-v1.json");
      operation.announce("规则包已交给浏览器下载");
    });
  }
  async function importRules(file) {
    try {
      if (file.size > 2 * 1024 * 1024) throw new Error("规则包不能超过 2 MiB");
      const data = JSON.parse(await file.text());
      if (!validateRulePackage(data)) throw new Error("规则包格式或数量不符合 tracelens-rules/v1");
      operation.run("import", signal => api.command("settings_rules_import", data, signal), result => {
        setImportResult(result);
        rules.refresh();
      });
    } catch (error) {
      setImportResult({ errors: [error.message] });
    }
  }

  return <>
    <CollabFeedback error={rules.error} retry={rules.refresh} />
    <CollabFeedback alert={operation.alert} />
    {importResult && <Alert type={importResult.errors?.length ? "warning" : "success"} showIcon closable
      onClose={() => setImportResult(null)} title={`导入 ${importResult.imported ?? 0}，跳过同名 ${importResult.skipped ?? 0}`}
      description={importResult.errors?.join("\n")} />}
    <ProCard title="溯源/检测统一规则" extra={<Flex gap={8} wrap>
      <Upload accept=".json,application/json" showUploadList={false} beforeUpload={file => { importRules(file); return false; }}>
        <Button>导入规则包</Button>
      </Upload>
      <Button onClick={exportRules}>导出规则包</Button>
      <Button type="primary" onClick={() => open(null)}>新建规则</Button>
    </Flex>}>
      <Input.Search aria-label="检索规则名称或标题" placeholder="检索名称或标题" allowClear style={{ maxWidth: 360, marginBottom: 16 }}
        onSearch={value => setQuery(value.trim())} />
      <Table rowKey="id" size="small" loading={rules.loading} dataSource={listRows(rules.result)} scroll={{ x: 1000 }}
        pagination={{ pageSize: 20, showSizeChanger: false }} columns={[
          { title: "名称", dataIndex: "name", width: 190, ellipsis: true },
          { title: "标题", dataIndex: "title", ellipsis: true },
          { title: "模块", dataIndex: "module", width: 105 },
          { title: "严重度", dataIndex: "severity", width: 90, render: value => <Tag color={value === "严重" ? "error" : value === "高危" ? "warning" : "default"}>{value}</Tag> },
          { title: "ATT&CK", dataIndex: "mitre", width: 120 },
          { title: "启用", width: 80, render: (_, row) => <Switch size="small" checked={row.enabled} onChange={() => toggle(row)}
            aria-label={`启用规则 ${row.name}`} /> },
          { title: "操作", width: 155, render: (_, row) => <Flex gap={2}>
            <Button type="link" onClick={() => open(row)}>编辑</Button>
            {!row.isSystem && <Popconfirm title={`删除规则 ${row.name}？`} onConfirm={() => remove(row)}
              okText="确认删除" cancelText="返回"><Button type="link" danger>删除</Button></Popconfirm>}
          </Flex> },
        ]} />
    </ProCard>
    {editing !== null && <Modal title={editing ? "编辑规则" : "新建规则"} open width={780} footer={null}
      onCancel={() => !operation.action && setEditing(null)} closable={!operation.action} maskClosable={!operation.action}>
      {validation && <Alert style={{ marginBottom: 16 }} showIcon type={validation.type} message={validation.message} />}
      <Form form={form} layout="vertical" onFinish={save} disabled={Boolean(operation.action)}>
        <Flex gap={12} wrap>
          <Form.Item name="name" label="规则标识" style={{ flex: 1, minWidth: 240 }} rules={[{ required: true, whitespace: true }]}>
            <Input autoCapitalize="none" spellCheck={false} />
          </Form.Item>
          <Form.Item name="title" label="标题" style={{ flex: 1, minWidth: 240 }} rules={[{ required: true, whitespace: true }]}><Input /></Form.Item>
        </Flex>
        <Flex gap={12} wrap>
          <Form.Item name="module" label="模块"><Select options={modules.map(value => ({ value, label: value }))} /></Form.Item>
          <Form.Item name="severity" label="严重度"><Select options={severities.map(value => ({ value, label: value }))} /></Form.Item>
          <Form.Item name="mitre" label="ATT&CK"><Input placeholder="T1110" /></Form.Item>
        </Flex>
        <Flex gap={12} wrap>
          <Form.Item name="attackType" label="攻击类型（可空）" style={{ flex: 1 }}><Input placeholder="T1 / T4 / L1" /></Form.Item>
          <Form.Item name="killChain" label="Kill-Chain 阶段" style={{ flex: 1 }}><Input placeholder="initial-access" /></Form.Item>
        </Flex>
        <Form.Item name="matcher" label="matcher JSON" rules={[{ required: true, whitespace: true }]}>
          <Input.TextArea rows={6} style={{ fontFamily: "monospace" }} />
        </Form.Item>
        <Button onClick={validate} loading={operation.action === "validate"}>校验 matcher</Button>
        <Form.Item name="description" label="说明" style={{ marginTop: 16 }}><Input.TextArea rows={2} /></Form.Item>
        <Form.Item name="enabled" label="启用规则" valuePropName="checked"><Switch /></Form.Item>
        <Button type="primary" htmlType="submit" loading={operation.action === "save"}>保存规则</Button>
      </Form>
    </Modal>}
  </>;
}
