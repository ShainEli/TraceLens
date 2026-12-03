import { useState } from "react";
import { Button, Flex, Form, Input, Modal, Popconfirm, Switch, Table, Tag } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { CollabFeedback, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";
import { newSecretValues, validateModelUrl } from "./settingsValidation.js";

export default function SettingsModels({ api }) {
  const models = useCollabQuery(api, "settings_models_list", {});
  const operation = useCollabAction();
  const [editing, setEditing] = useState(null);
  const [form] = Form.useForm();
  const rows = models.result?.platforms ?? [];

  function open(row) {
    setEditing(row || false);
    form.setFieldsValue(row ? {
      id: row.id, name: row.name, baseUrl: row.baseUrl || "", model: row.model,
      enabled: row.enabled, isDefault: row.isDefault, apiKey: "", clearKey: false,
    } : { id: "", name: "", baseUrl: "", model: "", enabled: true, isDefault: false, apiKey: "", clearKey: false });
  }
  function save(values) {
    if (!validateModelUrl(values.baseUrl || "")) {
      form.setFields([{ name: "baseUrl", errors: ["请输入有效的 HTTP(S) 地址，不含凭据、查询串或片段"] }]);
      return;
    }
    operation.run("save", signal => api.command("settings_model_save", {
      ...values, ...newSecretValues(values), expectedRevision: editing ? editing.revision : 0,
    }, signal), () => {
      setEditing(null);
      models.refresh();
      operation.announce("模型平台已保存");
    });
  }
  function remove(row) {
    operation.run("delete", signal => api.command("settings_model_delete", {
      id: row.id, expectedRevision: row.revision,
    }, signal), () => {
      models.refresh();
      operation.announce("模型平台已删除");
    });
  }
  function setDefault(row) {
    operation.run("default", signal => api.command("settings_model_default", {
      id: row.id, expectedRevision: row.revision,
    }, signal), () => {
      models.refresh();
      operation.announce("默认模型平台已更新");
    });
  }

  return <>
    <CollabFeedback error={models.error} retry={models.refresh} />
    <CollabFeedback alert={operation.alert} />
    <ProCard title="OpenAI 兼容研判平台" extra={<Button type="primary" onClick={() => open(null)}>新建平台</Button>}>
      <Table rowKey="id" size="small" loading={models.loading} dataSource={rows} scroll={{ x: 920 }}
        pagination={{ pageSize: 10, showSizeChanger: false }} columns={[
          { title: "平台", dataIndex: "name", render: (_, row) => <Flex gap={4} wrap>
            <span>{row.name}</span>{row.isDefault && <Tag color="blue">默认</Tag>}
          </Flex> },
          { title: "模型", dataIndex: "model", width: 180 },
          { title: "Base URL", dataIndex: "baseUrl", ellipsis: true, render: value => value || "部署默认地址" },
          { title: "状态", width: 120, render: (_, row) => <Flex gap={4}>
            <Tag color={row.enabled ? "success" : "default"}>{row.enabled ? "启用" : "停用"}</Tag>
            <Tag>{row.hasKey ? "有密钥" : "无密钥"}</Tag>
          </Flex> },
          { title: "操作", width: 250, render: (_, row) => <Flex gap={2} wrap>
            <Button type="link" onClick={() => open(row)}>编辑</Button>
            <Button type="link" disabled={row.isDefault || !row.enabled} onClick={() => setDefault(row)}>设为默认</Button>
            <Popconfirm title={`删除平台 ${row.name}？`} onConfirm={() => remove(row)} okText="确认删除" cancelText="返回">
              <Button type="link" danger>删除</Button>
            </Popconfirm>
          </Flex> },
        ]} />
    </ProCard>
    {editing !== null && <Modal title={editing ? "编辑模型平台" : "新建模型平台"} open footer={null}
      onCancel={() => !operation.action && setEditing(null)} closable={!operation.action} maskClosable={!operation.action}>
      <Form form={form} layout="vertical" onFinish={save} disabled={Boolean(operation.action)}>
        <Form.Item name="id" label="平台 ID" rules={[{ required: true, pattern: /^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$/ }]}>
          <Input disabled={Boolean(editing)} autoCapitalize="none" spellCheck={false} />
        </Form.Item>
        <Form.Item name="name" label="显示名称" rules={[{ required: true, whitespace: true }]}><Input maxLength={80} /></Form.Item>
        <Form.Item name="baseUrl" label="Base URL（留空使用部署默认地址）">
          <Input placeholder="https://api.example.com/v1" autoCapitalize="none" spellCheck={false} />
        </Form.Item>
        <Form.Item name="model" label="模型名称" rules={[{ required: true, whitespace: true }]}><Input maxLength={128} /></Form.Item>
        <Form.Item name="apiKey" label={editing?.hasKey ? "API Key（已配置，留空保持）" : "API Key（可选）"}>
          <Input.Password autoComplete="new-password" />
        </Form.Item>
        <Form.Item name="clearKey" label="清除已保存密钥" valuePropName="checked"><Switch /></Form.Item>
        <Form.Item name="enabled" label="启用平台" valuePropName="checked"><Switch /></Form.Item>
        <Form.Item name="isDefault" label="设为默认平台" valuePropName="checked"><Switch /></Form.Item>
        <Button type="primary" htmlType="submit" loading={operation.action === "save"}>保存平台</Button>
      </Form>
    </Modal>}
  </>;
}
