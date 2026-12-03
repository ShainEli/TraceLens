import { useEffect } from "react";
import { Alert, Button, Flex, Form, Input, Switch, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { CollabFeedback, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";

export default function SettingsIntegrations({ api }) {
  const ti = useCollabQuery(api, "settings_ti_get", {});
  const risk = useCollabQuery(api, "settings_risk_get", {});
  const operation = useCollabAction();
  const [form] = Form.useForm();
  useEffect(() => {
    if (ti.result) form.setFieldsValue({
      baseUrl: ti.result.baseUrl || "", apiKey: "", insecure: Boolean(ti.result.insecure), clearKey: false,
    });
  }, [form, ti.result]);

  function saveTi(values) {
    operation.run("ti", signal => api.command("settings_ti_save", {
      ...values, apiKey: values.apiKey || "", expectedRevision: ti.result?.revision ?? 0,
    }, signal), () => {
      form.setFieldValue("apiKey", "");
      ti.refresh();
      operation.announce("威胁情报配置已保存");
    });
  }
  function saveRisk(enabled) {
    operation.run("risk", signal => api.command("settings_risk_save", {
      enabled, expectedRevision: risk.result?.revision ?? 0,
    }, signal), () => {
      risk.refresh();
      operation.announce(enabled ? "已开启上传自动风险评估" : "已关闭上传自动风险评估");
    });
  }

  return <Flex vertical gap="middle">
    <CollabFeedback error={ti.error} retry={ti.refresh} />
    <CollabFeedback error={risk.error} retry={risk.refresh} />
    <CollabFeedback alert={operation.alert} />
    <ProCard title="威胁情报平台（TI，可选）">
      <Typography.Paragraph type="secondary">
        用于 IOC 的 IP、域名和哈希查询。密钥不会回传；编辑时留空保持原密钥，只有明确开启“清除密钥”才会移除。
      </Typography.Paragraph>
      <Form form={form} layout="vertical" onFinish={saveTi} disabled={!ti.result || Boolean(operation.action)}>
        <Form.Item name="baseUrl" label="TI Base URL" rules={[{ required: true, whitespace: true, message: "请输入 TI 地址" }]}>
          <Input placeholder="https://ti.internal" autoCapitalize="none" spellCheck={false} />
        </Form.Item>
        <Form.Item name="apiKey" label={ti.result?.hasKey ? "API Key（已配置，留空保持）" : "API Key（可选）"}>
          <Input.Password autoComplete="new-password" placeholder="输入新密钥" />
        </Form.Item>
        <Form.Item name="insecure" label="允许内网自签证书（仅 TI）" valuePropName="checked">
          <Switch aria-label="允许内网自签证书" />
        </Form.Item>
        <Form.Item name="clearKey" label="清除已保存密钥" valuePropName="checked">
          <Switch aria-label="清除已保存密钥" />
        </Form.Item>
        <Button type="primary" htmlType="submit" loading={operation.action === "ti"}>保存威胁情报配置</Button>
      </Form>
    </ProCard>
    <ProCard title="上传自动风险评估">
      <Alert type="info" showIcon title="只影响之后成功上传的新批次；历史批次请在工作台使用“重跑风险”。风险计算失败不会把成功导入改为失败。" />
      <Flex align="center" gap="small" style={{ marginTop: 16 }}>
        <Typography.Text strong>自动评估新上传批次</Typography.Text>
        <Switch checked={risk.result?.enabled !== false} disabled={!risk.result || Boolean(operation.action)}
          onChange={saveRisk} aria-label="上传自动风险评估" loading={operation.action === "risk"} />
      </Flex>
    </ProCard>
  </Flex>;
}
