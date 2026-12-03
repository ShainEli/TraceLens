import { useEffect, useState } from "react";
import { Alert, Button, Flex, Form, Input, Modal, Select, Spin, Switch, Tag, Typography } from "antd";

function safePlatform(item) {
  if (item?.id == null || typeof item.name !== "string" || typeof item.model !== "string"
      || typeof item.enabled !== "boolean" || !Number.isSafeInteger(item.revision)) {
    throw new Error("服务未返回有效的平台配置");
  }
  return { id: item.id, name: item.name, model: item.model, enabled: item.enabled,
    revision: item.revision, hasKey: item.hasKey === true };
}

export default function ModelConfig({ api, close, onSaved, load, save }) {
  const loadConfig = load ?? ((signal) => api.analysisConfig(signal));
  const saveConfig = save ?? ((json) => api.saveAnalysisConfig(json));
  const [configuration, setConfiguration] = useState(null);
  const [id, setId] = useState();
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [revision, setRevision] = useState(0);
  const [status, setStatus] = useState(null);
  const current = configuration?.platforms.find(row => row.id === id);
  useEffect(() => {
    const request = new AbortController();
    setLoading(true);
    setStatus(null);
    loadConfig(request.signal).then(result => {
      if (request.signal.aborted) return;
      if (!Array.isArray(result?.platforms)) throw new Error("服务未返回有效的平台配置");
      const platforms = result.platforms.map(safePlatform);
      setConfiguration({ platforms, defaultPlatformId: result.defaultPlatformId });
      setId(previous => [previous, result.defaultPlatformId, platforms[0]?.id].find(
        value => platforms.some(row => row.id === value)));
    }).catch(error => {
      if (!request.signal.aborted) setStatus({ type: "error", text: error.message });
    }).finally(() => {
      if (!request.signal.aborted) setLoading(false);
    });
    return () => request.abort();
  }, [api, revision]);

  async function save(values) {
    if (!current || saving) return;
    setSaving(true);
    setStatus(null);
    try {
      const result = safePlatform(await saveConfig({
        id: current.id, name: values.name.trim(), model: values.model.trim(),
        enabled: values.enabled, expectedRevision: current.revision,
      }));
      setConfiguration(previous => ({ ...previous, platforms: previous.platforms.map(
        row => row.id === result.id ? result : row) }));
      setStatus({ type: "success", text: "研判平台已保存" });
      onSaved();
    } catch (error) {
      setStatus({ type: "error", text: error.status === 409 ? "平台配置已更新，请刷新后重试。" : error.message });
    } finally {
      setSaving(false);
    }
  }

  return <Modal title="研判平台设置" open footer={null} onCancel={() => !saving && close()} closable={!saving}>
    <Flex vertical gap="middle">
      <Flex gap="small" wrap align="center">
        <Select aria-label="配置研判平台" placeholder="选择已配置平台" value={id} onChange={setId}
          loading={loading} disabled={loading || saving} style={{ minWidth: 200 }}
          options={(configuration?.platforms ?? []).map(row => ({ value: row.id, label: row.name }))} />
        <Button onClick={() => setRevision(value => value + 1)} disabled={loading || saving}>刷新配置</Button>
      </Flex>
      {status && <Alert showIcon type={status.type} title={status.text} />}
      {loading ? <Spin description="正在读取研判平台配置" /> : current ? <>
        <Flex gap="small" wrap>
          <Tag>{current.hasKey ? "已配置密钥" : "未配置密钥"}</Tag>
          {configuration.defaultPlatformId === current.id && <Tag color="blue">默认平台</Tag>}
        </Flex>
        <Form key={`${current.id}:${current.revision}`} layout="vertical"
          initialValues={{ name: current.name, model: current.model, enabled: current.enabled }} onFinish={save}>
          <Form.Item name="name" label="平台名称" rules={[{ required: true, whitespace: true }]}>
            <Input aria-label="平台名称" disabled={saving} maxLength={80} />
          </Form.Item>
          <Form.Item name="model" label="模型名称" rules={[{ required: true, whitespace: true }]}>
            <Input aria-label="模型名称" disabled={saving} maxLength={48} />
          </Form.Item>
          <Form.Item name="enabled" label="启用平台" valuePropName="checked">
            <Switch aria-label="启用平台" disabled={saving} />
          </Form.Item>
          <Button type="primary" htmlType="submit" loading={saving}>保存平台</Button>
        </Form>
      </> : configuration && <Typography.Text type="secondary">暂无可管理的研判平台。</Typography.Text>}
    </Flex>
  </Modal>;
}
