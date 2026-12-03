import { PageContainer } from '@ant-design/pro-components';
import { Alert, Button, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch, Table, Tabs, Tag, message } from 'antd';
import { useEffect, useState } from 'react';
import { command } from '../services/transport.js';

/** 设置（批次 3）：LLM 平台管理 + 中间件解析规则 + F1 上传自动风险评估开关。TI 配置在 IOC 页。 */
export default function SettingsPage() {
  const [tab, setTab] = useState('llm');
  return (
    <PageContainer title="设置">
      <Tabs activeKey={tab} onChange={setTab} items={[
        { key: 'llm', label: 'LLM 平台', children: <LlmPlatforms /> },
        { key: 'rules', label: '中间件解析规则', children: <MiddlewareRules /> },
        { key: 'risk', label: '风险评估', children: <RiskSetting /> },
      ]} />
    </PageContainer>
  );
}

function LlmPlatforms() {
  const [platforms, setPlatforms] = useState([]);
  const [editing, setEditing] = useState(null);
  const [form] = Form.useForm();
  const [error, setError] = useState('');

  async function load() {
    try {
      const cfg = await command('load_model_config', {});
      setPlatforms(cfg?.platforms ?? []);
    } catch (e) {
      setError(String(e?.message ?? e));
    }
  }

  useEffect(() => { load(); }, []);

  async function save() {
    const values = await form.validateFields();
    const next = platforms.filter((p) => p.platformName !== editing?.platformName);
    next.push({
      platformName: values.platformName, baseUrl: values.baseUrl ?? '',
      model: values.model ?? '', apiKey: values.apiKey ?? '',
    });
    try {
      await command('save_model_config', { platforms: next });
      message.success('已保存');
      setEditing(null);
      load();
    } catch (e) {
      message.error(String(e?.message ?? e));
    }
  }

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      {error && <Alert type="error" showIcon message={error} />}
      <Button type="primary" onClick={() => { form.resetFields(); setEditing({ isNew: true }); }}>新增平台</Button>
      <Table rowKey="platformName" size="small" dataSource={platforms}
        columns={[
          { title: '平台名', dataIndex: 'platformName', width: 160 },
          { title: 'Base URL', dataIndex: 'baseUrl', ellipsis: true },
          { title: '模型', dataIndex: 'model', width: 160 },
          { title: '密钥', width: 100, render: (_, r) => r.apiKey ? <Tag color="green">已配置</Tag> : <Tag>未配置</Tag> },
          { title: '操作', width: 150, render: (_, r) => (
            <Space>
              <Button size="small" onClick={() => { form.setFieldsValue({ ...r, apiKey: '' }); setEditing(r); }}>编辑</Button>
              <Popconfirm title="确认删除该平台？" onConfirm={async () => {
                await command('delete_platform', { platformName: r.platformName }).catch(() => {});
                load();
              }}>
                <Button size="small" danger>删除</Button>
              </Popconfirm>
            </Space>) },
        ]} />
      <Modal title={editing?.isNew ? '新增平台' : '编辑平台'} open={!!editing}
        onCancel={() => setEditing(null)} onOk={save}>
        <Form form={form} layout="vertical">
          <Form.Item name="platformName" label="平台名" rules={[{ required: true }]}><Input disabled={!editing?.isNew} /></Form.Item>
          <Form.Item name="baseUrl" label="Base URL（OpenAI 兼容）" rules={[{ required: true }]}><Input placeholder="https://api.example.com/v1" /></Form.Item>
          <Form.Item name="model" label="模型" rules={[{ required: true }]}><Input placeholder="gpt-4o / deepseek-chat" /></Form.Item>
          <Form.Item name="apiKey" label="API Key（编辑时留空保持原值）"><Input.Password placeholder="留空保持" /></Form.Item>
        </Form>
      </Modal>
    </Space>
  );
}

function MiddlewareRules() {
  const [rules, setRules] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState('');
  const [error, setError] = useState('');
  const [editing, setEditing] = useState(null);
  const [compilerOpen, setCompilerOpen] = useState(false);

  async function load(nextPage = page, keyword = q) {
    try {
      const result = await command('list_middleware_rules', { page: nextPage, perPage: 20, q: keyword });
      setRules(result?.data ?? []);
      setTotal(result?.total ?? 0);
      setPage(nextPage);
    } catch (e) {
      setError(String(e?.message ?? e));
    }
  }

  useEffect(() => { load(1); }, []);

  return (
    <Space direction="vertical" size={12} style={{ width: '100%' }}>
      {error && <Alert type="error" showIcon message={error} />}
      <Space wrap>
        <Input.Search placeholder="搜索规则" allowClear style={{ width: 300 }}
          onSearch={(v) => { setQ(v); load(1, v); }} />
        <Button type="primary" onClick={() => setEditing({ isNew: true })}>新建规则</Button>
        <Button onClick={() => setCompilerOpen(true)}>从格式模板生成（M21）</Button>
      </Space>
      <Table rowKey="id" size="small" dataSource={rules}
        pagination={{ current: page, total, pageSize: 20, onChange: (p) => load(p), showSizeChanger: false }}
        columns={[
          { title: '名称', dataIndex: 'name', width: 170 },
          { title: '类型', dataIndex: 'middlewareType', width: 100 },
          { title: '关键字', dataIndex: 'detectKeyword', width: 130, ellipsis: true },
          { title: '正则', dataIndex: 'pattern', ellipsis: true },
          { title: '系统', width: 70, render: (_, r) => r.isSystem ? <Tag>内置</Tag> : <Tag color="blue">自定义</Tag> },
          { title: '启用', width: 70, render: (_, r) => (
            <Switch checked={r.enabled} disabled={r.isSystem} onChange={async (checked) => {
              await command('toggle_middleware_rule', { id: r.id, enabled: checked }).catch(() => {});
              load();
            }} />) },
          { title: '操作', width: 130, render: (_, r) => !r.isSystem && (
            <Space>
              <Button size="small" onClick={() => setEditing(r)}>编辑</Button>
              <Popconfirm title="确认删除该规则？" onConfirm={async () => {
                await command('delete_middleware_rule', { id: r.id }).catch(() => {});
                load();
              }}>
                <Button size="small" danger>删除</Button>
              </Popconfirm>
            </Space>) },
        ]} />
      {editing && <RuleEditor rule={editing} close={() => setEditing(null)}
        saved={() => { setEditing(null); load(); }} />}
      {compilerOpen && <TemplateCompiler close={() => setCompilerOpen(false)}
        adopt={(rule) => { setCompilerOpen(false); setEditing({ ...rule, isNew: true }); }} />}
    </Space>
  );
}

const MW_TYPES = ['nginx', 'apache', 'tomcat', 'iis', 'json', 'mysql', 'postgresql', 'redis', 'other'];

function RuleEditor({ rule, close, saved }) {
  const [form] = Form.useForm();
  const [validation, setValidation] = useState(null);
  const [saving, setSaving] = useState(false);
  const isEdit = rule?.id != null && !rule.isNew;

  useEffect(() => {
    form.setFieldsValue({
      name: rule.name ?? '', middlewareType: rule.middlewareType ?? 'nginx',
      detectKeyword: rule.detectKeyword ?? '', pattern: rule.pattern ?? '',
      timeFormat: rule.timeFormat ?? '', priority: rule.priority ?? 100, enabled: rule.enabled ?? true,
    });
  }, []);

  async function validate() {
    const pattern = form.getFieldValue('pattern');
    if (!pattern) { setValidation({ valid: false, error: '请先填写正则' }); return; }
    const result = await command('validate_middleware_rule', { pattern }).catch((e) => ({ valid: false, error: String(e?.message ?? e) }));
    setValidation(result);
  }

  async function save() {
    const values = await form.validateFields();
    setSaving(true);
    try {
      const payload = { ...values, fieldMap: rule.fieldMap ?? {} };
      if (isEdit) await command('edit_middleware_rule', { id: rule.id, rule: payload });
      else await command('create_middleware_rule', { rule: payload });
      message.success('已保存');
      saved();
    } catch (e) {
      message.error(String(e?.message ?? e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title={isEdit ? '编辑规则' : '新建规则'} open width={680} onCancel={close} onOk={save} confirmLoading={saving}>
      <Form form={form} layout="vertical">
        <Space size={16} style={{ display: 'flex' }}>
          <Form.Item name="name" label="名称" rules={[{ required: true }]} style={{ flex: 1 }}><Input /></Form.Item>
          <Form.Item name="middlewareType" label="类型" style={{ width: 160 }}>
            <Select options={MW_TYPES.map((t) => ({ label: t, value: t }))} />
          </Form.Item>
          <Form.Item name="priority" label="优先级" style={{ width: 110 }}><InputNumber min={1} style={{ width: '100%' }} /></Form.Item>
        </Space>
        <Form.Item name="detectKeyword" label="探测关键字（优先匹配）"><Input placeholder="如 access.log 特征字符串" /></Form.Item>
        <Form.Item name="pattern" label="解析正则（named group）" rules={[{ required: true }]}>
          <Input.TextArea rows={3} style={{ fontFamily: 'monospace' }} />
        </Form.Item>
        <Space style={{ marginBottom: 12 }}>
          <Button size="small" onClick={validate}>校验正则</Button>
          {validation && (validation.valid
            ? <Tag color="green">有效{validation.groups?.length ? ` · 分组 ${validation.groups.join(',')}` : ''}</Tag>
            : <Tag color="red">{validation.error}</Tag>)}
          {validation?.warning && <Tag color="orange">{validation.warning}</Tag>}
        </Space>
        <Space size={16} style={{ display: 'flex' }}>
          <Form.Item name="timeFormat" label="时间格式" style={{ flex: 1 }}><Input placeholder="如 %d/%b/%Y:%H:%M:%S %z" /></Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked"><Switch /></Form.Item>
        </Space>
      </Form>
    </Modal>
  );
}

function TemplateCompiler({ close, adopt }) {
  const [template, setTemplate] = useState('');
  const [family, setFamily] = useState('');
  const [sample, setSample] = useState('');
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function compile() {
    if (!template.trim()) return;
    setBusy(true); setError(''); setResult(null);
    try {
      const sampleLines = sample.split('\n').map((s) => s.trim()).filter(Boolean);
      const out = await command('middleware_compile_template', {
        template, family: family || null, sampleLines: sampleLines.length ? sampleLines : null,
      });
      setResult(out);
    } catch (e) {
      setError(String(e?.message ?? e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="从格式模板生成规则（M21）" open width={720} onCancel={close} footer={[
      <Button key="cancel" onClick={close}>取消</Button>,
      <Button key="compile" loading={busy} onClick={compile}>编译预览</Button>,
      <Button key="adopt" type="primary" disabled={!result?.pattern}
        onClick={() => adopt({ name: `模板生成-${result.middlewareType ?? 'custom'}`, middlewareType: result.middlewareType ?? 'other',
          pattern: result.pattern, timeFormat: result.timeFormat ?? '', detectKeyword: '', priority: 100, enabled: true })}>
        采纳为规则
      </Button>,
    ]}>
      <Space direction="vertical" size={12} style={{ width: '100%' }}>
        {error && <Alert type="error" showIcon message={error} />}
        <Space style={{ width: '100%' }}>
          <span>家族</span>
          <Select style={{ width: 160 }} allowClear placeholder="自动识别" value={family || undefined}
            onChange={(v) => setFamily(v ?? '')}
            options={['nginx', 'apache', 'tomcat'].map((f) => ({ label: f, value: f }))} />
        </Space>
        <Input.TextArea rows={3} placeholder={'粘贴 log_format / LogFormat / pattern，如：$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent'}
          value={template} onChange={(e) => setTemplate(e.target.value)} style={{ fontFamily: 'monospace' }} />
        <Input.TextArea rows={2} placeholder="可选：粘贴几行真实日志用于试算命中率" value={sample}
          onChange={(e) => setSample(e.target.value)} style={{ fontFamily: 'monospace' }} />
        {result && (
          <Space direction="vertical" size={8} style={{ width: '100%' }}>
            <Alert type="success" showIcon message={`编译成功 · 类型 ${result.middlewareType ?? '-'} · 时间格式 ${result.timeFormat ?? '-'}`} />
            {result.sampleParseRate && (
              <Tag color={result.sampleParseRate.rate >= 0.95 ? 'green' : 'orange'}>
                试算命中 {result.sampleParseRate.hit}/{result.sampleParseRate.total}（{(result.sampleParseRate.rate * 100).toFixed(0)}%）
              </Tag>
            )}
            {(result.warnings ?? []).map((w, i) => <Alert key={i} type="warning" showIcon message={w} />)}
            <Input.TextArea rows={3} readOnly value={result.pattern} style={{ fontFamily: 'monospace' }} />
          </Space>
        )}
      </Space>
    </Modal>
  );
}

function RiskSetting() {
  const [enabled, setEnabled] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    command('get_risk_scan_setting', {}).then((v) => setEnabled(!!v))
      .catch(() => {}).finally(() => setLoading(false));
  }, []);

  return (
    <Space direction="vertical" size={12}>
      <Space>
        <span>F1 上传自动风险评估</span>
        <Switch checked={enabled} loading={loading} onChange={async (checked) => {
          setEnabled(checked);
          await command('set_risk_scan_setting', { enabled: checked }).catch(() => setEnabled(!checked));
        }} />
      </Space>
      <Alert type="info" showIcon message="开启后，每次上传完成自动跑本地溯源引擎评估风险并打徽章（risk-scan-done 事件）。" />
    </Space>
  );
}
