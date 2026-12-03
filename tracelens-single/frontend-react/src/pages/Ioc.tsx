import { PageContainer, ProCard } from '@ant-design/pro-components';
import { Alert, Button, Drawer, Form, Input, Modal, Popconfirm, Select, Space, Table, Tabs, message } from 'antd';
import { useEffect, useMemo, useState } from 'react';
import Markdown from '../Markdown.jsx';
import { hashQuery } from '../contextmenu.js';
import { useLlmStream } from '../services/desktop.js';
import { command } from '../services/transport.js';

/**
 * IOC 研判（批次 2）：研判页签（单条/批量 + 模型选择 + TI 可选）+ 历史页签（分页/
 * 详情/删除/清空）+ TI 配置。批量 ≤50 去重、进度提示批次 3 细化。
 */
export default function IocPage() {
  const [tab, setTab] = useState('analyze');
  return (
    <PageContainer title="IOC 威胁研判">
      <Tabs activeKey={tab} onChange={setTab} items={[
        { key: 'analyze', label: '研判', children: <Analyze /> },
        { key: 'history', label: '历史', children: <History /> },
        { key: 'ti', label: 'TI 配置', children: <TiConfig /> },
      ]} />
    </PageContainer>
  );
}

function usePlatforms() {
  const [platforms, setPlatforms] = useState<any[]>([]);
  const [model, setModel] = useState('');
  useEffect(() => {
    command('get_all_platforms', {}).then((rows) => {
      const list = Array.isArray(rows) ? rows : [];
      setPlatforms(list);
      if (list.length) setModel(list[0].platformName);
    }).catch(() => {});
  }, []);
  const items = useMemo(() => platforms.map((p) => ({
    label: `${p.platformName}（${p.model}）`, value: p.platformName,
  })), [platforms]);
  return { model, setModel, items };
}

function Analyze() {
  const { model, setModel, items } = usePlatforms();
  const [single, setSingle] = useState('');
  const [batch, setBatch] = useState('');
  const [result, setResult] = useState<any | null>(null);
  const [batchResult, setBatchResult] = useState<any[] | null>(null);
  const [error, setError] = useState('');
  const [running, setRunning] = useState(false);
  const llm = useLlmStream();

  // U1 Pivot 跳转预填：/ioc?iocs=1.2.3.4 → 填入单条研判框。
  useEffect(() => {
    const iocs = hashQuery().get('iocs');
    if (iocs) setSingle(iocs);
  }, []);

  async function runSingle() {
    if (!single.trim() || !model) return;
    setError(''); setResult(null); setBatchResult(null); setRunning(true);
    try {
      const response = await llm.run(() => command('analyze_ioc', { ioc: single.trim(), modelType: model }));
      setResult(response);
    } catch (e) {
      setError('研判失败：' + String(e?.message ?? e));
    } finally {
      setRunning(false);
    }
  }

  async function runBatch() {
    const list = Array.from(new Set(batch.split(/[\s,，;；]+/).map((s) => s.trim()).filter(Boolean))).slice(0, 50);
    if (!list.length || !model) return;
    setError(''); setResult(null); setBatchResult(null); setRunning(true);
    try {
      const response = await command('analyze_ioc_batch', { iocs: list, modelType: model });
      setBatchResult(Array.isArray(response) ? response : response?.results ?? []);
    } catch (e) {
      setError('批量研判失败：' + String(e?.message ?? e));
    } finally {
      setRunning(false);
    }
  }

  const conclusion = result?.conclusion ?? result?.content ?? result;
  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      {error && <Alert type="error" showIcon message={error} />}
      <Space wrap>
        <Select placeholder="选择模型平台" style={{ minWidth: 220 }} options={items}
          value={model || undefined} onChange={setModel} disabled={running} />
        {!items.length && <span>尚未配置 LLM 平台，请到「设置」添加</span>}
      </Space>
      <ProCard title="单条研判" size="small">
        <Space.Compact style={{ width: '100%' }}>
          <Input placeholder="IP / 域名 / 哈希 / URL" value={single}
            onChange={(e) => setSingle(e.target.value)} onPressEnter={runSingle} />
          <Button type="primary" loading={running || llm.streaming} onClick={runSingle}
            disabled={!single.trim() || !model}>研判</Button>
        </Space.Compact>
      </ProCard>
      <ProCard title="批量研判（去重后 ≤50）" size="small">
        <Input.TextArea rows={4} placeholder="每行一个或逗号分隔" value={batch}
          onChange={(e) => setBatch(e.target.value)} />
        <Button type="primary" style={{ marginTop: 8 }} loading={running} onClick={runBatch}
          disabled={!model}>批量研判</Button>
      </ProCard>
      {llm.streaming && !!llm.streamText && (
        <pre style={{ whiteSpace: 'pre-wrap', maxHeight: 240, overflow: 'auto', margin: 0 }}>{llm.streamText}</pre>
      )}
      {result && !llm.streaming && (
        <ProCard title="研判结论" size="small">
          <Markdown content={typeof conclusion === 'string' ? conclusion : JSON.stringify(conclusion, null, 2)}
            style={{ maxHeight: 420, overflow: 'auto' }} />
        </ProCard>
      )}
      {batchResult && (
        <ProCard title={`批量结果（${batchResult.length}）`} size="small">
          <Table rowKey={(r, i) => String(r.id ?? i)} size="small" dataSource={batchResult}
            pagination={{ pageSize: 10 }}
            columns={[
              { title: 'IOC', width: 220, render: (_, r) => r.ioc ?? r.indicator ?? '-' },
              { title: '判定', width: 120, render: (_, r) => r.verdict ?? r.level ?? '-' },
              { title: '结论', render: (_, r) => {
                const text = r.conclusion ?? r.summary ?? '';
                return <span style={{ wordBreak: 'break-all' }}>{typeof text === 'string' ? text.slice(0, 200) : JSON.stringify(text).slice(0, 200)}</span>;
              } },
            ]} />
        </ProCard>
      )}
    </Space>
  );
}

function History() {
  const [rows, setRows] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [detail, setDetail] = useState<any | null>(null);
  const [error, setError] = useState('');

  async function load(nextPage = page) {
    try {
      const result = await command('get_ioc_history', { page: nextPage, perPage: 20 });
      setRows(result?.rows ?? result?.items ?? []);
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
      <Space>
        <Button onClick={() => load()}>刷新</Button>
        <Popconfirm title="确认清空全部研判历史？" onConfirm={async () => {
          await command('clear_ioc_history', {}).catch(() => {}); load(1);
        }}>
          <Button danger>清空历史</Button>
        </Popconfirm>
      </Space>
      <Table rowKey="id" size="small" dataSource={rows}
        pagination={{ current: page, total, pageSize: 20, onChange: (p) => load(p), showSizeChanger: false }}
        columns={[
          { title: 'IOC', width: 240, render: (_, r) => r.ioc ?? '-' },
          { title: '时间', width: 180, dataIndex: 'createdAt' },
          { title: '操作', width: 160, render: (_, r) => (
            <Space>
              <Button size="small" onClick={async () => {
                const item = await command('get_ioc_history_detail', { id: r.id }).catch(() => null);
                setDetail(item);
              }}>详情</Button>
              <Button size="small" danger onClick={async () => {
                await command('delete_ioc_history', { id: r.id }).catch(() => {}); load();
              }}>删除</Button>
            </Space>) },
        ]} />
      <Drawer title="研判详情" width="60%" open={!!detail} onClose={() => setDetail(null)}>
        <pre style={{ whiteSpace: 'pre-wrap', maxHeight: '80vh', overflow: 'auto' }}>
          {typeof detail === 'string' ? detail : JSON.stringify(detail, null, 2)}
        </pre>
      </Drawer>
    </Space>
  );
}

function TiConfig() {
  const [form] = Form.useForm();
  const [messageApi, contextHolder] = message.useMessage();
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    command('get_ti_config', {}).then((cfg: any) => {
      form.setFieldsValue({ baseUrl: cfg?.baseUrl ?? '', apiKey: '', insecure: cfg?.insecure ?? false });
    }).catch(() => {}).finally(() => setLoading(false));
  }, []);

  return (
    <ProCard title="威胁情报（TI）端点" size="small" loading={loading} style={{ maxWidth: 560 }}>
      {contextHolder}
      <Form form={form} layout="vertical" onFinish={async (values) => {
        try {
          await command('save_ti_config', {
            baseUrl: values.baseUrl ?? '', apiKey: values.apiKey ?? '', insecure: !!values.insecure,
          });
          messageApi.success('已保存');
        } catch (e) {
          messageApi.error(String(e?.message ?? e));
        }
      }}>
        <Form.Item name="baseUrl" label="TI Base URL"><Input placeholder="https://ti.example.com" /></Form.Item>
        <Form.Item name="apiKey" label="API Key（留空保持不变）"><Input.Password placeholder="留空保持" /></Form.Item>
        <Form.Item name="insecure" label="跳过证书校验" valuePropName="checked"><Input type="checkbox" /></Form.Item>
        <Button type="primary" htmlType="submit">保存</Button>
      </Form>
    </ProCard>
  );
}
