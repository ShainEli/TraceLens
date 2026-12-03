import { PageContainer, ProCard } from '@ant-design/pro-components';
import { Alert, Button, Drawer, Empty, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, message } from 'antd';
import { useEffect, useMemo, useState } from 'react';
import Markdown from '../Markdown.jsx';
import { useLlmStream } from '../services/desktop.js';
import { command } from '../services/transport.js';

/**
 * 目标管理（批次 3）：客户 CRUD + 批次归属查看 + 多主机 AI 关联研判
 * （customer_correlate_analysis）。批次分配/关联图/多主机会话批次 3 后续细化。
 */
export default function CustomerPage() {
  const [customers, setCustomers] = useState([]);
  const [q, setQ] = useState('');
  const [editing, setEditing] = useState(null);
  const [form] = Form.useForm();
  const [batchesOf, setBatchesOf] = useState(null);
  const [error, setError] = useState('');

  async function load(keyword = q) {
    try {
      const result = await command('customer_list', { q: keyword || null });
      setCustomers(result?.data ?? []);
    } catch (e) {
      setError(String(e?.message ?? e));
    }
  }

  useEffect(() => { load(); }, []);

  async function save() {
    const values = await form.validateFields();
    try {
      if (editing?.id != null && !editing.isNew) {
        await command('customer_update', { id: editing.id, name: values.name, remark: values.remark ?? '' });
      } else {
        await command('customer_create', { name: values.name, remark: values.remark ?? '' });
      }
      message.success('已保存');
      setEditing(null);
      load();
    } catch (e) {
      message.error(String(e?.message ?? e));
    }
  }

  return (
    <PageContainer title="目标管理（客户）" extra={[
      <Button key="new" type="primary" onClick={() => { form.resetFields(); setEditing({ isNew: true }); }}>新建客户</Button>,
    ]}>
      {error && <Alert type="error" showIcon message={error} style={{ marginBottom: 12 }} />}
      <Space direction="vertical" size={16} style={{ width: '100%' }}>
        <Input.Search placeholder="搜索客户" allowClear style={{ width: 320 }}
          onSearch={(v) => { setQ(v); load(v); }} />
        <Table rowKey="id" size="small" dataSource={customers}
          locale={{ emptyText: <Empty description="暂无客户" /> }}
          columns={[
            { title: '客户', dataIndex: 'name', width: 200 },
            { title: '备注', dataIndex: 'remark', ellipsis: true },
            { title: '创建时间', dataIndex: 'createdAt', width: 170 },
            { title: '操作', width: 280, render: (_, r) => (
              <Space>
                <Button size="small" onClick={async () => {
                  const result = await command('customer_batches', { customerId: r.id }).catch(() => null);
                  setBatchesOf({ customer: r, rows: result?.data ?? [] });
                }}>批次</Button>
                <Button size="small" onClick={() => { form.setFieldsValue(r); setEditing(r); }}>编辑</Button>
                <Popconfirm title="确认删除该客户？" onConfirm={async () => {
                  await command('customer_delete', { id: r.id }).catch(() => {});
                  load();
                }}>
                  <Button size="small" danger>删除</Button>
                </Popconfirm>
              </Space>) },
          ]} />
      </Space>
      <Modal title={editing?.isNew ? '新建客户' : '编辑客户'} open={!!editing}
        onCancel={() => setEditing(null)} onOk={save}>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="名称" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="remark" label="备注"><Input.TextArea rows={2} /></Form.Item>
        </Form>
      </Modal>
      {batchesOf && <CustomerBatches data={batchesOf} close={() => setBatchesOf(null)} />}
    </PageContainer>
  );
}

function CustomerBatches({ data, close }) {
  const { customer, rows } = data;
  const [platforms, setPlatforms] = useState([]);
  const [model, setModel] = useState('');
  const [conclusion, setConclusion] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');
  const llm = useLlmStream();

  useEffect(() => {
    command('get_all_platforms', {}).then((list) => {
      const items = Array.isArray(list) ? list : [];
      setPlatforms(items);
      if (items.length) setModel(items[0].platformName);
    }).catch(() => {});
  }, []);

  const items = useMemo(() => platforms.map((p) => ({
    label: `${p.platformName}（${p.model}）`, value: p.platformName,
  })), [platforms]);

  async function correlate() {
    if (!model) return;
    setError(''); setConclusion(''); setRunning(true);
    try {
      const response = await llm.run(() => command('customer_correlate_analysis', {
        customerId: customer.id, modelType: model,
      }));
      setConclusion(response?.conclusion ?? (typeof response === 'string' ? response : JSON.stringify(response, null, 2)));
    } catch (e) {
      setError('关联研判失败：' + String(e?.message ?? e));
    } finally {
      setRunning(false);
    }
  }

  return (
    <Drawer title={`客户批次 · ${customer.name}`} width="70%" open onClose={close}>
      <Space direction="vertical" size={12} style={{ width: '100%' }}>
        {error && <Alert type="error" showIcon message={error} />}
        <Space wrap>
          <Select placeholder="LLM 平台" style={{ minWidth: 200 }} options={items}
            value={model || undefined} onChange={setModel} disabled={running} />
          <Button type="primary" loading={running || llm.streaming} disabled={!model} onClick={correlate}>
            多主机 AI 关联研判
          </Button>
        </Space>
        {llm.streaming && !!llm.streamText && (
          <pre style={{ whiteSpace: 'pre-wrap', maxHeight: 200, overflow: 'auto', margin: 0 }}>{llm.streamText}</pre>
        )}
        {conclusion && !llm.streaming && <Markdown content={conclusion} style={{ maxHeight: 320, overflow: 'auto' }} />}
        <Table rowKey={(r, i) => String(r.batchId ?? i)} size="small" dataSource={rows}
          pagination={{ pageSize: 15 }}
          columns={[
            { title: '模块', dataIndex: 'module', width: 100, render: (v) => <Tag>{v}</Tag> },
            { title: '批次', render: (_, r) => r.batchName ?? r.batchId ?? '-' },
            { title: '主机', width: 150, render: (_, r) => r.hostname ?? r.host ?? '-' },
            { title: '导入时间', width: 170, render: (_, r) => r.uploadedAt ?? r.createdAt ?? '-' },
          ]} />
      </Space>
    </Drawer>
  );
}
