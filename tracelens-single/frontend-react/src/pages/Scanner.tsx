import { PageContainer } from '@ant-design/pro-components';
import { Alert, Button, Drawer, Empty, Form, Input, Modal, Popconfirm, Space, Switch, Table, Tabs, message } from 'antd';
import { useEffect, useState } from 'react';
import { command } from '../services/transport.js';

/**
 * Scanner（Fscan 报告分析，单机专属）：任务页签（提交文本→过滤→任务分页→命中明细抽屉）
 * + 规则页签（列表/新建/编辑/删除/启停）。批次 3 再补 IOC 联动跳转。
 */
export default function ScannerPage() {
  const [tab, setTab] = useState('tasks');
  return (
    <PageContainer title="Scanner（Fscan 报告分析）">
      <Tabs activeKey={tab} onChange={setTab} items={[
        { key: 'tasks', label: '任务', children: <Tasks /> },
        { key: 'rules', label: '过滤规则', children: <Rules /> },
      ]} />
    </PageContainer>
  );
}

function Tasks() {
  const [tasks, setTasks] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [form] = Form.useForm();
  const [detailOf, setDetailOf] = useState<null | { id: string; name: string }>(null);

  async function load(nextPage = page, keyword = q) {
    try {
      const result = await command('scanner_list_tasks', { page: nextPage, perPage: 20, ...(keyword ? { q: keyword } : {}) });
      setTasks(result?.rows ?? result?.tasks ?? []);
      setTotal(result?.total ?? 0);
      setPage(nextPage);
    } catch (e) {
      setError(String(e?.message ?? e));
    }
  }

  useEffect(() => { load(1); }, []);

  async function submit() {
    const values = await form.validateFields();
    setSubmitting(true);
    try {
      await command('scanner_submit', { taskName: values.taskName, textContent: values.textContent });
      message.success('任务已提交');
      form.resetFields();
      load(1);
    } catch (e) {
      message.error(String(e?.message ?? e));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      {error && <Alert type="error" showIcon message={error} />}
      <Form form={form} layout="vertical" style={{ maxWidth: 720 }}>
        <Form.Item name="taskName" label="任务名" rules={[{ required: true }]}>
          <Input placeholder="例如：内网扫描-202611" />
        </Form.Item>
        <Form.Item name="textContent" label="Fscan 报告文本" rules={[{ required: true }]}>
          <Input.TextArea rows={6} placeholder="粘贴 fscan 输出全文" />
        </Form.Item>
        <Button type="primary" loading={submitting} onClick={submit}>提交任务</Button>
      </Form>
      <Input.Search placeholder="搜索任务" allowClear style={{ width: 320 }}
        onSearch={(v) => { setQ(v); load(1, v); }} />
      <Table rowKey="id" size="small" dataSource={tasks}
        pagination={{ current: page, total, pageSize: 20, onChange: (p) => load(p), showSizeChanger: false }}
        columns={[
          { title: '任务', dataIndex: 'taskName' },
          { title: '总数', dataIndex: 'total', width: 90 },
          { title: '命中', dataIndex: 'matched', width: 90 },
          { title: '创建时间', dataIndex: 'createdAt', width: 180 },
          { title: '操作', width: 160, render: (_, task) => (
            <Space>
              <Button size="small" onClick={() => setDetailOf({ id: String(task.id), name: task.taskName })}>明细</Button>
            </Space>) },
        ]} />
      {detailOf && <TaskDetail task={detailOf} close={() => setDetailOf(null)} />}
    </Space>
  );
}

function TaskDetail({ task, close }: { task: { id: string; name: string }; close: () => void }) {
  const [rows, setRows] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    command('scanner_get_task_detail', { taskId: task.id, page, perPage: 50, ...(q ? { q } : {}) })
      .then((result: any) => {
        setRows(result?.rows ?? result?.hits ?? []);
        setTotal(result?.total ?? 0);
      }).catch((e) => setError(String(e?.message ?? e)));
  }, [task.id, page, q]);

  return (
    <Drawer title={`命中明细 · ${task.name}`} width="72%" open onClose={close}>
      {error && <Alert type="error" showIcon message={error} style={{ marginBottom: 12 }} />}
      <Input.Search placeholder="筛选（IP/端口/服务）" allowClear style={{ width: 320, marginBottom: 12 }}
        onSearch={(v) => { setQ(v); setPage(1); }} />
      <Table rowKey={(r, i) => String(r.id ?? i)} size="small" dataSource={rows}
        pagination={{ current: page, total, pageSize: 50, onChange: setPage, showSizeChanger: false }}
        columns={[
          { title: 'IP', width: 140, render: (_, r) => r.ip ?? r.host ?? '-' },
          { title: '端口', width: 90, render: (_, r) => r.port ?? '-' },
          { title: '服务', width: 140, render: (_, r) => r.service ?? r.protocol ?? '-' },
          { title: '命中规则', width: 150, render: (_, r) => r.rule ?? r.ruleName ?? r.matched ?? '-' },
          { title: '详情', render: (_, r) => (
            <span style={{ wordBreak: 'break-all' }}>{r.detail ?? r.banner ?? r.text ?? '-'}</span>) },
        ]} />
    </Drawer>
  );
}

function Rules() {
  const [rules, setRules] = useState<any[]>([]);
  const [q, setQ] = useState('');
  const [error, setError] = useState('');
  const [editing, setEditing] = useState<null | any>(null);
  const [form] = Form.useForm();

  async function load(keyword = q) {
    try {
      const result = await command('scanner_list_rules', keyword ? { q: keyword } : {});
      setRules(Array.isArray(result) ? result : result?.rules ?? []);
    } catch (e) {
      setError(String(e?.message ?? e));
    }
  }

  useEffect(() => { load(); }, []);

  async function save() {
    const values = await form.validateFields();
    const payload = { ...editing, ...values };
    try {
      if (editing?.id != null && !('isNew' in editing)) {
        await command('scanner_edit_rule', { id: editing.id, rule: payload });
      } else {
        await command('scanner_create_rule', { rule: payload });
      }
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
      <Space>
        <Input.Search placeholder="搜索规则" allowClear style={{ width: 300 }}
          onSearch={(v) => { setQ(v); load(v); }} />
        <Button type="primary" onClick={() => { form.resetFields(); setEditing({ isNew: true }); }}>新建规则</Button>
      </Space>
      <Table rowKey="id" size="small" dataSource={rules}
        columns={[
          { title: '名称', dataIndex: 'name', width: 180 },
          { title: '关键字/模式', render: (_, r) => r.keyword ?? r.pattern ?? '-' },
          { title: '说明', render: (_, r) => r.note ?? r.description ?? '-' },
          { title: '启用', width: 90, render: (_, r) => (
            <Switch checked={r.enabled} onChange={async (checked) => {
              await command('scanner_toggle_rule', { id: r.id, enabled: checked }).catch(() => {});
              load();
            }} />) },
          { title: '操作', width: 130, render: (_, r) => (
            <Space>
              <Button size="small" onClick={() => { form.setFieldsValue(r); setEditing(r); }}>编辑</Button>
              <Popconfirm title="确认删除该规则？" onConfirm={async () => {
                await command('scanner_delete_rule', { id: r.id }).catch(() => {});
                load();
              }}>
                <Button size="small" danger>删除</Button>
              </Popconfirm>
            </Space>) },
        ]} />
      <Modal title={editing?.isNew ? '新建规则' : '编辑规则'} open={!!editing} onCancel={() => setEditing(null)} onOk={save}>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="名称" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="keyword" label="关键字/模式" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="note" label="说明"><Input /></Form.Item>
        </Form>
      </Modal>
      {!rules.length && <Empty description="暂无规则" />}
    </Space>
  );
}
