import { PageContainer, ProCard, StatisticCard } from '@ant-design/pro-components';
import { Alert, Button, Empty, Form, Input, Modal, Popconfirm, Select, Space, Table, message } from 'antd';
import { useEffect, useState } from 'react';
import { command } from '../services/transport.js';

/** 概览页（批次 3）：后端就绪指示 + 全局统计卡 + 应急记录笔记 CRUD。 */
export default function Home() {
  const [stats, setStats] = useState(null);
  const [error, setError] = useState('');
  const [notes, setNotes] = useState([]);
  const [editing, setEditing] = useState(null);
  const [form] = Form.useForm();

  useEffect(() => {
    let ready = 0;
    Promise.all([
      command('get_file_stats').then(() => { ready += 1; return null; }).catch((e) => {
        setError(String(e?.message ?? e)); return null;
      }),
      command('get_note_count').then((n) => { ready += 1; return Number(n ?? 0); }).catch(() => 0),
    ]).then(([fileStats, noteCount]) => {
      const batches = Number(fileStats?.totalBatches ?? fileStats?.batches ?? 0);
      setStats({ batches, notes: Number(noteCount ?? 0), ready });
    });
    loadNotes();
  }, []);

  async function loadNotes() {
    try {
      const list = await command('get_notes', {});
      setNotes(Array.isArray(list) ? list : []);
    } catch (e) {
      setError(String(e?.message ?? e));
    }
  }

  async function save() {
    const values = await form.validateFields();
    const isEdit = editing?.id != null && !editing.isNew;
    // Note.id 为后端必填字段（新增传 0，编辑传原 id），与桌面 Vue 版一致。
    const data = {
      id: isEdit ? editing.id : 0,
      victimHost: values.victimHost ?? '', attackMachine: values.attackMachine ?? '',
      attackMethod: values.attackMethod ?? '', attackTime: values.attackTime ?? '',
      manualConclusion: values.manualConclusion ?? '',
    };
    try {
      if (isEdit) {
        await command('update_note', { id: editing.id, data });
      } else {
        await command('add_note', { data });
      }
      message.success('已保存');
      setEditing(null);
      loadNotes();
    } catch (e) {
      message.error(String(e?.message ?? e));
    }
  }

  return (
    <PageContainer title="概览">
      {stats && stats.ready < 2 && (
        <Alert type="warning" showIcon message={`后端通道 ${stats.ready}/2 就绪${error ? '：' + error : ''}`} />
      )}
      {stats && stats.ready === 2 && <Alert type="success" showIcon message="后端通道 2/2 就绪（Tauri invoke 正常）" />}
      {stats && (
        <ProCard gutter={16} style={{ marginTop: 16 }}>
          <StatisticCard statistic={{ title: '日志批次', value: stats.batches }} />
          <StatisticCard statistic={{ title: '应急笔记', value: notes.length }} />
        </ProCard>
      )}
      <ReportExport />
      <ProCard title="应急记录" style={{ marginTop: 16 }} extra={[
        <Button key="new" type="primary" size="small" onClick={() => { form.resetFields(); setEditing({ isNew: true }); }}>新增笔记</Button>,
      ]}>
        <Table rowKey="id" size="small" dataSource={notes}
          locale={{ emptyText: <Empty description="暂无应急笔记" /> }}
          pagination={{ pageSize: 10 }}
          columns={[
            { title: '受害主机', dataIndex: 'victimHost', width: 150 },
            { title: '攻击机', dataIndex: 'attackMachine', width: 150 },
            { title: '攻击手法', dataIndex: 'attackMethod', ellipsis: true },
            { title: '攻击时间', dataIndex: 'attackTime', width: 160 },
            { title: '操作', width: 140, render: (_, r) => (
              <Space>
                <Button size="small" onClick={() => { form.setFieldsValue(r); setEditing(r); }}>编辑</Button>
                <Popconfirm title="确认删除该笔记？" onConfirm={async () => {
                  await command('delete_note', { id: r.id }).catch(() => {});
                  loadNotes();
                }}>
                  <Button size="small" danger>删除</Button>
                </Popconfirm>
              </Space>) },
          ]} />
      </ProCard>
      <Modal title={editing?.isNew ? '新增笔记' : '编辑笔记'} open={!!editing}
        onCancel={() => setEditing(null)} onOk={save} width={640}>
        <Form form={form} layout="vertical">
          <Space size={16} style={{ display: 'flex' }}>
            <Form.Item name="victimHost" label="受害主机" style={{ flex: 1 }}><Input /></Form.Item>
            <Form.Item name="attackMachine" label="攻击机" style={{ flex: 1 }}><Input /></Form.Item>
          </Space>
          <Space size={16} style={{ display: 'flex' }}>
            <Form.Item name="attackMethod" label="攻击手法" style={{ flex: 1 }}><Input /></Form.Item>
            <Form.Item name="attackTime" label="攻击时间" style={{ flex: 1 }}><Input placeholder="2026-11-23 10:00" /></Form.Item>
          </Space>
          <Form.Item name="manualConclusion" label="人工结论"><Input.TextArea rows={4} /></Form.Item>
        </Form>
      </Modal>
    </PageContainer>
  );
}

// 应急报告导出：聚合全批次统计 → HTML 报告，可选按客户；open=true 由后端 opener 打开。
function ReportExport() {
  const [customers, setCustomers] = useState([]);
  const [customerId, setCustomerId] = useState(null);
  const [busy, setBusy] = useState(false);
  const [path, setPath] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    command('customer_list', { q: null }).then((r) => setCustomers(r?.data ?? [])).catch(() => {});
  }, []);

  async function generate(open) {
    setBusy(true); setError('');
    try {
      const r = await command('export_incident_report', { open, customerId: customerId ?? null });
      setPath(r?.path ?? '');
      message.success(open ? '报告已生成并打开' : '报告已生成');
    } catch (e) {
      setError(String(e?.message ?? e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <ProCard title="应急报告" style={{ marginTop: 16 }}>
      <Space wrap>
        <Select allowClear placeholder="全部客户（默认）" style={{ width: 220 }}
          value={customerId ?? undefined} onChange={(v) => setCustomerId(v ?? null)}
          options={customers.map((c) => ({ label: c.name, value: c.id }))} />
        <Button type="primary" loading={busy} onClick={() => generate(true)}>生成并打开报告</Button>
        <Button loading={busy} onClick={() => generate(false)}>仅生成</Button>
      </Space>
      {error && <Alert type="error" showIcon message={error} style={{ marginTop: 12 }} />}
      {path && <Alert type="success" showIcon message={`报告路径：${path}`} style={{ marginTop: 12 }} />}
    </ProCard>
  );
}
