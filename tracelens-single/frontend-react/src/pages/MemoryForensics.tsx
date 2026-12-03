import { PageContainer, ProCard } from '@ant-design/pro-components';
import { Alert, Button, Descriptions, Empty, Input, Select, Space, Table, Tabs, Typography } from 'antd';
import { useEffect, useMemo, useState } from 'react';
import { useDesktopUpload } from '../services/desktop.js';
import { command } from '../services/transport.js';

/**
 * 内存取证 / 主机取证共享页（批次 2）：批次清单 + 桌面上传 + 事件/时间线条目分页
 * （关键字走 fuzzy_search，否则 get_log）+ 统计概要。行字段自适应渲染（time/kind/
 * pid/process/addr/desc 优先，缺省键兜底），完整统计视图批次 3 细化。
 */
const META = {
  memory: {
    title: '内存取证（vol3）',
    extensions: ['.zip', '.gz', '.txt', '.log', '.json', '.jsonl'],
    list: 'memory_get_file_list',
    log: 'memory_get_log',
    fuzzy: 'memory_fuzzy_search',
    stats: 'memory_stats',
    kinds: ['pslist', 'netscan', 'malfind', 'cmdline', 'other'],
  },
  forensics: {
    title: '主机取证（plaso）',
    extensions: ['.zip', '.gz', '.csv', '.json', '.jsonl'],
    list: 'forensics_get_file_list',
    log: 'forensics_get_log',
    fuzzy: 'forensics_fuzzy_search',
    stats: 'forensics_stats',
    kinds: [],
  },
};

function pick(row, keys, fallback = '-') {
  for (const key of keys) {
    const value = row?.[key];
    if (value !== undefined && value !== null && value !== '') return String(value);
  }
  return fallback;
}

export default function MemoryForensicsPage({ module }: { module: 'memory' | 'forensics' }) {
  const meta = META[module];
  const [batches, setBatches] = useState<any[]>([]);
  const [selected, setSelected] = useState('');
  const [rows, setRows] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [keyword, setKeyword] = useState('');
  const [kind, setKind] = useState('');
  const [stats, setStats] = useState<Record<string, any> | null>(null);
  const [error, setError] = useState('');
  const upload = useDesktopUpload({
    module,
    extensions: meta.extensions,
    onFinish: () => loadBatches(),
  });

  async function loadBatches() {
    try {
      const list = await command(meta.list, {});
      const items = Array.isArray(list) ? list : [];
      setBatches(items);
      if (!selected && items.length) setSelected(pick(items[0], ['file', 'id', 'name']));
    } catch (e) {
      setError(String(e?.message ?? e));
    }
  }

  useEffect(() => { loadBatches(); }, []);

  useEffect(() => {
    if (!selected) return;
    const perPage = 50;
    const request = keyword
      ? command(meta.fuzzy, { file: selected, q: keyword, page, perPage })
      : command(meta.log, { file: selected, page, perPage, ...(kind ? { kind } : {}) });
    request.then((result: any) => {
      setRows(result?.rows ?? result?.data ?? []);
      setTotal(result?.total ?? 0);
    }).catch((e) => setError(String(e?.message ?? e)));
    command(meta.stats, { file: selected }).then(setStats).catch(() => setStats(null));
  }, [selected, page, keyword, kind]);

  const statEntries = useMemo(() => {
    if (!stats) return [];
    return Object.entries(stats).filter(([, v]) => typeof v === 'number' || typeof v === 'string')
      .slice(0, 12);
  }, [stats]);

  return (
    <PageContainer title={meta.title} extra={[
      <Button key="upload" type="primary" loading={upload.busy} onClick={() => upload.pick()}>导入数据</Button>,
      <Button key="refresh" onClick={() => loadBatches()}>刷新批次</Button>,
    ]}>
      {error && <Alert type="error" showIcon message={error} style={{ marginBottom: 12 }} />}
      {upload.job?.message && <Alert type={upload.job.status === 'failed' ? 'error' : 'info'}
        showIcon message={`${upload.job.name ?? ''} ${upload.job.message}`} style={{ marginBottom: 12 }} />}
      <Tabs items={[
        { key: 'batches', label: `批次（${batches.length}）`, children: batches.length ? (
          <Table rowKey={(r) => pick(r, ['file', 'id'])} size="small" pagination={false} dataSource={batches}
            onRow={(r) => ({ onClick: () => { setSelected(pick(r, ['file', 'id', 'name'])); setPage(1); } })}
            columns={[
              { title: '批次', dataIndex: 'file', render: (_, r) => pick(r, ['file', 'id', 'name']) },
              { title: '条目', render: (_, r) => pick(r, ['total', 'count', 'events'], '未知') },
              { title: '导入时间', render: (_, r) => pick(r, ['createdAt', 'time', 'importedAt']) },
            ]} />
        ) : <Empty description="暂无批次" /> },
        { key: 'rows', label: `条目（${total}）`, disabled: !selected, children: (
          <>
            <Space style={{ marginBottom: 12 }} wrap>
              <Input.Search placeholder="关键字（≥3 字符走模糊检索）" allowClear style={{ width: 320 }}
                onSearch={(v) => { setKeyword(v); setPage(1); }} />
              {meta.kinds.length > 0 && (
                <Select allowClear placeholder="类别" style={{ width: 140 }} value={kind || undefined}
                  onChange={(v) => { setKind(v ?? ''); setPage(1); }}
                  options={meta.kinds.map((k) => ({ label: k, value: k }))} />
              )}
            </Space>
            <Table rowKey={(r, i) => pick(r, ['id'], String(i))} size="small" dataSource={rows}
              pagination={{ current: page, total, pageSize: 50, onChange: setPage, showSizeChanger: false }}
              columns={[
                { title: '时间', width: 170, render: (_, r) => {
                  const t = Number(r.time ?? 0);
                  return t > 0 ? new Date(t * 1000).toLocaleString() : '-';
                } },
                { title: '类别', width: 110, render: (_, r) => pick(r, ['kind', 'type']) },
                { title: '进程/PID', width: 150, render: (_, r) => pick(r, ['process', 'pid']) },
                { title: '地址', width: 150, render: (_, r) => pick(r, ['addr', 'address', 'host']) },
                { title: '内容', render: (_, r) => (
                  <Typography.Text style={{ maxWidth: 560 }} ellipsis={{ tooltip: true }}>
                    {pick(r, ['summary', 'desc', 'text', 'message', 'detail'])}
                  </Typography.Text>) },
              ]} />
          </>
        ) },
        { key: 'stats', label: '统计', disabled: !selected, children: stats ? (
          <ProCard>
            <Descriptions column={3} size="small" items={statEntries.map(([key, value]) => ({
              key, label: key, children: typeof value === 'object' ? JSON.stringify(value).slice(0, 80) : String(value),
            }))} />
          </ProCard>
        ) : <Empty description="统计不可用" /> },
      ]} />
    </PageContainer>
  );
}
