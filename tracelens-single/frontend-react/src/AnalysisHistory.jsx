import { Button, Drawer, Empty, Popconfirm, Select, Space, Table, message } from 'antd';
import { useCallback, useEffect, useState } from 'react';
import Markdown from './Markdown.jsx';
import { command } from './services/transport.js';

const MODULES = ['', 'windows', 'linux', 'middleware', 'database', 'edr', 'memory', 'forensics', 'trace', 'ioc', 'memshell'];

/** AI 研判历史（对齐 Vue AnalysisHistory）：按模块过滤 + 分页 + 详情（Markdown）+ 删除/清空。 */
export function AnalysisHistory({ module: fixedModule }) {
  const [module, setModule] = useState(fixedModule ?? '');
  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async (nextPage = page, mod = module) => {
    setLoading(true);
    try {
      const result = await command('get_analysis_history', {
        module: mod || null, page: nextPage, perPage: 20,
      });
      setRows(result?.rows ?? result?.items ?? []);
      setTotal(result?.total ?? 0);
      setPage(nextPage);
    } catch (e) {
      message.error(String(e?.message ?? e));
    } finally {
      setLoading(false);
    }
  }, [page, module]);

  useEffect(() => { load(1, module); }, [module]);

  return (
    <Space direction="vertical" size={12} style={{ width: '100%' }}>
      <Space wrap>
        {!fixedModule && (
          <Select style={{ width: 160 }} value={module} onChange={(v) => { setModule(v); setPage(1); }}
            options={MODULES.map((m) => ({ label: m || '全部模块', value: m }))} />
        )}
        <Button onClick={() => load()}>刷新</Button>
        <Popconfirm title="确认清空该模块研判历史？" onConfirm={async () => {
          await command('clear_analysis_history', { module: module || null }).catch(() => {});
          load(1);
        }}>
          <Button danger>清空</Button>
        </Popconfirm>
      </Space>
      <Table rowKey="id" size="small" loading={loading} dataSource={rows}
        pagination={{ current: page, total, pageSize: 20, onChange: (p) => load(p), showSizeChanger: false }}
        locale={{ emptyText: <Empty description="暂无研判历史" /> }}
        columns={[
          { title: '模块', dataIndex: 'module', width: 100 },
          { title: '批次', render: (_, r) => r.batchName ?? r.batchId ?? '-', ellipsis: true },
          { title: '模型', dataIndex: 'modelType', width: 130 },
          { title: '时间', dataIndex: 'createdAt', width: 170 },
          { title: '操作', width: 140, render: (_, r) => (
            <Space>
              <Button size="small" onClick={async () => {
                const item = await command('get_analysis_history_detail', { id: r.id }).catch(() => null);
                setDetail(item);
              }}>详情</Button>
              <Button size="small" danger onClick={async () => {
                await command('delete_analysis_history', { id: r.id }).catch(() => {});
                load();
              }}>删除</Button>
            </Space>) },
        ]} />
      <Drawer title="研判详情" width="64%" open={!!detail} onClose={() => setDetail(null)}>
        {detail && (
          <Space direction="vertical" size={8} style={{ width: '100%' }}>
            <div style={{ color: '#888', fontSize: 12 }}>
              {detail.module} · {detail.batchName ?? detail.batchId} · {detail.modelType} · {detail.createdAt}
            </div>
            <Markdown content={detail.conclusion} style={{ maxHeight: '75vh', overflow: 'auto' }} />
          </Space>
        )}
      </Drawer>
    </Space>
  );
}

export default AnalysisHistory;
