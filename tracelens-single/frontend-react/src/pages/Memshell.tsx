import { PageContainer, ProCard } from '@ant-design/pro-components';
import { Alert, Button, Empty, Select, Space, Table, Typography } from 'antd';
import { useEffect, useMemo, useState } from 'react';
import Markdown from '../Markdown.jsx';
import { useDesktopUpload, useLlmStream } from '../services/desktop.js';
import { command } from '../services/transport.js';

/**
 * 内存马检测（批次 2）：可疑文件清单 + 桌面上传（jclass/jar/war 等）+ 研判
 * （analyze_memshell：本地静态指纹 localSignals + 二进制评分 binarySignals + LLM 结论）。
 */
const EXTENSIONS = ['.class', '.jar', '.war', '.jspx', '.jsp', 'bin', 'dat'];

export default function MemshellPage() {
  const [files, setFiles] = useState<any[]>([]);
  const [platforms, setPlatforms] = useState<any[]>([]);
  const [model, setModel] = useState('');
  const [selected, setSelected] = useState('');
  const [result, setResult] = useState<any | null>(null);
  const [error, setError] = useState('');
  const [running, setRunning] = useState(false);
  const llm = useLlmStream();
  const upload = useDesktopUpload({
    module: 'memshell',
    extensions: EXTENSIONS,
    onFinish: () => loadFiles(),
  });

  async function loadFiles() {
    try {
      const list = await command('get_memshell_file_list', {});
      const items = Array.isArray(list) ? list : [];
      setFiles(items);
      if (!selected && items.length) setSelected(items[0].name ?? items[0].dir ?? '');
    } catch (e) {
      setError(String(e?.message ?? e));
    }
  }

  useEffect(() => {
    loadFiles();
    command('get_all_platforms', {}).then((rows) => {
      const list = Array.isArray(rows) ? rows : [];
      setPlatforms(list);
      if (list.length) setModel(list[0].platformName);
    }).catch(() => {});
  }, []);

  const items = useMemo(() => platforms.map((p) => ({
    label: `${p.platformName}（${p.model}）`, value: p.platformName,
  })), [platforms]);

  async function analyze() {
    if (!selected || !model) return;
    setError(''); setResult(null); setRunning(true);
    try {
      const response = await llm.run(() => command('analyze_memshell', { fileDir: selected, modelType: model }));
      setResult(response);
    } catch (e) {
      setError('研判失败：' + String(e?.message ?? e));
    } finally {
      setRunning(false);
    }
  }

  const localSignals: any[] = result?.localSignals ?? result?.local_signals ?? [];
  const binarySignals: any[] = result?.binarySignals ?? result?.binary_signals ?? [];

  return (
    <PageContainer title="内存马检测" extra={[
      <Button key="upload" type="primary" loading={upload.busy} onClick={() => upload.pick()}>上传可疑文件</Button>,
      <Button key="refresh" onClick={() => loadFiles()}>刷新</Button>,
    ]}>
      {error && <Alert type="error" showIcon message={error} style={{ marginBottom: 12 }} />}
      <Space direction="vertical" size={16} style={{ width: '100%' }}>
        <Table rowKey={(r) => r.name ?? r.dir} size="small" pagination={false} dataSource={files}
          onRow={(r) => ({ onClick: () => setSelected(r.name ?? r.dir) })}
          columns={[
            { title: '文件', dataIndex: 'name' },
            { title: '大小', width: 110, render: (_, r) => r.size ?? '-' },
            { title: '上传时间', width: 180, dataIndex: 'createdAt' },
          ]} />
        <Space wrap>
          <Select placeholder="选择模型平台" style={{ minWidth: 220 }} options={items}
            value={model || undefined} onChange={setModel} disabled={running} />
          <Button type="primary" disabled={!selected || !model} loading={running || llm.streaming} onClick={analyze}>
            研判{selected ? `：${selected}` : ''}
          </Button>
          {llm.streaming && <span>流式输出中 {llm.elapsed.toFixed(1)}s</span>}
        </Space>
        {(localSignals.length > 0 || binarySignals.length > 0) && (
          <ProCard title="本地指纹与二进制评分" size="small">
            <Table rowKey={(r, i) => String(i)} size="small" pagination={false}
              dataSource={[...localSignals.map((s) => ({ ...s, kind: '静态特征' })),
                ...binarySignals.map((s) => ({ ...s, kind: '二进制' }))]}
              columns={[
                { title: '类别', dataIndex: 'kind', width: 90 },
                { title: '类型', width: 130, render: (_, r) => r.type ?? r.name ?? '-' },
                { title: '置信/评分', width: 110, render: (_, r) => r.confidence ?? r.score ?? '-' },
                { title: '证据', render: (_, r) => (
                  <Typography.Text style={{ maxWidth: 520 }} ellipsis={{ tooltip: true }}>
                    {r.evidence ?? r.detail ?? '-'}
                  </Typography.Text>) },
              ]} />
          </ProCard>
        )}
        {result?.conclusion && (
          <ProCard title="研判结论" size="small">
            <Markdown content={result.conclusion} style={{ maxHeight: 480, overflow: 'auto' }} />
          </ProCard>
        )}
        {!files.length && <Empty description="暂无上传文件" />}
      </Space>
    </PageContainer>
  );
}
