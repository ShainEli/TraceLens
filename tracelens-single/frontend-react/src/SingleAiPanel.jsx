import { Alert, Button, Divider, Empty, Flex, Select, Space, Typography } from 'antd';
import { useEffect, useMemo, useState } from 'react';
import AnalysisHistory from './AnalysisHistory.jsx';
import Markdown from './Markdown.jsx';
import { useLlmStream } from './services/desktop.js';
import { command } from './services/transport.js';

/**
 * 单机版 AI 研判面板：平台下拉（get_all_platforms）+ {module}_auto_analysis{file, modelType}
 * + llm-stream 流式增量渲染 + llm_cancel_all 取消 + 结论 Markdown + 研判历史。
 */
const ANALYSIS_COMMAND = {
  windows: 'windows_auto_analysis',
  linux: 'linux_auto_analysis',
  middleware: 'middleware_auto_analysis',
  database: 'database_auto_analysis',
  edr: 'edr_auto_analysis',
};

export function SingleAiPanel({ module, batchId }) {
  const [platforms, setPlatforms] = useState([]);
  const [model, setModel] = useState('');
  const [result, setResult] = useState('');
  const [error, setError] = useState('');
  const [running, setRunning] = useState(false);
  const llm = useLlmStream();

  useEffect(() => {
    command('get_all_platforms', {}).then((rows) => {
      const list = Array.isArray(rows) ? rows : [];
      setPlatforms(list);
      if (list.length) setModel(list[0].platformName);
    }).catch((e) => setError(String(e?.message ?? e)));
  }, []);

  const items = useMemo(() => platforms.map((p) => ({
    label: `${p.platformName}（${p.model}）`,
    value: p.platformName,
  })), [platforms]);

  async function run() {
    if (!model || !batchId) return;
    setError('');
    setResult('');
    setRunning(true);
    try {
      const response = await llm.run(() => command(ANALYSIS_COMMAND[module], { file: batchId, modelType: model }));
      if (response && typeof response === 'object') setResult(response.conclusion ?? JSON.stringify(response, null, 2));
    } catch (e) {
      setError('研判失败：' + (e?.message ?? e));
    } finally {
      setRunning(false);
    }
  }

  return (
    <Flex vertical gap={12}>
      <Space wrap>
        <Select placeholder="选择模型平台" style={{ minWidth: 220 }} value={model || undefined}
          options={items} onChange={setModel} disabled={running} />
        <Button type="primary" loading={running || llm.streaming} disabled={!model || !batchId} onClick={run}>
          开始研判
        </Button>
        {(running || llm.streaming) && (
          <Button danger onClick={() => { llm.stop(); setRunning(false); }}>停止</Button>
        )}
        {llm.streaming && <Typography.Text type="secondary">流式输出中 {llm.elapsed.toFixed(1)}s</Typography.Text>}
        {!llm.streaming && llm.lastElapsed != null && (
          <Typography.Text type="secondary">耗时 {llm.lastElapsed}s</Typography.Text>
        )}
      </Space>
      {!platforms.length && !error && <Empty description="尚未配置 LLM 平台，请到「设置」添加" />}
      {error && <Alert type="error" showIcon message={error} />}
      {llm.streaming && !!llm.streamText && (
        <pre style={{ whiteSpace: 'pre-wrap', maxHeight: 320, overflow: 'auto', margin: 0 }}>{llm.streamText}</pre>
      )}
      {!llm.streaming && !!result && (
        <Markdown content={result} style={{ maxHeight: 520, overflow: 'auto' }} />
      )}
      <Divider style={{ margin: '8px 0' }}>研判历史</Divider>
      <AnalysisHistory module={module} />
    </Flex>
  );
}

export default SingleAiPanel;
