import { PageContainer, ProCard } from '@ant-design/pro-components';
import { Alert, Button, DatePicker, Descriptions, Empty, InputNumber, Select, Space, Table, Tag, Typography } from 'antd';
import { useEffect, useMemo, useRef, useState } from 'react';
import dayjs from 'dayjs';
import Markdown from '../Markdown.jsx';
import { hashQuery } from '../contextmenu.js';
import {
  normalizeTraceState,
  traceEvidenceHref,
  tracePresetFromQuery,
} from '../investigationState.js';
import { useInvestigationState } from '../useInvestigationState.js';
import { useLlmStream } from '../services/desktop.js';
import { command } from '../services/transport.js';

const MODULES = ['', 'windows', 'linux', 'middleware', 'database', 'edr', 'forensics'];
const BATCH_MODULES: string[] = ['windows', 'linux', 'middleware', 'database'];
const MODULE_LABELS: Record<string, string> = { windows: 'Windows', linux: 'Linux', middleware: '中间件', database: '数据库日志' };
const SEV_COLOR: Record<string, string> = { 严重: 'red', critical: 'red', 高危: 'orange', high: 'orange', 中危: 'gold', medium: 'gold' };
type Batch = { id: string; name?: string };
type BatchPools = Record<string, Batch[] | null>;

export default function TracePage() {
  const initialQuery = useRef(hashQuery());
  const [traceState, setTraceState] = useInvestigationState('trace', {
    attackTime: null, windowHours: 12, module: '', batchId: '', ipHint: '',
  }, { preset: tracePresetFromQuery(initialQuery.current), normalize: normalizeTraceState });
  const { attackTime, windowHours, module, batchId, ipHint } = traceState;
  const [batchPools, setBatchPools] = useState<BatchPools>({});
  const [platforms, setPlatforms] = useState<any[]>([]);
  const [model, setModel] = useState('');
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');
  const [running, setRunning] = useState(false);
  const llm = useLlmStream();

  function patchState(patch: any) {
    setTraceState((previous: any) => ({ ...previous, ...patch }));
  }

  useEffect(() => {
    command('get_all_platforms', {}).then((rows) => {
      const list = Array.isArray(rows) ? rows : [];
      setPlatforms(list);
      if (list.length) setModel(list[0].platformName);
    }).catch(() => {});
  }, []);

  useEffect(() => {
    let active = true;
    Promise.all(BATCH_MODULES.map(async (name): Promise<[string, Batch[] | null]> => {
      try {
        const rows = await command(`${name}_get_file_list`, {});
        return [name, Array.isArray(rows) ? rows : []];
      } catch {
        return [name, null];
      }
    })).then((entries) => {
      if (active) setBatchPools(Object.fromEntries(entries));
    });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!batchId) return;
    if (module && BATCH_MODULES.includes(module)) {
      const pool = batchPools[module];
      if (pool && !pool.some((batch) => batch.id === batchId)) patchState({ batchId: '' });
      return;
    }
    if (module) return;
    const found = BATCH_MODULES.find((name) => batchPools[name]?.some((batch) => batch.id === batchId));
    if (found) patchState({ module: found });
    else if (BATCH_MODULES.every((name) => Array.isArray(batchPools[name]))) patchState({ batchId: '' });
  }, [batchId, module, batchPools]);

  const items = useMemo(() => platforms.map((p) => ({
    label: `${p.platformName}（${p.model}）`, value: p.platformName,
  })), [platforms]);

  const batchOptions = useMemo(() => {
    const names = BATCH_MODULES.includes(module) ? [module] : BATCH_MODULES;
    return names.flatMap((name) => (batchPools[name] ?? []).map((batch) => ({
      label: `${module ? '' : `${MODULE_LABELS[name]} · `}${batch.name || batch.id} · ${batch.id}`,
      value: `${name}:${batch.id}`,
    })));
  }, [batchPools, module]);

  async function analyze(withLlm: boolean) {
    if (!attackTime) { setError('请先选择攻击时间锚点'); return; }
    setError(''); setResult(null); setRunning(true);
    try {
      const args = {
        module: module || null, batchId: batchId || null,
        attackTime,
        windowHours, modelType: withLlm ? (model || null) : null,
      };
      const response = withLlm
        ? await llm.run(() => command('trace_analyze', args))
        : await command('trace_analyze', args);
      setResult(response);
    } catch (e: any) {
      setError('溯源失败：' + String(e?.message ?? e));
    } finally {
      setRunning(false);
    }
  }

  const types: any[] = result?.types ?? [];
  const actors: any[] = result?.actors ?? [];
  const evidence: any[] = result?.evidence ?? [];
  const coverage: Record<string, unknown> = result?.coverage ?? {};

  return (
    <PageContainer title="攻击溯源">
      <Space direction="vertical" size={16} style={{ width: '100%' }}>
        {error && <Alert type="error" showIcon message={error} />}
        <ProCard size="small">
          <Space wrap>
            <DatePicker
              showTime
              placeholder="攻击时间锚点"
              value={attackTime ? dayjs.unix(attackTime) : null}
              onChange={(value) => patchState({ attackTime: value ? value.unix() : null })}
            />
            <span>时间窗</span>
            <InputNumber
              min={1}
              max={72}
              value={windowHours}
              onChange={(value) => patchState({ windowHours: value ?? 12 })}
              addonAfter="小时"
              style={{ width: 130 }}
            />
            <Select
              style={{ width: 150 }}
              value={module}
              onChange={(value) => patchState({ module: value, batchId: '' })}
              options={MODULES.map((name) => ({ label: name || '全部模块', value: name }))}
            />
            <Select
              placeholder="全部批次"
              style={{ minWidth: 240, maxWidth: 420 }}
              allowClear
              showSearch
              optionFilterProp="label"
              value={batchId && module ? `${module}:${batchId}` : undefined}
              options={batchOptions}
              onChange={(value) => {
                if (!value) { patchState({ batchId: '' }); return; }
                const separator = value.indexOf(':');
                patchState({ module: value.slice(0, separator), batchId: value.slice(separator + 1) });
              }}
            />
            <Select placeholder="LLM 平台（可选）" style={{ minWidth: 200 }} allowClear options={items}
              value={model || undefined} onChange={(value) => setModel(value ?? '')} />
            <Button type="primary" loading={running || llm.streaming} onClick={() => analyze(false)}>本地溯源</Button>
            <Button loading={running || llm.streaming} disabled={!model} onClick={() => analyze(true)}>LLM 深度研判</Button>
          </Space>
          {ipHint && <div style={{ marginTop: 12 }}>
            <Tag color="warning" closable onClose={(event) => { event.preventDefault(); patchState({ ipHint: '' }); }}>
              关联主体：{ipHint}
            </Tag>
          </div>}
        </ProCard>
        {llm.streaming && !!llm.streamText && (
          <pre style={{ whiteSpace: 'pre-wrap', maxHeight: 240, overflow: 'auto', margin: 0 }}>{llm.streamText}</pre>
        )}
        {result && (
          <>
            {result.conclusion && !llm.streaming && (
              <ProCard title="LLM 深度研判" size="small">
                <Markdown content={result.conclusion} style={{ maxHeight: 420, overflow: 'auto' }} />
              </ProCard>
            )}
            <ProCard title={`定性（${types.length}）`} size="small">
              {types.length ? types.map((type: any, index: number) => (
                <div key={index} style={{ marginBottom: 8 }}>
                  <Tag color={type.confidence === '高' ? 'red' : type.confidence === '中' ? 'orange' : 'default'}>
                    {type.name ?? type.id}
                  </Tag>
                  <Typography.Text type="secondary">置信 {type.confidence ?? '-'}</Typography.Text>
                  {(type.reasons ?? []).map((reason: any, reasonIndex: number) => (
                    <div key={reasonIndex} style={{ fontSize: 12, color: '#666', marginLeft: 8 }}>{reason}</div>
                  ))}
                </div>
              )) : <Empty description="未命中定性规则" />}
            </ProCard>
            <ProCard title={`攻击者画像（${actors.length}）`} size="small">
              <Table<any> rowKey="actor" size="small" pagination={false} dataSource={actors}
                columns={[
                  { title: '主体', dataIndex: 'actor', width: 180 },
                  { title: '外网', width: 80, render: (_, row) => row.external ? <Tag color="red">外网</Tag> : <Tag>内网</Tag> },
                  { title: '命中', dataIndex: 'hits', width: 80 },
                  { title: '首见', width: 170, render: (_, row) => row.firstSeen ? new Date(row.firstSeen * 1000).toLocaleString() : '-' },
                ]} />
            </ProCard>
            <ProCard title={`证据（${result.evidenceShown ?? evidence.length}/${result.evidenceTotal ?? evidence.length}）`} size="small">
              {result.evidenceTruncated && <Alert type="warning" showIcon message="证据触顶截断，后段攻击行可能被切掉" style={{ marginBottom: 8 }} />}
              <Table<any> rowKey={(row, index) => String(row.rowId ?? index)} size="small" dataSource={evidence}
                pagination={{ pageSize: 20 }}
                columns={[
                  { title: '时间', width: 160, render: (_, row) => row.time ? new Date(row.time * 1000).toLocaleString() : '-' },
                  { title: '模块', dataIndex: 'module', width: 90 },
                  { title: '严重度', width: 90, render: (_, row) => <Tag color={SEV_COLOR[row.severity] ?? 'default'}>{row.severity}</Tag> },
                  { title: '规则', width: 150, render: (_, row) => row.ruleTitle ?? row.rule },
                  { title: '主体', dataIndex: 'actor', width: 130 },
                  { title: '内容', render: (_, row) => (
                    <Typography.Text style={{ maxWidth: 480 }} ellipsis={{ tooltip: true }}>{row.text}</Typography.Text>) },
                  { title: '操作', width: 100, render: (_, row) => {
                    const href = traceEvidenceHref(row, result.window, { module, batchId });
                    return href ? <Button type="link" size="small" href={href}>查看事件</Button> : null;
                  } },
                ]} />
            </ProCard>
            <ProCard title="证据覆盖" size="small">
              <Descriptions column={4} size="small" items={Object.entries(coverage).map(([key, value]) => ({
                key, label: key, children: value ? <Tag color="green">有</Tag> : <Tag>无</Tag>,
              }))} />
            </ProCard>
          </>
        )}
      </Space>
    </PageContainer>
  );
}
