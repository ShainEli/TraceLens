import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Empty, Flex, Form, Spin, Tag, Typography } from 'antd';
import { PageContainer, ProCard, ProForm, ProFormSelect, ProFormText, ProTable } from '@ant-design/pro-components';
import type { ProColumns } from '@ant-design/pro-components';
import { dateTime, formatNumber } from '../events.jsx';
import { hashQuery } from '../contextmenu.js';
import { normalizeSearchState } from '../investigationState.js';
import { useInvestigationState } from '../useInvestigationState.js';
import { pilotCross, searchResultHref } from '../session.js';
import { CrossEvidenceDrawer, CrossModeNotice, useCrossEvidence, useCrossMode } from '../CrossEvidence.jsx';
import { crossModuleLabels as labels, searchSampleTimeLabel, validCrossReference } from '../cross.js';
import { useWorkbenchSession } from '../useWorkbenchSession';

type Module = keyof typeof labels;
type Hit = { id: string; name: string; total: number; samples: { time: number; text: string; reference?: unknown }[] };
type SearchInput = { q: string; modules?: Module[] };
type SearchResult = {
  q: string;
  scanned: Partial<Record<Module, number>>;
  modules: { module: Module; batches: Hit[] }[];
};

const matchesColumns = (module: Module, openEvidence?: (reference: unknown, event: unknown) => void): ProColumns<Hit>[] => [
  {
    title: '批次', width: 170, render: (_, row) => (
      <Typography.Link href={searchResultHref(module, row.id) ?? undefined} style={{ overflowWrap: 'anywhere' }}>
        {row.name || row.id}
      </Typography.Link>
    ),
  },
  { title: '命中数', width: 88, align: 'right', render: (_, row) => formatNumber(row.total) },
  {
    title: '样例', render: (_, row) => (
      <Flex vertical gap={6}>
        {row.samples.length ? row.samples.map((sample, index) => (
          <div key={index}>
            <Typography.Text style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
              <Typography.Text type="secondary">{searchSampleTimeLabel(sample.time, dateTime)} · </Typography.Text>
              {sample.text}
            </Typography.Text>
            {openEvidence && validCrossReference(sample.reference) && (
              <Button type="link" onClick={event => openEvidence(sample.reference, event)}>打开证据</Button>
            )}
          </div>
        )) : '—'}
      </Flex>
    ),
  },
];

function Matches({ module, batches, openEvidence }: {
  module: Module; batches: Hit[]; openEvidence?: (reference: unknown, event: unknown) => void;
}) {
  return <ProCard title={labels[module]} style={{ minWidth: 0 }}>
    <ProTable columns={matchesColumns(module, openEvidence)} dataSource={batches} rowKey="id" search={false}
      options={false} cardProps={false} toolBarRender={false} size="small" tableLayout="fixed" scroll={{ x: 520 }}
      pagination={batches.length > 10 ? { pageSize: 10, showSizeChanger: false } : false} />
  </ProCard>;
}

export default function SearchPage() {
  const { api, token } = useWorkbenchSession('search');
  const request = useRef<AbortController | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SearchResult | null>(null);
  const [error, setError] = useState('');
  const mode = useCrossMode(api, pilotCross && Boolean(token));
  const evidence = useCrossEvidence();
  const initialQuery = useRef(hashQuery());
  const [searchState, setSearchState] = useInvestigationState('search', { q: '' }, {
    preset: { q: initialQuery.current.get('q') || undefined },
    normalize: normalizeSearchState,
  });
  const [form] = Form.useForm();
  const initialSearch = useRef(searchState.q);

  useEffect(() => () => { request.current?.abort(); }, [api]);
  useEffect(() => {
    form.setFieldsValue({ q: searchState.q });
  }, [form, searchState.q]);
  useEffect(() => {
    if (initialSearch.current) void search({ q: initialSearch.current });
  }, []);

  async function search({ q, modules }: SearchInput) {
    const keyword = q.trim();
    setSearchState({ q: keyword });
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setError('');
    setResult(null);
    try {
      const data = await api.command('global_search', {
        q: keyword, samplePerBatch: 5, workbenchesOnly: true,
        ...(pilotCross && modules?.length ? { modules } : {}),
      }, controller.signal);
      if (typeof data?.q !== 'string' || !data.scanned || !Array.isArray(data.modules)) {
        throw new Error('服务返回的检索结果格式无效');
      }
      if (!controller.signal.aborted) setResult(data);
    } catch (failure) {
      if (!controller.signal.aborted) setError(failure instanceof Error ? failure.message : '全局检索失败');
    } finally {
      if (request.current === controller && !controller.signal.aborted) {
        request.current = null;
        setLoading(false);
      }
    }
  }

  if (!token) return null;
  const groups = result?.modules.filter(({ module }) => Object.hasOwn(labels, module)) ?? [];
  return <PageContainer title="全局检索">
    <Flex vertical gap={16} style={{ minWidth: 0 }}>
      {pilotCross && <CrossModeNotice {...mode} />}
      {(!pilotCross || mode.policy) && <ProCard>
        <ProForm<SearchInput> form={form} layout="inline" style={{ rowGap: 8 }} initialValues={{ q: searchState.q }} onFinish={(values) => { void search(values); }}
          submitter={{ resetButtonProps: false, searchConfig: { submitText: '检索' }, submitButtonProps: { 'aria-label': '检索' } }}>
          <ProFormText name="q" label="关键词" placeholder="IP、域名、哈希或关键词"
            fieldProps={{ 'aria-label': '检索关键词' }} rules={[{ required: true, whitespace: true, message: '请输入检索关键词' }]} />
          {pilotCross && <ProFormSelect name="modules" label="模块" placeholder="全部五个模块" mode="multiple" width="md"
            options={Object.entries(labels).map(([value, label]) => ({ value, label }))}
            fieldProps={{ 'aria-label': '检索模块' }} />}
        </ProForm>
      </ProCard>}
      {loading && <ProCard><Spin description="正在检索可见批次" /></ProCard>}
      {error && <Alert type="error" title={error} showIcon />}
      {result && <>
        <ProCard title={`「${result.q}」的检索结果`} style={{ overflowWrap: 'anywhere' }}>
          <Flex wrap gap={8} align="center">
            <Typography.Text type="secondary">已扫描批次</Typography.Text>
            {(Object.keys(labels) as Module[]).map((module) => (
              <Tag key={module}>{labels[module]} {formatNumber(result.scanned[module] ?? 0)}</Tag>
            ))}
          </Flex>
          {groups.length === 0 && <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="未命中可见批次" />}
        </ProCard>
        {groups.map(({ module, batches }) => (
          <Matches key={module} module={module} batches={batches} openEvidence={mode.policy?.evidence ? evidence.open : undefined} />
        ))}
      </>}
    </Flex>
    {pilotCross && <CrossEvidenceDrawer api={api} selection={evidence.selection} close={evidence.close} focusResult={evidence.focusResult} />}
  </PageContainer>;
}
