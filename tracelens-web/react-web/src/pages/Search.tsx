import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Empty, Flex, Form, Spin, Tag, Typography } from 'antd';
import { PageContainer, ProCard, ProForm, ProFormSelect, ProFormText, ProTable } from '@ant-design/pro-components';
import type { ProColumns } from '@ant-design/pro-components';
import { dateTime, formatNumber } from '../events.jsx';
import { pilotCollab, pilotCross, searchResultHref } from '../session.js';
import { CrossEvidenceDrawer, CrossModeNotice, useCrossEvidence, useCrossMode } from '../CrossEvidence.jsx';
import { crossModuleLabels as labels, searchSampleTimeLabel, validCrossReference } from '../cross.js';
import { CopyInvestigationLink, LocateLink } from '../Pivot.jsx';
import { SavedViewsMenu } from '../SavedViews.jsx';
import { SEARCH_KEYS, locateHref, normalizeSearchState, searchParams, searchPreset } from '../investigation.js';
import { useWorkbenchSession } from '../useWorkbenchSession';
import { useInvestigationState } from '../useInvestigationState.js';

type Module = keyof typeof labels;
type Hit = { id: string; name: string; total: number; samples: { time: number; text: string; reference?: unknown }[] };
type SearchInput = { q: string; modules?: Module[] };
type SearchResult = {
  q: string;
  scanned: Partial<Record<Module, number>>;
  modules: { module: Module; batches: Hit[] }[];
};

function Sample({ sample, module, batchId, openEvidence }: {
  sample: Hit['samples'][number]; module: Module; batchId: string; openEvidence?: (reference: unknown, event: unknown) => void;
}) {
  const reference = validCrossReference(sample.reference) ? sample.reference as { kind?: string; table?: string; id?: string | number } : null;
  return (
    <div>
      <Typography.Text style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
        <Typography.Text type="secondary">{searchSampleTimeLabel(sample.time, dateTime)} · </Typography.Text>
        {sample.text}
      </Typography.Text>
      <Flex gap={4} wrap>
        {openEvidence && reference && (
          <Button type="link" style={{ padding: 0 }} onClick={event => openEvidence(sample.reference, event)}>打开证据</Button>
        )}
        {reference && <LocateLink href={locateHref({ module, batchId, time: sample.time, ...reference })} />}
      </Flex>
    </div>
  );
}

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
          <Sample key={index} sample={sample} module={module} batchId={row.id} openEvidence={openEvidence} />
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
  const { api, role, token } = useWorkbenchSession('search');
  const request = useRef<AbortController | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<SearchResult | null>(null);
  const [error, setError] = useState('');
  // 检索条件即调查现场：链接带了关键词只回填表单，不自动检索（检索由用户显式触发）。
  const [query, setQuery] = useInvestigationState({
    scope: 'search', fallback: { q: '' }, keys: SEARCH_KEYS,
    fromParams: searchPreset, toParams: searchParams, normalize: normalizeSearchState,
  });
  const [form] = Form.useForm<SearchInput>();
  const [searched, setSearched] = useState(false);
  const mode = useCrossMode(api, pilotCross && Boolean(token));
  const evidence = useCrossEvidence();

  // 表单要等跨模块状态加载后才渲染：实例尚未连接时回填，会触发 antd 的开发期警告。
  const formMounted = !pilotCross || Boolean(mode.policy);

  useEffect(() => () => { request.current?.abort(); }, [api]);

  useEffect(() => {
    if (!formMounted) return;
    form.setFieldsValue({ q: query.q, modules: query.modules });
  }, [form, query, formMounted]);

  async function search({ q, modules }: SearchInput) {
    const submitted = normalizeSearchState({ q, modules });
    setQuery(submitted);
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setError('');
    setSearched(true);
    setResult(null);
    try {
      const data = await api.command('global_search', {
        q: submitted.q, samplePerBatch: 5, workbenchesOnly: true,
        ...(pilotCross && submitted.modules?.length ? { modules: submitted.modules } : {}),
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
  return <PageContainer title="全局检索" extra={[<CopyInvestigationLink key="share" />, pilotCollab && <SavedViewsMenu key="views" api={api} role={role} />].filter(Boolean)}>
    <Flex vertical gap={16} style={{ minWidth: 0 }}>
      {pilotCross && <CrossModeNotice {...mode} />}
      {formMounted && <ProCard>
        <ProForm<SearchInput> form={form} layout="inline" style={{ rowGap: 8 }} onFinish={(values) => { void search(values); }}
          submitter={{ resetButtonProps: false, searchConfig: { submitText: '检索' }, submitButtonProps: { 'aria-label': '检索' } }}>
          <ProFormText name="q" label="关键词" placeholder="IP、域名、哈希或关键词"
            fieldProps={{ 'aria-label': '检索关键词' }} rules={[{ required: true, whitespace: true, message: '请输入检索关键词' }]} />
          {pilotCross && <ProFormSelect name="modules" label="模块" placeholder="全部五个模块" mode="multiple" width="md"
            options={Object.entries(labels).map(([value, label]) => ({ value, label }))}
            fieldProps={{ 'aria-label': '检索模块' }} />}
        </ProForm>
      </ProCard>}
      {query.q && !searched && !loading && <Alert type="info" showIcon title="已带入检索条件，点击「检索」查看结果" />}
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
