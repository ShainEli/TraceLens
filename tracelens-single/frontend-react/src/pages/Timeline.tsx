import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Flex, Form, Tag, Typography } from 'antd';
import { PageContainer, ProCard, ProForm, ProFormDateTimePicker, ProFormSelect, ProFormText, ProTable } from '@ant-design/pro-components';
import type { ProColumns } from '@ant-design/pro-components';
import dayjs, { type Dayjs } from 'dayjs';
import { CrossEvidenceDrawer, CrossModeNotice, useCrossEvidence, useCrossMode } from '../CrossEvidence.jsx';
import { hashQuery } from '../contextmenu.js';
import { normalizeTimelineQuery } from '../investigationState.js';
import { useInvestigationState } from '../useInvestigationState.js';
import { dateTime, formatNumber } from '../events.jsx';
import { crossModuleLabels as labels, validCrossReference } from '../cross.js';
import { useWorkbenchSession } from '../useWorkbenchSession';

type Module = keyof typeof labels;
type Scope = { modules?: Module[]; q?: string; ip?: string; user?: string };
type Input = Scope & { timeStart?: Dayjs; timeEnd?: Dayjs };
type Query = Scope & { timeStart?: number; timeEnd?: number; page: number; perPage: number };
type TimelineRow = {
  key: string; time: number; module: Module; batchId: string; batchName?: string; kind: string;
  desc?: string; actor?: string; summary?: string; reference?: unknown;
};
type TimelineResult = {
  total: number; data: TimelineRow[]; scanned: Partial<Record<Module, number>>; truncated: Partial<Record<Module, number>>;
  undated?: Partial<Record<Module, number>>; undatedCount?: number;
};
const modules = Object.entries(labels).map(([value, label]) => ({ value, label }));

function timelineFilters(values: Input) {
  const timeStart = values.timeStart?.unix();
  const timeEnd = values.timeEnd?.unix();
  if (Number.isNaN(timeStart) || Number.isNaN(timeEnd)) throw new Error('请输入有效时间');
  if (timeStart != null && timeEnd != null && timeStart > timeEnd) {
    throw new Error('开始时间须早于或等于结束时间');
  }
  return {
    q: values.q?.trim() || undefined,
    ip: values.ip?.trim() || undefined,
    user: values.user?.trim() || undefined,
    modules: values.modules?.length ? values.modules : undefined,
    timeStart,
    timeEnd,
  };
}

export default function TimelinePage() {
  const { api, token } = useWorkbenchSession('timeline');
  // 单机版：unified_timeline 恒可用，无 Web 跨模块试点门控（crossMode 属 Web 专用）。
  const mode = { policy: { timeline: true, evidence: false }, error: '', retry: () => {} };
  const evidence = useCrossEvidence();
  const initialQuery = useRef(hashQuery());
  const [query, setQuery] = useInvestigationState('timeline', { page: 1, perPage: 10 }, {
    preset: {
      ip: initialQuery.current.get('ip') || undefined,
      user: initialQuery.current.get('user') || undefined,
    },
    normalize: normalizeTimelineQuery,
  });
  const [form] = Form.useForm();
  const [result, setResult] = useState<TimelineResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [formError, setFormError] = useState('');
  const timelineEnabled = Boolean(mode.policy?.timeline);

  useEffect(() => {
    form.setFieldsValue({
      q: query.q,
      ip: query.ip,
      user: query.user,
      modules: query.modules,
      timeStart: query.timeStart != null ? dayjs.unix(query.timeStart) : undefined,
      timeEnd: query.timeEnd != null ? dayjs.unix(query.timeEnd) : undefined,
    });
  }, [form, query]);

  useEffect(() => {
    if (!timelineEnabled) return;
    const controller = new AbortController();
    setLoading(true);
    setError('');
    api.command('unified_timeline', query, controller.signal).then(data => {
      if (controller.signal.aborted) return;
      if (!Array.isArray(data?.data) || !data.scanned || !Number.isSafeInteger(data.total) || data.total < 0) {
        throw new Error('服务返回的时间线结果格式无效');
      }
      const rows = data.data.filter((row: TimelineRow) => Object.hasOwn(labels, row.module));
      setResult({
        ...data,
        data: rows.map((row: TimelineRow, index: number) => ({ ...row, key: `${query.page}:${index}` })),
        truncated: data.truncated ?? {},
      });
    }).catch(failure => {
      if (!controller.signal.aborted) {
        setResult(null);
        setError(failure instanceof Error ? failure.message : '超级时间线查询失败');
      }
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [api, query, timelineEnabled]);

  function submit(values: Input) {
    try {
      const filters = timelineFilters(values);
      setFormError('');
      setQuery((previous: Query) => ({ ...filters, page: 1, perPage: previous.perPage }));
    } catch (failure) {
      setFormError(failure instanceof Error ? failure.message : '无法应用时间线筛选');
    }
  }

  const columns: ProColumns<TimelineRow>[] = [
    { title: '时间', width: 170, render: (_, row) => dateTime(row.time) },
    { title: '模块', width: 106, render: (_, row) => <Tag>{labels[row.module]}</Tag> },
    { title: '批次', width: 138, render: (_, row) => <Typography.Text style={{ overflowWrap: 'anywhere' }}>
      {row.batchName || row.batchId}
    </Typography.Text> },
    { title: '类别', width: 122, dataIndex: 'kind' },
    { title: '主体', width: 140, dataIndex: 'actor' },
    { title: '事件', render: (_, row) => <Typography.Text style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
      {[row.desc, row.summary].filter(Boolean).join(' · ')}
    </Typography.Text> },
    ...(mode.policy?.evidence ? [{
      title: '证据', width: 118, render: (_: unknown, row: TimelineRow) => validCrossReference(row.reference)
        ? <Button type="link" disabled={loading} onClick={event => evidence.open(row.reference, event)}>打开证据</Button>
        : '—',
    }] : []),
  ];

  if (!token) return null;
  const truncated = Object.entries(result?.truncated ?? {}).filter(([, count]) => (count ?? 0) > 0);
  const undatedEntries = Object.entries(result?.undated ?? {}).filter(([, count]) => (count ?? 0) > 0);
  const undatedCount = result?.undatedCount ?? undatedEntries.reduce((sum, [, c]) => sum + (c ?? 0), 0);
  return (
    <PageContainer title="超级时间线">
      <Flex vertical gap={16} style={{ minWidth: 0 }}>
        <CrossModeNotice {...mode} />
        {mode.policy && !timelineEnabled && <Alert type="info" showIcon title="当前阶段已开放全局检索，时间线尚未切换" />}
        {timelineEnabled && <>
          <ProCard>
            <ProForm<Input> form={form} layout="inline" dateFormatter={false} style={{ rowGap: 8 }} onFinish={submit}
              submitter={{ resetButtonProps: false, searchConfig: { submitText: '查询时间线' },
                submitButtonProps: { 'aria-label': '查询时间线' } }}>
              <ProFormText name="q" label="关键词" fieldProps={{ 'aria-label': '时间线关键词' }} />
              <ProFormText name="ip" label="IP" fieldProps={{ 'aria-label': '时间线 IP' }} />
              <ProFormText name="user" label="用户" fieldProps={{ 'aria-label': '时间线用户' }} />
              <ProFormSelect name="modules" label="模块" mode="multiple" options={modules} width="md"
                placeholder="全部五个模块" fieldProps={{ 'aria-label': '时间线模块' }} />
              <ProFormDateTimePicker name="timeStart" label="开始时间" fieldProps={{ 'aria-label': '时间线开始时间' }} />
              <ProFormDateTimePicker name="timeEnd" label="结束时间" fieldProps={{ 'aria-label': '时间线结束时间' }} />
            </ProForm>
            {formError && <Alert title={formError} type="error" showIcon />}
          </ProCard>
          {error && <Alert title={error} type="error" showIcon />}
          {truncated.length > 0 && <Alert type="warning" showIcon
            title={`部分批次达到时间线读取上限：${truncated.map(([module, count]) => `${labels[module as Module] || module} ${count}`).join('、')}`} />}
          {undatedCount > 0 && <Alert type="info" showIcon
            title={`另有 ${formatNumber(undatedCount)} 条无时间戳事件未纳入时间线${undatedEntries.length > 0 ? `（${undatedEntries.map(([module, count]) => `${labels[module as Module] || module} ${formatNumber(count)}`).join('、')}）` : ''}，可在对应模块「事件明细 → 时间模式：仅无时间戳」查看`} />}
          <ProCard>
            {result && <Flex wrap gap={8} align="center">
              <Typography.Text type="secondary">已扫描批次</Typography.Text>
              {(Object.keys(labels) as Module[]).map(module => <Tag key={module}>
                {labels[module]} {formatNumber(result.scanned[module] ?? 0)}
              </Tag>)}
              <Typography.Text>共 {formatNumber(result.total)} 条</Typography.Text>
            </Flex>}
            <ProTable columns={columns} dataSource={result?.data ?? []} rowKey="key" search={false} options={false}
              cardProps={false} toolBarRender={false} size="small" scroll={{ x: 1110 }} loading={loading}
              pagination={{ current: query.page, pageSize: query.perPage, total: result?.total ?? 0, showSizeChanger: true,
                pageSizeOptions: [5, 10, 25, 50],
                onChange: (page, perPage) => setQuery((previous: Query) => ({ ...previous,
                  page: perPage === previous.perPage ? page : 1, perPage })) }} />
          </ProCard>
        </>}
      </Flex>
      <CrossEvidenceDrawer api={api} selection={evidence.selection} close={evidence.close} focusResult={evidence.focusResult} />
    </PageContainer>
  );
}
