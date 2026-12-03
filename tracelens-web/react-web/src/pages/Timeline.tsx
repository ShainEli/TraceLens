import { useEffect, useState } from 'react';
import { Alert, Button, Flex, Form, Tag, Typography } from 'antd';
import { PageContainer, ProCard, ProForm, ProFormDateTimePicker, ProFormSelect, ProFormText, ProTable } from '@ant-design/pro-components';
import type { ProColumns } from '@ant-design/pro-components';
import type { Dayjs } from 'dayjs';
import dayjs from 'dayjs';
import { CrossEvidenceDrawer, CrossModeNotice, useCrossEvidence, useCrossMode } from '../CrossEvidence.jsx';
import { dateTime, formatNumber } from '../events.jsx';
import { crossModuleLabels as labels, validCrossReference } from '../cross.js';
import { CopyInvestigationLink, LocateLink, Pivot } from '../Pivot.jsx';
import { SavedViewsMenu } from '../SavedViews.jsx';
import { pilotCollab } from '../session.js';
import { TIMELINE_KEYS, kindOf, locateHref, normalizeTimelineQuery, timelineParams, timelinePreset } from '../investigation.js';
import { useWorkbenchSession } from '../useWorkbenchSession';
import { useInvestigationState } from '../useInvestigationState.js';

type Module = keyof typeof labels;
type Scope = { modules?: Module[]; q?: string; ip?: string; user?: string };
type Input = Scope & { timeStart?: Dayjs; timeEnd?: Dayjs };
type Query = Scope & { timeStart?: number; timeEnd?: number; page: number; perPage: number };
type Reference = { module?: Module; batchId?: string; kind?: string; table?: string; id?: string | number };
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
  const { api, role, token } = useWorkbenchSession('timeline');
  const mode = useCrossMode(api, Boolean(token));
  const evidence = useCrossEvidence();
  // 查询条件即调查现场：链接带了条件就按链接（落地即查询），否则恢复本标签页上次的时间线。
  const [query, setQuery] = useInvestigationState({
    scope: 'timeline', fallback: { page: 1, perPage: 10 }, keys: TIMELINE_KEYS,
    fromParams: timelinePreset, toParams: timelineParams, normalize: normalizeTimelineQuery,
  });
  const [form] = Form.useForm<Input>();
  const [result, setResult] = useState<TimelineResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [formError, setFormError] = useState('');
  const timelineEnabled = Boolean(mode.policy?.timeline);

  // 表单在时间线可用后才渲染：实例尚未连接时不回填，避免 antd 的开发期警告。
  useEffect(() => {
    if (!timelineEnabled) return;
    form.setFieldsValue({
      q: query.q, ip: query.ip, user: query.user, modules: query.modules,
      timeStart: query.timeStart == null ? undefined : dayjs.unix(query.timeStart),
      timeEnd: query.timeEnd == null ? undefined : dayjs.unix(query.timeEnd),
    });
  }, [form, query, timelineEnabled]);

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
      setQuery(previous => ({ ...filters, page: 1, perPage: previous.perPage }));
    } catch (failure) {
      setFormError(failure instanceof Error ? failure.message : '无法应用时间线筛选');
    }
  }

  // “在批次中定位”：跳到该批次的事件查询，带上时间窗与主体，命中行高亮。
  const locate = (row: TimelineRow) => validCrossReference(row.reference)
    ? locateHref({
      module: row.module, batchId: row.batchId, time: row.time, ip: row.actor,
      ...(row.reference as Reference),
    })
    : null;

  const columns: ProColumns<TimelineRow>[] = [
    { title: '时间', width: 170, render: (_, row) => dateTime(row.time) },
    { title: '模块', width: 106, render: (_, row) => <Tag>{labels[row.module]}</Tag> },
    { title: '批次', width: 138, render: (_, row) => <Typography.Text style={{ overflowWrap: 'anywhere' }}>
      {row.batchName || row.batchId}
    </Typography.Text> },
    { title: '类别', width: 122, dataIndex: 'kind', ellipsis: true },
    { title: '主体', width: 140, ellipsis: true, render: (_, row) =>
      <Pivot value={row.actor} kind={kindOf(row.actor)} module={row.module} batch={row.batchId} anchor={row.time} /> },
    { title: '事件', render: (_, row) => <Typography.Text style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
      {[row.desc, row.summary].filter(Boolean).join(' · ')}
    </Typography.Text> },
    // “在批次中定位”与“打开证据”共用一列，表宽与原来一致，不把后面的列挤出可视区。
    { title: '操作', width: 118, render: (_: unknown, row: TimelineRow) => <Flex vertical gap={2}>
      <LocateLink href={locate(row)} />
      {mode.policy?.evidence && validCrossReference(row.reference) && (
        <Button type="link" size="small" style={{ padding: 0 }} disabled={loading} onClick={event => evidence.open(row.reference, event)}>
          打开证据
        </Button>
      )}
    </Flex> },
  ];

  if (!token) return null;
  const truncated = Object.entries(result?.truncated ?? {}).filter(([, count]) => (count ?? 0) > 0);
  const undatedEntries = Object.entries(result?.undated ?? {}).filter(([, count]) => (count ?? 0) > 0);
  const undatedCount = result?.undatedCount ?? undatedEntries.reduce((sum, [, c]) => sum + (c ?? 0), 0);
  return (
    <PageContainer title="超级时间线" extra={[<CopyInvestigationLink key="share" />, pilotCollab && <SavedViewsMenu key="views" api={api} role={role} />].filter(Boolean)}>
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
                onChange: (page, perPage) => setQuery(previous => ({ ...previous,
                  page: perPage === previous.perPage ? page : 1, perPage })) }} />
          </ProCard>
        </>}
      </Flex>
      <CrossEvidenceDrawer api={api} selection={evidence.selection} close={evidence.close} focusResult={evidence.focusResult} />
    </PageContainer>
  );
}
