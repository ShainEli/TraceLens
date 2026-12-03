import { PageContainer, ProCard } from '@ant-design/pro-components';
import { Alert, Button, Descriptions, Empty, Flex, Input, Select, Space, Table, Tag, Typography } from 'antd';
import { useEffect, useState } from 'react';
import { hashQuery } from '../contextmenu.js';
import { aggregateHours24, normalizeEntityKind } from '../entityHelpers.js';
import { dateTime, formatNumber } from '../events.jsx';
import { command } from '../services/transport.js';

/**
 * 实体档案（TLSC-04 契约对齐）：IP / 账号(user) / 主机(host) → entity_profile 全批次画像。
 * 后端 histogram 返回 Unix 整点时间戳（已排除 time <= 0），前端按本地时区聚合为 0~23 时，
 * 并显式提示无时间戳事件条数（undatedCount），避免无时间行落入「0 时」。
 */
const KINDS = [
  { label: 'IP', value: 'ip' },
  { label: '账号', value: 'user' },
  { label: '主机', value: 'host' },
];

const KIND_LABELS = { ip: 'IP', user: '账号', host: '主机' };

export default function EntityPage() {
  const [kind, setKind] = useState('ip');
  const [value, setValue] = useState('');
  const [profile, setProfile] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function lookup(k = kind, v = value) {
    const trimmed = String(v ?? '').trim();
    if (!trimmed) return;
    const normalizedKind = normalizeEntityKind(k);
    setKind(normalizedKind);
    setValue(trimmed);
    setError('');
    setProfile(null);
    setLoading(true);
    try {
      const result = await command('entity_profile', { kind: normalizedKind, value: trimmed });
      setProfile(result);
    } catch (e) {
      setError(String(e?.message ?? e));
    } finally {
      setLoading(false);
    }
  }

  // U1 Pivot 跳转预填：/entity?kind=ip&q=1.2.3.4 → 自动查询。
  useEffect(() => {
    const params = hashQuery();
    const q = params.get('q');
    if (q) {
      const k = normalizeEntityKind(params.get('kind') || 'ip');
      setKind(k);
      setValue(q);
      lookup(k, q);
    }
  }, []);

  const { buckets, maxCount, datedTotal } = aggregateHours24(profile?.histogram);
  const undatedCount = Number(profile?.undatedCount ?? 0);
  const hosts = (profile?.hosts ?? []).map((item) => (typeof item === 'string' ? item : item?.name ?? item?.host ?? '')).filter(Boolean);
  const modules = profile?.modules ?? [];
  const relatedUsers = profile?.users ?? [];
  const uas = profile?.uas ?? profile?.ua ?? [];
  const eventTypes = profile?.eventTypes ?? [];
  const isHost = profile?.kind === 'host';
  const hostInfo = profile?.host;

  return (
    <PageContainer title="实体档案">
      <Space direction="vertical" size={16} style={{ width: '100%' }}>
        {error && <Alert type="error" showIcon message={error} />}
        <Space.Compact style={{ width: '100%', maxWidth: 560 }}>
          <Select style={{ width: 110 }} value={kind} onChange={setKind} options={KINDS} />
          <Input
            placeholder="输入 IP / 账号 / 主机名"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            onPressEnter={() => lookup()}
          />
          <Button type="primary" loading={loading} onClick={() => lookup()}>查询</Button>
        </Space.Compact>
        {profile && !profile.found && <Empty description="未找到该实体的活动记录" />}
        {profile?.found && (
          <>
            <ProCard title="画像概要" size="small">
              <Descriptions
                column={3}
                size="small"
                items={[
                  { key: 'kind', label: '类型', children: <Tag>{KIND_LABELS[profile.kind] ?? profile.kind}</Tag> },
                  { key: 'value', label: '实体', children: profile.value ?? hostInfo?.name ?? '—' },
                  { key: 'total', label: '事件总数', children: formatNumber(profile.total ?? 0) },
                  { key: 'first', label: '首见', children: dateTime(profile.firstSeen ?? hostInfo?.firstSeen) },
                  { key: 'last', label: '末见', children: dateTime(profile.lastSeen ?? hostInfo?.lastSeen) },
                  { key: 'hosts', label: '触达主机数', children: formatNumber(hosts.length) },
                  ...(isHost && hostInfo?.risk ? [{ key: 'risk', label: '主机风险', children: <Tag>{hostInfo.risk}</Tag> }] : []),
                  ...(isHost && hostInfo?.remark ? [{ key: 'remark', label: '备注', children: hostInfo.remark }] : []),
                  ...(isHost && (hostInfo?.customers ?? []).length > 0
                    ? [{ key: 'customers', label: '归属客户', children: hostInfo.customers.map((c) => <Tag key={c}>{c}</Tag>) }]
                    : []),
                ]}
              />
            </ProCard>

            {!isHost && (
              <ProCard
                title="小时分布（按本地时区 0–23 时）"
                size="small"
                extra={
                  <Space size={8}>
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      含有效时间 {formatNumber(datedTotal)} 条
                    </Typography.Text>
                    {undatedCount > 0 && (
                      <Tag color="orange">另有 {formatNumber(undatedCount)} 条无时间戳事件未计入</Tag>
                    )}
                  </Space>
                }
              >
                {datedTotal === 0 ? (
                  <Empty
                    image={Empty.PRESENTED_IMAGE_SIMPLE}
                    description={undatedCount > 0
                      ? `该实体命中的 ${formatNumber(undatedCount)} 条事件均无有效时间戳，不计入小时分布`
                      : '暂无带有效时间戳的事件'}
                  />
                ) : (
                  <div style={{ display: 'flex', alignItems: 'flex-end', gap: 2, height: 120 }}>
                    {buckets.map(({ hour, count }) => (
                      <div
                        key={hour}
                        style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center' }}
                        title={`${hour}时 · ${formatNumber(count)}`}
                      >
                        <div
                          style={{
                            width: '100%',
                            height: `${(count / maxCount) * 100}px`,
                            minHeight: count ? 2 : 0,
                            background: '#4f46e5',
                            borderRadius: 2,
                          }}
                        />
                        <span style={{ fontSize: 9, color: '#999' }}>{hour}</span>
                      </div>
                    ))}
                  </div>
                )}
              </ProCard>
            )}

            <Flex gap={16} wrap align="start">
              <ProCard title="触达主机" size="small" style={{ minWidth: 240, flex: '1 1 240px' }}>
                {hosts.length === 0 ? (
                  <Typography.Text type="secondary">暂无已登记主机</Typography.Text>
                ) : (
                  <Flex wrap gap={6}>
                    {hosts.map((hostName) => (
                      <Tag
                        key={hostName}
                        color="blue"
                        style={{ cursor: 'pointer' }}
                        onClick={() => lookup('host', hostName)}
                      >
                        {hostName}
                      </Tag>
                    ))}
                  </Flex>
                )}
              </ProCard>

              <ProCard title="模块与批次分布" size="small" style={{ minWidth: 360, flex: '2 1 360px' }}>
                <Table
                  rowKey={(r, i) => `${r.module ?? 'm'}:${r.batchId ?? i}`}
                  size="small"
                  pagination={false}
                  dataSource={modules}
                  columns={[
                    { title: '模块', width: 96, render: (_, r) => <Tag>{r.module ?? '—'}</Tag> },
                    { title: '批次', render: (_, r) => r.batchName || r.batchId || '—' },
                    { title: '事件', dataIndex: 'count', width: 88, align: 'right', render: (v) => formatNumber(v) },
                    { title: '首见', width: 155, render: (_, r) => dateTime(r.first) },
                    { title: '末见', width: 155, render: (_, r) => dateTime(r.last) },
                  ]}
                />
              </ProCard>
            </Flex>

            {!isHost && (
              <Flex gap={16} wrap align="start">
                <ProCard
                  title={profile.kind === 'ip' ? '关联账号' : '关联 IP'}
                  size="small"
                  style={{ minWidth: 260, flex: '1 1 260px' }}
                >
                  <Table
                    rowKey={(r, i) => String(r.key ?? i)}
                    size="small"
                    pagination={false}
                    dataSource={relatedUsers}
                    columns={[
                      {
                        title: profile.kind === 'ip' ? '账号' : 'IP',
                        render: (_, r) => (
                          <Button
                            type="link"
                            size="small"
                            style={{ padding: 0 }}
                            onClick={() => lookup(profile.kind === 'ip' ? 'user' : 'ip', r.key)}
                          >
                            {r.key ?? '—'}
                          </Button>
                        ),
                      },
                      { title: '事件', dataIndex: 'count', width: 88, align: 'right', render: (v) => formatNumber(v) },
                    ]}
                  />
                </ProCard>

                <ProCard title="事件类型" size="small" style={{ minWidth: 280, flex: '1 1 280px' }}>
                  <Table
                    rowKey={(r, i) => String(r.key ?? r.kind ?? i)}
                    size="small"
                    pagination={false}
                    dataSource={eventTypes}
                    columns={[
                      { title: '类型', render: (_, r) => r.key ?? r.kind ?? '—' },
                      { title: '事件', dataIndex: 'count', width: 88, align: 'right', render: (v) => formatNumber(v) },
                    ]}
                  />
                </ProCard>
              </Flex>
            )}

            {uas.length > 0 && (
              <ProCard title="UA 指纹" size="small">
                {uas.map((u, i) => {
                  const text = typeof u === 'string' ? u : u.ua ?? u.key ?? '';
                  const count = typeof u === 'object' && u?.count != null ? `（${formatNumber(u.count)} 次）` : '';
                  return (
                    <Typography.Paragraph
                      key={i}
                      style={{ fontSize: 12, marginBottom: 4 }}
                      ellipsis={{ rows: 1, tooltip: true }}
                    >
                      {text}{count}
                    </Typography.Paragraph>
                  );
                })}
              </ProCard>
            )}
          </>
        )}
      </Space>
    </PageContainer>
  );
}
