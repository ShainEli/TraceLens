import { useEffect, useRef, useState } from "react";
import { Alert, Button, Collapse, Empty, Flex, Spin, Tag, Typography, theme } from "antd";
import { ProCard, ProTable } from "@ant-design/pro-components";
import { init, use } from "echarts/core";
import { BarChart } from "echarts/charts";
import { BrushComponent, GridComponent, TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { dateTime, formatNumber } from "./events.jsx";
import { selectedBucketRange } from "./middlewareTrend.js";
import { pivotColumn } from "./Pivot.jsx";

use([BarChart, BrushComponent, GridComponent, TooltipComponent, CanvasRenderer]);

function useStatistic(api, batchId, command, active) {
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState(null);
  const current = result?.batchId === batchId && result.api === api && result.attempt === attempt ? result : null;

  useEffect(() => {
    if (!active || current) return;
    const request = new AbortController();
    api.command(command, { file: batchId }, request.signal).then((data) => {
      if (!request.signal.aborted) setResult({ api, batchId, attempt, data });
    }, (error) => {
      if (!request.signal.aborted) setResult({ api, batchId, attempt, error: error.message });
    });
    return () => request.abort();
  }, [active, api, attempt, batchId, command, current]);

  return { ...current, loading: !current, retry: () => setAttempt((value) => value + 1) };
}

function Result({ request, children }) {
  if (request.loading) return <Spin description="正在读取统计" />;
  if (request.error) {
    return <Alert type="error" showIcon title={request.error}
      action={<Button size="small" aria-label="重试统计" onClick={request.retry}>重试</Button>} />;
  }
  return children;
}

function bucketTime(seconds) {
  return dateTime(new Date(seconds * 1000));
}

function TrendChart({ series, onSelection }) {
  const element = useRef(null);
  const instance = useRef(null);
  const [brushing, setBrushing] = useState(false);
  const { token } = theme.useToken();
  const { colorPrimary, colorTextSecondary, colorBorderSecondary } = token;

  useEffect(() => {
    const chart = init(element.current);
    instance.current = chart;
    chart.setOption({
      color: [colorPrimary],
      grid: { left: 16, right: 16, top: 16, bottom: 16, outerBoundsMode: "same" },
      tooltip: { trigger: "axis", valueFormatter: formatNumber },
      xAxis: {
        type: "category",
        data: series.map(({ t }) => bucketTime(t)),
        axisLabel: { color: colorTextSecondary, hideOverlap: true, formatter: (label) => label.slice(5, 16) },
      },
      yAxis: {
        type: "value",
        minInterval: 1,
        axisLabel: { color: colorTextSecondary },
        splitLine: { lineStyle: { color: colorBorderSecondary } },
      },
      series: [{ name: "请求量", type: "bar", data: series.map(({ count }) => count), barMaxWidth: 48 }],
      ...(onSelection && { brush: { xAxisIndex: 0, brushMode: "single", toolbox: [], outOfBrush: { colorAlpha: 0.35 } } }),
      animation: false,
    });
    if (onSelection) {
      chart.on("click", event => {
        if (event.componentType === "series") onSelection([event.dataIndex]);
      });
      chart.on("brushselected", event => onSelection(event.batch[0]?.selected[0]?.dataIndex || []));
    }
    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(element.current);
    return () => {
      observer.disconnect();
      chart.dispose();
      instance.current = null;
    };
  }, [series, onSelection, colorPrimary, colorTextSecondary, colorBorderSecondary]);

  return <>
    {onSelection && <Button aria-pressed={brushing} onClick={() => {
      instance.current?.dispatchAction({ type: "takeGlobalCursor", key: "brush",
        brushOption: { brushType: brushing ? false : "lineX", brushMode: "single" } });
      setBrushing(!brushing);
    }}>{brushing ? "结束框选" : "框选时段"}</Button>}
    <div ref={element} role="img" aria-label="访问趋势柱图" style={{ width: "100%", height: 270 }} />
  </>;
}

const countColumn = {
  title: "请求量", dataIndex: "count", width: 100, align: "right",
  render: (_, row) => formatNumber(row.count),
};
const trendColumns = [
  { title: "桶起始时间", dataIndex: "t", render: (_, row) => bucketTime(row.t) },
  countColumn,
];
const statusColumns = [
  { title: "状态码", dataIndex: "value", render: (_, { value }) =>
    <Tag color={value >= 500 ? "error" : value >= 400 ? "warning" : "success"}>{value}</Tag> },
  countColumn,
];
const ipColumns = (pivot) => [pivotColumn({ title: "来源 IP", dataIndex: "value", ellipsis: true }, "ip", pivot), countColumn];

function StatisticsTable({ rows, columns, rowKey = "value", empty, pagination = false }) {
  return <ProTable dataSource={rows} columns={columns} rowKey={rowKey} search={false} options={false}
    toolBarRender={false} cardProps={false} size="small" tableLayout="fixed" pagination={pagination}
    locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={empty} /> }} />;
}

function Trend({ request, active, total, onRange }) {
  const trend = request.data;
  const series = trend?.series;
  const [selection, setSelection] = useState([]);
  if (!series?.length) {
    const empty = trend?.min || trend?.max ? "时间跨度过长，未生成趋势"
      : total > 0 ? "没有可用于趋势的访问时间" : "暂无访问趋势";
    return <ProCard title="访问趋势">
      <Result request={request}><Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={empty} /></Result>
    </ProCard>;
  }
  const unit = trend.bucketSec === 86400 ? "按天" : "按小时";
  const range = selectedBucketRange(series, trend.bucketSec, selection);
  const columns = onRange ? [...trendColumns, { title: "操作", key: "range", render: (_, row) => (
    <Button type="link" onClick={() => {
      const selected = selectedBucketRange([row], trend.bucketSec, [0]);
      if (selected) onRange(selected);
    }}>查询此时间桶</Button>
  ) }] : trendColumns;
  return <ProCard title="访问趋势" extra={<Typography.Text type="secondary">{unit} · {formatNumber(series.length)} 桶</Typography.Text>}>
    {active && <TrendChart series={series} onSelection={onRange ? setSelection : undefined} />}
    {onRange && <Flex wrap gap={12} align="center" style={{ marginBottom: 12 }}>
      <Button disabled={!range} onClick={() => onRange(range)}>查询所选时段</Button>
      {range && <Typography.Text>{bucketTime(range.timeStart)} 至 {bucketTime(range.timeEnd)}</Typography.Text>}
    </Flex>}
    <Collapse size="small" items={[{
      key: "buckets", label: "分桶明细",
      children: <StatisticsTable rows={series} columns={columns} rowKey="t"
        pagination={series.length > 10 ? { pageSize: 10, showSizeChanger: false } : false} />,
    }]} />
  </ProCard>;
}

export default function MiddlewareStatistics({ api, batchId, active, onRange, onFilter }) {
  const pivot = { module: "middleware", batch: batchId, onFilter };
  const dashboard = useStatistic(api, batchId, "middleware_dashboard_stats", active);
  const trend = useStatistic(api, batchId, "middleware_time_range_analysis", active);
  const { data } = dashboard;
  const unique = Number.isFinite(data?.uniqueIps) && <Typography.Text type="secondary">
    {formatNumber(data.uniqueIps)} 个独立来源
  </Typography.Text>;

  return <ProCard ghost wrap gutter={[16, 16]}>
    <ProCard ghost colSpan={24}><Trend request={trend} active={active} total={data?.total} onRange={onRange} /></ProCard>
    {data ? <>
      <ProCard colSpan={{ xs: 24, lg: 12 }} title="状态码分布" style={{ minWidth: 0 }}>
        <StatisticsTable rows={data?.statusDist ?? []} columns={statusColumns} empty="暂无状态码记录" />
      </ProCard>
      <ProCard colSpan={{ xs: 24, lg: 12 }} title="来源 IP 排行" extra={unique} style={{ minWidth: 0 }}>
        <StatisticsTable rows={data?.topIps ?? []} columns={ipColumns(pivot)} empty="暂无来源 IP 记录" />
      </ProCard>
    </> : <ProCard colSpan={24} title="状态码与来源 IP">
      <Result request={dashboard} />
    </ProCard>}
  </ProCard>;
}
