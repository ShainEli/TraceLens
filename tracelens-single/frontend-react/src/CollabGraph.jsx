import { useEffect, useRef } from "react";
import { Flex, Table, Tag, Typography } from "antd";
import { init, use } from "echarts/core";
import { GraphChart } from "echarts/charts";
import { TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { formatNumber } from "./events.jsx";

use([GraphChart, TooltipComponent, CanvasRenderer]);

function GraphCanvas({ nodes, edges }) {
  const canvas = useRef(null);
  useEffect(() => {
    const chart = init(canvas.current, undefined, { renderer: "canvas" });
    chart.setOption({
      tooltip: { trigger: "item", renderMode: "richText" },
      series: [{
        type: "graph", layout: "circular", roam: true, label: { show: true, position: "right" },
        edgeSymbol: ["none", "arrow"], symbolSize: 30,
        data: nodes.map(node => ({ id: node.name, name: node.name, value: node.risk || "—" })),
        links: edges.map(edge => ({ source: edge.src, target: edge.dst, value: edge.count })),
      }],
    });
    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(canvas.current);
    return () => {
      observer.disconnect();
      chart.dispose();
    };
  }, [nodes, edges]);
  return <div ref={canvas} style={{ width: "100%", height: 320 }} aria-hidden="true" />;
}

export default function CollabGraph({ result }) {
  const nodes = Array.isArray(result.nodes) ? result.nodes : [];
  const edges = Array.isArray(result.edges) ? result.edges : [];
  return <Flex vertical gap="small">
    <Typography.Text>节点 {formatNumber(nodes.length)} · 关联 {formatNumber(edges.length)}</Typography.Text>
    {nodes.length > 0 && <GraphCanvas nodes={nodes} edges={edges} />}
    <Flex wrap gap={6}>{nodes.map((node, index) => <Tag key={index}>{node.name}</Tag>)}</Flex>
    <Table size="small" dataSource={edges.map((edge, index) => ({ ...edge, index }))} rowKey="index"
      aria-label="客户关联记录" pagination={{ pageSize: 10, showSizeChanger: false }}
      columns={[
        { title: "来源主机", dataIndex: "src" }, { title: "目标主机", dataIndex: "dst" },
        { title: "协议", dataIndex: "proto" }, { title: "次数", dataIndex: "count", render: formatNumber },
      ]} />
  </Flex>;
}
