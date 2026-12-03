import { useRef, useState } from "react";
import { Button, Descriptions, Flex, Select, Table, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { saveBlob } from "./BatchExports.jsx";
import { createGovernanceRequestId } from "./BatchGovernance.jsx";
import { CollabFeedback, listRows, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";
import { dateTime, formatNumber } from "./events.jsx";

function safeReportName(name) {
  return typeof name === "string" && !!name && name.length <= 255 &&
    /\.html$/i.test(name) && !/[\\/\x00-\x1f\x7f]/.test(name);
}

export default function ReportsPanel({ api, writable }) {
  const customers = useCollabQuery(api, "customer_list", {}, writable);
  const files = useCollabQuery(api, "list_export_files", { kind: "html" });
  const [customerId, setCustomerId] = useState(undefined);
  const [latest, setLatest] = useState(null);
  const attempt = useRef(null);
  const operation = useCollabAction();
  const reports = Array.isArray(files.result?.files) ? files.result.files : listRows(files.result);
  function generate() {
    if (!writable || customerId == null) return;
    if (attempt.current?.customerId !== customerId) {
      attempt.current = { customerId, requestId: createGovernanceRequestId() };
    }
    operation.run("generate", async signal => {
      try {
        return await api.command("export_incident_report", attempt.current, signal);
      } catch (error) {
        if (error.status >= 400 && error.status < 500 && ![408, 429].includes(error.status)) attempt.current = null;
        throw error;
      }
    }, result => {
      if (!result?.artifactId || !safeReportName(result.filename)) throw new Error("服务未确认报告文件");
      attempt.current = null;
      setLatest(result);
      files.refresh();
      operation.announce("应急报告已生成");
    });
  }
  function download(file) {
    operation.run(file.artifactId, async signal => {
      const filename = file.filename ?? file.name;
      if (!safeReportName(filename)) throw new Error("服务未返回有效的报告文件名");
      const response = await api.downloadReport(file.artifactId, signal);
      const blob = await response.blob();
      signal.throwIfAborted();
      if (!blob.size || (Number.isSafeInteger(file.bytes) && blob.size !== file.bytes)) {
        throw new Error("报告大小与登记信息不符");
      }
      const deliveryHash = response.headers.get("X-TraceLens-SHA256");
      if (deliveryHash && file.sha256 && deliveryHash.toLowerCase() !== file.sha256.toLowerCase()) {
        throw new Error("报告指纹与登记信息不符");
      }
      saveBlob(blob, filename);
    }, () => operation.announce("报告下载已交给浏览器"));
  }
  return <Flex vertical gap="middle">
    {writable && <ProCard title="生成应急报告">
      <Flex gap="small" wrap align="center">
        <Select aria-label="报告客户" value={customerId} onChange={setCustomerId} allowClear
          style={{ minWidth: 230 }} placeholder="请选择授权客户" disabled={Boolean(operation.action)}
          loading={customers.loading} options={listRows(customers.result).map(row => ({ value: row.id, label: row.name }))} />
        <Button type="primary" onClick={generate} loading={operation.action === "generate"}
          disabled={Boolean(operation.action) || customerId == null}>生成报告</Button>
      </Flex>
      <CollabFeedback error={customers.error} retry={customers.refresh} />
      {latest && <Descriptions column={1} size="small" items={[
        { key: "filename", label: "文件", children: latest.filename },
        { key: "sha", label: "SHA-256", children: <Typography.Text style={{ overflowWrap: "anywhere" }}>{latest.sha256 || "—"}</Typography.Text> },
        ...Object.entries({ batches: "批次数", notes: "笔记数", traces: "溯源记录数" })
          .filter(([key]) => Number.isSafeInteger(latest.summary?.[key]))
          .map(([key, label]) => ({ key, label, children: formatNumber(latest.summary[key]) })),
      ]} />}
    </ProCard>}
    <CollabFeedback alert={operation.alert} />
    <ProCard title="报告中心" extra={<Button onClick={files.refresh}>刷新报告</Button>}>
      <CollabFeedback error={files.error} retry={files.refresh} />
      <Table rowKey="artifactId" size="small" loading={files.loading} dataSource={reports} scroll={{ x: 600 }}
        columns={[
          { title: "文件名", render: (_, row) => row.filename ?? row.name },
          { title: "归属", width: 130, render: (_, row) => row.customerId == null ? "全局" : `客户 ${row.customerId}` },
          { title: "字节数", width: 115, render: (_, row) => formatNumber(row.bytes ?? row.size) },
          { title: "生成时间", width: 160, render: (_, row) => dateTime(row.generatedAt ?? row.createdAt ?? row.mtime) },
          { title: "操作", width: 118, render: (_, row) => <Button type="link" onClick={() => download(row)}
            disabled={Boolean(operation.action)} loading={operation.action === row.artifactId}>下载报告</Button> },
        ]} pagination={{ pageSize: 10, showSizeChanger: false }} />
    </ProCard>
  </Flex>;
}
