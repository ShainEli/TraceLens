import { useEffect, useRef, useState } from "react";
import { Alert, Button, Divider, Flex, Input, Modal, Spin, Typography } from "antd";
import { validArtifactId } from "./api.js";
import { createGovernanceRequestId } from "./BatchGovernance.jsx";

const labels = {
  excel: { generated: "Excel 已生成", download: "下载 Excel" },
  package: { generated: "批次包已生成", download: "下载批次包" },
};
const canWrite = role => role === "admin" || role === "responder";
const describe = value => Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString("zh-CN") : "—";

function safeFilename(name) {
  return typeof name === "string" && name.length > 0 && name.length <= 255 && !/[\\/\x00-\x1f\x7f]/.test(name)
    && name !== "." && name !== "..";
}

function responseFilename(response) {
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const encoded = disposition.match(/filename\*=UTF-8''([^;]+)/i);
  if (encoded) {
    try {
      const decoded = decodeURIComponent(encoded[1].trim());
      if (safeFilename(decoded)) return decoded;
    } catch {
      // Older servers may provide only a usable quoted filename.
    }
  }
  const quoted = disposition.match(/filename="([^"]+)"/i)?.[1];
  if (!safeFilename(quoted)) throw new Error("服务未返回有效的下载文件名");
  return quoted;
}

export function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.hidden = true;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function validateReceipt(data, kind) {
  if (!validArtifactId(data?.artifactId) || !safeFilename(data.filename)
      || !Number.isSafeInteger(data.bytes) || data.bytes <= 0 || !/^[a-f\d]{64}$/i.test(data.sha256)) {
    throw new Error("服务未确认导出文件信息");
  }
  return { ...data, kind };
}

export default function BatchExports({ api, module, role, batch, onRestored, onClose }) {
  const [mode, setMode] = useState(null);
  const [policyError, setPolicyError] = useState("");
  const [reload, setReload] = useState(0);
  const [busy, setBusy] = useState("");
  const [notice, setNotice] = useState(null);
  const [q, setQ] = useState("");
  const [artifactId, setArtifactId] = useState("");
  const [restoring, setRestoring] = useState(null);
  const [receipts, setReceipts] = useState({});
  const operation = useRef(null);
  const requestIds = useRef(new Map());
  const write = mode === "write" && canWrite(role);

  useEffect(() => {
    const controller = new AbortController();
    setMode(null);
    setPolicyError("");
    api.exportMode(controller.signal).then(result => {
      if (controller.signal.aborted) return;
      if (!["write", "read-only"].includes(result?.exports)) throw new Error("服务未启用批次导出");
      setMode(result.exports);
    }).catch(error => {
      if (!controller.signal.aborted) setPolicyError(error.message);
    });
    return () => controller.abort();
  }, [api, reload]);

  useEffect(() => () => operation.current?.abort(), []);

  async function run(action, perform) {
    if (operation.current) return;
    const controller = new AbortController();
    operation.current = controller;
    setBusy(action);
    setNotice(null);
    try {
      await perform(controller.signal);
    } catch (error) {
      if (!controller.signal.aborted) setNotice({ type: "error", title: error.message });
    } finally {
      if (!controller.signal.aborted) setBusy("");
      operation.current = null;
    }
  }

  function create(kind) {
    if (!write || !batch) return;
    const fields = { module, batchId: batch.id, kind, ...(kind === "excel" && q ? { q } : {}) };
    const key = JSON.stringify(fields);
    const requestId = requestIds.current.get(key) || createGovernanceRequestId();
    requestIds.current.set(key, requestId);
    run(kind, async signal => {
      try {
        const result = validateReceipt(await api.command("batch_export_create", { ...fields, requestId }, signal), kind);
        signal.throwIfAborted();
        requestIds.current.delete(key);
        setReceipts(values => ({ ...values, [kind]: result }));
        setNotice({ type: "success", title: labels[kind].generated });
      } catch (error) {
        if (error.status >= 400 && error.status < 500 && ![408, 429].includes(error.status)) {
          requestIds.current.delete(key);
        }
        throw error;
      }
    });
  }

  function download(id, receipt) {
    run("download", async signal => {
      const response = await api.downloadExport(id.trim(), signal);
      const blob = await response.blob();
      signal.throwIfAborted();
      if (!blob.size || (receipt && blob.size !== receipt.bytes)) throw new Error("下载文件大小与导出回执不符");
      saveBlob(blob, receipt?.filename ?? responseFilename(response));
      setNotice({ type: "success", title: "下载已交给浏览器" });
    });
  }

  function restore() {
    if (!write || !restoring) return;
    run("restore", async signal => {
      const result = await api.restoreExport(restoring, signal);
      signal.throwIfAborted();
      if (typeof result?.id !== "string" || !result.id || result.customerAssignment !== "unassigned") {
        throw new Error("服务未确认同 ID 恢复和未归属状态");
      }
      setRestoring(null);
      setNotice({ type: "success", title: "批次包已恢复，待管理员分配", detail: `批次 ID ${result.id}` });
      onRestored();
    });
  }

  return (
    <Modal title="批次导出与恢复" open footer={null}
      onCancel={() => !busy && onClose()} closable={!busy} keyboard={!busy} mask={{ closable: !busy }}>
      <Flex vertical gap="middle">
        {policyError ? <Alert title="无法读取导出服务状态" description={policyError} type="error" showIcon /> :
          !mode ? <Spin description="正在检查导出服务" /> : null}
        {mode === "read-only" && <Alert title="回退期间可下载已生成文件" type="info" showIcon />}
        <div><Button size="small" disabled={Boolean(busy) || (!mode && !policyError)} onClick={() => setReload(n => n + 1)}>
          刷新导出状态
        </Button></div>
        {write && batch && <>
          <Typography.Text strong>{batch.name || batch.fileName || batch.id}</Typography.Text>
          <Flex vertical gap="small">
            <label htmlFor="batch-excel-keyword">Excel 关键词（可选）</label>
            <Input id="batch-excel-keyword" value={q} maxLength={1000} disabled={Boolean(busy)}
              onChange={event => setQ(event.target.value)} />
          </Flex>
          <Flex gap="small" wrap>
            <Button type="primary" loading={busy === "excel"} disabled={Boolean(busy)} onClick={() => create("excel")}>生成 Excel</Button>
            <Button loading={busy === "package"} disabled={Boolean(busy)} onClick={() => create("package")}>生成批次包</Button>
          </Flex>
        </>}
        {Object.values(receipts).map(receipt => (
          <Flex key={receipt.artifactId} vertical gap="small">
            <Typography.Text strong style={{ overflowWrap: "anywhere" }}>{receipt.filename}</Typography.Text>
            <Typography.Text>
              {describe(receipt.bytes)} 字节
              {Number.isSafeInteger(receipt.matchedRows) && <> · 匹配 {describe(receipt.matchedRows)} 行</>}
              {Number.isSafeInteger(receipt.exportedRows) && <> · 导出 {describe(receipt.exportedRows)} 行</>}
            </Typography.Text>
            <Typography.Text copyable={{ text: receipt.artifactId }}>导出文件编号 {receipt.artifactId}</Typography.Text>
            <Typography.Text copyable={{ text: receipt.sha256 }} style={{ overflowWrap: "anywhere" }}>SHA-256 {receipt.sha256}</Typography.Text>
            <div><Button loading={busy === "download"} disabled={Boolean(busy) || !mode}
              onClick={() => download(receipt.artifactId, receipt)}>{labels[receipt.kind].download}</Button></div>
          </Flex>
        ))}
        {mode && <Flex vertical gap="small">
          <label htmlFor="existing-export-artifact">已生成的导出文件编号</label>
          <Flex gap="small" wrap>
            <Input id="existing-export-artifact" value={artifactId} maxLength={36}
              style={{ flex: "1 0 12em" }} disabled={Boolean(busy)} onChange={event => setArtifactId(event.target.value)} />
            <Button loading={busy === "download"} disabled={Boolean(busy) || !validArtifactId(artifactId.trim())}
              onClick={() => download(artifactId)}>按编号下载</Button>
          </Flex>
        </Flex>}
        {write && <>
          <Divider titlePlacement="start">恢复批次包</Divider>
          <label htmlFor="restore-batch-package">选择批次包（ZIP）</label>
          <input id="restore-batch-package" type="file" accept=".zip,application/zip" disabled={Boolean(busy)}
            onChange={event => { setRestoring(event.currentTarget.files?.[0] ?? null); event.currentTarget.value = ""; }} />
          {restoring && <Typography.Text>{restoring.name}</Typography.Text>}
          <div><Button loading={busy === "restore"} disabled={Boolean(busy) || !restoring}
            onClick={restore}>确认恢复为未归属</Button></div>
        </>}
        {notice && <Alert title={notice.title} description={notice.detail} type={notice.type} showIcon />}
      </Flex>
    </Modal>
  );
}
