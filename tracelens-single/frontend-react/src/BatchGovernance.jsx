import { useEffect, useRef, useState } from "react";
import { Alert, Button, Flex, Input, Modal, Spin, Tag, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";

const riskLabels = { none: "无命中", low: "低", mid: "中", high: "高" };

export function createGovernanceRequestId() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

function HealthResult({ result }) {
  if (result.status === "unavailable") {
    return <Alert type="warning" showIcon title="此批次缺少导入诊断" />;
  }
  if (result.status === "corrupt") {
    return <Alert type="error" showIcon title="无法读取此批次的导入诊断" />;
  }
  if (result.ok && !result.signals.length) {
    return <Alert type="success" showIcon title="未发现导入健康信号" />;
  }
  return (
    <ul aria-label="批次健康信号">
      {result.signals.map(({ kind, file, count, detail }, index) => (
        <li key={`${kind}:${file}:${index}`}>
          <strong>{kind}</strong>{file && <> · {file}</>}{Number.isFinite(count) && <> · {count}</>}
          {detail && <> · {detail}</>}
        </li>
      ))}
    </ul>
  );
}

export default function BatchGovernance({ api, module, batch, role, onChanged, onDelete }) {
  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState("");
  const [reload, setReload] = useState(0);
  const [draft, setDraft] = useState(null);
  const [busy, setBusy] = useState("");
  const [message, setMessage] = useState(null);
  const [showDelete, setShowDelete] = useState(false);
  const mutation = useRef(null);
  const attempts = useRef(new Map());
  const riskOverride = useRef(null);
  const { id: batchId } = batch;
  const remark = draft ?? batch.remark ?? "";
  const writable = health && health.governance !== "read-only" && ["admin", "responder"].includes(role);
  const risk = riskOverride.current && riskOverride.current.revision === batch.governanceRevision
    ? riskOverride.current.risk : batch.risk;
  const riskLabel = riskLabels[risk?.level] || "未评估";

  useEffect(() => {
    const request = new AbortController();
    setHealth(null);
    setHealthError("");
    api.command("batch_health", { module, batchId }, request.signal).then(result => {
      if (request.signal.aborted) return;
      if (!["ready", "unavailable", "corrupt"].includes(result?.status) || !Array.isArray(result.signals)) {
        throw new Error("服务返回的健康度结果无效");
      }
      setHealth(result);
    }).catch(error => {
      if (!request.signal.aborted) setHealthError(error.message);
    });
    return () => request.abort();
  }, [api, batchId, module, reload]);

  async function run(command, fields, success) {
    if (mutation.current) return;
    setBusy(command);
    setMessage(null);
    const signature = JSON.stringify([command, fields]);
    const requestId = attempts.current.get(signature) || createGovernanceRequestId();
    attempts.current.set(signature, requestId);
    mutation.current = requestId;
    try {
      const result = await api.command(command, { ...fields, requestId });
      success(result, requestId);
      attempts.current.delete(signature);
    } catch (error) {
      if (error.status >= 400 && error.status < 500 && ![408, 429].includes(error.status)) {
        attempts.current.delete(signature);
      }
      setMessage({ type: "error", title: error.message });
    } finally {
      mutation.current = null;
      setBusy("");
    }
  }

  function saveRemark() {
    run("batch_set_remark", { module, batchId, remark }, () => {
      setMessage({ type: "success", title: "备注已保存" });
      onChanged().then(() => setDraft(current => current === remark ? null : current));
    });
  }

  function rescan() {
    run("risk_rescan", { module, batchId }, result => {
      if (!result?.risk || !Object.hasOwn(riskLabels, result.risk.level)) {
        throw new Error("服务未确认风险重跑结果");
      }
      riskOverride.current = { risk: result.risk, revision: batch.governanceRevision };
      setMessage({ type: "success", title: "风险重跑已完成" });
      setReload(value => value + 1);
      onChanged();
    });
  }

  const deleteCommand = `${module}_delete_batch`;
  const deleteBatch = () => run(deleteCommand, { file: batchId }, (result, requestId) => {
    if (!["deleted", "pending"].includes(result?.state)) throw new Error("服务未确认删除状态");
    setShowDelete(false);
    onDelete({ batchId, name: batch.name || batch.fileName || batchId, requestId, state: result.state });
  });

  return (
    <ProCard title="批次治理" extra={<Button size="small" onClick={() => setReload(value => value + 1)} disabled={Boolean(busy)}>刷新健康度</Button>}>
      <Flex vertical gap="middle">
        {healthError ? <Alert type="error" showIcon title="健康度读取失败" description={healthError} /> :
          !health ? <Spin description="正在读取健康度" /> : <HealthResult result={health} />}
        {health?.governance === "read-only" && <Alert type="info" showIcon title="回退期间批次治理仅供查看" />}
        <Flex align="center" gap="small" wrap>
          <Typography.Text>风险等级</Typography.Text>
          <Tag color={risk?.level === "high" ? "error" : risk?.level === "mid" ? "warning" : "default"}>{riskLabel}</Tag>
          {writable && <Button onClick={rescan} loading={busy === "risk_rescan"} disabled={Boolean(busy)}>重跑风险</Button>}
        </Flex>
        <Flex vertical gap="small">
          <label htmlFor="governance-remark"><Typography.Text strong>批次备注</Typography.Text></label>
          {writable ? (
            <>
              <Input.TextArea id="governance-remark" value={remark} maxLength={1000} showCount
                autoSize={{ minRows: 2, maxRows: 5 }} disabled={Boolean(busy)}
                onChange={event => setDraft(event.target.value)} />
              <div><Button onClick={saveRemark} loading={busy === "batch_set_remark"}
                disabled={Boolean(busy) || remark === (batch.remark ?? "")}>保存备注</Button></div>
            </>
          ) : <Typography.Text id="governance-remark" style={{ whiteSpace: "pre-wrap" }}>{batch.remark || "暂无备注"}</Typography.Text>}
        </Flex>
        {message && <Alert type={message.type} title={message.title} showIcon />}
        {writable && health.deletionEnabled !== false && (
          <div><Button danger disabled={Boolean(busy)} onClick={() => { setMessage(null); setShowDelete(true); }}>删除批次</Button></div>
        )}
      </Flex>
      <Modal title="删除批次" open={showDelete} okText="确认删除" cancelText="取消"
        okButtonProps={{ danger: true }} confirmLoading={busy === deleteCommand}
        closable={!busy} keyboard={!busy} mask={{ closable: !busy }} cancelButtonProps={{ disabled: Boolean(busy) }}
        onOk={deleteBatch} onCancel={() => !busy && setShowDelete(false)}>
        <Typography.Paragraph>确认从工作台移除「{batch.name || batch.fileName || batchId}」？上传原件、可恢复归档和旧 SQLite 证据将保全。</Typography.Paragraph>
        {message?.type === "error" && <Alert type="error" showIcon title={message.title} />}
      </Modal>
    </ProCard>
  );
}
