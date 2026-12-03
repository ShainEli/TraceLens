import { useEffect, useRef, useState } from "react";
import { Alert, Button, Descriptions, Drawer, Empty, Flex, Spin, Typography } from "antd";
import { LocateLink } from "./Pivot.jsx";
import { locateHref } from "./investigation.js";
import { crossFeatures, crossModuleLabels, evidenceDisplayPath, sameCrossReference, validCrossReference } from "./cross.js";

const reasons = {
  corrupt: "证据损坏或无法校验",
  missing: "未找到关联证据文件",
  unavailable: "采集数据未提供可定位的证据来源",
  unregistered: "该记录没有登记证据来源",
  empty: "证据已采集，记录为空",
};

export function useCrossMode(api, enabled) {
  const [policy, setPolicy] = useState(/** @type {ReturnType<typeof crossFeatures>} */ (null));
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    const request = new AbortController();
    setPolicy(null);
    setError("");
    api.crossMode(request.signal).then(data => {
      if (request.signal.aborted) return;
      const features = crossFeatures(data);
      if (!features) throw new Error("服务未返回有效的阶段 4 状态");
      setPolicy(features);
    }).catch(failure => {
      if (!request.signal.aborted) setError(failure.message);
    });
    return () => request.abort();
  }, [api, enabled, reload]);
  return { policy, error, retry: () => setReload(value => value + 1) };
}

export function CrossModeNotice({ policy, error, retry }) {
  if (error) return <Alert type="error" title="无法读取跨模块试点状态" description={error} showIcon
    action={<Button onClick={retry}>重试</Button>} />;
  if (!policy) return <Spin description="正在检查跨模块试点" />;
  return policy.compatibility ? <Alert type="info" showIcon title="当前由兼容工作台提供跨模块读取" /> : null;
}

export function useCrossEvidence() {
  const [selection, setSelection] = useState(null);
  const marker = useRef(null);
  const trigger = useRef(null);
  useEffect(() => {
    const closeFromHistory = () => {
      if (!marker.current) return;
      marker.current = null;
      setSelection(null);
    };
    window.addEventListener("popstate", closeFromHistory);
    return () => window.removeEventListener("popstate", closeFromHistory);
  }, []);

  function open(reference, event) {
    if (!validCrossReference(reference) || marker.current) return;
    trigger.current = event?.currentTarget;
    marker.current = "cross-evidence";
    history.pushState({ ...history.state, traceLensCrossView: marker.current }, "", location.href);
    setSelection({ source: reference, target: reference });
  }

  function close() {
    if (marker.current && history.state?.traceLensCrossView === marker.current) {
      history.back();
    } else {
      marker.current = null;
      setSelection(null);
    }
  }

  function focusResult(opened) {
    if (!opened && trigger.current?.isConnected) trigger.current.focus();
  }

  return { selection, open, close, focusResult };
}

export function CrossEvidenceDrawer({ api, selection, close, focusResult }) {
  const [state, setState] = useState(null);
  useEffect(() => {
    if (!selection) return;
    const request = new AbortController();
    setState(null);
    api.command("cross_evidence_open", selection, request.signal).then(data => {
      if (request.signal.aborted) return;
      if (!sameCrossReference(data?.target, selection.target) || !data.event
          || typeof data.event !== "object" || Array.isArray(data.event)) {
        throw new Error("服务未返回所选事件的完整详情");
      }
      setState({ data, selection });
    }).catch(failure => {
      if (!request.signal.aborted) {
        setState({
          selection,
          error: failure.status === 403 || failure.status === 404
            ? "证据不存在或当前账户无权访问" : "无法打开所选事件",
        });
      }
    });
    return () => request.abort();
  }, [api, selection]);

  const visible = state?.selection === selection ? state : null;
  const response = visible?.data;
  const target = response?.target;
  const evidence = response?.evidence;
  const display = value => <Typography.Text style={{ overflowWrap: "anywhere" }}>{value || "—"}</Typography.Text>;
  // “在批次中定位”：抽屉里看的是单条事件，跳到所属批次的事件查询并带上下文继续调查。
  const event = response?.event ?? {};
  const locate = validCrossReference(target) ? locateHref({
    module: target.module, batchId: target.batchId, kind: target.kind, table: target.table, id: target.id,
    time: event.time, ip: event.ip ?? event.actor, user: event.user,
  }) : null;
  return (
    <Drawer title="事件与原始证据" size="large" open={Boolean(selection)} onClose={close}
      afterOpenChange={focusResult} extra={<Flex gap={4}>
        {locate && <LocateLink href={locate} />}
        <Button onClick={close}>返回结果</Button>
      </Flex>}>
      {visible?.error ? <Alert title={visible.error} type="error" showIcon /> : !response ?
        <Spin description="正在打开所选事件" /> : <>
          <Descriptions column={1} items={[
            { key: "module", label: "模块", children: crossModuleLabels[target.module] },
            { key: "batch", label: "批次 ID", children: display(target.batchId) },
            { key: "row", label: "记录 ID", children: display(String(target.id)) },
            ...(target.table ? [{ key: "table", label: "数据表", children: display(target.table) }] : []),
          ]} />
          <Typography.Title level={4}>事件详情</Typography.Title>
          <pre aria-label="事件字段" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
            {JSON.stringify(response.event, null, 2)}
          </pre>
          <Typography.Title level={4}>证据参考</Typography.Title>
          {evidence?.available ? <Descriptions column={1} items={[
            { key: "path", label: "证据相对路径", children: display(evidenceDisplayPath(evidence.sourcePath)) },
            { key: "hash", label: "SHA-256", children: display(/^[a-f\d]{64}$/i.test(evidence.sha256) ? evidence.sha256 : "") },
            { key: "size", label: "大小（字节）", children: Number.isSafeInteger(evidence.size) && evidence.size >= 0 ? evidence.size : "—" },
          ]} /> : <Empty description={reasons[evidence?.reason] || "该记录暂无可用证据"} />}
        </>}
    </Drawer>
  );
}
