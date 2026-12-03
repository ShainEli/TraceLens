import { useEffect, useState } from "react";
import { Alert, Button, Flex, Spin, Tabs } from "antd";
import { PageContainer } from "@ant-design/pro-components";
import { EntityPanel, TracePanel } from "../CollabAnalysis.jsx";
import CustomersPanel from "../CollabCustomers.jsx";
import IOCPanel from "../CollabIOC.jsx";
import NotesPanel from "../CollabNotes.jsx";
import ReportsPanel from "../CollabReports.jsx";
import { canWrite } from "../CollabSupport.jsx";
import { CopyInvestigationLink } from "../Pivot.jsx";
import { SavedViewsMenu, ViewsManager } from "../SavedViews.jsx";
import { collabFeatures } from "../collab.js";
import { COLLAB_KEYS, collabParams, collabPreset, normalizeCollabState } from "../investigation.js";
import { useWorkbenchSession } from "../useWorkbenchSession";
import { useInvestigationState } from "../useInvestigationState.js";

export default function CollaborationPage() {
  const { api, role, token } = useWorkbenchSession("collaboration");
  const [mode, setMode] = useState(null);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);
  // 页签与三个目标面板的表单内容即调查现场：跳转链接只预填，不触发查询、研判或溯源。
  const [state, setState] = useInvestigationState({
    scope: "collaboration", fallback: {}, keys: COLLAB_KEYS,
    fromParams: collabPreset, toParams: collabParams, normalize: normalizeCollabState,
  });
  const patch = (key) => (updater) => setState((previous) => ({
    ...previous, [key]: typeof updater === "function" ? updater(previous[key]) : updater,
  }));

  useEffect(() => {
    if (!token) return;
    const request = new AbortController();
    const load = async () => {
      try {
        const features = collabFeatures(await api.crossMode(request.signal));
        if (!features) throw new Error("服务未返回有效的协作阶段状态");
        if (!request.signal.aborted) setMode(features);
      } catch (failure) {
        if (!request.signal.aborted) setError(failure.message);
      }
    };
    void load();
    return () => request.abort();
  }, [api, token, retry]);

  if (!token) return null;
  const writable = Boolean(mode?.writable) && canWrite(role);
  const available = ["entity", "trace",
    ...(mode?.collaboration ? ["customers", "notes", "ioc", "views"] : []),
    ...(mode?.reports ? ["reports"] : [])];
  // 当前构建或部署未开放的页签不落到现场里指定的位置。
  const active = available.includes(state.tab) ? state.tab : "entity";
  return <PageContainer title="调查与协作" extra={mode ? [<CopyInvestigationLink key="share" />, <SavedViewsMenu key="views" api={api} role={role} />] : undefined}>
    <Flex vertical gap="middle">
      {error ? <Alert type="error" title={error} showIcon action={<Button onClick={() => {
        setError("");
        setRetry(value => value + 1);
      }}>重试</Button>} /> : !mode && <Spin description="正在检查协作试点" />}
      {mode && <>
        {!mode.writable && <Alert type="info" title="兼容工作台当前仅提供读取" showIcon />}
        <Tabs activeKey={active} onChange={(tab) => setState((previous) => ({ ...previous, tab }))} items={[
          { key: "entity", label: "实体档案", children: <EntityPanel api={api} form={state.entity} setForm={patch("entity")} /> },
          { key: "trace", label: "本地溯源", children: <TracePanel api={api} form={state.trace} setForm={patch("trace")} /> },
          ...(mode.collaboration ? [
            { key: "customers", label: "客户与关联图", children: <CustomersPanel api={api} admin={writable && role === "admin"} /> },
            { key: "notes", label: "应急笔记", children: <NotesPanel api={api} writable={writable} /> },
            { key: "ioc", label: "IOC", children: <IOCPanel api={api} writable={writable} form={state.ioc} setForm={patch("ioc")} /> },
            { key: "views", label: "调查视图", children: <ViewsManager api={api} role={role} /> },
          ] : []),
          ...(mode.reports ? [
            { key: "reports", label: "报告中心", children: <ReportsPanel api={api} writable={writable} /> },
          ] : []),
        ]} />
      </>}
    </Flex>
  </PageContainer>;
}
