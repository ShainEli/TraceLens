import { useEffect, useState } from "react";
import { Alert, Button, Flex, Spin, Tabs } from "antd";
import { PageContainer } from "@ant-design/pro-components";
import { EntityPanel, TracePanel } from "../CollabAnalysis.jsx";
import CustomersPanel from "../CollabCustomers.jsx";
import IOCPanel from "../CollabIOC.jsx";
import NotesPanel from "../CollabNotes.jsx";
import ReportsPanel from "../CollabReports.jsx";
import { canWrite } from "../CollabSupport.jsx";
import { collabFeatures } from "../collab.js";
import { useWorkbenchSession } from "../useWorkbenchSession";

export default function CollaborationPage() {
  const { api, role, token } = useWorkbenchSession("collaboration");
  const [mode, setMode] = useState(null);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);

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
  return <PageContainer title="调查与协作">
    <Flex vertical gap="middle">
      {error ? <Alert type="error" title={error} showIcon action={<Button onClick={() => {
        setError("");
        setRetry(value => value + 1);
      }}>重试</Button>} /> : !mode && <Spin description="正在检查协作试点" />}
      {mode && <>
        {!mode.writable && <Alert type="info" title="兼容工作台当前仅提供读取" showIcon />}
        <Tabs items={[
          { key: "entity", label: "实体档案", children: <EntityPanel api={api} /> },
          { key: "trace", label: "本地溯源", children: <TracePanel api={api} /> },
          ...(mode.collaboration ? [
            { key: "customers", label: "客户与关联图", children: <CustomersPanel api={api} admin={writable && role === "admin"} /> },
            { key: "notes", label: "应急笔记", children: <NotesPanel api={api} writable={writable} /> },
            { key: "ioc", label: "IOC", children: <IOCPanel api={api} writable={writable} /> },
          ] : []),
          ...(mode.reports ? [
            { key: "reports", label: "报告中心", children: <ReportsPanel api={api} writable={writable} /> },
          ] : []),
        ]} />
      </>}
    </Flex>
  </PageContainer>;
}
