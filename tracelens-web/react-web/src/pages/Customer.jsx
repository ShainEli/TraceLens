import { useEffect, useState } from "react";
import { Alert, Button, Flex, Spin } from "antd";
import { PageContainer } from "@ant-design/pro-components";
import CustomerSession from "../CustomerSession.jsx";
import { canWrite } from "../CollabSupport.jsx";
import { customerAnalysisPolicy } from "../customerAnalysis.js";
import { useWorkbenchSession } from "../useWorkbenchSession";

export default function CustomerPage() {
  const { api, role, token } = useWorkbenchSession("customer");
  const [policy, setPolicy] = useState(null);
  const [error, setError] = useState("");
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    if (!token || !api.customerMode) return;
    const request = new AbortController();
    const load = async () => {
      try {
        const next = customerAnalysisPolicy(await api.customerMode(request.signal));
        if (!next) throw new Error("服务未返回有效的客户多主机试点状态");
        if (!request.signal.aborted) setPolicy(next);
      } catch (failure) {
        if (!request.signal.aborted) setError(failure.message);
      }
    };
    void load();
    return () => request.abort();
  }, [api, token, retry]);

  if (!token) return null;
  if (!api.customerMode) return <PageContainer title="客户多主机会话">
    <Alert type="error" showIcon title="当前构建未启用客户多主机试点" />
  </PageContainer>;
  const writable = Boolean(policy?.writable) && canWrite(role);
  return <PageContainer title="客户多主机会话">
    <Flex vertical gap="middle">
      {error ? <Alert type="error" title={error} showIcon action={<Button onClick={() => {
        setError("");
        setRetry(value => value + 1);
      }}>重试</Button>} /> : !policy && <Spin description="正在检查客户多主机试点" />}
      {policy && <>
        {!policy.writable && <Alert type="info" title="兼容工作台当前仅提供读取" showIcon />}
        <CustomerSession api={api} canRun={writable} admin={writable && role === "admin"} compatibility={!policy.writable} />
      </>}
    </Flex>
  </PageContainer>;
}