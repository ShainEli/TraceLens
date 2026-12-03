import { Result, Tabs } from 'antd';
import { PageContainer } from '@ant-design/pro-components';
import { useSearchParams } from '@umijs/max';
import { settingsTab } from '../settingsApi.js';
import { useWorkbenchSession } from '../useWorkbenchSession';
import SettingsUsers from '../SettingsUsers.jsx';
import SettingsMiddleware from '../SettingsMiddleware.jsx';
import SettingsTraceRules from '../SettingsTraceRules.jsx';
import SettingsModels from '../SettingsModels.jsx';
import SettingsIntegrations from '../SettingsIntegrations.jsx';

export default function SettingsPage() {
  const { api, role, token } = useWorkbenchSession('settings');
  const [searchParams, setSearchParams] = useSearchParams();
  const active = settingsTab(searchParams.get('tab'));
  if (!token) return null;
  if (role !== 'admin') return <Result status="403" title="仅管理员可访问设置" subTitle="设置读取与修改均由服务端进行管理员校验。" />;
  return <PageContainer title="设置" subTitle="统一管理用户权限、解析与溯源规则、模型平台、威胁情报和运行策略">
    <Tabs activeKey={active} onChange={key => setSearchParams({ tab: key })} items={[
      { key: 'users', label: '用户与审计', children: <SettingsUsers api={api} /> },
      { key: 'middleware', label: '中间件解析规则', children: <SettingsMiddleware api={api} /> },
      { key: 'trace', label: '溯源与检测规则', children: <SettingsTraceRules api={api} /> },
      { key: 'models', label: '模型平台', children: <SettingsModels api={api} /> },
      { key: 'integrations', label: '威胁情报与运行策略', children: <SettingsIntegrations api={api} /> },
    ]} />
  </PageContainer>;
}
