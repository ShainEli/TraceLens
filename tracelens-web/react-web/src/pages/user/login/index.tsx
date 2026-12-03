import { ArrowLeftOutlined, LockOutlined, UserOutlined } from '@ant-design/icons';
import { LoginForm, ProFormText } from '@ant-design/pro-components';
import { Alert, Button } from 'antd';
import { createStyles } from 'antd-style';
import { useEffect, useState } from 'react';
import Settings from '../../../../config/defaultSettings';
import { login, TOKEN_KEY } from '../../../api';
import { base, goToWorkbench, legacyLink, pilot, readSession, returnTarget, workbenchModule, workbenchModules, writeSession } from '../../../session';

const useStyles = createStyles(() => ({
  container: {
    display: 'flex',
    flexDirection: 'column',
    height: '100vh',
    overflow: 'auto',
    backgroundImage: `url('${base}pro-assets/login-background.png')`,
    backgroundSize: '100% 100%',
  },
}));

export default function Login() {
  const { styles } = useStyles();
  const [error, setError] = useState('');
  const params = new URLSearchParams(location.search);
  const expired = params.get('expired') === '1';
  const module = workbenchModule();
  const { label, title } = workbenchModules[module];

  // 带着调查链接（含筛选条件）被送到登录页时，登录后回到原链接。
  function leave() {
    const target = returnTarget(params);
    if (target) location.replace(target);
    else goToWorkbench();
  }

  useEffect(() => {
    function redirectIfLoggedIn() {
      if (readSession().token) leave();
    }
    redirectIfLoggedIn();
    function onStorage(event: StorageEvent) {
      if (event.key === TOKEN_KEY) redirectIfLoggedIn();
    }
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  return (
    <main className={styles.container}>
      <div style={{ flex: '1', padding: '32px 0' }}>
        <LoginForm<{ username: string; password: string }>
          contentStyle={{ minWidth: 280, maxWidth: '75vw' }}
          logo={<img alt="Ant Design Pro" src={Settings.logo as string} />}
          title="TraceLens"
          subTitle={title}
          submitter={{ searchConfig: { submitText: '登录' }, submitButtonProps: { 'aria-label': '登录' } }}
          onFinish={async ({ username, password }) => {
            setError('');
            try {
              writeSession(await login(username.trim(), password));
              leave();
              return true;
            } catch (failure) {
              setError(failure instanceof Error ? failure.message : '登录失败，请重试');
              return false;
            }
          }}
        >
          {(error || expired) && <Alert style={{ marginBottom: 24 }} showIcon type={error ? 'error' : 'warning'} title={error || '登录已失效，请重新登录'} />}
          <ProFormText name="username" fieldProps={{ 'aria-label': '用户名', autoComplete: 'username', size: 'large', prefix: <UserOutlined /> }}
            placeholder="用户名" rules={[{ required: true, whitespace: true, message: '请输入用户名' }]} />
          <ProFormText.Password name="password" fieldProps={{ 'aria-label': '口令', autoComplete: 'current-password', size: 'large', prefix: <LockOutlined /> }}
            placeholder="口令" rules={[{ required: true, message: '请输入口令' }]} />
          {!pilot && <Button type="link" icon={<ArrowLeftOutlined />} href={legacyLink(module, params.get('batch'))}>返回经典 {label} 页面</Button>}
        </LoginForm>
      </div>
    </main>
  );
}
