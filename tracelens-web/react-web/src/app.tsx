import { LogoutOutlined } from '@ant-design/icons';
import type { RunTimeLayoutConfig } from '@umijs/max';
import { Link } from '@umijs/max';
import { Button, Tag } from 'antd';
import defaultSettings from '../config/defaultSettings';
import { PivotMenu } from './Pivot.jsx';
import { base, goToLogin, readSession, writeSession } from './session.js';

const roles: Record<string, string> = { admin: '管理员', responder: '响应人员', viewer: '只读用户' };

export async function getInitialState() {
  return { role: readSession().role };
}

// 全局包装：右键 Pivot 菜单单例，与各页面的行内操作共用一份动作定义。
function InvestigationRoot({ children }: { children: React.ReactNode }) {
  return (
    <>
      {children}
      <PivotMenu />
    </>
  );
}

export function rootContainer(container: React.ReactNode) {
  return <InvestigationRoot>{container}</InvestigationRoot>;
}

export const layout: RunTimeLayoutConfig = ({ initialState }) => ({
  ...defaultSettings,
  menuItemRender: (item, dom) => {
    if (item.path === '/settings' && initialState?.role !== 'admin') return null;
    return item.path ? <Link to={item.path}>{dom}</Link> : dom;
  },
  onPageChange: () => {
    if (!readSession().token) goToLogin();
  },
  actionsRender: () => [
    <Tag key="role">{roles[initialState?.role ?? 'viewer'] || roles.viewer}</Tag>,
    <Button key="logout" aria-label="退出登录" type="text" icon={<LogoutOutlined />} onClick={() => {
      writeSession(null);
      goToLogin(false, false);
    }}>退出登录</Button>,
  ],
  bgLayoutImgList: [
    { src: base + 'pro-assets/layout-side.webp', left: 85, bottom: 100, height: '303px' },
    { src: base + 'pro-assets/layout-side.webp', bottom: -68, right: -45, height: '303px' },
    { src: base + 'pro-assets/layout-bottom.webp', bottom: 0, left: 0, width: '331px' },
  ],
});
