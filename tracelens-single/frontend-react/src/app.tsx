import { BulbOutlined } from '@ant-design/icons';
import type { RunTimeLayoutConfig } from '@umijs/max';
import { Link } from '@umijs/max';
import { Button, ConfigProvider, theme as antdTheme } from 'antd';
import { useSyncExternalStore } from 'react';
import defaultSettings from '../config/defaultSettings';
import ContextMenu from './ContextMenu.jsx';
import { base } from './session.js';
import { getTheme, subscribeTheme, toggleTheme } from './theme.js';

export async function getInitialState() {
  return {};
}

// 全局包装：明暗主题（antd 算法）+ U1 右键 Pivot 菜单单例。
function ThemeRoot({ children }: { children: React.ReactNode }) {
  const mode = useSyncExternalStore(subscribeTheme, getTheme);
  return (
    <ConfigProvider theme={{ algorithm: mode === 'dark' ? antdTheme.darkAlgorithm : antdTheme.defaultAlgorithm }}>
      {children}
      <ContextMenu />
    </ConfigProvider>
  );
}

export function rootContainer(container: React.ReactNode) {
  return <ThemeRoot>{container}</ThemeRoot>;
}

function ThemeToggle() {
  const mode = useSyncExternalStore(subscribeTheme, getTheme);
  return (
    <Button key="theme" type="text" aria-label="切换明暗主题" icon={<BulbOutlined />}
      onClick={toggleTheme}>{mode === 'dark' ? '浅色' : '深色'}</Button>
  );
}

export const layout: RunTimeLayoutConfig = () => ({
  ...defaultSettings,
  menuItemRender: (item, dom) => item.path ? <Link to={item.path}>{dom}</Link> : dom,
  actionsRender: () => [
    <ThemeToggle key="theme" />,
  ],
  bgLayoutImgList: [
    { src: base + 'pro-assets/layout-side.webp', left: 85, bottom: 100, height: '303px' },
    { src: base + 'pro-assets/layout-side.webp', bottom: -68, right: -45, height: '303px' },
    { src: base + 'pro-assets/layout-bottom.webp', bottom: 0, left: 0, width: '331px' },
  ],
});
