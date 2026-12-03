import { useEffect, useSyncExternalStore } from 'react';
import { history } from '@umijs/max';
import { closeCtx, getSnapshot, subscribe } from './contextmenu.js';

// U1 全局右键 Pivot 菜单（单例，经 app.tsx rootContainer 挂载）。
// 标准动作：过滤本批次 / 全局检索 / 实体档案 / IOC / 溯源锚点 / 超级时间线 / ±30 分钟 / 复制。
export default function ContextMenu() {
  const ctx = useSyncExternalStore(subscribe, getSnapshot);

  useEffect(() => {
    const onClick = () => closeCtx();
    const onEsc = (e) => { if (e.key === 'Escape') closeCtx(); };
    document.addEventListener('click', onClick);
    window.addEventListener('keydown', onEsc);
    return () => { document.removeEventListener('click', onClick); window.removeEventListener('keydown', onEsc); };
  }, []);

  if (!ctx.open) return null;

  const go = (pathname, query) => {
    closeCtx();
    history.push({ pathname, search: '?' + new URLSearchParams(query).toString() });
  };
  const copy = () => { navigator.clipboard?.writeText(ctx.value || '').catch(() => {}); closeCtx(); };

  const items = [];
  if (ctx.value && ctx.module && ctx.onFilter) items.push({ label: '过滤本批次', fn: () => { ctx.onFilter(ctx.value); closeCtx(); } });
  if (ctx.value) items.push({ label: '全局检索此值', fn: () => go('/search', { q: ctx.value }) });
  if (['ip', 'user', 'host'].includes(ctx.kind)) items.push({ label: '查看实体档案', fn: () => go('/entity', { kind: ctx.kind, q: ctx.value }) });
  if (['ip', 'domain', 'hash'].includes(ctx.kind)) items.push({ label: 'IOC 查询', fn: () => go('/ioc', { iocs: ctx.value }) });
  if (ctx.kind === 'ip' && ctx.batch) items.push({ label: '设为溯源锚点', fn: () => go('/trace', { anchor: String(ctx.anchor), module: ctx.module, batch: ctx.batch, ip: ctx.value }) });
  if (ctx.kind === 'ip') items.push({ label: '超级时间线此值', fn: () => go('/timeline', { ip: ctx.value }) });
  if (ctx.kind === 'user') items.push({ label: '超级时间线此值', fn: () => go('/timeline', { user: ctx.value }) });
  if (ctx.onSlice && ctx.anchor) items.push({ label: '前后 ±30 分钟', fn: () => { ctx.onSlice(ctx.anchor); closeCtx(); } });
  items.push({ label: '复制', fn: copy });

  return (
    <div
      onContextMenu={(e) => e.preventDefault()}
      style={{
        position: 'fixed', left: ctx.x, top: ctx.y, zIndex: 1000, minWidth: 180,
        background: 'var(--ctx-bg, #fff)', border: '1px solid rgba(128,128,128,.35)',
        borderRadius: 8, boxShadow: '0 6px 24px rgba(0,0,0,.35)', padding: 4, fontSize: 13,
      }}
    >
      {ctx.value && (
        <div style={{ padding: '4px 10px', color: '#888', fontSize: 12, maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {ctx.value}
        </div>
      )}
      {items.map((item, i) => (
        <div key={i} onClick={item.fn}
          style={{ padding: '6px 10px', borderRadius: 6, cursor: 'pointer' }}
          onMouseEnter={(e) => { e.currentTarget.style.background = 'rgba(128,128,128,.18)'; }}
          onMouseLeave={(e) => { e.currentTarget.style.background = 'transparent'; }}>
          {item.label}
        </div>
      ))}
    </div>
  );
}
