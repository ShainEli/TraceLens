import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { history } from "@umijs/max";
import { LinkOutlined } from "@ant-design/icons";
import { Button, Dropdown, Popover, Typography } from "antd";
import { createStyles } from "antd-style";
import { kindOf } from "./investigation.js";
import { copyText, pivotActions } from "./pivot.js";
import { pilotCollab, pilotCross } from "./session.js";

// 右键 Pivot 菜单（外部 store，PivotMenu 单例经 app.tsx rootContainer 挂载）。
// 行内可点击触发器与右键菜单共用 pivotActions 这一份动作定义。
let menu = { open: false, x: 0, y: 0, context: null };
const listeners = new Set();

function emit() {
  listeners.forEach((listener) => listener());
}

function closePivotMenu() {
  if (!menu.open) return;
  menu = { ...menu, open: false };
  emit();
}

export function openPivotMenu(event, context) {
  event.preventDefault();
  event.stopPropagation();
  menu = {
    open: true,
    x: Math.min(event.clientX, window.innerWidth - 40),
    y: Math.min(event.clientY, window.innerHeight - 40),
    context,
  };
  emit();
}

const features = { search: pilotCross, timeline: pilotCross, collaboration: pilotCollab };

function menuItems(actions) {
  return actions.map(({ key, label, href, run }) => ({
    key,
    label,
    onClick: (info) => {
      closePivotMenu();
      if (!href) run();
      else if (info?.domEvent?.metaKey || info?.domEvent?.ctrlKey) window.open(href, "_blank", "noopener");
      else history.push(href);
    },
  }));
}

const useStyles = createStyles(({ css, token }) => ({
  value: css`
    display: block; max-width: 100%; height: auto; padding: 0; line-height: inherit; font-size: inherit;
    text-align: start; white-space: nowrap;
    > span { display: block; overflow: hidden; text-overflow: ellipsis; }
  `,
  header: css`
    max-width: 260px; padding: 5px 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    color: ${token.colorTextSecondary}; font-size: 12px; border-bottom: 1px solid ${token.colorSplit};
  `,
  focus: css`
    > td { background: ${token.colorWarningBg} !important; }
  `,
}));

/** 命中行高亮：focus 为链接带入的记录 ID，idOf 取行的记录 ID。 */
export function useFocusRowClass(focus, idOf = (row) => row.id) {
  const { styles } = useStyles();
  return (row) => (focus != null && String(idOf(row)) === focus ? styles.focus : "");
}

/** 定位落地后把高亮行滚到视野中央，只做一次（结果到达之后）。 */
export function useFocusRowScroll(focus, ready) {
  const done = useRef(false);

  useEffect(() => {
    if (!focus || !ready || done.current) return;
    const row = document.querySelector(`tr[data-row-key="${CSS.escape(focus)}"]`);
    if (!row) return;
    row.scrollIntoView({ block: "center" });
    done.current = true;
  }, [focus, ready]);
}

export function PivotMenu() {
  const state = useSyncExternalStore((listener) => {
    listeners.add(listener);
    return () => listeners.delete(listener);
  }, () => menu);
  const { styles } = useStyles();

  useEffect(() => {
    // 在未接入 Pivot 的区域右键或点击：收起菜单，交还浏览器默认行为。
    const onContextMenu = (event) => {
      if (!event.defaultPrevented) closePivotMenu();
    };
    document.addEventListener("contextmenu", onContextMenu);
    return () => document.removeEventListener("contextmenu", onContextMenu);
  }, []);

  const context = state.context;
  const actions = context ? pivotActions({ ...context, features }) : [];
  return (
    <Dropdown
      open={state.open}
      trigger={[]}
      placement="bottomLeft"
      onOpenChange={(open) => {
        if (!open) closePivotMenu();
      }}
      menu={{ items: menuItems(actions), selectable: false }}
      popupRender={(origin) => (
        <>
          {context?.value && <div className={styles.header} title={context.value}>{context.value}</div>}
          {origin}
        </>
      )}
    >
      <span style={{ position: "fixed", left: state.x, top: state.y, width: 1, height: 1 }} />
    </Dropdown>
  );
}

/** 行内可点击的主体值：点开动作菜单，右键打开同一份菜单。 */
export function Pivot({ value, kind = kindOf(value), module, batch, anchor, onFilter, onSlice }) {
  const { styles } = useStyles();
  const context = { value, kind, module, batch, anchor, onFilter, onSlice };
  if (typeof value !== "string" || !value.trim()) return <>—</>;
  const items = menuItems(pivotActions({ ...context, features }));
  return (
    <Dropdown trigger={["click"]} menu={{ items, selectable: false }}>
      <Button
        type="link"
        size="small"
        className={styles.value}
        title={value}
        aria-label={`操作 ${value}`}
        onContextMenu={(event) => openPivotMenu(event, context)}
      >
        {value}
      </Button>
    </Dropdown>
  );
}

/** 把表格列的主体单元格换成 Pivot。value/kind/context 可为取值函数（按行计算）。 */
export function pivotColumn(column, kind, context, value) {
  const { render: _render, ...rest } = column;
  const read = value ?? ((row) => row[column.dataIndex]);
  const resolve = (input, row) => (typeof input === "function" ? input(row) : input);
  return {
    ...rest,
    render: (_, row) => {
      const text = read(row);
      return <Pivot value={text} kind={resolve(kind, text) ?? kindOf(text)} {...resolve(context, row)} />;
    },
  };
}

/** 表格行级右键兜底：点在非主体单元格上时，按行的首要主体打开菜单。contextOf 返回 null 则交还浏览器默认行为。 */
export function rowPivot(contextOf) {
  return {
    onContextMenu: (event) => {
      const context = contextOf();
      if (context) openPivotMenu(event, context);
    },
  };
}

/** “在批次中定位”等站内跳转：走前端路由，浏览器后退可回到来源页。 */
export function LocateLink({ href, children = "在批次中定位" }) {
  return href ? (
    <Button type="link" size="small" style={{ padding: 0 }} onClick={() => history.push(href)}>{children}</Button>
  ) : null;
}

/** 复制当前调查链接：地址栏已与现场同步，失败时给出可手动复制的链接。 */
export function CopyInvestigationLink() {
  const [status, setStatus] = useState("idle");
  const timer = useRef(null);

  useEffect(() => () => clearTimeout(timer.current), []);

  useEffect(() => {
    if (status !== "copied") return undefined;
    timer.current = setTimeout(() => setStatus("idle"), 2000);
    return () => clearTimeout(timer.current);
  }, [status]);

  const href = `${location.origin}${location.pathname}${location.search}`;
  async function copy() {
    setStatus((await copyText(href)) ? "copied" : "manual");
  }

  return (
    <Popover
      open={status === "manual"}
      onOpenChange={(open) => {
        if (!open) setStatus("idle");
      }}
      trigger="click"
      content={<Typography.Text copyable={{ text: href }} style={{ overflowWrap: "anywhere" }}>{href}</Typography.Text>}
    >
      <Button icon={<LinkOutlined />} aria-label="复制调查链接" onClick={copy}>
        {status === "copied" ? "链接已复制" : "复制调查链接"}
      </Button>
    </Popover>
  );
}
