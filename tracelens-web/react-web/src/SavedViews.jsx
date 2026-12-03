import { useCallback, useEffect, useState } from "react";
import { history } from "@umijs/max";
import { App, Button, Dropdown, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { SaveOutlined, FolderOpenOutlined, LinkOutlined, DeleteOutlined, EditOutlined } from "@ant-design/icons";
import { captureTarget, viewTargetHref, viewShortLink, ownershipLabel } from "./views.js";
import { canWrite } from "./CollabSupport.jsx";

function newRequestId() {
  return crypto.randomUUID();
}

function useCustomers(api, enabled) {
  const [customers, setCustomers] = useState([]);
  useEffect(() => {
    if (!enabled) return undefined;
    const request = new AbortController();
    api.command("customer_list", {}, request.signal)
      .then((rows) => { if (!request.signal.aborted && Array.isArray(rows)) setCustomers(rows); })
      .catch(() => {});
    return () => request.abort();
  }, [api, enabled]);
  return customers;
}

// 保存当前视图的弹窗：名称 / 备注 / 归属（仅本人或某客户）。
function SaveDialog({ api, open, close, onSaved }) {
  const { message } = App.useApp();
  const [form] = Form.useForm();
  const [busy, setBusy] = useState(false);
  const customers = useCustomers(api, open);
  async function submit(values) {
    setBusy(true);
    try {
      const target = captureTarget();
      await api.command("view_save", {
        name: values.name.trim(), remark: values.remark?.trim() || "",
        customerId: values.customerId ?? null, path: target.path, query: target.query,
        requestId: newRequestId(),
      });
      message.success("视图已保存");
      form.resetFields();
      onSaved?.();
      close();
    } catch (error) {
      message.error(error.message || "保存视图失败");
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title="保存当前视图" open={open} onCancel={() => !busy && close()} footer={null} destroyOnClose>
      <Form form={form} layout="vertical" onFinish={submit} initialValues={{ customerId: null }}>
        <Form.Item name="name" label="名称" rules={[{ required: true, whitespace: true, message: "请输入视图名称" }]}>
          <Input aria-label="视图名称" maxLength={150} placeholder="例如：中间件 Webshell 排查" />
        </Form.Item>
        <Form.Item name="remark" label="备注">
          <Input.TextArea aria-label="视图备注" maxLength={500} autoSize={{ minRows: 2, maxRows: 4 }} />
        </Form.Item>
        <Form.Item name="customerId" label="归属">
          <Select aria-label="视图归属" options={[{ value: null, label: "仅本人" },
            ...customers.map((c) => ({ value: c.id, label: c.name }))]} />
        </Form.Item>
        <Button type="primary" htmlType="submit" loading={busy} aria-label="保存视图">保存视图</Button>
      </Form>
    </Modal>
  );
}

// 页头入口：保存当前视图 + 打开已保存视图。
export function SavedViewsMenu({ api, role }) {
  const { message } = App.useApp();
  const [views, setViews] = useState([]);
  const [saveOpen, setSaveOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const writable = canWrite(role);

  const load = useCallback(() => {
    const request = new AbortController();
    setLoading(true);
    api.command("view_list", {}, request.signal)
      .then((rows) => { if (!request.signal.aborted && Array.isArray(rows)) setViews(rows); })
      .catch(() => {})
      .finally(() => { if (!request.signal.aborted) setLoading(false); });
    return () => request.abort();
  }, [api]);

  function open(view) {
    const href = viewTargetHref(view);
    if (href) history.push(href);
  }
  async function copyLink(view) {
    const link = location.origin + viewShortLink(view);
    try {
      await navigator.clipboard.writeText(link);
      message.success("视图链接已复制");
    } catch {
      message.info(link);
    }
  }

  const items = [
    ...(writable ? [{ key: "save", icon: <SaveOutlined />, label: "保存当前视图" }] : []),
    { key: "refresh", icon: <FolderOpenOutlined />, label: "刷新列表" },
    { type: "divider" },
    ...views.map((view) => ({
      key: "view-" + view.id,
      label: (
        <Space size={4}>
          <span>{view.name}</span>
          <Tag>{ownershipLabel(view)}</Tag>
        </Space>
      ),
    })),
    ...(views.length === 0 ? [{ key: "empty", label: "暂无保存的视图", disabled: true }] : []),
  ];

  function onClick({ key }) {
    if (key === "save") { setSaveOpen(true); return; }
    if (key === "refresh") { load(); return; }
    if (key.startsWith("view-")) {
      const view = views.find((v) => "view-" + v.id === key);
      if (view) open(view);
    }
  }

  return (
    <>
      <Dropdown trigger={["click"]} onOpenChange={(o) => { if (o) load(); }}
        menu={{ items, onClick }} popupRender={(origin) => (
          <Space direction="vertical" size={0} style={{ width: "100%" }}>
            {origin}
            <Space size={4} style={{ padding: "4px 12px" }}>
              {views.slice(0, 50).map((view) => (
                <Button key={view.id} type="text" size="small" icon={<LinkOutlined />}
                  aria-label={"复制视图链接 " + view.name} onClick={() => copyLink(view)} />
              ))}
            </Space>
          </Space>
        )}>
        <Button icon={<FolderOpenOutlined />} aria-label="调查视图" loading={loading}>调查视图</Button>
      </Dropdown>
      {writable && <SaveDialog api={api} open={saveOpen} close={() => setSaveOpen(false)} onSaved={load} />}
    </>
  );
}

// 协作页管理面板：重命名 / 改归属 / 删除。
export function ViewsManager({ api, role }) {
  const { message } = App.useApp();
  const [views, setViews] = useState([]);
  const [loading, setLoading] = useState(false);
  const [editing, setEditing] = useState(null);
  const [form] = Form.useForm();
  const customers = useCustomers(api, true);
  const writable = canWrite(role);

  const load = useCallback(() => {
    const request = new AbortController();
    setLoading(true);
    api.command("view_list", {}, request.signal)
      .then((rows) => { if (!request.signal.aborted && Array.isArray(rows)) setViews(rows); })
      .catch((error) => message.error(error.message || "读取视图失败"))
      .finally(() => { if (!request.signal.aborted) setLoading(false); });
    return () => request.abort();
  }, [api, message]);

  useEffect(() => load(), [load]);

  async function remove(view) {
    try {
      await api.command("view_delete", { id: view.id, requestId: newRequestId() });
      message.success("视图已删除");
      load();
    } catch (error) {
      message.error(error.message || "删除视图失败");
    }
  }
  async function submitEdit(values) {
    try {
      await api.command("view_update", {
        id: editing.id, name: values.name.trim(), remark: values.remark?.trim() || "",
        customerId: values.customerId ?? null, requestId: newRequestId(),
      });
      message.success("视图已更新");
      setEditing(null);
      load();
    } catch (error) {
      message.error(error.message || "更新视图失败");
    }
  }
  function startEdit(view) {
    setEditing(view);
    form.setFieldsValue({ name: view.name, remark: view.remark || "", customerId: view.customerId ?? null });
  }

  const columns = [
    { title: "名称", dataIndex: "name", render: (name, view) => (
      <Typography.Link onClick={() => { const href = viewTargetHref(view); if (href) history.push(href); }}>{name}</Typography.Link>
    ) },
    { title: "归属", width: 120, render: (_, view) => <Tag>{ownershipLabel(view)}</Tag> },
    { title: "记录人", dataIndex: "owner", width: 140 },
    { title: "备注", dataIndex: "remark", ellipsis: true },
    ...(writable ? [{ title: "操作", width: 150, render: (_, view) => (
      <Space size={4}>
        <Button type="link" size="small" icon={<EditOutlined />} aria-label={"编辑视图 " + view.name} onClick={() => startEdit(view)}>编辑</Button>
        <Popconfirm title="删除此视图？" onConfirm={() => remove(view)} okText="确认删除" cancelText="返回">
          <Button type="link" size="small" danger icon={<DeleteOutlined />} aria-label={"删除视图 " + view.name}>删除</Button>
        </Popconfirm>
      </Space>
    ) }] : []),
  ];

  return (
    <>
      <Table rowKey="id" size="small" loading={loading} dataSource={views} columns={columns}
        pagination={{ pageSize: 10, showSizeChanger: false }} scroll={{ x: 620 }} />
      <Modal title="编辑视图" open={Boolean(editing)} onCancel={() => setEditing(null)} footer={null} destroyOnClose>
        <Form form={form} layout="vertical" onFinish={submitEdit}>
          <Form.Item name="name" label="名称" rules={[{ required: true, whitespace: true, message: "请输入视图名称" }]}>
            <Input aria-label="视图名称" maxLength={150} />
          </Form.Item>
          <Form.Item name="remark" label="备注">
            <Input.TextArea aria-label="视图备注" maxLength={500} autoSize={{ minRows: 2, maxRows: 4 }} />
          </Form.Item>
          <Form.Item name="customerId" label="归属" extra="改归属仅创建者与管理员可操作">
            <Select aria-label="视图归属" options={[{ value: null, label: "仅本人" },
              ...customers.map((c) => ({ value: c.id, label: c.name }))]} />
          </Form.Item>
          <Button type="primary" htmlType="submit" aria-label="更新视图">更新视图</Button>
        </Form>
      </Modal>
    </>
  );
}
