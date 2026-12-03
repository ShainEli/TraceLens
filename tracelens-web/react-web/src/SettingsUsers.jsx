import { useState } from "react";
import { Button, Flex, Form, Input, Modal, Popconfirm, Select, Table, Tabs, Tag } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { CollabFeedback, listRows, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";

const roleLabels = { admin: "管理员", responder: "响应人员", viewer: "只读用户" };

export default function SettingsUsers({ api }) {
  const [tab, setTab] = useState("users");
  const [creating, setCreating] = useState(false);
  const [auditPage, setAuditPage] = useState(1);
  const [username, setUsername] = useState("");
  const users = useCollabQuery(api, "admin_list_users", {});
  const customers = useCollabQuery(api, "customer_list", {});
  const audit = useCollabQuery(api, "admin_audit_log", { page: auditPage, perPage: 50, ...(username ? { username } : {}) });
  const operation = useCollabAction();
  const [form] = Form.useForm();
  const customerRows = listRows(customers.result);

  function refresh() {
    users.refresh();
    audit.refresh();
  }
  function create(values) {
    operation.run("create", signal => api.command("admin_create_user", values, signal), () => {
      setCreating(false);
      form.resetFields();
      refresh();
      operation.announce("用户已创建");
    });
  }
  function changeRole(row, role) {
    operation.run("role", signal => api.command("admin_set_role", { username: row.username, role }, signal), refresh);
  }
  function toggle(row) {
    operation.run("toggle", signal => api.command("admin_disable_user", {
      username: row.username, disabled: !row.disabled,
    }, signal), refresh);
  }
  function assign(row, customerId) {
    operation.run("assign", signal => api.command("admin_assign_customer", {
      username: row.username, customerId,
    }, signal), refresh);
  }
  function unassign(row, customerId) {
    operation.run("unassign", signal => api.command("admin_unassign_customer", {
      username: row.username, customerId,
    }, signal), refresh);
  }

  return <>
    <CollabFeedback error={users.error} retry={users.refresh} />
    <CollabFeedback error={customers.error} retry={customers.refresh} />
    <CollabFeedback error={audit.error} retry={audit.refresh} />
    <CollabFeedback alert={operation.alert} />
    <Tabs activeKey={tab} onChange={setTab} items={[
      { key: "users", label: "用户与客户授权", children: <ProCard title="用户管理"
        extra={<Button type="primary" onClick={() => { form.resetFields(); setCreating(true); }}>创建用户</Button>}>
        <Table rowKey="username" size="small" loading={users.loading} dataSource={listRows(users.result)}
          scroll={{ x: 900 }} pagination={{ pageSize: 12, showSizeChanger: false }} columns={[
            { title: "用户名", dataIndex: "username" },
            { title: "角色", width: 150, render: (_, row) => <Select aria-label={`设置角色 ${row.username}`}
              value={row.role} style={{ width: 130 }} onChange={value => changeRole(row, value)}
              options={Object.entries(roleLabels).map(([value, label]) => ({ value, label }))} /> },
            { title: "状态", width: 90, render: (_, row) => <Tag color={row.disabled ? "default" : "success"}>
              {row.disabled ? "已禁用" : "正常"}
            </Tag> },
            { title: "归属客户", render: (_, row) => <Flex gap={4} wrap>
              {(row.customerIds ?? []).map(id => <Tag key={id} closable onClose={event => {
                event.preventDefault();
                unassign(row, id);
              }}>{customerRows.find(customer => customer.id === id)?.name ?? `客户 ${id}`}</Tag>)}
              {!row.customerIds?.length && row.role !== "admin" && <Tag>无归属（零可见）</Tag>}
              <Select aria-label={`分配客户 ${row.username}`} placeholder="分配客户" value={undefined}
                style={{ minWidth: 150 }} onChange={value => assign(row, value)}
                options={customerRows.map(customer => ({ value: customer.id, label: customer.name }))} />
            </Flex> },
            { title: "操作", width: 100, render: (_, row) => <Popconfirm
              title={`${row.disabled ? "启用" : "禁用"}用户 ${row.username}？`} onConfirm={() => toggle(row)}
              okText="确认" cancelText="返回"><Button type="link" danger={!row.disabled}>{row.disabled ? "启用" : "禁用"}</Button></Popconfirm> },
          ]} />
      </ProCard> },
      { key: "audit", label: "审计日志", children: <ProCard title="审计日志" extra={<Input.Search
        aria-label="按用户名过滤审计" placeholder="按用户名过滤" allowClear style={{ width: 260 }}
        onSearch={value => { setUsername(value.trim()); setAuditPage(1); }} />}>
        <Table rowKey="id" size="small" loading={audit.loading} dataSource={listRows(audit.result)}
          scroll={{ x: 900 }} columns={[
            { title: "时间", dataIndex: "createdAt", width: 210 },
            { title: "用户", dataIndex: "username", width: 130 },
            { title: "操作", dataIndex: "action", width: 210 },
            { title: "目标", dataIndex: "target", width: 180 },
            { title: "详情", dataIndex: "detail", ellipsis: true, render: value => JSON.stringify(value) },
          ]} pagination={{ current: auditPage, pageSize: 50, total: audit.result?.total ?? 0,
            onChange: setAuditPage, showSizeChanger: false }} />
      </ProCard> },
    ]} />
    {creating && <Modal title="创建用户" open footer={null} onCancel={() => !operation.action && setCreating(false)}
      closable={!operation.action} maskClosable={!operation.action}>
      <Form form={form} layout="vertical" onFinish={create} disabled={Boolean(operation.action)}
        initialValues={{ role: "responder" }}>
        <Form.Item name="username" label="用户名" rules={[{ required: true, whitespace: true }]}>
          <Input autoComplete="username" maxLength={128} />
        </Form.Item>
        <Form.Item name="password" label="初始口令" rules={[{ required: true, message: "请输入初始口令" }]}>
          <Input.Password autoComplete="new-password" maxLength={1024} />
        </Form.Item>
        <Form.Item name="role" label="角色" rules={[{ required: true }]}>
          <Select options={Object.entries(roleLabels).map(([value, label]) => ({ value, label }))} />
        </Form.Item>
        <Button type="primary" htmlType="submit" loading={operation.action === "create"}>创建用户</Button>
      </Form>
    </Modal>}
  </>;
}
