import { useState } from "react";
import { Button, Flex, Form, Input, Modal, Popconfirm, Select, Table, Tag, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { CollabFeedback, listRows, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";

const details = [
  ["victimHost", "受害主机"], ["attackMachine", "攻击来源"], ["attackMethod", "攻击方式"],
  ["attackTime", "攻击时间"], ["manualConclusion", "人工结论"], ["aiConclusion", "已有 AI 结论"],
];

function Editor({ note, customers, busy, save, close }) {
  const initialValues = Object.fromEntries(details.map(([key]) => [key, note[key] ?? ""]));
  initialValues.customerId = note.customerId ?? undefined;
  return <Modal title={note.id == null ? "新建笔记" : "编辑笔记"} open footer={null}
    onCancel={() => !busy && close()} closable={!busy} width={640}>
    <Form layout="vertical" initialValues={initialValues} onFinish={save}>
      {details.map(([key, label]) => <Form.Item key={key} name={key} label={label}
        rules={key === "victimHost" ? [{ required: true, whitespace: true }] : undefined}>
        {key.endsWith("Conclusion") ? <Input.TextArea aria-label={label} maxLength={12000}
          autoSize={{ minRows: 2, maxRows: 5 }} /> :
          <Input aria-label={label} maxLength={12000} placeholder={key === "attackTime" ? "例如 2026-11-22 14:30:00" : undefined} />}
      </Form.Item>)}
      <Form.Item name="customerId" label="笔记归属">
        <Select aria-label="笔记归属" disabled={note.id != null} allowClear placeholder="仅本人（私有）"
          options={customers.map(customer => ({ value: customer.id, label: customer.name }))} />
      </Form.Item>
      <Button htmlType="submit" type="primary" loading={busy}>保存笔记</Button>
    </Form>
  </Modal>;
}

export default function NotesPanel({ api, writable }) {
  const notes = useCollabQuery(api, "get_notes", {});
  const customers = useCollabQuery(api, "customer_list", {}, writable);
  const [editor, setEditor] = useState(null);
  const operation = useCollabAction();

  function save(values) {
    const id = editor.id;
    const data = Object.fromEntries(details.map(([key]) => [key, values[key] ?? ""]));
    data.customerId = values.customerId ?? null;
    operation.run("save", signal => api.command(id == null ? "add_note" : "update_note",
      id == null ? { data } : { id, data }, signal), () => {
      setEditor(null);
      notes.refresh();
      operation.announce("笔记已保存");
    });
  }
  function remove(id) {
    operation.run("delete", signal => api.command("delete_note", { id }, signal), () => {
      notes.refresh();
      operation.announce("笔记已删除");
    });
  }
  return <Flex vertical gap="middle">
    <ProCard title="应急笔记" extra={writable && <Button type="primary" onClick={() => setEditor({})}>新建笔记</Button>}>
      <CollabFeedback error={notes.error || customers.error} retry={notes.error ? notes.refresh : customers.refresh} />
      <Table rowKey="id" size="small" loading={notes.loading} dataSource={listRows(notes.result)} scroll={{ x: 650 }}
        columns={[
          { title: "受害主机", dataIndex: "victimHost" },
          { title: "归属", width: 130, render: (_, row) => <Tag>{row.customerId == null ? "私有" : `客户 ${row.customerId}`}</Tag> },
          { title: "记录人", dataIndex: "owner", width: 150 },
          { title: "时间", dataIndex: "attackTime", width: 170 },
          ...(writable ? [{ title: "操作", width: 150, render: (_, row) => <Flex gap={4}>
            <Button onClick={() => setEditor(row)} type="link" disabled={Boolean(operation.action)}>编辑笔记</Button>
            <Popconfirm title="删除此笔记？" onConfirm={() => remove(row.id)} okText="确认删除" cancelText="返回">
              <Button type="link" danger disabled={Boolean(operation.action)}>删除笔记</Button>
            </Popconfirm>
          </Flex> }] : []),
        ]} expandable={{ expandedRowRender: row => <Flex vertical gap={8}>
          {details.filter(([key]) => key !== "victimHost" && row[key]).map(([key, label]) =>
            <Typography.Text key={key} style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              <strong>{label}</strong> {row[key]}
            </Typography.Text>)}
        </Flex> }} pagination={{ pageSize: 10, showSizeChanger: false }} />
    </ProCard>
    <CollabFeedback alert={operation.alert} />
    {editor && <Editor note={editor} customers={listRows(customers.result)} busy={operation.action === "save"}
      save={save} close={() => setEditor(null)} />}
  </Flex>;
}
