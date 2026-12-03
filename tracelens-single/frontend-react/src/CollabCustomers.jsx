import { lazy, Suspense, useState } from "react";
import { Button, Empty, Flex, Form, Input, Modal, Popconfirm, Select, Spin, Table, Typography } from "antd";
import { ProCard } from "@ant-design/pro-components";
import { CollabFeedback, labelOfModule, listRows, moduleChoices, useCollabAction, useCollabQuery } from "./CollabSupport.jsx";
import { searchResultHref } from "./session.js";

const CollabGraph = lazy(() => import("./CollabGraph.jsx"));

function CustomerForm({ customer, close, commit, busy }) {
  return <Modal title={customer?.id == null ? "新建客户" : "编辑客户"} open footer={null}
    onCancel={() => !busy && close()} closable={!busy}>
    <Form layout="vertical" initialValues={{ name: customer?.name ?? "", remark: customer?.remark ?? "" }} onFinish={commit}>
      <Form.Item label="客户名称" name="name" rules={[{ required: true, whitespace: true }]}>
        <Input aria-label="客户名称" maxLength={150} />
      </Form.Item>
      <Form.Item label="客户备注" name="remark"><Input.TextArea aria-label="客户备注" maxLength={500} /></Form.Item>
      <Button htmlType="submit" type="primary" loading={busy}>保存客户</Button>
    </Form>
  </Modal>;
}

function CustomerAssignments({ api, customerId, onChange }) {
  const [module, setModule] = useState("windows");
  const [chosen, setChosen] = useState([]);
  const available = useCollabQuery(api, "customer_assignable", { module });
  const operation = useCollabAction();
  function assign() {
    const items = chosen.map(batchId => ({ module, batchId }));
    operation.run("assign", signal => api.command(items.length === 1 ? "batch_assign_customer" : "batch_assign_customer_bulk",
      items.length === 1 ? { ...items[0], customerId } : { items, customerId }, signal), result => {
      if (items.length > 1 && result?.errors?.length) {
        throw new Error(`完成 ${result.ok ?? 0} 条：${result.errors.join("；")}`);
      }
      setChosen([]);
      available.refresh();
      onChange();
      operation.announce("批次归属已保存");
    });
  }
  return <Flex vertical gap="small">
    <Flex gap="small" wrap align="center">
      <Select aria-label="分配模块" style={{ width: 130 }} options={moduleChoices} value={module}
        disabled={Boolean(operation.action)} onChange={value => { setModule(value); setChosen([]); }} />
      <Select aria-label="待分配批次" mode="multiple" placeholder="选择一个或多个批次" style={{ minWidth: 240 }}
        value={chosen} onChange={setChosen} loading={available.loading} disabled={Boolean(operation.action)}
        options={listRows(available.result).map(row => ({
          value: row.id ?? row.batchId,
          label: row.name || row.id || row.batchId,
        }))} />
      <Button onClick={assign} type="primary" loading={operation.action === "assign"} disabled={!chosen.length}>分配到当前客户</Button>
    </Flex>
    <CollabFeedback error={available.error} retry={available.refresh} alert={operation.alert} />
  </Flex>;
}

export default function CustomersPanel({ api, admin }) {
  const [keyword, setKeyword] = useState("");
  const [selection, setSelection] = useState(null);
  const [editor, setEditor] = useState(null);
  const [showGraph, setShowGraph] = useState(false);
  const customers = useCollabQuery(api, "customer_list", { q: keyword });
  const rows = listRows(customers.result);
  const current = rows.find(row => row.id === selection) ?? rows[0];
  const customerId = current?.id;
  const batches = useCollabQuery(api, "customer_batches", { customerId }, customerId != null);
  const graph = useCollabQuery(api, "movement_graph", { customerId }, showGraph && customerId != null);
  const operation = useCollabAction();

  function changed() {
    batches.refresh();
    graph.refresh();
  }
  function save(values) {
    const id = editor?.id;
    operation.run("save", signal => api.command(id == null ? "customer_create" : "customer_update", {
      ...(id == null ? {} : { id }), name: values.name.trim(), remark: values.remark || "",
    }, signal), result => {
      if ((result?.id ?? id) != null) setSelection(result?.id ?? id);
      setEditor(null);
      customers.refresh();
      operation.announce("客户已保存");
    });
  }
  function remove() {
    operation.run("delete", signal => api.command("customer_delete", { id: customerId }, signal), () => {
      setSelection(null);
      customers.refresh();
      operation.announce("客户已删除");
    });
  }
  function detach(row) {
    operation.run("detach", signal => api.command("batch_assign_customer", {
      module: row.module, batchId: row.batchId, customerId: null,
    }, signal), () => { changed(); operation.announce("批次已取消归属"); });
  }
  return <Flex vertical gap="middle">
    <ProCard title="客户管理">
      <Flex gap="small" wrap align="center">
        <Input.Search aria-label="客户关键词" placeholder="按名称查询" onSearch={value => setKeyword(value.trim())}
          maxLength={100} style={{ width: 190 }} />
        <Select aria-label="选择客户" style={{ width: 240 }} options={rows.map(row => ({ value: row.id, label: row.name }))}
          placeholder="暂无可见客户" loading={customers.loading} value={customerId} onChange={value => {
            setSelection(value);
            setShowGraph(false);
          }} />
        {admin && <Button type="primary" onClick={() => setEditor({})}>新建客户</Button>}
        {admin && current && <Button onClick={() => setEditor(current)}>编辑客户</Button>}
        {admin && current && <Popconfirm title="删除此客户及其批次归属？" onConfirm={remove} okText="确认删除" cancelText="返回">
          <Button danger loading={operation.action === "delete"}>删除客户</Button>
        </Popconfirm>}
      </Flex>
      {current?.remark && <Typography.Paragraph style={{ margin: "10px 0 0", whiteSpace: "pre-wrap" }}>{current.remark}</Typography.Paragraph>}
    </ProCard>
    <CollabFeedback error={customers.error} retry={customers.refresh} alert={operation.alert} />
    {editor && <CustomerForm customer={editor} close={() => setEditor(null)} commit={save} busy={operation.action === "save"} />}
    {current ? <>
      <ProCard title="已归属批次" extra={<Button onClick={() => setShowGraph(value => !value)}>{showGraph ? "收起关联图" : "查看关联图"}</Button>}>
        <CollabFeedback error={batches.error} retry={batches.refresh} />
        <Table size="small" rowKey={row => `${row.module}:${row.batchId}`} loading={batches.loading}
          dataSource={listRows(batches.result)} scroll={{ x: 490 }} columns={[
            { title: "模块", dataIndex: "module", width: 110, render: labelOfModule },
            { title: "批次", render: (_, row) => <Typography.Link href={searchResultHref(row.module, row.batchId) ?? undefined}>
              {row.name || row.batchId}
            </Typography.Link> },
            ...(admin ? [{ title: "归属", width: 130, render: (_, row) => <Popconfirm
              title="取消此批次的客户归属？" onConfirm={() => detach(row)} okText="确认取消归属" cancelText="返回">
              <Button type="link" disabled={Boolean(operation.action)}>取消归属</Button>
            </Popconfirm> }] : []),
          ]} pagination={{ pageSize: 10, showSizeChanger: false }} />
        {admin && <CustomerAssignments key={customerId} api={api} customerId={customerId} onChange={changed} />}
      </ProCard>
      {showGraph && <ProCard title="客户关联图">
        <CollabFeedback error={graph.error} retry={graph.refresh} />
        {graph.loading ? <Spin description="正在读取关联图" /> : graph.result &&
          <Suspense fallback={<Spin description="正在加载关联图" />}><CollabGraph result={graph.result} /></Suspense>}
      </ProCard>}
    </> : !customers.loading && <Empty description="暂无可见客户" />}
  </Flex>;
}
