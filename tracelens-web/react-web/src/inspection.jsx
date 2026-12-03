import { useEffect, useMemo, useState } from "react";
import { Alert, Button, Collapse, Drawer, Empty, Flex, Grid, Input, Select, Spin, Statistic, Switch, Tag, Tree, Typography } from "antd";
import { ReloadOutlined } from "@ant-design/icons";
import { ProCard, ProDescriptions, ProTable } from "@ant-design/pro-components";
import { formatNumber } from "./events.jsx";
import { EdrEvidenceAction } from "./EvidenceReference.jsx";
import { Pivot, pivotColumn } from "./Pivot.jsx";

function linuxProcessUnavailable(error) {
  return /^(?:该采集包未提供进程快照|批次内未找到含 ProcessesInfo 的采集数据文件)$/.test(error.message);
}

const inspectionMessages = new Map([
  ["empty", "已采集此快照，记录为空"], ["unavailable", "该批次未提供此快照"],
  ["missing", "未找到快照文件"], ["corrupt", "快照损坏或无法校验"],
]);

export function useInspection(api, command, args, active, isValid) {
  const [revision, setRevision] = useState(0);
  const [result, setResult] = useState(null);
  const current = result?.args === args && result.revision === revision && result.api === api ? result : null;

  useEffect(() => {
    if (!active || current) return undefined;
    const request = new AbortController();
    api.command(command, args, request.signal).then((data) => {
      if (request.signal.aborted) return;
      const evidenceStatus = data?.evidenceStatus;
      if (inspectionMessages.has(evidenceStatus)) {
        setResult({ api, args, revision, evidenceStatus });
      } else if (!isValid(data)) {
        setResult({ api, args, revision, error: "服务返回的数据格式无效" });
      } else {
        setResult({ api, args, revision, data, unavailable: data.available === false });
      }
    }, (error) => {
      if (!request.signal.aborted) {
        const unavailable = error.status === 400 && (
          command === "linux_get_process_tree" ? linuxProcessUnavailable(error)
            : command === "edr_get_process_tree" ? error.message.startsWith("批次内没有 processes 表数据")
              : /(?:该采集包|该上传包)可能不含此快照/.test(error.message)
        );
        setResult({ api, args, revision, error: error.message, unavailable });
      }
    });
    return () => request.abort();
  }, [active, api, args, command, current, isValid, revision]);

  return { ...current, loading: !current, reload: () => setRevision((value) => value + 1) };
}

export function Result({ request, children }) {
  if (request.loading) return <Spin description="正在读取" />;
  if (request.evidenceStatus) {
    const message = inspectionMessages.get(request.evidenceStatus);
    return request.evidenceStatus === "corrupt" ? <Alert type="error" title={message} showIcon /> :
      <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={message} />;
  }
  if (request.unavailable) {
    return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={request.error || "该批次未提供此快照"} />;
  }
  if (request.error) {
    return <Alert type="error" title={request.error} showIcon
      action={<Button size="small" icon={<ReloadOutlined />} aria-label="重试" onClick={request.reload}>重试</Button>} />;
  }
  return children;
}

function show(value) {
  if (Array.isArray(value)) return value.join("、") || "—";
  if (value == null || value === "") return "—";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

function DetailText({ value }) {
  return <pre style={{ margin: 0, maxHeight: 380, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{value}</pre>;
}

function textColumn(title, dataIndex, width) {
  return { title, dataIndex, width, ellipsis: true, render: (_, row) => show(row[dataIndex]) };
}

// 主机概览里的主体值：数组逐项可操作，单值按给定类型可操作，其余照常显示。
function HostValue({ value, kind, pivot }) {
  const items = (Array.isArray(value) ? value : [value]).filter((item) => item != null && item !== "");
  if (!items.length) return <>—</>;
  return (
    <Typography.Text style={{ overflowWrap: "anywhere" }}>
      {items.map((item, index) => (
        <span key={index}>
          {index > 0 && "、"}
          {kind ? <Pivot value={String(item)} kind={kind} {...pivot} /> : String(item)}
        </span>
      ))}
    </Typography.Text>
  );
}

export function EvidenceTable({ rows, columns, empty, scroll = 580, pagination = false, rowKey = "key" }) {
  return <ProTable columns={columns} rowKey={rowKey} dataSource={rows} pagination={pagination}
    search={false} options={false} toolBarRender={false} cardProps={false} size="small"
    scroll={{ x: scroll }} tableLayout="fixed"
    locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={empty} /> }} />;
}

const windowsStatisticGroups = [
  ["失败登录来源 IP（4625）", "failedLogonIps", "来源 IP", "没有带来源 IP 的失败登录记录"],
  ["事件 ID 分布", "topEventIds", "事件 ID", "没有事件 ID 统计"],
  ["新装服务（7045）", "serviceInstalls", "服务", "没有服务安装记录"],
];

const linuxStatisticGroups = [
  ["事件来源分布", "bySource", "来源", "没有事件来源记录"],
  ["Webshell 检出", "webshells", "文件", "没有 Webshell 检出记录"],
  ["文件扫描分布", "fileScanKinds", "类型", "没有文件扫描记录"],
  ["可疑持久化痕迹", "suspiciousPersist", "路径", "没有可疑持久化记录"],
  ["监听端口", "listeners", "监听信息", "没有监听记录"],
];

function countColumn(title, dataIndex = "count") {
  return { title, dataIndex, width: 86, align: "right", render: (_, row) => formatNumber(row[dataIndex]) };
}

function validWindowsStatistics(data) {
  return Number.isFinite(data?.total) && windowsStatisticGroups.every(([, key]) => Array.isArray(data[key]));
}

function validLinuxStatistics(data) {
  return Number.isFinite(data?.total) && linuxStatisticGroups.every(([, key]) => Array.isArray(data[key]))
    && Array.isArray(data.sshByIp) && Array.isArray(data.suspiciousCron);
}

export function StatisticsPanel({ module, api, batchId, active, onFilter }) {
  const linux = module === "linux";
  const groups = linux ? linuxStatisticGroups : windowsStatisticGroups;
  const pivot = { module, batch: batchId, onFilter };
  const args = useMemo(() => ({ file: batchId }), [batchId]);
  const request = useInspection(api, `${module}_stats`, args, active, linux ? validLinuxStatistics : validWindowsStatistics);
  const { data } = request;
  const colSpan = { xs: 24, md: 12, xxl: 8 };
  return (
    <ProCard title="统计概览">
      <Result request={request}>
        {data && <Flex vertical gap={16}>
          <Statistic title="事件总量" value={data.total} formatter={formatNumber} />
          {linux && <ProCard ghost wrap gutter={[16, 16]}>
            <ProCard title="SSH 来源 IP" colSpan={{ xs: 24, lg: 12 }} variant="outlined">
              <EvidenceTable rows={data.sshByIp} rowKey="ip" empty="没有带来源 IP 的 SSH 登录记录" scroll={315}
                columns={[pivotColumn(textColumn("来源 IP", "ip"), "ip", pivot), countColumn("成功", "ok"), countColumn("失败", "fail")]} />
            </ProCard>
            <ProCard title="可疑计划任务" colSpan={{ xs: 24, lg: 12 }} variant="outlined">
              <EvidenceTable rows={data.suspiciousCron.map((row, key) => ({ ...row, key }))}
                empty="没有可疑计划任务记录" scroll={380}
                pagination={data.suspiciousCron.length > 10 ? { pageSize: 10 } : false}
                columns={[textColumn("路径", "path", 140), textColumn("内容", "content")]} />
            </ProCard>
          </ProCard>}
          <ProCard ghost wrap gutter={[16, 16]}>
            {groups.map(([title, key, field, empty]) => (
              <ProCard key={key} title={title} colSpan={colSpan} variant="outlined">
                <EvidenceTable rows={data[key]} rowKey="value" empty={empty} scroll={260}
                  pagination={linux && data[key].length > 10 ? { pageSize: 10 } : false}
                  columns={[key === "failedLogonIps" ? pivotColumn(textColumn(field, "value"), "ip", pivot) : textColumn(field, "value"),
                    countColumn("次数")]} />
              </ProCard>
            ))}
          </ProCard>
        </Flex>}
      </Result>
    </ProCard>
  );
}

const hostColumns = [
  ["主机名", "hostname"], ["系统版本", "os"], ["IP", "ips"], ["管理员组成员", "admins"],
];

const linuxHostFields = [["主机名", "hostname"], ["系统版本", "os"], ["运行时长", "uptime"], ["IP", "ips"]];
const linuxHostLists = [
  ["用户", "users", "账户", "没有用户记录"],
  ["监听端口", "listen", "监听信息", "没有监听记录"],
];

function validLinuxHost(data) {
  return data?.available === false || ["ips", "users", "listen"].every((key) => Array.isArray(data?.[key]));
}

export function LinuxHostPanel({ api, batchId, active, onEvidence, onFilter }) {
  const pivot = { module: "linux", batch: batchId, onFilter };
  const args = useMemo(() => ({ file: batchId }), [batchId]);
  const request = useInspection(api, "linux_host_summary", args, active, validLinuxHost);
  const { data } = request;
  const hasDetails = data && (data.os || data.uptime || data.ips?.length || data.users?.length || data.listen?.length);
  return <ProCard title="主机信息" extra={onEvidence &&
    <Button onClick={() => onEvidence({ kind: "artifact", artifactKind: "system" })}>查看证据</Button>}>
    <Result request={request}>
      {data && (data.hostname || hasDetails ? <Flex vertical gap={16}>
        <ProDescriptions size="small" column={{ xs: 1, md: 2 }} columns={linuxHostFields.map(([title, key]) => ({
          title, render: () => <HostValue value={data[key]} kind={{ hostname: "host", ips: "ip" }[key]} pivot={pivot} />,
        }))} />
        {!hasDetails && <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无其他主机信息" />}
        <ProCard ghost wrap gutter={[16, 16]}>
          {linuxHostLists.map(([title, key, field, empty]) => (
            <ProCard key={key} title={`${title}（${formatNumber(data[key].length)}）`} colSpan={{ xs: 24, lg: 12 }} variant="outlined">
              <EvidenceTable rows={data[key].map((value, key) => ({ value, key }))}
                columns={[key === "users" ? pivotColumn(textColumn(field, "value"), "user", pivot) : textColumn(field, "value")]}
                empty={empty} scroll={260}
                pagination={data[key].length > 10 ? { pageSize: 10 } : false} />
            </ProCard>
          ))}
        </ProCard>
      </Flex> : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="该批次未提供主机信息" />)}
    </Result>
  </ProCard>;
}

const userColumns = (pivot) => [
  { title: "账户", dataIndex: "name", width: 175, render: (_, row) => <Flex align="center" wrap gap={4}>
    <Pivot value={typeof row.name === "string" ? row.name : ""} kind="user" {...pivot} />
    {row.hidden && <Tag color="error">隐藏</Tag>}{row.clone && <Tag color="error">克隆</Tag>}
  </Flex> },
  { title: "角色", width: 108, render: (_, row) => row.admin ? <Tag color="warning">管理员</Tag> : "普通用户" },
  { title: "状态", width: 84, render: (_, row) => row.enabled === false ? <Tag color="error">禁用</Tag> : row.enabled ? "启用" : "—" },
  textColumn("属组", "groups"),
];

const patchColumns = [textColumn("补丁 ID", "id", 130), textColumn("描述", "desc"), textColumn("安装时间", "installed_on", 175)];

function validHost(data) {
  return data?.available === false || (["legacy", "tlsc"].includes(data?.source) && Array.isArray(data.ips));
}

function HostSummary({ api, batchId, active, onFilter }) {
  const pivot = { module: "windows", batch: batchId, onFilter };
  const args = useMemo(() => ({ file: batchId }), [batchId]);
  const request = useInspection(api, "windows_host_summary", args, active, validHost);
  const { data } = request;
  const users = data?.users ?? [];
  const patches = data?.patches ?? [];
  const joined = data?.domainJoined === true ? data.domain || "已加域" : data?.domainJoined === false ? "未加域" : "—";
  return <Result request={request}>
    {data && <Flex vertical gap={16}>
        <ProDescriptions size="small" column={{ xs: 1, md: 2 }} columns={[
          ...hostColumns.map(([title, key]) => ({ title,
            render: () => <HostValue value={data[key]} kind={{ hostname: "host", ips: "ip" }[key]} pivot={pivot} /> })),
          { title: "加域状态", render: () => joined },
        ]} />
        <ProCard title={`用户（${formatNumber(users.length)}）`} variant="outlined">
          <EvidenceTable rows={users.map((row, key) => ({ ...row, key }))} columns={userColumns(pivot)} empty="没有用户记录" pagination={users.length > 10 ? { pageSize: 10 } : false} />
        </ProCard>
        <ProCard title={`补丁（${formatNumber(patches.length)}）`} variant="outlined">
          <EvidenceTable rows={patches.map((row, key) => ({ ...row, key }))} columns={patchColumns} empty="没有补丁记录" pagination={patches.length > 10 ? { pageSize: 10 } : false} />
        </ProCard>
        {data.raw != null && <Collapse items={[{ key: "raw", label: "原始 JSON", children: <DetailText value={JSON.stringify(data.raw, null, 2)} /> }]} />}
    </Flex>}
  </Result>;
}

// 地址列：IP 可操作，端口照常跟在后面。
function endpointColumn(title, address, port, pivot) {
  return { title, width: 170, render: (_, row) => (
    <span style={{ overflowWrap: "anywhere" }}>
      <Pivot value={row[address]} kind="ip" {...pivot} />
      {row[port] == null || row[port] === "" ? "" : `:${row[port]}`}
    </span>
  ) };
}

const artifactColumns = (pivot) => ({
  network: [
    textColumn("协议", "Protocol", 82),
    endpointColumn("本地", "LocalAddress", "LocalPort", pivot),
    endpointColumn("远端", "RemoteAddress", "RemotePort", pivot),
    textColumn("状态", "State", 120), textColumn("进程", "ProcessName"),
  ],
  service: [textColumn("名称", "Name", 145), textColumn("显示名", "DisplayName", 155), textColumn("类型", "ServiceType", 100),
    textColumn("启动", "StartType", 110), textColumn("镜像路径", "ImagePath"), textColumn("安装时间", "InstallTime", 165)],
  browser: [textColumn("时间", "Time", 165), textColumn("浏览器", "AccessBrowserName", 105),
    pivotColumn(textColumn("用户", "User", 125), "user", pivot), textColumn("URL", "URL")],
  ransom: [textColumn("路径", "Path"), textColumn("大小（字节）", "Size", 105), textColumn("修改时间", "Time", 165), textColumn("SHA256", "Sha256", 165)],
});

const artifactKinds = [
  { value: "system", label: "主机信息" }, { value: "network", label: "网络连接" },
  { value: "service", label: "服务清单" }, { value: "browser", label: "浏览器历史" }, { value: "ransom", label: "勒索信" },
];

function validArtifact(data) {
  return data?.available === false || (Number.isFinite(data?.total) && Array.isArray(data.data));
}

function ArtifactList({ api, batchId, kind, active, onFilter }) {
  const pivot = { module: "windows", batch: batchId, onFilter };
  const [query, setQuery] = useState({ page: 1, perPage: 50, q: "" });
  const args = useMemo(() => ({ file: batchId, kind, ...query }), [batchId, kind, query]);
  const request = useInspection(api, "windows_get_artifact", args, active, validArtifact);
  const [detail, setDetail] = useState(null);
  const { data } = request;
  const screens = Grid.useBreakpoint();
  const columns = kind === "ransom" ? [...artifactColumns(pivot)[kind], {
    title: "操作", width: 108, render: (_, row) => <Button type="link" onClick={() => setDetail(row)}>查看内容</Button>,
  }] : artifactColumns(pivot)[kind];

  return <Flex vertical gap={12}>
    <Input.Search aria-label="工件关键词" placeholder="工件关键词" enterButton="搜索" allowClear
      style={{ width: "min(100%, 420px)" }} onSearch={(value) => {
        setDetail(null);
        setQuery((previous) => ({ ...previous, q: value.trim(), page: 1 }));
      }} />
    <Result request={request}>
      {data?.data && <EvidenceTable rows={data.data.map((row, i) => ({ ...row, key: `${query.page}:${i}` }))} columns={columns}
        scroll={kind === "service" ? 920 : 690} empty={query.q ? "没有匹配的工件" : "没有工件记录"}
        pagination={{ current: query.page, pageSize: query.perPage, total: data.total, simple: !screens.sm,
          showSizeChanger: true, pageSizeOptions: [25, 50, 100], showTotal: (total) => `共 ${formatNumber(total)} 条`,
          onChange: (page, perPage) => setQuery((previous) => ({ ...previous, page: previous.perPage === perPage ? page : 1, perPage })),
        }} />}
    </Result>
    {active && detail && <Drawer open title="勒索信内容" size="large" onClose={() => setDetail(null)}>
      <Typography.Paragraph style={{ overflowWrap: "anywhere" }}>{show(detail.Path)}</Typography.Paragraph>
      <DetailText value={detail.Content || "没有保全的文本内容"} />
    </Drawer>}
  </Flex>;
}

export function ArtifactPanel({ api, batchId, active, onEvidence, onFilter }) {
  const [kind, setKind] = useState("system");
  return <ProCard title="主机工件" extra={onEvidence &&
    <Button onClick={() => onEvidence({ kind: "artifact", artifactKind: kind })}>查看证据</Button>}>
    <Flex vertical gap={16}>
      <Select aria-label="工件类别" options={artifactKinds} value={kind} onChange={setKind}
        style={{ width: "min(100%, 220px)" }} />
      {kind === "system" ? <HostSummary {...{ api, batchId, active, onFilter }} />
        : <ArtifactList key={kind} {...{ api, batchId, kind, active, onFilter }} />}
    </Flex>
  </ProCard>;
}

function processForest(rows, riskyOnly) {
  const stack = [];
  const entries = rows.map((row, index) => {
    const depth = Math.max(0, Math.min(row.depth || 0, stack.length));
    const parent = stack[depth - 1];
    const node = { ...row, key: index, children: [] };
    stack.length = depth;
    stack.push(node);
    return { node, parent };
  });
  const roots = [];
  for (let index = entries.length - 1; index >= 0; index--) {
    const { node, parent } = entries[index];
    if (riskyOnly && !(node.risk > 0) && !node.children.length) continue;
    node.children.reverse();
    (parent?.children || roots).push(node);
  }
  return roots.reverse();
}

function validProcess(data) {
  return data?.available === false || (Number.isFinite(data?.total) && Array.isArray(data.nodes));
}

function processDetails(detail, module, nodes) {
  const meta = detail.meta;
  if (module === "edr") {
    // EDR pid/ppid are tree IDs; only meta.pid is the collected PID.
    const parent = detail.depth > 0 ? nodes.find((node) => node.pid === detail.ppid) : undefined;
    return [["PID", meta?.pid], ["父进程 PID", parent?.meta?.pid], ["进程哈希", meta?.hash],
      ["进程标识", detail.label], ["路径", meta?.path], ["进程时间（原始值）", meta?.procTime],
      ["风险标记", detail.riskNote]];
  }
  const identity = [["PID", detail.pid], ["父 PID", detail.ppid]];
  if (module === "linux") {
    return [...identity, ["路径", meta?.exe || meta?.content], ["命令行", meta?.cmdline], ["账户", meta?.user],
      ...[["UID", meta?.uid], ["GID", meta?.gid], ["状态", meta?.state]].filter(([, value]) => value != null && value !== ""),
      ["风险标记", detail.riskNote]];
  }
  return [...identity, ["路径", meta?.Path || detail.label], ["命令行", meta?.CommandLine], ["账户", meta?.User],
    ["时间", meta?.Time], ["风险标记", detail.riskNote]];
}

// 进程详情里的主体：账户与进程哈希可操作；路径、命令行等长文本照常完整显示。
const PROCESS_SUBJECTS = { 账户: "user", 进程哈希: "hash" };

function SubjectValue({ title, value, pivot }) {
  const kind = Object.hasOwn(PROCESS_SUBJECTS, title) ? PROCESS_SUBJECTS[title] : null;
  if (kind && typeof value === "string" && value.trim()) return <Pivot value={value} kind={kind} {...pivot} />;
  return <Typography.Text style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{show(value)}</Typography.Text>;
}

export function ProcessPanel({ module, api, batchId, active, onEvidence, onFilter }) {
  const edr = module === "edr";
  const pivot = { module, batch: batchId, onFilter };
  const args = useMemo(() => ({ file: batchId }), [batchId]);
  const request = useInspection(api, `${module}_get_process_tree`, args, active, validProcess);
  const [riskyOnly, setRiskyOnly] = useState(false);
  const [detail, setDetail] = useState(null);
  const { data } = request;
  const forest = useMemo(() => processForest(data?.nodes || [], riskyOnly), [data, riskyOnly]);
  const details = detail && processDetails(detail, module, data?.nodes ?? []);

  return <ProCard title={edr ? "进程链还原" : "进程树"}>
    <Result request={request}>
      {data && <Flex vertical gap={12}>
        <Flex wrap gap={12} align="center" justify="space-between">
          <Typography.Text>{formatNumber(data.total)} 个进程 · {formatNumber(data.roots)} 个根节点 · {formatNumber(data.risky)} 个风险标记</Typography.Text>
          <label><Switch checked={riskyOnly} onChange={setRiskyOnly} aria-label="仅看风险链路" size="small" /> 仅看风险链路</label>
        </Flex>
        {forest.length ? <Tree key={String(riskyOnly)} treeData={forest} aria-label="进程树" showLine height={420}
          defaultExpandedKeys={forest.length <= 25 ? forest.map(({ key }) => key) : []} selectedKeys={detail ? [detail.key] : []}
          onSelect={(_, { selected, node }) => setDetail(selected ? node : null)} titleRender={(node) => (
            <span title={node.label}>
              {node.risk > 0 && <Tag color={node.risk > 1 ? "error" : "warning"}>风险</Tag>}
              <span>{edr && !node.meta?.path ? node.label || "进程" : node.label?.split(/[\\/]/).pop() || "进程"}
                {" · PID "}{edr ? show(node.meta?.pid) : node.pid}</span>
            </span>
          )} /> : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={riskyOnly && data.total ? "没有风险标记的进程" : "没有进程记录"} />}
      </Flex>}
    </Result>
    {active && details && <Drawer open title="进程详情" size="large" onClose={() => setDetail(null)} extra={onEvidence &&
      (edr ? <EdrEvidenceAction table="processes" id={detail.rowId} onEvidence={onEvidence} /> :
        <Button onClick={() => onEvidence({ kind: "process", id: detail.pid })}>查看证据</Button>)}>
      <ProDescriptions column={1} columns={details.map(([title, value]) => ({ title,
        render: () => <SubjectValue title={title} value={value} pivot={pivot} />,
      }))} />
    </Drawer>}
  </ProCard>;
}
