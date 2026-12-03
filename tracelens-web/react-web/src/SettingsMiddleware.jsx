import { Alert, Flex } from "antd";
import MiddlewareRules from "./MiddlewareRules.jsx";

export default function SettingsMiddleware({ api }) {
  return <Flex vertical gap="middle">
    <Alert type="info" showIcon title="规则按上传任务冻结版本：编辑只影响之后受理的任务，运行中任务继续使用原快照。当前支持 snapshot-v1 的正则、时间格式、格式类别和启停。" />
    <MiddlewareRules api={api} embedded />
  </Flex>;
}
