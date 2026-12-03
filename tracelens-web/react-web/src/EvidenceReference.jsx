import { useEffect, useState } from 'react';
import { Alert, Button, Descriptions, Drawer, Empty, Spin, Typography } from 'antd';
import { pilotCross } from './session.js';
import { evidenceDisplayPath } from './cross.js';

export function safeEvidencePath(value) {
  if (pilotCross) return evidenceDisplayPath(value);
  if (typeof value !== 'string' || /[\x00-\x1f\x7f:%]/.test(value)) return '';
  const path = value.replaceAll('\\', '/');
  return path.split('/').every(part => part && part !== '.' && part !== '..') ? path : '';
}

const referenceMessages = new Map([
  ['corrupt', '证据损坏或无法校验'], ['missing', '未找到关联证据文件'],
  ['unavailable', '采集数据未提供可定位的证据来源'], ['unregistered', '该记录没有登记证据来源'],
  ['empty', '证据已采集，记录为空'],
]);

export function EdrEvidenceAction({ table, id, onEvidence }) {
  return table && Number.isSafeInteger(id) ? <Button type="link" onClick={() => onEvidence({ kind: 'edr_row', table, id })}>
    查看证据
  </Button> : <Typography.Text type="secondary">{referenceMessages.get('unregistered')}</Typography.Text>;
}

export function EvidenceReference({ api, module, batchId, reference, close }) {
  const [result, setResult] = useState(null);
  useEffect(() => {
    const request = new AbortController();
    api.command('evidence_get_reference', { module, file: batchId, ...reference }, request.signal).then(
      data => { if (!request.signal.aborted) setResult({ data }); },
      error => { if (!request.signal.aborted) setResult({ error: error.status }); },
    );
    return () => request.abort();
  }, [api, module, batchId, reference]);

  const data = result?.data;
  const display = value => <Typography.Text style={{ overflowWrap: 'anywhere' }}>{value || '—'}</Typography.Text>;
  return (
    <Drawer title="证据参考" size="large" open onClose={close}>
      {!result ? <Spin description="正在读取证据参考" /> :
        typeof data?.available !== 'boolean' ? <Alert type="error" showIcon title={
          result.error === 403 || result.error === 404 ? '证据不存在或当前账户无权访问' : '无法读取证据参考'
        } /> : !data.available ? <Empty description={referenceMessages.get(data.reason) || '该记录暂无可用证据'} /> :
          <Descriptions column={1} items={[
            { key: 'path', label: '证据相对路径', children: display(safeEvidencePath(data.sourcePath)) },
            { key: 'hash', label: 'SHA-256', children: display(/^[0-9a-f]{64}$/i.test(data.sha256) ? data.sha256 : '') },
            { key: 'size', label: '大小（字节）', children: Number.isSafeInteger(data.size) && data.size >= 0 ? data.size : '—' },
          ]} />}
    </Drawer>
  );
}
