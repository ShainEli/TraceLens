// 单机版桌面能力 hooks：上传面（plugin-dialog 选文件 + 进度事件）与 LLM 流式研判。
// 事件契约与桌面版一致：`{module}-upload-progress` → {stage, percent, message}；
// `llm-stream` → {kind: start|delta|done, generation, text, elapsedSec}。
import { listen } from '@tauri-apps/api/event';
import { useCallback, useEffect, useRef, useState } from 'react';
import { open as openFileDialog } from '@tauri-apps/plugin-dialog';
import { command } from './transport.js';

const UPLOAD_COMMAND = {
  windows: 'windows_upload_zip',
  linux: 'linux_upload_zip',
  middleware: 'middleware_upload_by_path',
  database: 'database_upload_zip',
  edr: 'edr_upload_zip',
};

function filterByExtension(paths, extensions) {
  const normalized = extensions.map((ext) => `.${String(ext).replace(/^\./, '').toLowerCase()}`);
  return (paths || []).filter((path) => {
    const lower = String(path || '').toLowerCase();
    return normalized.some((ext) => lower.endsWith(ext));
  });
}

/**
 * 桌面上传队列：对话框多选（按扩展名过滤）→ 顺序 invoke 上传命令 → 每个文件实时
 * 转发 `{module}-upload-progress` → 全部完成后回调 onFinish（触发批次刷新）。
 * 返回 { pick, busy, job }；job 形如 { name, percent, message, status }。
 */
export function useDesktopUpload({ module, extensions, onFinish }) {
  const [busy, setBusy] = useState(false);
  const [job, setJob] = useState(null);
  const finishing = useRef(onFinish);
  finishing.current = onFinish;

  const pick = useCallback(async () => {
    if (busy) return;
    const picked = await openFileDialog({
      multiple: true,
      filters: [{ name: module, extensions: extensions.map((e) => String(e).replace(/^\./, '')) }],
    }).catch(() => null);
    if (!picked) return;
    const paths = filterByExtension(Array.isArray(picked) ? picked : [picked], extensions);
    if (!paths.length) {
      setJob({ name: '', status: 'failed', percent: 0, message: `请选择以下格式：${extensions.join('、')}` });
      return;
    }
    setBusy(true);
    const stop = await listen(`${module}-upload-progress`, (event) => {
      const p = event.payload || {};
      setJob((current) => ({ ...current, percent: p.percent ?? current?.percent ?? 0, message: p.message ?? '' }));
    });
    try {
      for (const path of paths) {
        const name = String(path).split('/').pop();
        setJob({ name, status: 'uploading', percent: 0, message: '开始导入' });
        const result = await command(UPLOAD_COMMAND[module] ?? `${module}_upload_zip`, { path });
        const routed = result && typeof result === 'object' ? result.routedTo : undefined;
        setJob({ name, status: 'done', percent: 100, message: routed ? `已分发至 ${routed} 模块` : '导入完成' });
      }
      await finishing.current?.();
    } catch (error) {
      setJob({ status: 'failed', percent: 0, message: error?.message || '导入失败' });
    } finally {
      stop();
      setBusy(false);
    }
  }, [busy, module, extensions]);

  return { pick, busy, job };
}

/**
 * LLM 流式研判（对齐 Vue llmstream.js 语义）：run(fn) 期间渲染增量文本与耗时，
 * stop() 取消全部在途研判；done 事件记录 elapsedSec。
 */
export function useLlmStream() {
  const [streaming, setStreaming] = useState(false);
  const [streamText, setStreamText] = useState('');
  const [elapsed, setElapsed] = useState(0);
  const [lastElapsed, setLastElapsed] = useState(null);
  const gen = useRef(0);
  const dead = useRef(false);

  useEffect(() => {
    let stop = null;
    listen('llm-stream', (event) => {
      if (dead.current) return;
      const p = event.payload || {};
      if (p.kind === 'start' && streaming) gen.current = p.generation;
      else if (p.kind === 'delta' && streaming && p.generation === gen.current) setStreamText((text) => text + (p.text || ''));
      else if (p.kind === 'done' && p.generation === gen.current) setLastElapsed(p.elapsedSec ?? null);
    }).then((unlisten) => {
      if (dead.current) unlisten();
      else stop = unlisten;
    });
    return () => {
      dead.current = true;
      stop?.();
    };
  }, []);

  const run = useCallback(async (task) => {
    if (streaming) return null;
    setStreaming(true);
    setStreamText('');
    setElapsed(0);
    const began = Date.now();
    const timer = setInterval(() => setElapsed((Date.now() - began) / 1000), 100);
    try {
      return await task();
    } finally {
      clearInterval(timer);
      setStreaming(false);
    }
  }, [streaming]);

  const stop = useCallback(() => command('llm_cancel_all', {}).catch(() => {}), []);

  return { streaming, streamText, elapsed, lastElapsed, run, stop };
}
