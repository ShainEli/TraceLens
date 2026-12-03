import { useEffect, useRef, useState } from "react";
import { Alert, Button } from "antd";
import { crossModuleLabels } from "./cross.js";
import { responseRows } from "./collab.js";

export const moduleChoices = Object.entries(crossModuleLabels).map(([value, label]) => ({ value, label }));
export const labelOfModule = value => crossModuleLabels[value] ?? value;
export const canWrite = role => role === "admin" || role === "responder";
export const displayId = value => value == null ? "" : String(value);

export function useCollabQuery(api, command, args, enabled = true) {
  const key = JSON.stringify(args);
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState({ key: "", result: undefined, error: "" });
  const resolved = state.key === key && state.command === command && state.revision === revision;
  useEffect(() => {
    if (!enabled) return;
    const request = new AbortController();
    api.command(command, JSON.parse(key), request.signal).then(result => {
      if (!request.signal.aborted) setState({ key, command, revision, result, error: "" });
    }).catch(error => {
      if (!request.signal.aborted) setState({ key, command, revision, result: undefined, error: error.message });
    });
    return () => request.abort();
  }, [api, command, key, enabled, revision]);
  return {
    result: enabled && resolved ? state.result : undefined,
    error: enabled && resolved ? state.error : "",
    loading: enabled && !resolved,
    refresh: () => setRevision(value => value + 1),
  };
}

export function useCollabAction() {
  const pending = useRef(null);
  const [action, setAction] = useState("");
  const [alert, setAlert] = useState(null);
  useEffect(() => () => pending.current?.abort(), []);
  async function run(label, perform, success) {
    if (pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setAction(label);
    setAlert(null);
    try {
      const result = await perform(request.signal);
      request.signal.throwIfAborted();
      success?.(result);
    } catch (error) {
      if (!request.signal.aborted) setAlert({ type: "error", message: error.message });
    } finally {
      if (!request.signal.aborted) setAction("");
      if (pending.current === request) pending.current = null;
    }
  }
  return { action, alert, run, announce: message => setAlert({ type: "success", message }) };
}

export function CollabFeedback({ error, retry, alert }) {
  return error ? <Alert showIcon type="error" title={error} action={retry ? <Button onClick={retry}>重试</Button> : undefined} /> :
    alert ? <Alert showIcon type={alert.type} title={alert.message} /> : null;
}

export function listRows(result) {
  return result == null ? [] : responseRows(result);
}
