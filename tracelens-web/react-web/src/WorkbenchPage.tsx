import { workbenchModules } from './session';
import { useWorkbenchSession } from './useWorkbenchSession';
import { Workbench } from './Workbench';

export function WorkbenchPage({ module }: { module: keyof typeof workbenchModules }) {
  const { api, role, token } = useWorkbenchSession(module);
  return token ? <Workbench key={module} module={module} api={api} role={role} /> : null;
}
