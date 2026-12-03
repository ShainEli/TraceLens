import { useEffect, useMemo } from 'react';
import { createApi, createPilotApi, TOKEN_KEY } from './api';
import { goToLogin, pilot, pilotCollab, pilotCross, pilotExports, pilotGovernance, pilotInspection, pilotAnalysis, pilotCustomerAnalysis, pilotAnalysisFusion, pilotAnalysisTiered, pilotSupplements, pilotUnified, pilotUploads, readSession, workbenchModules, writeSession } from './session';
import { useViewResolver } from './useViewResolver.js';

function expireSession() {
  writeSession(null);
  goToLogin(true);
}

export function useWorkbenchSession(module: keyof typeof workbenchModules) {
  const { token, role } = readSession();

  useEffect(() => {
    if (pilot) return;
    function onStorage(event: StorageEvent) {
      if ((event.key === TOKEN_KEY || event.key === null) && readSession().token !== token) {
        if (readSession().token) location.reload();
        else goToLogin();
      }
    }
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [token]);

  const api = useMemo(() => pilot ? createPilotApi(readSession, writeSession, expireSession,
    { module, uploads: pilotUploads, inspection: pilotInspection, supplements: pilotSupplements,
      governance: pilotGovernance, exports: pilotExports, cross: pilotCross, collab: pilotCollab,
      analysisFlag: pilotAnalysis, analysisFusion: pilotAnalysisFusion, analysisTiered: pilotAnalysisTiered,
      customerAnalysisFlag: pilotCustomerAnalysis, settings: pilotUnified && module === 'settings',
      unified: pilotUnified }) : createApi(token, () => {
    if (readSession().token === token) {
      expireSession();
    } else {
      location.reload();
    }
  }, module), [token, module]);

  useViewResolver(api, Boolean(token) && pilotCross && pilotCollab);

  return { api, role, token };
}
