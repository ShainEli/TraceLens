import { useEffect, useState } from 'react';
import {
  mergeInvestigationState,
  readInvestigationState,
  writeInvestigationState,
} from './investigationState.js';

export function useInvestigationState(scope, fallback, options = {}) {
  const { preset, normalize = (value) => value } = options;
  const [state, setState] = useState(() => normalize(mergeInvestigationState(
    readInvestigationState(scope, fallback),
    preset,
  )));

  useEffect(() => {
    writeInvestigationState(scope, state);
  }, [scope, state]);

  return [state, setState];
}
