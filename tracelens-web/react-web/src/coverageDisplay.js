export const TRUNCATION_MARK = "已截断";

// Same-module members of a customer session would collide on the module name alone, so a
// supplied batch id becomes part of the row key (and of every nested part key below it).
export function coverageRows(coverage) {
  const sources = Array.isArray(coverage?.sources) ? coverage.sources : [];
  return sources.flatMap((source) => {
    const scope = source.batchId ? `${source.module}/${source.batchId}` : source.module;
    const parts = Array.isArray(source.parts) ? source.parts : [];
    return [
      { ...source, key: scope, nested: false },
      ...parts.map((part) => ({ ...part, key: `${scope}/${part.module}`, nested: true })),
    ];
  });
}

// Member storage and truncation only exist on customer coverage; single-module coverage must
// not gain empty columns, so the columns follow field presence rather than a mode switch.
export function coverageFlags(rows) {
  return {
    storage: rows.some((row) => Object.hasOwn(row, "storage")),
    truncated: rows.some((row) => Object.hasOwn(row, "truncated")),
  };
}

export function storageText(storage) {
  if (storage === "pg") return "PG";
  if (storage === "sqlite") return "SQLite";
  return "—";
}

export function isTruncated(row) {
  return row?.truncated === true;
}