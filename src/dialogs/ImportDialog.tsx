import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { folderExportName, pickNewVaultLocation } from "../lib/vaultFiles";
import { saveProblemOf, useVault } from "../stores/vault";
import type { ImportMode, ImportNote, ImportPreview, ImportResult } from "../types";

/**
 * "Sitzungsliste exportieren…" / "Diesen Ordner exportieren…": shows what the file holds (no
 * passwords, but a map of the network), then the core opens the save dialog. `folder` null:
 * the whole tree.
 */
export function ExportSessionsDialog({
  folder,
  onClose,
}: {
  folder: { id: string; name: string } | null;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const run = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    setDone(false);
    try {
      const dest = await pickNewVaultLocation("sessions-export", folder ? folderExportName(folder.name) : "sitzungen.xml");
      if (!dest) return;
      await api.sessionsExport(dest, folder?.id ?? null);
      setDone(true);
    } catch (e) {
      setError(e instanceof ApiError ? e.code : "unknown");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={t("import.export_title")} onClose={busy ? undefined : onClose} width={480}>
      <p>{folder ? t("import.export_scope_folder", { name: folder.name }) : t("import.export_scope_all")}</p>
      <p className="warn-text">{t("import.export_hint")}</p>
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      {done && <p role="status">{t("import.export_done")}</p>}
      <div className="actions">
        <button onClick={onClose} disabled={busy}>
          {t("common.close")}
        </button>
        <button className="primary" onClick={run} disabled={busy}>
          {t("import.export_button")}
        </button>
      </div>
    </Modal>
  );
}

/** Translated text of one warning or error of the core; unknown keys show as they are. */
function noteText(t: ReturnType<typeof useTranslation>["t"], n: ImportNote): string {
  return t(n.key, { detail: n.detail, defaultValue: n.key });
}

/**
 * Session list import: previews what the file at `path` (picked in the core's own dialog) would
 * do, in one of two modes, and applies it with the preview's token. Deleting or removing stored
 * secrets is confirmed natively by the core. `scopeFolderId`: the folder a folder export is
 * imported into; null: the whole tree.
 */
export default function ImportDialog({
  path,
  scopeFolderId,
  scopeName,
  onClose,
}: {
  path: string;
  scopeFolderId: string | null;
  scopeName: string | null;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const mutate = useVault((s) => s.mutate);
  const [mode, setMode] = useState<ImportMode>("merge");
  const [nonce, setNonce] = useState(0);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [stale, setStale] = useState(false);
  const [result, setResult] = useState<ImportResult | null>(null);

  useEffect(() => {
    let live = true;
    setLoading(true);
    setPreview(null);
    setError(null);
    setStale(false);
    api
      .sessionsImportPreview(path, mode, scopeFolderId)
      .then((p) => live && setPreview(p))
      .catch((e) => live && setError(e instanceof ApiError ? e.code : "unknown"))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
  }, [path, mode, scopeFolderId, nonce]);

  const apply = async () => {
    if (!preview || busy) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await mutate(() => api.sessionsImportApply(preview.token)));
    } catch (e) {
      const code = e instanceof ApiError ? e.code : "unknown";
      if (code === "import.cancelled") return; // declined natively: stay open, quietly
      if (code === "import.stale") setStale(true);
      // a change waiting in the core (conflict, upgrade question, …): the save-problem dialog
      if (!saveProblemOf(code)) setError(code);
    } finally {
      setBusy(false);
    }
  };

  const file = path.split(/[\\/]/).pop() ?? path;
  const blocked = !preview || preview.errors.length > 0 || !preview.token || stale || busy || loading;
  const fieldList = (fields: string[]) => fields.map((f) => t(`import.field.${f}`, { defaultValue: f })).join(", ");

  return (
    <Modal title={t("import.import_title")} onClose={busy ? undefined : onClose} width={620}>
      <p className="muted small">{t("import.file", { file })}</p>
      <p className="muted small">{scopeFolderId ? t("import.scope_folder", { name: scopeName ?? "" }) : t("import.scope_all")}</p>
      {!result && (
        <label className="check">
          <input
            type="checkbox"
            checked={mode === "sync"}
            disabled={busy}
            onChange={(e) => setMode(e.target.checked ? "sync" : "merge")}
          />{" "}
          {t("import.mode_sync")}
        </label>
      )}
      {!result && mode === "merge" && <p className="muted small">{t("import.mode_merge")}</p>}
      {loading && <p role="status">{t("import.checking")}</p>}
      {preview && !result && (
        <>
          <ul className="import-counts">
            <li>{t("import.count_created", { count: preview.created })}</li>
            <li>{t("import.count_changed", { count: preview.changed })}</li>
            <li>{t("import.count_deleted", { count: preview.deleted.length })}</li>
            <li>{t("import.count_unchanged", { count: preview.unchanged })}</li>
          </ul>
          {preview.errors.length > 0 && (
            <div role="alert">
              <h3>{t("import.errors_heading")}</h3>
              <p className="error-text">{t("import.has_errors")}</p>
              <ul>
                {preview.errors.map((n, i) => (
                  <li key={i} className="error-text">
                    {t("import.line", { line: n.line, message: noteText(t, n) })}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {preview.warnings.length > 0 && (
            <div>
              <h3>{t("import.warnings_heading")}</h3>
              <ul>
                {preview.warnings.map((n, i) => (
                  <li key={i} className="warn-text">
                    {noteText(t, n)}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {preview.deleted.length > 0 && (
            <div>
              <h3>{t("import.deleted_heading")}</h3>
              <ul>
                {preview.deleted.map((name, i) => (
                  <li key={i}>{name}</li>
                ))}
              </ul>
            </div>
          )}
          {preview.changes.length > 0 && (
            <div>
              <h3>{t("import.changes_heading")}</h3>
              <ul className="small">
                {preview.changes.map((c, i) => (
                  <li key={i}>{t("import.changes_line", { name: c.name, fields: fieldList(c.fields) })}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
      {result && (
        <p role="status">
          {t("import.done", { created: result.created, changed: result.changed, deleted: result.deleted })}
        </p>
      )}
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        {(stale || error) && !result && (
          <button onClick={() => setNonce((n) => n + 1)} disabled={busy}>
            {t("import.refresh")}
          </button>
        )}
        <button onClick={onClose} disabled={busy}>
          {t("common.close")}
        </button>
        {!result && (
          <button className="primary" onClick={apply} disabled={blocked}>
            {t("import.apply")}
          </button>
        )}
      </div>
    </Modal>
  );
}
