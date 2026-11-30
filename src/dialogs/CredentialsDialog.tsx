import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { keepsChange, useVault } from "../stores/vault";
import type { CredentialDto, CredentialInput, MergeGroup } from "../types";

/** Entry being edited. `password: null` = keep the stored one. */
interface Draft {
  id: string | null;
  name: string;
  username: string;
  password: string | null;
  notes: string;
  hasStored: boolean;
  /** `modifiedMs` of the entry as the form showed it (null: new entry). */
  baseModifiedMs: number | null;
}

/**
 * Central credentials: one username/password, used by many sessions. Changing it here changes
 * it for every session that refers to it. The password itself only leaves the core on an
 * explicit "Show" or "Copy".
 */
export default function CredentialsDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const [list, setList] = useState<CredentialDto[] | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [revealed, setRevealed] = useState(false);
  const [duplicate, setDuplicate] = useState<{ name: string } | null>(null);
  const [confirm, setConfirm] = useState<CredentialDto | null>(null);
  /** Sessions that would get the new password: asked before saving. */
  const [confirmPassword, setConfirmPassword] = useState<string[] | null>(null);
  const [groups, setGroups] = useState<MergeGroup[] | null>(null);
  const [groupNames, setGroupNames] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  /** Changed elsewhere since the form showed it: who, and the save to repeat. */
  const [changedElsewhere, setChangedElsewhere] = useState<{ who: string | null; allowDuplicate: boolean } | null>(
    null,
  );
  /** Saving can wait up to 5 s for the write lock: a second click must not save twice. */
  const [saving, setSaving] = useState(false);

  // A change waiting in the core is the save-problem dialog's business; the list shows it.
  const fail = (e: unknown) => (keepsChange(e) ? void load() : setError(e instanceof ApiError ? e.code : "unknown"));
  const load = () => api.credentialsList().then(setList).catch(fail);
  // Sessions changed (merge, delete): the session tree must show the new auth kinds.
  const refreshTree = () => useVault.getState().refresh().catch(() => {});

  // Again after a colleague's save was taken over; an open form keeps its input.
  const lastRefresh = useVault((s) => s.lastRefresh);
  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lastRefresh]);

  const edit = (c: CredentialDto | null) => {
    setError(null);
    setInfo(null);
    setDuplicate(null);
    setChangedElsewhere(null);
    setRevealed(false);
    setDraft(
      c
        ? {
            id: c.id,
            name: c.name,
            username: c.username,
            password: null,
            notes: c.notes,
            hasStored: c.hasPassword,
            baseModifiedMs: c.modifiedMs,
          }
        : { id: null, name: "", username: "", password: "", notes: "", hasStored: false, baseModifiedMs: null },
    );
  };

  /** A changed password of a used entry applies to every session using it: ask first. */
  const requestSave = () => {
    if (!draft) return;
    const usedBy = draft.id ? (list?.find((c) => c.id === draft.id)?.usedBy ?? []) : [];
    if (draft.id && draft.password !== null && usedBy.length > 0) {
      setConfirmPassword(usedBy);
      return;
    }
    void save(false);
  };

  const save = async (allowDuplicate: boolean, overwrite = false) => {
    if (!draft || saving) return;
    setConfirmPassword(null);
    setChangedElsewhere(null);
    const input: CredentialInput = {
      id: draft.id,
      name: draft.name.trim(),
      username: draft.username.trim(),
      password: draft.password,
      notes: draft.notes,
      allowDuplicate,
      baseModifiedMs: draft.baseModifiedMs,
      overwrite,
    };
    setSaving(true);
    try {
      const r = await useVault.getState().mutate(() => api.credentialSave(input));
      if (r.kind === "duplicate") {
        setDuplicate({ name: r.name });
        return;
      }
      setDraft(null);
      setDuplicate(null);
      await load();
    } catch (e) {
      if (e instanceof ApiError && e.code === "credential.changed_elsewhere") {
        setChangedElsewhere({ who: e.who, allowDuplicate });
      } else {
        // A change waiting in the core closes the form: saving a new entry again from
        // here would create it twice.
        if (keepsChange(e)) setDraft(null);
        fail(e);
      }
    } finally {
      setSaving(false);
    }
  };

  const remove = async (c: CredentialDto) => {
    setConfirm(null);
    try {
      await useVault.getState().mutate(() => api.credentialDelete(c.id));
      await load();
      await refreshTree();
    } catch (e) {
      fail(e);
    }
  };

  const reveal = async () => {
    if (!draft?.id) return;
    try {
      const v = await api.credentialReveal(draft.id);
      setDraft((d) => (d ? { ...d, password: v } : d));
      setRevealed(true);
    } catch (e) {
      fail(e);
    }
  };

  const copy = async () => {
    if (!draft?.id) return;
    try {
      await api.credentialCopy(draft.id);
      setInfo(t("editor.copied"));
    } catch (e) {
      fail(e);
    }
  };

  const groupKey = (g: MergeGroup) => g.sessions.map((s) => s.id).join(",");

  const findGroups = async () => {
    try {
      const found = await api.credentialMergeCandidates();
      setGroups(found);
      setGroupNames(Object.fromEntries(found.map((g) => [groupKey(g), g.username || t("credmgr.merge_default_name")])));
    } catch (e) {
      fail(e);
    }
  };

  const merge = async (g: MergeGroup) => {
    try {
      await useVault.getState().mutate(() =>
        api.credentialMerge(
          g.sessions.map((s) => s.id),
          g.existing ? "" : (groupNames[groupKey(g)] ?? "").trim(),
        ),
      );
      await load();
      await refreshTree();
      await findGroups();
    } catch (e) {
      fail(e);
    }
  };

  const valid = !!draft && draft.name.trim() !== "";

  return (
    <Modal title={t("credmgr.title")} onClose={onClose} width={760}>
      <p className="muted small">{t("credmgr.intro")}</p>
      {list && list.length === 0 && !draft && <p className="muted">{t("credmgr.empty")}</p>}
      {list && list.length > 0 && (
        <div className="table-wrap">
          <table className="credentials">
            <thead>
              <tr>
                <th>{t("credmgr.name")}</th>
                <th>{t("credmgr.username")}</th>
                <th>{t("credmgr.used_by")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.map((c) => (
                <tr key={c.id}>
                  <td>{c.name}</td>
                  <td className="mono">{c.username}</td>
                  <td title={c.usedBy.join(", ")}>{c.usedBy.length}</td>
                  <td className="actions-cell">
                    <button onClick={() => edit(c)}>{t("credmgr.edit")}</button>
                    <button className="danger" onClick={() => setConfirm(c)}>
                      {t("credmgr.delete")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {confirm && (
        <div className="notice warn" role="alertdialog">
          <span>
            {confirm.usedBy.length > 0
              ? t("credmgr.confirm_delete_used", {
                  name: confirm.name,
                  count: confirm.usedBy.length,
                  sessions: confirm.usedBy.join(", "),
                })
              : t("credmgr.confirm_delete", { name: confirm.name })}
          </span>
          <button onClick={() => setConfirm(null)}>{t("common.no")}</button>
          <button className="primary danger" onClick={() => remove(confirm)}>
            {t("common.yes")}
          </button>
        </div>
      )}

      {draft ? (
        <fieldset className="credential-form">
          <label className="field">
            <span>{t("credmgr.name")}</span>
            <input
              aria-label={t("credmgr.name")}
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              autoFocus
            />
          </label>
          <label className="field">
            <span>{t("credmgr.username")}</span>
            <input
              aria-label={t("credmgr.username")}
              value={draft.username}
              onChange={(e) => setDraft({ ...draft, username: e.target.value })}
              autoComplete="off"
              spellCheck={false}
            />
            <span className="muted small">{t("credmgr.username_hint")}</span>
          </label>
          <label className="field">
            <span>{t("credmgr.password")}</span>
            <div className="row">
              <input
                aria-label={t("credmgr.password")}
                type={revealed ? "text" : "password"}
                value={draft.password ?? ""}
                placeholder={draft.hasStored && draft.password === null ? t("editor.stored_placeholder") : ""}
                onChange={(e) => setDraft({ ...draft, password: e.target.value })}
                autoComplete="off"
                spellCheck={false}
              />
              {draft.id && draft.hasStored && (
                <>
                  <button type="button" onClick={reveal}>
                    {t("editor.show")}
                  </button>
                  <button type="button" onClick={copy}>
                    {t("editor.copy")}
                  </button>
                </>
              )}
            </div>
          </label>
          <label className="field">
            <span>{t("credmgr.notes")}</span>
            <textarea
              aria-label={t("credmgr.notes")}
              rows={2}
              value={draft.notes}
              onChange={(e) => setDraft({ ...draft, notes: e.target.value })}
            />
          </label>
          {draft.id && (list?.find((c) => c.id === draft.id)?.usedBy.length ?? 0) > 0 && (
            <p className="muted small">
              {t("credmgr.applies_to", { count: list?.find((c) => c.id === draft.id)?.usedBy.length ?? 0 })}
            </p>
          )}
          {confirmPassword && (
            <div className="notice warn confirm-list" role="alertdialog">
              <div>
                <p>{t("credmgr.confirm_password", { count: confirmPassword.length })}</p>
                <ul>
                  {confirmPassword.map((name) => (
                    <li key={name}>{name}</li>
                  ))}
                </ul>
              </div>
              <button onClick={() => setConfirmPassword(null)}>{t("common.no")}</button>
              <button className="primary" onClick={() => save(false)} disabled={saving}>
                {t("common.yes")}
              </button>
            </div>
          )}
          {changedElsewhere && (
            <div className="notice warn" role="alertdialog">
              <span>
                {changedElsewhere.who
                  ? t("team.changed_elsewhere", { who: changedElsewhere.who })
                  : t("team.changed_elsewhere_unknown")}
              </span>
              <button onClick={() => setChangedElsewhere(null)}>{t("common.no")}</button>
              <button
                className="primary"
                onClick={() => save(changedElsewhere.allowDuplicate, true)}
                disabled={saving}
              >
                {t("common.yes")}
              </button>
            </div>
          )}
          {duplicate && (
            <div className="notice warn" role="alert">
              <span>{t("credmgr.duplicate", { name: duplicate.name })}</span>
              <button
                onClick={() => {
                  setDuplicate(null);
                  setDraft(null);
                }}
              >
                {t("credmgr.use_existing", { name: duplicate.name })}
              </button>
              <button onClick={() => save(true)} disabled={saving}>
                {t("credmgr.save_anyway")}
              </button>
            </div>
          )}
          <div className="actions">
            <button onClick={() => setDraft(null)}>{t("common.cancel")}</button>
            <button className="primary" disabled={!valid || saving} onClick={requestSave}>
              {t("common.save")}
            </button>
          </div>
        </fieldset>
      ) : (
        <div className="actions left">
          <button onClick={() => edit(null)}>{t("credmgr.new")}</button>
          <button onClick={findGroups}>{t("credmgr.merge_find")}</button>
        </div>
      )}

      {groups && (
        <section className="merge">
          <h3>{t("credmgr.merge_title")}</h3>
          {groups.length === 0 ? (
            <p className="muted">{t("credmgr.merge_none")}</p>
          ) : (
            <>
              <p className="muted small">{t("credmgr.merge_intro")}</p>
              <ul className="merge-groups">
                {groups.map((g) => {
                  const k = groupKey(g);
                  return (
                    <li key={k}>
                      <div>
                        <strong className="mono">{g.username || "–"}</strong>
                        <div className="muted small">{g.sessions.map((s) => s.name).join(", ")}</div>
                      </div>
                      {g.existing ? (
                        <button className="primary" onClick={() => merge(g)}>
                          {t("credmgr.merge_link", { name: g.existing.name })}
                        </button>
                      ) : (
                        <>
                          <input
                            aria-label={t("credmgr.merge_name")}
                            value={groupNames[k] ?? ""}
                            onChange={(e) => setGroupNames({ ...groupNames, [k]: e.target.value })}
                          />
                          <button
                            className="primary"
                            disabled={!(groupNames[k] ?? "").trim()}
                            onClick={() => merge(g)}
                          >
                            {t("credmgr.merge")}
                          </button>
                        </>
                      )}
                    </li>
                  );
                })}
              </ul>
            </>
          )}
        </section>
      )}

      {info && <p className="muted">{info}</p>}
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        <button onClick={onClose}>{t("common.close")}</button>
      </div>
    </Modal>
  );
}
