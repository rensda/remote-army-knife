import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { errorKey } from "../i18n";
import { useVault } from "../stores/vault";
import type { MergeConflict, Side } from "../types";

const id = (c: MergeConflict) => `${c.kind}:${c.key}`;

/** What happened on each side, as one short line. */
function conflictText(c: MergeConflict): string {
  if (c.theirs === "Deleted") return "team.conflict_deleted_theirs";
  if (c.mine === "Deleted") return "team.conflict_deleted_mine";
  return "team.conflict_modified";
}

/**
 * Records a colleague changed differently at the same time (`vault.merge_conflict`): per
 * record "My version" / "Version by X", or all at once. Cancel saves nothing; the change
 * stays in memory and the next save asks again.
 */
export default function MergeConflictDialog() {
  const { t } = useTranslation();
  const answer = useVault((s) => s.answer);
  const dismissProblem = useVault((s) => s.dismissProblem);
  const setSaveProblem = useVault((s) => s.setSaveProblem);
  const [conflicts, setConflicts] = useState<MergeConflict[] | null>(null);
  /** Saving can wait for the write lock: one answer at a time. */
  const [resolving, setResolving] = useState(false);
  const [picks, setPicks] = useState<Record<string, Side>>({});
  const [again, setAgain] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const list = await api.vaultConflicts();
      // Answered elsewhere meanwhile: nothing left to decide.
      if (list.length === 0) return setSaveProblem(null);
      setConflicts(list);
      setPicks({});
    } catch (e) {
      setError(e instanceof ApiError ? e.code : "unknown");
    }
  }, [setSaveProblem]);

  useEffect(() => {
    void load();
  }, [load]);

  const resolve = async (all?: Side) => {
    if (!conflicts || resolving) return;
    setError(null);
    setResolving(true);
    try {
      const left = await answer(() =>
        api.vaultResolve(conflicts.map((c) => ({ kind: c.kind, key: c.key, side: all ?? picks[id(c)] }))),
      );
      if (left === "merge") {
        setAgain(true);
        await load();
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.code : "unknown");
    } finally {
      setResolving(false);
    }
  };

  // "Version by X" names the colleague; "All by X" only when it is one colleague.
  const theirs = (who: string | null) => (who ? t("team.theirs", { who }) : t("team.theirs_unknown"));
  const people = [...new Set((conflicts ?? []).map((c) => c.theirsBy))];
  const allTheirs =
    people.length === 1 && people[0] ? t("team.all_theirs", { who: people[0] }) : t("team.all_theirs_unknown");
  const complete = !!conflicts && conflicts.every((c) => picks[id(c)]);

  return (
    <Modal title={t("team.merge_title")} onClose={dismissProblem} width={560}>
      <p>{t("team.merge_text")}</p>
      {again && <p className="warn-text">{t("team.merge_again")}</p>}
      {conflicts && (
        <ul className="merge-conflicts">
          {conflicts.map((c) => (
            <li key={id(c)}>
              <div>
                <strong>{c.name}</strong>{" "}
                <span className="muted small">
                  {t(`team.kind_${c.kind}`)} · {t(conflictText(c))}
                </span>
              </div>
              <div className="choices">
                {(["Mine", "Theirs"] as const).map((side) => (
                  <label key={side} className="check">
                    <input
                      type="radio"
                      name={`pick-${id(c)}`}
                      checked={picks[id(c)] === side}
                      onChange={() => setPicks((p) => ({ ...p, [id(c)]: side }))}
                    />
                    <span>{side === "Mine" ? t("team.mine") : theirs(c.theirsBy)}</span>
                  </label>
                ))}
              </div>
            </li>
          ))}
        </ul>
      )}
      {error && <p className="error-text">{t(errorKey(error))}</p>}
      <div className="actions">
        <button onClick={dismissProblem}>{t("common.cancel")}</button>
        <button onClick={() => resolve("Mine")} disabled={!conflicts || resolving}>
          {t("team.all_mine")}
        </button>
        <button onClick={() => resolve("Theirs")} disabled={!conflicts || resolving}>
          {allTheirs}
        </button>
        <button className="primary" onClick={() => resolve()} disabled={!complete || resolving}>
          {t("team.save_choice")}
        </button>
      </div>
    </Modal>
  );
}
