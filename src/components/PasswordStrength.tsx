import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { MASTER_MIN_LENGTH, passwordScore, WEAK_BELOW } from "../lib/passwordStrength";

const COLORS = ["#dc2626", "#ea580c", "#ca8a04", "#16a34a", "#15803d"];

export default function PasswordStrength({ password }: { password: string }) {
  const { t } = useTranslation();
  const score = useMemo(() => passwordScore(password), [password]);
  if (!password) return null;
  return (
    <div className="strength">
      <div className="strength-label muted">{t("create.strength")}</div>
      <div className="strength-bar" role="meter" aria-valuemin={0} aria-valuemax={4} aria-valuenow={score}>
        {[0, 1, 2, 3, 4].map((i) => (
          <span key={i} style={{ background: i <= score ? COLORS[score] : undefined }} />
        ))}
      </div>
      {score < WEAK_BELOW && <p className="warn-text">{t("create.weak")}</p>}
      {[...password.normalize("NFC")].length < MASTER_MIN_LENGTH && (
        <p className="warn-text">{t("create.too_short", { count: MASTER_MIN_LENGTH })}</p>
      )}
    </div>
  );
}
