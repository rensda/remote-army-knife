import en from "../locales/en.json";
import de from "../locales/de.json";
import fr from "../locales/fr.json";
import es from "../locales/es.json";
import it from "../locales/it.json";
import { detectLanguage } from "./index";

type Tree = { [k: string]: string | Tree };

function flatKeys(o: Tree, prefix = ""): string[] {
  return Object.entries(o).flatMap(([k, v]) => (typeof v === "string" ? [prefix + k] : flatKeys(v, `${prefix}${k}.`)));
}

function lookup(o: Tree, path: string): unknown {
  return path.split(".").reduce<unknown>((acc, k) => (acc as Tree | undefined)?.[k], o);
}

test("all locales have exactly the keys of en", () => {
  const base = flatKeys(en).sort();
  for (const [name, l] of Object.entries({ de, fr, es, it })) {
    expect(flatKeys(l).sort(), name).toEqual(base);
  }
});

test("no locale has empty strings", () => {
  for (const l of [en, de, fr, es, it]) {
    for (const k of flatKeys(l)) expect(lookup(l, k), k).not.toBe("");
  }
});

test("interpolation placeholders match en in every locale", () => {
  const vars = (s: string) => (s.match(/\{\{\w+\}\}/g) ?? []).sort();
  for (const l of [de, fr, es, it]) {
    for (const k of flatKeys(en)) {
      expect(vars(lookup(l, k) as string), k).toEqual(vars(lookup(en, k) as string));
    }
  }
});

test("detectLanguage", () => {
  expect(detectLanguage("de-AT", null)).toBe("de");
  expect(detectLanguage("pt-BR", null)).toBe("en");
  expect(detectLanguage("de-DE", "it")).toBe("it");
  expect(detectLanguage("FR", null)).toBe("fr");
  expect(detectLanguage("es-ES", "xx")).toBe("es");
});

test("every core error code has a translation", () => {
  for (const c of [
    "vault.wrong_password",
    "vault.corrupt",
    "vault.unsupported_version",
    "vault.unsupported_kdf",
    "vault.empty_password",
    "vault.conflict",
    "vault.missing",
    "vault.backup_not_rotated",
    "vault.copy_not_rotated",
    "vault.backup_and_copy_not_rotated",
    "vault.io",
    "vault.serialization",
    "vault.locked",
    "session.not_found",
    "folder.not_found",
    "input.invalid",
    "clipboard.unavailable",
    "vault.upgrade_question",
    "vault.format4_question",
    "vault.format5_question",
    "vault.merge_conflict",
    "vault.busy",
    "vault.password_changed",
    "session.changed_elsewhere",
    "credential.changed_elsewhere",
    "ssh.too_many_prompts",
    "files.both_kept",
    "files.folder_replaced",
    "files.access_changed",
    "unknown",
  ]) {
    expect(lookup(en, `errors.${c}`), c).toBeTruthy();
  }
});

test("no_visible_text_says_remotemanager", () => {
  for (const [name, l] of Object.entries({ en, de, fr, es, it })) {
    for (const k of flatKeys(l)) expect(lookup(l, k) as string, `${name}:${k}`).not.toMatch(/RemoteManager/);
  }
});

test("shared_vault_texts_are_the_fixed_ones", () => {
  expect(lookup(de, "team.upgrade_text")).toBe(
    "Dieser Tresor wird für den Teambetrieb umgestellt. Danach können ihn nur noch RAK 1.2 und neuer öffnen. Umstellen?",
  );
  expect(lookup(de, "status.refreshed")).toBe("Tresor aktualisiert (von {{who}}, {{time}})");
  expect(lookup(de, "status.restored")).toBe("Wiederhergestellt, weil noch verwendet: {{names}}");
  expect(lookup(de, "team.changed_elsewhere")).toBe("{{who}} hat das inzwischen geändert. Ihre Version speichern?");
  expect(lookup(de, "conflict.busy_text")).toMatch(/^Tresor wird gerade von \{\{who\}\} gespeichert/);
});

test("audit_texts_are_the_fixed_ones", () => {
  expect(lookup(de, "format4.text")).toBe(
    "Dieser Tresor wird für RAK 1.5 umgestellt. Kollegen mit RAK 1.4 oder älter können ihn danach nicht mehr öffnen, bis sie aktualisieren.",
  );
  expect(lookup(de, "audit.acknowledge_each")).toBe("Jeder Rechner bestätigt einen Hinweis selbst.");
  expect(lookup(de, "audit.secret_password")).toBe("Passwort geändert");
  expect(lookup(de, "team.kind_AuditPolicy")).toBe("Aufbewahrung des Änderungsprotokolls");
  expect(lookup(de, "audit.limits")).toMatch(/^Benutzer@Rechner wird vom jeweiligen Rechner selbst gemeldet\./);
});

test("the Hyper-V connect error names the PowerShell line to find the VM id", () => {
  for (const [name, l] of Object.entries({ en, de, fr, es, it })) {
    expect(lookup(l, "errors.rdp.hyperv_vm") as string, name).toContain("Get-VM | Select-Object Name, Id");
  }
});
