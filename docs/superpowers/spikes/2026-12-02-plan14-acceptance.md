# Plan 14 acceptance (RAK 1.6)

Manuelle Abnahme am echten System. Spalte „Ergebnis“ bleibt leer, bis der Test gelaufen ist.

| Nr | Schritt | Erwartet | Ergebnis |
|----|---------|----------|----------|
| H0 | Probe gegen einen echten Hyper-V-Host (Port 2179), im Ordner `src-tauri`: `RAK_HV_HOST=<host> RAK_HV_VM=<vm-guid> RAK_HV_USER=<DOMAIN\benutzer> RAK_HV_PASS=<passwort> cargo test --lib hyperv_probe -- --ignored --nocapture`. Danach den Test mit dem VM-**Namen** statt der GUID in `RAK_HV_VM` wiederholen. | Zertifikat wird angezeigt, NTLM-Anmeldung klappt, ein erstes Bild kommt (Test grün). Dazu notieren, ob der Host den VM-Namen statt der GUID annimmt. Zeigt IronRDP keine Konsole: anhalten und den Auftraggeber fragen. | |
| A1 | Auf dem Mac „Bildschirmfreigabe“ einschalten (Systemeinstellungen, Allgemein, Teilen). In RAK eine VNC-Session auf `localhost` oder die Mac-IP anlegen, Benutzername und Passwort eines macOS-Kontos eintragen (Reiter Anmeldung), verbinden. | Anmeldung klappt (Sicherheitstyp 30), das Bild des Mac erscheint. Bietet macOS Typ 30 nicht an (Fehler `vnc.unsupported_security`): anhalten und den Auftraggeber fragen. | |
