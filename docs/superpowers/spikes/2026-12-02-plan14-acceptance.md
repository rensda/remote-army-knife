# Plan 14 acceptance (RAK 1.6)

Manuelle Abnahme am echten System. Spalte „Ergebnis“ bleibt leer, bis der Test gelaufen ist.

| Nr | Schritt | Erwartet | Ergebnis |
|----|---------|----------|----------|
| A1 | Auf dem Mac „Bildschirmfreigabe“ einschalten (Systemeinstellungen, Allgemein, Teilen). In RAK eine VNC-Session auf `localhost` oder die Mac-IP anlegen, Benutzername und Passwort eines macOS-Kontos eintragen (Reiter Anmeldung), verbinden. | Anmeldung klappt (Sicherheitstyp 30), das Bild des Mac erscheint. Bietet macOS Typ 30 nicht an (Fehler `vnc.unsupported_security`): anhalten und den Auftraggeber fragen. | |
