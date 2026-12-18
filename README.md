# Vereinstermine

Web-App des Vereins für Termine, Zusagen und Aufgaben.

- Die ganze App steckt in `index.html` und läuft über GitHub Pages (`.nojekyll` sorgt dafür, dass GitHub die Datei unverändert ausliefert).
- Die Daten liegen geschützt bei Supabase; ohne Vereinscode sieht man nichts. Neue Termine und Aufgaben legt der Vorstand mit seiner PIN an.
- Wer die Vorstands-PIN fünfmal falsch eingibt, muss auf diesem Gerät 24 Stunden warten (Regeln in `supabase/03_pin_sperre.sql`).
- Im Ordner `supabase/` stehen die Regeln der Datenbank, so wie sie gerade eingespielt sind.
