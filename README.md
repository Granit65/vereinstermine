# Vereinstermine

Web-App des Vereins für Termine, Zusagen und Aufgaben.

- Die ganze App steckt in `index.html` und läuft über GitHub Pages (`.nojekyll` sorgt dafür, dass GitHub die Datei unverändert ausliefert).
- Die Daten liegen geschützt bei Supabase; ohne Vereinscode sieht man nichts. Neue Termine und Aufgaben legt der Vorstand mit seiner PIN an.
- Wer den Vereinscode oder die Vorstands-PIN fünfmal falsch eingibt, muss auf diesem Gerät 24 Stunden warten (je Anschluss gilt zusätzlich eine Grenze von 20). Die Regeln stehen in `supabase/aktueller_stand.sql`.
- Im Ordner `supabase/` stehen die Regeln der Datenbank, so wie sie gerade eingespielt sind, in einer einzigen Datei.
