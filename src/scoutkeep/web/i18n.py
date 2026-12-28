"""Texts of the web UI: English is the base text, German the translation.

Templates and code call t() with the English text; a text without a German entry stays English.
tests/test_i18n.py checks that every text used in the templates has a German entry.
"""

from __future__ import annotations

LANGS = ("en", "de")

DE = {
    # navigation and general
    "Dashboard": "Dashboard",
    "Newly discovered": "Neu entdeckt",
    "Scans": "Scans",
    "Main": "Hauptmenü",
    "Log in": "Anmelden",
    "Log out": "Abmelden",
    "Edit": "Bearbeiten",
    "Done": "Fertig",
    "Undo": "Rückgängig",
    "Save": "Speichern",
    "Saved.": "Gespeichert.",
    "Cancel": "Abbrechen",
    "Remove": "Entfernen",
    "Rename": "Umbenennen",
    "Name": "Name",
    "Password": "Passwort",
    "Scanner": "Scanner",
    "running": "läuft",
    "not running": "läuft nicht",
    "never seen": "noch nie gesehen",
    "last seen {t}": "zuletzt gesehen {t}",
    # times
    "today {time}": "heute {time}",
    "yesterday {time}": "gestern {time}",
    "for {n} minute": "seit {n} Minute",
    "for {n} minutes": "seit {n} Minuten",
    "for {n} hour": "seit {n} Stunde",
    "for {n} hours": "seit {n} Stunden",
    "for {n} day": "seit {n} Tag",
    "for {n} days": "seit {n} Tagen",
    # dashboard
    "Good morning!": "Guten Morgen!",
    "Good day!": "Guten Tag!",
    "Good evening!": "Guten Abend!",
    "Where to?": "Wohin geht's?",
    "{n} of {total} services are awake": "{n} von {total} Diensten sind wach",
    "Find and open a service": "Dienst suchen und öffnen",
    "Ctrl K": "Strg K",
    "Name or address": "Name oder Adresse",
    "Nothing found.": "Nichts gefunden.",
    "Look, {n} new services!": "Schau mal, {n} neue Dienste!",
    "Look, a new service!": "Schau mal, ein neuer Dienst!",
    "{names} and {n} more.": "{names} und {n} weitere.",
    "ScoutKeep does not know them yet.": "ScoutKeep kennt sie noch nicht.",
    "Bring them to the dashboard": "Aufs Dashboard holen",
    "No services yet.": "Noch keine Dienste.",
    "Once the first scan has run, the services it finds show up under Newly discovered.": (
        "Nach dem ersten Scan erscheinen die gefundenen Dienste unter Neu entdeckt."
    ),
    "Tell ScoutKeep where to look, then it finds the services by itself.": (
        "Sag ScoutKeep, wo es suchen soll, dann findet es die Dienste von selbst."
    ),
    "Set up scan ranges": "Scanbereiche einrichten",
    "ScoutKeep knows where to look. You start the first round yourself.": (
        "ScoutKeep weiß, wo es suchen soll. Den ersten Rundgang startest du selbst."
    ),
    "To the first round": "Zum ersten Rundgang",
    "awake": "wach",
    "asleep {ago}": "schläft {ago}",
    "not reachable": "nicht erreichbar",
    "not checked yet": "noch nicht geprüft",
    "Drag tiles to sort them or into another category. Drag a category by its handle.": (
        "Kacheln ziehen, um sie zu sortieren oder in eine andere Kategorie zu legen. "
        "Kategorien am Griff ziehen."
    ),
    "+ Add a tile yourself": "+ Selbst eine Kachel anlegen",
    "Categories": "Kategorien",
    "All": "Alle",
    "Search": "Suchen",
    # dashboard in the theme Leitstand
    "Sector {spec}": "Sektor {spec}",
    "{n} sectors": "{n} Sektoren",
    "Radar": "Radar",
    "live": "live",
    "scanning": "Scan läuft",
    "scanner off": "Scanner aus",
    "active": "aktiv",
    "new contact": "neuer Kontakt",
    "lost": "verloren",
    "lost {ago}": "verloren {ago}",
    "Active": "Aktiv",
    "New contacts": "Neue Kontakte",
    "Last sweep": "Letzter Durchlauf",
    "Next sweep": "Nächster",
    "Scan the sector now": "Sektor jetzt abtasten",
    "Scan the sectors now": "Sektoren jetzt abtasten",
    "The scan is running": "Der Scan läuft",
    "New contacts, not assigned": "Neue Kontakte, nicht zugeordnet",
    "Accept": "Übernehmen",
    "Ignore": "Ignorieren",
    "{n} more": "{n} weitere",
    "{n} services": "{n} Dienste",
    "1 service": "1 Dienst",
    "Move category": "Kategorie verschieben",
    "Category name": "Name der Kategorie",
    # newly discovered
    "Look what ScoutKeep has found": "Schau mal, was ScoutKeep gefunden hat",
    "These services turned up on the round at {time}.": "Diese Dienste sind beim Rundgang {time} aufgetaucht.",
    "Nothing lands on the dashboard without you.": "Nichts landet ohne dich auf dem Dashboard.",
    "Lists": "Listen",
    "New": "Neu",
    "Later": "Später",
    "Hidden": "Ausgeblendet",
    "recognised": "erkannt",
    "unknown": "unbekannt",
    "Server: {server}": "Server: {server}",
    "seen {when}": "gesehen {when}",
    "To the dashboard …": "Aufs Dashboard …",
    "Don't show again": "Nicht mehr zeigen",
    "Suggest it again": "Doch wieder vorschlagen",
    "All done. Nothing is waiting for you here.": "Alles erledigt. Hier wartet nichts mehr auf dich.",
    "How does ScoutKeep find these?": "Wie findet ScoutKeep das?",
    "It knocks on the usual ports in the server network and reads the title, favicon and server name "
    "of web pages.": (
        "Es klopft im Server-Netz an die üblichen Ports und liest bei Webseiten Titel, Favicon und "
        "Server-Kennung."
    ),
    "It recognises known services by their fingerprint. Unknown ones show up as “Web service on IP:port”.": (
        "Bekannte Dienste erkennt es an ihrem Fingerabdruck. Unbekannte zeigt es dir als "
        "„Webdienst auf IP:Port“."
    ),
    "What you no longer want to see stays away in later scans too.": (
        "Was du nicht mehr sehen willst, bleibt auch bei späteren Scans weg."
    ),
    "Web service on {address}": "Webdienst auf {address}",
    "Service on {address}": "Dienst auf {address}",
    "ScoutKeep does not know this one yet. It read the title and favicon anyway.": (
        "Den kennt ScoutKeep noch nicht. Titel und Favicon hat es trotzdem gelesen."
    ),
    "The port is open, but it does not answer HTTP.": "Der Port ist offen, antwortet aber nicht auf HTTP.",
    "Recognised by its fingerprint: the page title.": "Erkannt am Fingerabdruck: am Seitentitel.",
    "Recognised by its fingerprint: the server names itself.": "Erkannt am Fingerabdruck: der Server nennt sich so.",
    "Recognised by its fingerprint: the content of the page.": "Erkannt am Fingerabdruck: am Inhalt der Seite.",
    "Recognised by its fingerprint: {path} answers like it.": "Erkannt am Fingerabdruck: {path} meldet sich passend.",
    "Recognised by its fingerprint: a header.": "Erkannt am Fingerabdruck: an einer Kopfzeile.",
    "“{name}” is on the dashboard now.": "„{name}“ ist jetzt auf dem Dashboard.",
    "{name} waits under Later.": "{name} wartet unter „Später“.",
    "{name} will not be shown again.": "{name} wird nicht mehr gezeigt.",
    "{name} is back under New.": "{name} ist wieder unter „Neu“.",
    "{name} is off the dashboard again.": "{name} ist wieder vom Dashboard.",
    "Tile deleted.": "Kachel gelöscht.",
    # tile form
    "Tile": "Kachel",
    "This is how the tile will look": "So soll die Kachel aussehen",
    "Category": "Kategorie",
    "{name} (new)": "{name} (neu)",
    "New category …": "Neue Kategorie …",
    "Name of the new category": "Name der neuen Kategorie",
    "Please give the new category a name.": "Bitte gib der neuen Kategorie einen Namen.",
    "Address": "Adresse",
    "Subdomain (optional)": "Subdomain (optional)",
    "If set, the tile opens the subdomain, otherwise the address above. The status check always uses the address above.": (
        "Ist sie eingetragen, öffnet die Kachel die Subdomain, sonst die Adresse oben. "
        "Der Status-Check nutzt immer die Adresse oben."
    ),
    "The subdomain is not a valid address, e.g. wiki.example.com.": (
        "Die Subdomain ist keine gültige Adresse, z. B. wiki.example.com."
    ),
    "Icon": "Icon",
    "Collection": "Sammlung",
    "Favicon": "Favicon",
    "Letters": "Buchstaben",
    "Name in the icon collection": "Name in der Icon-Sammlung",
    "Names as on dashboardicons.com, e.g. proxmox or home-assistant.": (
        "Namen wie auf dashboardicons.com, z. B. proxmox oder home-assistant."
    ),
    "Create tile": "Kachel anlegen",
    "Save tile": "Kachel speichern",
    "Please give the tile a name.": "Bitte gib der Kachel einen Namen.",
    "The address has to start with http:// or https://.": "Die Adresse muss mit http:// oder https:// beginnen.",
    # suggested categories (fingerprint files)
    "Tools": "Werkzeuge",
    "Infrastructure": "Infrastruktur",
    "Smart home": "Smart Home",
    "Network": "Netzwerk",
    "Media": "Fotos, Filme, Musik",
    "Monitoring": "Überwachung",
    "Storage": "Speicher",
    "Documents": "Dokumente",
    "Development": "Entwicklung",
    # scans
    "The scanner is not running.": "Der Scanner läuft nicht.",
    "Scans wait until the process scoutkeep-worker runs again.": (
        "Scans warten, bis der Prozess scoutkeep-worker wieder läuft."
    ),
    "Last sign of life: {when}.": "Zuletzt gemeldet: {when}.",
    "ScoutKeep is about to start …": "ScoutKeep legt gleich los …",
    "The scanner picks up the round within a few seconds.": "Der Scanner übernimmt den Rundgang in wenigen Sekunden.",
    "ScoutKeep is having a look …": "ScoutKeep schaut gerade nach …",
    "ScoutKeep is having a look.": "ScoutKeep schaut nach.",
    "{done} of {total} connections, {found} open ports so far. You can use ScoutKeep as usual meanwhile.": (
        "{done} von {total} Verbindungen, {found} offene Ports bisher. Du kannst ScoutKeep dabei ganz "
        "normal benutzen."
    ),
    "Progress": "Fortschritt",
    "Where should ScoutKeep look?": "Wo soll ScoutKeep suchen?",
    "Add the server network below, and what to skip there. Then start the first round.": (
        "Trag unten das Server-Netz ein und was dort ausgelassen werden soll. Starte dann den ersten Rundgang."
    ),
    "All {total} connections are tried, {found} ports are open. Now ScoutKeep reads their pages and asks unknown services what they are. With new services that can take a few minutes.": (
        "Alle {total} Verbindungen sind durch, {found} Ports sind offen. Jetzt liest ScoutKeep die Seiten "
        "und fragt unbekannte Dienste, was sie sind. Bei neuen Diensten kann das ein paar Minuten dauern."
    ),
    "All quiet in the network.": "Alles ruhig im Netz.",
    "The last round did not finish.": "Der letzte Rundgang ist nicht fertig geworden.",
    "Last round {when}, {secs}, {n} services found.": "Letzter Rundgang {when}, {secs}, {n} Dienste gefunden.",
    "The next one starts at {time}.": "Der nächste startet um {time} Uhr.",
    "Ready for the first round.": "Bereit für den ersten Rundgang.",
    "Is there anything to skip, e.g. the gateway or a printer? Enter it below first, then press the button.": (
        "Soll etwas ausgelassen werden, z. B. das Gateway oder ein Drucker? Trag es zuerst unten ein und "
        "drück dann den Knopf."
    ),
    "After that ScoutKeep goes round by itself.": "Danach macht ScoutKeep seine Rundgänge von selbst.",
    "Stop": "Anhalten",
    "Look now": "Jetzt nachsehen",
    "The scan stops.": "Der Scan hält an.",
    "Add a scan range first.": "Bitte zuerst einen Scanbereich eintragen.",
    "Where ScoutKeep looks": "Wo ScoutKeep sucht",
    "No range yet.": "Noch kein Bereich.",
    "{n} addresses in all.": "{n} Adressen insgesamt.",
    "Name, e.g. Server network": "Name, z. B. Server-Netz",
    "Name of the range": "Name des Bereichs",
    "Range: CIDR or from-to": "Bereich: CIDR oder von-bis",
    "+ Add range": "+ Bereich hinzufügen",
    "CIDR (192.0.2.0/24), span (192.0.2.10-192.0.2.99, short 192.0.2.10-99) or one address, without spaces; at most 4096 addresses per range.": (
        "CIDR (192.0.2.0/24), Spanne (192.0.2.10-192.0.2.99, kurz 192.0.2.10-99) oder eine Adresse, "
        "ohne Leerzeichen; höchstens 4096 Adressen je Bereich."
    ),
    "Applies from the next round. It then removes suggestions outside all ranges from Newly discovered. Tiles, Later and Hidden stay.": (
        "Gilt ab dem nächsten Rundgang. Der entfernt dann Vorschläge außerhalb aller Bereiche aus "
        "„Neu entdeckt“. Kacheln, „Später“ und „Ausgeblendet“ bleiben."
    ),
    "This suggestion is gone: its address is no longer scanned, or it did not answer for a week.": (
        "Diesen Vorschlag gibt es nicht mehr: Seine Adresse wird nicht mehr durchsucht, oder er hat eine "
        "Woche lang nicht geantwortet."
    ),
    "That did not work, something changed meanwhile. Please try again.": (
        "Das hat nicht geklappt, inzwischen hat sich etwas geändert. Bitte noch einmal versuchen."
    ),
    "The ranges have changed in the meantime. Please try again.": (
        "Die Bereiche haben sich inzwischen geändert. Bitte noch einmal versuchen."
    ),
    "Don't knock here": "Hier nicht klopfen",
    "Address or range to skip": "Adresse oder Bereich, der übersprungen wird",
    "Note, e.g. Gateway": "Notiz, z. B. Gateway",
    "Note": "Notiz",
    "+ Skip": "+ Auslassen",
    "Which ports": "Welche Ports",
    "Ports": "Ports",
    "Separated by commas; spans like 8000-8010 work too.": "Mit Komma getrennt; Spannen wie 8000-8010 gehen auch.",
    "At least one port is needed.": "Mindestens ein Port ist nötig.",
    # scanner/targets.py (RangeError)
    "{spec}: more than {n} addresses": "{spec}: mehr als {n} Adressen",
    "{spec}: only 192.0.2.0/24, 192.0.2.10-192.0.2.99, 192.0.2.10-99 or 192.0.2.10, no spaces": (
        "{spec}: nur in der Form 192.0.2.0/24, 192.0.2.10-192.0.2.99, 192.0.2.10-99 oder 192.0.2.10, "
        "ohne Leerzeichen"
    ),
    "Without spaces: 192.0.2.0/24, 192.0.2.10-192.0.2.99, 192.0.2.10-99 or 192.0.2.10": (
        "Ohne Leerzeichen: 192.0.2.0/24, 192.0.2.10-192.0.2.99, 192.0.2.10-99 oder 192.0.2.10"
    ),
    "{spec}: the end is before the start": "{spec}: das Ende liegt vor dem Anfang",
    "{spec}: not an IPv4 address or range": "{spec}: keine IPv4-Adresse und kein Bereich",
    "{part}: not a sensible port span": "{part}: keine sinnvolle Port-Spanne",
    "not a port: {part}": "kein Port: {part}",
    "At most 200 ports.": "Höchstens 200 Ports.",
    "How often and how fast": "Wie oft und wie schnell",
    "Big round": "Großer Rundgang",
    "Quick check whether all are awake": "Kurz nachsehen, ob alle wach sind",
    "every {n} min": "alle {n} Min.",
    "every {n} s": "alle {n} s",
    "off": "aus",
    "Set in the configuration (SCOUTKEEP_SCAN_INTERVAL, SCOUTKEEP_STATUS_INTERVAL).": (
        "Steht in der Konfiguration (SCOUTKEEP_SCAN_INTERVAL, SCOUTKEEP_STATUS_INTERVAL)."
    ),
    "At the same time": "Gleichzeitig",
    "At most per second": "Höchstens pro Sekunde",
    "Wait (s)": "Warten (s)",
    "The last rounds": "Die letzten Rundgänge",
    "When": "Wann",
    "How": "Wie",
    "Duration": "Dauer",
    "Services": "Dienste",
    "Result": "Ergebnis",
    "as planned": "nach Plan",
    "started by hand": "von Hand gestartet",
    "by API": "per API",
    "{n} new": "{n} neu",
    "all good": "alles gut",
    "stopped": "angehalten",
    "failed: {error}": "Fehler: {error}",
    # discovery.py (why a scan failed)
    "no scan range configured": "kein Scanbereich eingetragen",
    "the scan ranges hold no address or no port is set": "die Scanbereiche enthalten keine Adresse, oder es ist kein Port eingetragen",
    "worker restarted during the scan": "der Scanner wurde während des Scans neu gestartet",
    "waiting": "wartet",
    "No round yet.": "Noch kein Rundgang.",
    # network map
    "Network map": "Netzkarte",
    "Every square is an address. Click one to see what is behind it.": (
        "Jedes Feld ist eine Adresse. Klick eins an, um zu sehen, was dahintersteckt."
    ),
    "No network yet.": "Noch kein Netz.",
    "Networks": "Netze",
    "ScoutKeep looks here: {ranges}.": "ScoutKeep sucht hier: {ranges}.",
    "ScoutKeep does not look here: no scan range covers this network.": (
        "ScoutKeep sucht hier nicht: Kein Scanbereich deckt dieses Netz ab."
    ),
    "A scan is running.": "Gerade läuft ein Scan.",
    "Last scan {when}.": "Letzter Scan {when}.",
    "No scan has finished yet.": "Es ist noch kein Scan durchgelaufen.",
    "Scan ranges": "Scanbereiche",
    "Addresses in {net}": "Adressen in {net}",
    "with services": "mit Diensten",
    "newly discovered": "neu entdeckt",
    "found, not on the dashboard": "gefunden, nicht auf dem Dashboard",
    "nothing found": "nichts gefunden",
    "skipped": "ausgelassen",
    "not scanned": "nicht gescannt",
    "not scanned yet": "noch nicht gescannt",
    "hidden services only": "nur ausgeblendete Dienste",
    "new": "neu",
    "Web service": "Webdienst",
    "Service": "Dienst",
    "new, seen {when}": "neu, gesehen {when}",
    "under Later, seen {when}": "unter „Später“, gesehen {when}",
    "{n} hidden": "{n} ausgeblendet",
    "“Nothing found” does not mean free: ScoutKeep only sees devices with one of its ports open. It says nothing about addresses that are not scanned.": (
        "„Nichts gefunden“ heißt nicht frei: ScoutKeep sieht nur Geräte, bei denen einer der gesuchten "
        "Ports offen ist. Über nicht gescannte Adressen sagt die Karte nichts."
    ),
    "Not on the map": "Nicht auf der Karte",
    "Tiles whose address is a name or lies on the internet.": (
        "Kacheln, deren Adresse ein Name ist oder im Internet liegt."
    ),
    # settings
    "Settings": "Einstellungen",
    "Look": "Aussehen",
    "Applies to this browser only.": "Gilt nur für diesen Browser.",
    "Warm": "Warm",
    "Control room": "Leitstand",
    "Bright and round, dark if your device is set to dark.": "Hell und rund, dunkel, wenn dein Gerät auf dunkel steht.",
    "Always dark, with radar and response times.": "Immer dunkel, mit Radar und Antwortzeiten.",
    "chosen": "gewählt",
    "Change the password": "Passwort ändern",
    "Current password": "Bisheriges Passwort",
    "New password": "Neues Passwort",
    "New password again": "Neues Passwort noch einmal",
    "The current password is wrong.": "Das bisherige Passwort stimmt nicht.",
    "The password is changed. Other browsers have to log in again.": (
        "Das Passwort ist geändert. Andere Browser müssen sich neu anmelden."
    ),
    "Backup": "Backup",
    "One file with tiles, categories, found and hidden services, scan settings and own fingerprints. Not in it: the admin password and what is set in the configuration file (e.g. .env).": (
        "Eine Datei mit Kacheln, Kategorien, gefundenen und ausgeblendeten Diensten, Scan-Einstellungen und "
        "eigenen Fingerabdrücken. Nicht dabei: das Admin-Passwort und was in der Konfigurationsdatei steht "
        "(z. B. .env)."
    ),
    "Download backup": "Backup herunterladen",
    "Load a backup": "Backup einspielen",
    "Backup file": "Backup-Datei",
    "Replace the tiles, services and scan settings that are here now": (
        "Kacheln, Dienste und Scan-Einstellungen ersetzen, die jetzt hier sind"
    ),
    "What is here now is kept first: as a backup file in the folder backups of the data directory (the last five).": (
        "Was jetzt hier ist, wird vorher aufgehoben: als Backup-Datei im Ordner backups des Datenverzeichnisses "
        "(die letzten fünf)."
    ),
    "Please choose a backup file first.": "Bitte zuerst eine Backup-Datei auswählen.",
    "Please confirm that the backup replaces what is there.": "Bitte bestätige, dass das Backup ersetzt, was da ist.",
    "The backup is loaded. ScoutKeep now checks what is running, that can take a few minutes.": (
        "Das Backup ist eingespielt. ScoutKeep prüft jetzt, was läuft, das kann ein paar Minuten dauern."
    ),
    "The backup could not be loaded: {why}. Nothing was changed.": (
        "Das Backup ließ sich nicht einspielen: {why}. Es wurde nichts geändert."
    ),
    "the database is busy, please try again": "die Datenbank ist beschäftigt, bitte noch einmal versuchen",
    "a value the database refuses": "ein Wert, den die Datenbank ablehnt",
    # backup.py (BackupError)
    "The file is larger than {n} MB, that is not a backup.": "Die Datei ist größer als {n} MB, das ist kein Backup.",
    "This file is not a ScoutKeep backup.": "Diese Datei ist kein ScoutKeep-Backup.",
    "This backup comes from a newer version. Please update ScoutKeep first.": (
        "Dieses Backup stammt aus einer neueren Version. Bitte zuerst ScoutKeep aktualisieren."
    ),
    "The backup is damaged ({where}). Nothing was changed.": "Das Backup ist beschädigt ({where}). Es wurde nichts geändert.",
    # login
    "Too many attempts. Please try again in {n} s.": "Zu viele Versuche. Bitte in {n} s noch einmal.",
    "Name or password is wrong.": "Name oder Passwort stimmt nicht.",
    "Forgot the password? On the server: scoutkeep-admin set-password": (
        "Passwort vergessen? Auf dem Server: scoutkeep-admin set-password"
    ),
    "Welcome": "Willkommen",
    "Welcome to ScoutKeep!": "Willkommen bei ScoutKeep!",
    "First set a password for the admin. The admin sets up scans and brings found services to the dashboard.": (
        "Leg zuerst ein Passwort für den Admin fest. Der Admin richtet die Scans ein und holt gefundene "
        "Dienste aufs Dashboard."
    ),
    "The two passwords differ.": "Die beiden Passwörter sind verschieden.",
    "The password needs at least 8 characters.": "Das Passwort braucht mindestens 8 Zeichen.",
    "Password again": "Passwort noch einmal",
    "Set password": "Passwort festlegen",
    "You have a backup from another installation? Set a password first, then load the backup under Settings.": (
        "Du hast ein Backup aus einer anderen Installation? Leg zuerst ein Passwort fest und spiel das "
        "Backup dann unter „Einstellungen“ ein."
    ),
}


def pick_lang(accept_language: str | None, wanted: str | None = None) -> str:
    """The language from ?lang= or the cookie if valid, otherwise the first match in Accept-Language."""
    if wanted in LANGS:
        return wanted
    for part in (accept_language or "").split(","):
        code = part.split(";")[0].strip().lower()[:2]
        if code in LANGS:
            return code
    return "en"


def translator(lang: str):
    def t(text: str, **kw: object) -> str:
        out = DE.get(text, text) if lang == "de" else text
        return out.format(**kw) if kw else out

    return t
