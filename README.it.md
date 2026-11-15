# ApkScanner

**Analisi del rischio delle app Android, per Windows 11** · [Read in English](README.md)

ApkScanner si collega a un telefono Android via USB (ADB), copia sul PC le app
installate e le analizza in modo **statico**, senza eseguirle. Segnala le app
potenzialmente dannose (stalkerware, spyware, trojan bancari, adware) e produce
un report PDF e JSON per ogni scansione.

Il telefono non viene mai modificato: le interrogazioni ADB sono in sola
lettura e i file APK copiati vengono cancellati a fine scansione.

## Cosa controlla

- **Permessi e manifest**: permessi pericolosi, servizi di accessibilità e di
  amministrazione del dispositivo, avvio automatico, icona nascosta.
- **Codice**: caricamento dinamico di codice, comandi di shell e accesso root,
  packer, canali di esfiltrazione (bot Telegram, webhook Discord,
  ngrok, pastebin…), URL e indirizzi IP incorporati.
- **YARA**: regole personalizzate in `yara.conf` e, a scelta, le regole
  YARA-Forge.
- **Stalkerware**: nomi dei pacchetti, certificati di firma e server C2 degli
  stalkerware noti (indicatori Echap, CC BY 4.0).
- **Threat intelligence**: ThreatFox, URLhaus e MalwareBazaar (abuse.ch), età
  dei domini tramite RDAP e, a scelta, VirusTotal solo tramite impronta (hash).
- **Stato del telefono**: versione di Android e patch di sicurezza, opzioni
  sviluppatore, origini sconosciute, amministratori e servizi di accessibilità
  attivi.
- **Analisi profonda** (facoltativa, più lenta): grafo delle chiamate alle API
  sensibili, costruito con androguard.

Ogni report riporta le versioni dei motori e dei database usati per la
scansione (YARA, YARA-Forge, indicatori di stalkerware, feed di threat
intelligence) e se ciascuno è stato usato o saltato.

## Requisiti

- Windows 10 o 11 (funziona anche su Linux e macOS, senza la cornice di
  Windows 11)
- Python 3.11 o successivo
- Un telefono Android con il **debug USB** attivo

## Installazione

```bash
pip install -r requirements.txt
python scan.py
```

Al primo avvio ApkScanner chiede la **lingua** (English, Italiano, Deutsch,
Français, Español, Nederlands, Polski, Ελληνικά, Shqip) e mostra i **termini
d'uso**, da leggere fino in fondo e accettare per proseguire.

I moduli seguenti si scaricano dalle fonti ufficiali, dalle pagine a sinistra,
e non sono inclusi nel programma:

| Pagina | Modulo | Colore dello stato |
|--------|--------|--------------------|
| Strumenti | ADB (Platform-Tools di Google) | rosso se manca |
| Regole YARA | regole YARA-Forge | verde entro 30 giorni, giallo se più vecchie, rosso se mancano |
| Stalkerware | indicatori Echap | verde entro 30 giorni, giallo se più vecchi, rosso se mancano |
| Threat Intel | feed abuse.ch (Auth-Key gratuita) | verde entro 30 giorni, giallo se più vecchi, rosso se mancano |

## Uso

1. Collega il telefono con il debug USB attivo e conferma l'autorizzazione sul
   telefono.
2. Nella pagina **Scansione** premi **Prescansione** per elencare le app,
   scegli quelle da analizzare (o tutte) e premi **Avvia scansione**.
3. A fine scansione si apre la tabella dei risultati. Con un doppio clic su
   un'app vedi i dettagli, oppure apri il report PDF da `reports/`.

## Manuale

La pagina **Manuale** nella barra a sinistra mostra il manuale utente completo, con le immagini, nella lingua dell'interfaccia (`docs/manual/<lingua>/MANUAL.md`, nove lingue). Ha l'indice dei capitoli e la ricerca nel testo (Ctrl+F).

## Creare l'eseguibile

```bash
pip install -r requirements-build.txt
python build.py
```

Il risultato è in `final_dist/ApkScanner/`: un normale eseguibile PyInstaller
con i moduli sorgente non modificati (nessuna cifratura o offuscamento). Il pacchetto contiene `LICENSE`,
`NOTICE`, `THIRD_PARTY_LICENSES.md`, `TERMS.md` e la cartella `licenses/` con la
licenza di ogni libreria inclusa. Non contiene mai ADB, le regole e i feed
scaricati, i report o `config.json`.

## Privacy

ApkScanner lavora in locale e non invia nulla all'autore. I controlli online
facoltativi inviano solo il necessario: le impronte dei file a VirusTotal e
MalwareBazaar, i domini a ThreatFox, URLhaus e RDAP. I report possono contenere
dati personali del telefono analizzato: conservali con cura.

Usa ApkScanner solo su telefoni tuoi o che sei autorizzato ad analizzare.

## Licenza

GNU GPL v3 con termini aggiuntivi di attribuzione (sezione 7): vedi
[`LICENSE`](LICENSE) e [`NOTICE`](NOTICE). Componenti di terze parti:
[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md). Termini d'uso:
[`TERMS.md`](TERMS.md).

Andrea Cumini - andrea@osintinfo.net - www.osintinfo.net
