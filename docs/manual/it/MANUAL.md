# ApkScanner — Manuale utente

ApkScanner controlla le app installate su un telefono Android collegato al PC con il cavo USB. Copia sul PC i file APK delle app, li analizza **senza eseguirli** (permessi, codice, firme, regole YARA, indicatori di stalkerware e di minacce note), assegna a ogni app un punteggio di rischio e produce un report PDF e JSON. Il telefono non viene modificato: le interrogazioni ADB sono in sola lettura e i file copiati vengono cancellati a fine scansione.

## Indice

1. [Prima di iniziare](#1-prima-di-iniziare)
2. [Primo avvio: lingua e termini d'uso](#2-primo-avvio-lingua-e-termini-duso)
3. [La finestra principale](#3-la-finestra-principale)
4. [Strumenti: ADB, report, telefono e lingua](#4-strumenti-adb-report-telefono-e-lingua)
5. [Regole YARA](#5-regole-yara)
6. [Stalkerware](#6-stalkerware)
7. [Threat Intel](#7-threat-intel)
8. [Scansione: prescansione e scelta delle app](#8-scansione-prescansione-e-scelta-delle-app)
9. [I risultati](#9-i-risultati)
10. [I report](#10-i-report)
11. [Punteggio e livelli di rischio](#11-punteggio-e-livelli-di-rischio)
12. [Manuale e Informazioni](#12-manuale-e-informazioni)
13. [Privacy e licenze](#13-privacy-e-licenze)
14. [Problemi frequenti](#14-problemi-frequenti)

---

## 1. Prima di iniziare

Ti servono:

- un PC con Windows 10 o 11 (ApkScanner funziona anche su Linux e macOS, senza la cornice di Windows 11);
- un telefono Android e un cavo USB **dati** (alcuni cavi caricano soltanto);
- sul telefono, il **Debug USB** attivo: *Impostazioni › Info sul telefono*, tocca sette volte *Numero build* per sbloccare le *Opzioni sviluppatore*, poi in *Opzioni sviluppatore* attiva *Debug USB*.

Al primo collegamento il telefono chiede **"Consentire debug USB?"**: sblocca lo schermo, spunta *Consenti sempre da questo computer* e tocca *OK*.

ApkScanner non installa nulla nel sistema: ADB e le banche dati stanno nella cartella `tools` accanto al programma e si scaricano dalle pagine del programma (vedi i capitoli [4](#4-strumenti-adb-report-telefono-e-lingua), [5](#5-regole-yara), [6](#6-stalkerware) e [7](#7-threat-intel)). Senza ADB non si può scansionare: scaricalo per primo.

> Usa ApkScanner solo su telefoni tuoi o che sei autorizzato ad analizzare. I report possono contenere dati personali: conservali con cura.

## 2. Primo avvio: lingua e termini d'uso

Alla prima apertura compare una finestra che non si può chiudere né mettere dietro alle altre.

1. **Scegli la lingua.** I pulsanti mostrano le nove lingue disponibili: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά, Shqip. La lingua vale per l'interfaccia, per questo manuale e per i report PDF; si può cambiare più tardi nella pagina Strumenti.

   ![Scelta della lingua](01-language.png)

2. **Leggi i termini d'uso.** Il testo è nella lingua scelta. Il pulsante **Accetto** si attiva solo dopo aver fatto scorrere il testo fino in fondo. **Rifiuto** chiude il programma. Il link *Scegli la lingua* in basso a sinistra riporta al passo 1.

   ![Termini d'uso](02-terms.png)

L'accettazione viene salvata in `config.json` con la versione dei termini e la data: la finestra ricompare solo se i termini cambiano versione. I termini si possono rileggere in qualsiasi momento dalla pagina [Informazioni](#12-manuale-e-informazioni).

## 3. La finestra principale

![La pagina Scansione](03-scan.png)

La finestra è divisa in tre parti.

- **Intestazione**: il logo, la versione e, a destra, lo **stato di ADB e del telefono**. Il pallino è rosso finché non c'è un telefono pronto. Il pulsante ↻ cerca di nuovo il telefono.
- **Barra a sinistra**: le pagine del programma. Il pulsante ≡ in basso la riduce alle sole sigle.
- **Pagina**: il contenuto della voce scelta.

Accanto a quattro voci della barra c'è un **pallino di stato**:

| Voce | Verde | Giallo | Rosso |
|------|-------|--------|-------|
| Regole YARA | regole YARA-Forge aggiornate da meno di 30 giorni | scaricate da più di 30 giorni | non scaricate |
| Stalkerware | indicatori aggiornati da meno di 30 giorni | più vecchi di 30 giorni | non scaricati |
| Threat Intel | feed aggiornati da meno di 30 giorni | più vecchi di 30 giorni | non scaricati |
| Strumenti | — | — | ADB non scaricato |

Le stesse date compaiono, con lo stesso colore, nelle schede delle rispettive pagine. Passando il mouse sul pallino si legge lo stato per esteso.

In basso, il **piede** mostra l'ultimo messaggio di stato a sinistra e l'autore del programma a destra.

## 4. Strumenti: ADB, report, telefono e lingua

![Strumenti](10-tools.png)

- **Android Platform-Tools (ADB)**: lo strumento con cui il PC parla con il telefono. **Scarica / Aggiorna ADB** lo scarica dal sito ufficiale di Google nella cartella `tools\platform-tools`. Finché manca, la scheda e la voce *Strumenti* sono rosse e la scansione non parte. Se ADB è già installato nel sistema, viene usato quello.
- **Report**: ogni scansione ha una propria cartella in `reports\` (vedi [capitolo 10](#10-i-report)). **Apri cartella report** la apre in Esplora file.
- **Dispositivo**: **Aggiorna dispositivo** ripete la ricerca del telefono, per esempio dopo aver autorizzato il debug USB sullo schermo.
- **Lingua · Language**: cambia la lingua dell'interfaccia, del manuale e dei report delle scansioni successive. La finestra si ricostruisce subito, senza perdere registro e risultati.

## 5. Regole YARA

![Regole YARA](07-yara.png)

Le regole YARA descrivono sequenze di byte e stringhe tipiche di malware e spyware. ApkScanner le applica a ogni APK e ai file eseguibili al suo interno.

- **Regole YARA personalizzate (yara.conf)**: un editor per le tue regole, nel file `yara.conf` accanto al programma. **Carica** rilegge il file, **Valida** lo compila e segnala gli errori con il numero di riga, **Salva** lo scrive. Accanto ai pulsanti vedi quante regole contiene e la data dell'ultima modifica.
- **Regole YARA-Forge**: la raccolta pubblica di YARAHQ, già filtrata sulle firme utili per Android. **Scarica regole YARA Android** la scarica (o la aggiorna) in `tools\yara-forge`. La scheda mostra quante regole sono attive e la data dell'ultimo aggiornamento, verde se recente e gialla dopo 30 giorni. Ogni raccolta mantiene la propria licenza.

Nel report, ogni corrispondenza YARA è elencata per nome di regola, e la sezione *Motori e banche dati* riporta la versione di YARA e la data delle regole usate.

## 6. Stalkerware

![Stalkerware](08-stalkerware.png)

Gli stalkerware sono app di sorveglianza nascoste. La pagina gestisce la banca dati degli **indicatori** mantenuta da Echap (Coalition Against Stalkerware): nomi dei pacchetti, certificati di firma e server di comando delle famiglie note.

- **Banca dati degli indicatori di stalkerware**: **Scarica / Aggiorna indicatori** la scarica in `tools\stalkerware-indicators`. La scheda mostra quante famiglie contiene e la data dell'aggiornamento, verde o gialla come nelle altre pagine.
- **Famiglie note**: l'elenco delle famiglie, con la casella di ricerca per nome, pacchetto o dominio.
- **Indicatori personalizzati**: un editor nello stesso formato del file ufficiale (`stalkerware_custom.yaml`) per aggiungere famiglie viste nei tuoi casi. **Carica**, **Valida** e **Salva** come per le regole YARA.

Durante la scansione, ogni app viene confrontata con pacchetti, certificati e server: una corrispondenza è un segnale forte, compare già nella [prescansione](#8-scansione-prescansione-e-scelta-delle-app) e porta l'app al livello ALTO. Se gli indicatori non sono scaricati, il controllo viene saltato e il report lo dice.

## 7. Threat Intel

![Threat Intel](09-intel.png)

La pagina raccoglie le verifiche contro le banche dati di minacce note e le analisi facoltative più lente.

- **abuse.ch · ThreatFox, URLhaus, MalwareBazaar**: inserisci la tua **Auth-Key** gratuita (si ottiene su abuse.ch) e premi **Salva**. **Scarica / Aggiorna feed** scarica in `tools\threat-intel` i server di comando dei malware, i siti che distribuiscono malware e le impronte dei file malevoli noti; il confronto avviene sul PC, i domini contattati dalle app non escono dal computer. La casella **Verifiche online** aggiunge, per ogni app, la ricerca dell'impronta dell'APK su MalwareBazaar e dei domini insoliti su ThreatFox e URLhaus. Sui siti di condivisione file conta solo il link esatto, mai l'intero sito.
- **Età del dominio (RDAP)**: con la casella attiva, per ogni app vengono cercate le date di registrazione fino a 15 domini non comuni: un dominio registrato da pochi giorni è un segnale sospetto. I risultati restano in cache 30 giorni.
- **Analisi profonda del codice**: ricostruisce, con androguard, chi chiama le API sensibili (SMS, registrazione, posizione, contatti…). È lenta: con il campo **MB** puoi saltare le app il cui codice supera quella dimensione.
- **Cache**: i risultati di VirusTotal e di abuse.ch/RDAP vengono riusati per il numero di giorni indicato, così le scansioni ripetute non consumano le quote delle chiavi. **Aggiorna** rilegge le dimensioni, i due pulsanti **Svuota** cancellano le cache.

Le funzioni che contattano servizi esterni sono tutte facoltative e inviano solo il necessario: impronte SHA-256 e nomi di dominio, mai i file.

## 8. Scansione: prescansione e scelta delle app

La pagina **Scansione** (vedi la figura nel [capitolo 3](#3-la-finestra-principale)) ha quattro schede.

**Opzioni di scansione**

- **Includi app di sistema**: analizza anche le app preinstallate (molte, e di norma a basso rischio).
- **Cerca APK in /sdcard**: cerca file APK salvati nella memoria del telefono, non installati.
- **Limite app**: analizza solo le prime N app scelte (0 = nessun limite).

**VirusTotal**: inserisci la tua chiave API, premi **Salva chiave** e spunta **Abilita verifica VirusTotal**. Viene inviata solo l'impronta SHA-256 di ogni APK, mai il file. Le chiavi gratuite consentono 4 verifiche al minuto: i risultati restano in cache per i giorni impostati nella pagina Threat Intel.

**Esegui scansione**

1. Collega il telefono e aspetta che l'intestazione mostri *ADB ready* con il nome del telefono.
2. Premi **Prescansione**: il programma elenca le app installate, in ordine alfabetico, nella scheda **Selezione app**. Le app di sistema compaiono solo se hai spuntato *Includi app di sistema*. Un'app che corrisponde a uno stalkerware noto è segnata subito in rosso.

   ![Selezione delle app dopo la prescansione](04-selection.png)

3. Spunta le app da analizzare. I pulsanti **Tutte**, **Nessuna** e **Fuori dagli store** (solo le app non installate da uno store ufficiale, le più sospette) aiutano a scegliere; il campo **Filtro** restringe l'elenco per nome o per installatore.
4. Premi **Avvia scansione**. La barra avanza e la scheda **Log** racconta ogni passo: i moduli usati o saltati (`[USED]`, `[SKIPPED]`, `[OFF]`), le app copiate, le corrispondenze trovate. La scansione gira in sottofondo: la finestra resta usabile. Chiudere il programma durante una scansione chiede conferma.

Se chiudi e riapri il programma, la scansione successiva confronta le app con quella precedente dello stesso telefono e segnala nel report le app **nuove**, **rimosse** e **cambiate**.

## 9. I risultati

![Risultati](05-results.png)

A fine scansione la scheda **Risultati** mostra la tabella delle app, con le schede **Tutte le app**, **Alto**, **Medio** e **Basso** (il numero accanto indica quante app ci sono in ogni gruppo). Per ogni app: livello di rischio, punteggio, nome, pacchetto e i segnali principali.

Con un **doppio clic** su una riga si apre il dettaglio dell'app:

![Dettaglio di un'app](06-detail.png)

- **Segnali forti**: i motivi principali del livello di rischio (icona nascosta, servizio di accessibilità attivo, stalkerware noto, canale di esfiltrazione…).
- **Evidenze**: tutte le osservazioni, con i punti che hanno aggiunto al punteggio.
- **YARA**: le regole che hanno riconosciuto l'app.
- **VirusTotal**, **SHA-256**, **Installata da**, **Percorso** sul telefono.

**Apri PDF di dettaglio** apre il report della singola app; **Apri report** nella scheda *Esegui scansione* apre il riepilogo dell'intera scansione.

## 10. I report

Ogni scansione crea una cartella in `reports\` con:

| File | Contenuto |
|------|-----------|
| `00_summary.pdf` | riepilogo: stato del telefono, app per livello di rischio, segnali critici, cambiamenti rispetto alla scansione precedente, metodo e fonti, con i link ai PDF di dettaglio |
| `apps\*.pdf` | un PDF per ogni app analizzata: permessi, componenti, stringhe sospette, YARA, indicatori, threat intel, hash dei file e certificati |
| `scan.json` | tutti i dati della scansione in formato leggibile dai programmi |
| esportazioni IOC | domini, IP e hash trovati, per altri strumenti |

Ogni PDF contiene la sezione **Motori e banche dati usati**: per ApkScanner, ADB, androguard, YARA, le regole YARA-Forge, gli indicatori di stalkerware, i feed abuse.ch, VirusTotal, RDAP e l'analisi profonda indica versione o data e se il modulo è stato **usato**, **saltato** (non scaricato) o **disattivato**. Così un risultato si può sempre ricondurre alle regole e agli indicatori in uso quel giorno.

I report sono nella lingua impostata al momento della scansione.

## 11. Punteggio e livelli di rischio

Ogni osservazione aggiunge punti al punteggio dell'app: permessi pericolosi, servizi di accessibilità o di amministrazione del dispositivo, avvio automatico, icona nascosta, caricamento dinamico di codice, comandi di shell, packer, canali di esfiltrazione (bot Telegram, webhook Discord, ngrok, pastebin…), corrispondenze YARA, indicatori di stalkerware, segnalazioni di VirusTotal e abuse.ch, domini registrati di recente, imitazione del nome di un'app famosa.

| Livello | App sconosciute | App di editori affidabili |
|---------|-----------------|---------------------------|
| **ALTO** (rosso) | punteggio ≥ 35 | punteggio ≥ 25 |
| **MEDIO** (giallo) | punteggio ≥ 15 | punteggio ≥ 12 |
| **BASSO** | sotto | sotto |

Le app di sistema sono sempre BASSO, salvo segnali forti. Alcuni segnali (stalkerware noto, campione malevolo noto, profilo da stalkerware con icona nascosta e privilegi di monitoraggio attivi) portano direttamente al livello ALTO.

> I risultati sono indicazioni da verificare, non prove: un'app al livello ALTO merita un controllo, non è automaticamente dannosa, e un'app al livello BASSO non è garantita innocua.

## 12. Manuale e Informazioni

![Il manuale dentro il programma](11-manual.png)

La pagina **Manuale** mostra questo testo nella lingua dell'interfaccia. A sinistra c'è l'indice dei capitoli (clic per saltare) e la casella di ricerca: scrivi almeno due lettere, le occorrenze si evidenziano nel testo e nelle tabelle, **Invio** o ▼ va alla successiva, **Maiusc+Invio** o ▲ alla precedente, **Esc** svuota la ricerca. Il clic su un'immagine la apre a grandezza naturale. I file del manuale sono in `docs\manual\<lingua>\MANUAL.md`.

![Informazioni](12-about.png)

La pagina **Informazioni** riporta versione, autore e licenza, con i link per rileggere i **Termini d'uso**, aprire le **Licenze di terze parti** e la **Cartella licenze**, e la data in cui hai accettato i termini.

## 13. Privacy e licenze

ApkScanner lavora in locale e non invia nulla all'autore. Le funzioni facoltative che contattano servizi esterni inviano solo i dati necessari: VirusTotal e MalwareBazaar ricevono l'impronta SHA-256 dei file, ThreatFox, URLhaus e RDAP i nomi di dominio. I file APK copiati dal telefono vengono cancellati a fine scansione; i report restano in `reports\` finché non li elimini.

Il programma è distribuito con licenza GNU GPL v3 con termini aggiuntivi di attribuzione (file `LICENSE` e `NOTICE`). ADB, le regole YARA-Forge, gli indicatori di stalkerware e i feed abuse.ch non sono inclusi nel programma: vengono scaricati dalle fonti ufficiali e mantengono le proprie licenze (`THIRD_PARTY_LICENSES.md` e cartella `licenses`).

## 14. Problemi frequenti

**L'intestazione dice "Nessun dispositivo collegato".** Controlla il cavo (deve essere un cavo dati), che il debug USB sia attivo e che sul telefono tu abbia risposto *OK* alla richiesta di autorizzazione. Poi premi ↻ o **Aggiorna dispositivo** nella pagina Strumenti. Alcuni telefoni richiedono di impostare la connessione USB su *Trasferimento file*.

**"Non autorizzato" (unauthorized).** Sblocca lo schermo del telefono e accetta la richiesta di debug USB; se non compare, disattiva e riattiva il debug USB o revoca le autorizzazioni USB nelle *Opzioni sviluppatore*.

**La voce Strumenti è rossa.** ADB non è stato scaricato: apri Strumenti e premi **Scarica / Aggiorna ADB**.

**Un pallino è giallo.** La banca dati è più vecchia di 30 giorni: apri la pagina e premi il pulsante di aggiornamento. La scansione funziona comunque con i dati che hai.

**Nel report un modulo risulta "saltato".** Non era scaricato al momento della scansione: scaricalo e ripeti la scansione.

**VirusTotal risponde con un errore di quota.** Le chiavi gratuite consentono 4 richieste al minuto e 500 al giorno: riduci le app scelte o aspetta; i risultati già ottenuti restano in cache.

**La scansione è lenta.** L'analisi profonda e le verifiche online allungano i tempi: disattivale nella pagina Threat Intel, oppure alza il limite in MB per saltare le app più grandi.

**I report sono nella lingua sbagliata.** La lingua si applica alle scansioni avviate dopo il cambio: cambia lingua in Strumenti e ripeti la scansione.
