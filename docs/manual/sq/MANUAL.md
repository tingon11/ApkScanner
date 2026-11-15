# ApkScanner — Manuali i përdoruesit

ApkScanner kontrollon aplikacionet e instaluara në një telefon Android të lidhur me kompjuterin me kabllo USB. Kopjon në kompjuter skedarët APK të aplikacioneve, i analizon **pa i ekzekutuar** (lejet, kodin, nënshkrimet, rregullat YARA, treguesit e stalkerware dhe të kërcënimeve të njohura), i jep çdo aplikacioni një vlerësim rreziku dhe prodhon një raport PDF dhe JSON. Telefoni nuk ndryshohet: pyetjet ADB janë vetëm për lexim dhe skedarët e kopjuar fshihen në fund të skanimit.

## Përmbajtja

1. [Para se të filloni](#1-para-se-të-filloni)
2. [Hapja e parë: gjuha dhe kushtet e përdorimit](#2-hapja-e-parë-gjuha-dhe-kushtet-e-përdorimit)
3. [Dritarja kryesore](#3-dritarja-kryesore)
4. [Mjetet: ADB, raportet, telefoni dhe gjuha](#4-mjetet-adb-raportet-telefoni-dhe-gjuha)
5. [Rregullat YARA](#5-rregullat-yara)
6. [Stalkerware](#6-stalkerware)
7. [Threat Intel](#7-threat-intel)
8. [Skanimi: paraskanimi dhe zgjedhja e aplikacioneve](#8-skanimi-paraskanimi-dhe-zgjedhja-e-aplikacioneve)
9. [Rezultatet](#9-rezultatet)
10. [Raportet](#10-raportet)
11. [Vlerësimi dhe nivelet e rrezikut](#11-vlerësimi-dhe-nivelet-e-rrezikut)
12. [Manuali dhe Informacione](#12-manuali-dhe-informacione)
13. [Privatësia dhe licencat](#13-privatësia-dhe-licencat)
14. [Probleme të shpeshta](#14-probleme-të-shpeshta)

---

## 1. Para se të filloni

Ju duhen:

- një kompjuter me Windows 10 ose 11 (ApkScanner punon edhe në Linux dhe macOS, pa kornizën e Windows 11);
- një telefon Android dhe një kabllo USB **për të dhëna** (disa kabllo vetëm karikojnë);
- në telefon, **Korrigjimi USB** (USB debugging) i aktivizuar: *Cilësimet › Rreth telefonit*, prekni shtatë herë *Numri i ndërtimit* për të zhbllokuar *Opsionet e zhvilluesit*, pastaj te *Opsionet e zhvilluesit* aktivizoni *Korrigjimi USB*.

Në lidhjen e parë telefoni pyet **"Të lejohet korrigjimi USB?"**: zhbllokoni ekranin, shënoni *Lejo gjithmonë nga ky kompjuter* dhe prekni *OK*.

ApkScanner nuk instalon asgjë në sistem: ADB dhe bazat e të dhënave qëndrojnë në dosjen `tools` pranë programit dhe shkarkohen nga faqet e programit (shihni kapitujt [4](#4-mjetet-adb-raportet-telefoni-dhe-gjuha), [5](#5-rregullat-yara), [6](#6-stalkerware) dhe [7](#7-threat-intel)). Pa ADB nuk mund të skanohet: shkarkojeni atë të parin.

> Përdoreni ApkScanner vetëm në telefona tuajt ose që jeni të autorizuar t'i analizoni. Raportet mund të përmbajnë të dhëna personale: ruajini me kujdes.

## 2. Hapja e parë: gjuha dhe kushtet e përdorimit

Në hapjen e parë shfaqet një dritare që nuk mund të mbyllet dhe as të vendoset pas të tjerave.

1. **Zgjidhni gjuhën.** Butonat tregojnë nëntë gjuhët e disponueshme: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά, Shqip. Gjuha vlen për ndërfaqen, për këtë manual dhe për raportet PDF; mund të ndryshohet më vonë në faqen Mjetet.

   ![Zgjedhja e gjuhës](01-language.png)

2. **Lexoni kushtet e përdorimit.** Teksti është në gjuhën e zgjedhur. Butoni **Pranoj** aktivizohet vetëm pasi ta keni rrëshqitur tekstin deri në fund. **Refuzoj** mbyll programin. Lidhja *Zgjidhni gjuhën* poshtë majtas kthen te hapi 1.

   ![Kushtet e përdorimit](02-terms.png)

Pranimi ruhet në `config.json` me versionin e kushteve dhe datën: dritarja rishfaqet vetëm nëse kushtet ndryshojnë version. Kushtet mund të rilexohen në çdo moment nga faqja [Informacione](#12-manuali-dhe-informacione).

## 3. Dritarja kryesore

![Faqja Skanimi](03-scan.png)

Dritarja ndahet në tri pjesë.

- **Koka**: logoja, versioni dhe, djathtas, **gjendja e ADB dhe e telefonit**. Pika mbetet e kuqe derisa një telefon të jetë gati. Butoni ↻ kërkon përsëri telefonin.
- **Shiriti majtas**: faqet e programit. Butoni ≡ poshtë e ngushton vetëm te shkurtesat.
- **Faqja**: përmbajtja e zërit të zgjedhur.

Katër zëra të shiritit kanë një **pikë gjendjeje**:

| Zëri | E gjelbër | E verdhë | E kuqe |
|------|-----------|----------|--------|
| Rregullat YARA | rregullat YARA-Forge të përditësuara para më pak se 30 ditësh | të shkarkuara para më shumë se 30 ditësh | të pashkarkuara |
| Stalkerware | treguesit të përditësuar para më pak se 30 ditësh | më të vjetër se 30 ditë | të pashkarkuar |
| Threat Intel | burimet të përditësuara para më pak se 30 ditësh | më të vjetra se 30 ditë | të pashkarkuara |
| Mjetet | — | — | ADB i pashkarkuar |

Të njëjtat data shfaqen, me të njëjtën ngjyrë, në kartat e faqeve përkatëse. Duke kaluar miun mbi pikë lexohet gjendja e plotë.

Poshtë, **fundi i faqes** tregon majtas mesazhin e fundit të gjendjes dhe djathtas autorin e programit.

## 4. Mjetet: ADB, raportet, telefoni dhe gjuha

![Mjetet](10-tools.png)

- **Android Platform-Tools (ADB)**: mjeti me të cilin kompjuteri komunikon me telefonin. **Shkarko / Përditëso ADB** e shkarkon nga faqja zyrtare e Google në `tools\platform-tools`. Derisa mungon, karta dhe zëri *Mjetet* janë të kuq dhe skanimi nuk nis. Nëse ADB është tashmë i instaluar në sistem, përdoret ai.
- **Raportet**: çdo skanim ka dosjen e vet në `reports\` (shihni [kapitullin 10](#10-raportet)). **Hap dosjen e raporteve** e hap në Explorer.
- **Pajisja**: **Rifresko pajisjen** kërkon përsëri telefonin, për shembull pasi të keni lejuar korrigjimin USB në ekran.
- **Gjuha · Language**: ndryshon gjuhën e ndërfaqes, të manualit dhe të raporteve të skanimeve të ardhshme. Dritarja rindërtohet menjëherë, pa humbur regjistrin dhe rezultatet.

## 5. Rregullat YARA

![Rregullat YARA](07-yara.png)

Rregullat YARA përshkruajnë sekuenca bajtesh dhe vargje tipike për malware dhe spyware. ApkScanner i zbaton në çdo APK dhe në skedarët e ekzekutueshëm brenda tij.

- **Rregulla YARA të personalizuara (yara.conf)**: një redaktor për rregullat tuaja, në skedarin `yara.conf` pranë programit. **Ngarko** e rilexon skedarin, **Verifiko** e përpilon dhe raporton gabimet me numrin e rreshtit, **Ruaj** e shkruan. Pranë butonave shihni sa rregulla përmban dhe datën e ndryshimit të fundit.
- **Rregullat YARA-Forge**: përmbledhja publike e YARAHQ, e filtruar tashmë për nënshkrimet e dobishme për Android. **Shkarko rregullat YARA për Android** e shkarkon (ose e përditëson) në `tools\yara-forge`. Karta tregon sa rregulla janë aktive dhe datën e përditësimit të fundit, e gjelbër nëse është e freskët dhe e verdhë pas 30 ditësh. Çdo përmbledhje ruan licencën e vet.

Në raport, çdo përputhje YARA renditet me emrin e rregullit, dhe seksioni *Motorët dhe bazat e të dhënave* tregon versionin e YARA dhe datën e rregullave të përdorura.

## 6. Stalkerware

![Stalkerware](08-stalkerware.png)

Stalkerware janë aplikacione të fshehura përgjimi. Faqja administron bazën e **treguesve** që mban Echap (Coalition Against Stalkerware): emrat e paketave, certifikatat e nënshkrimit dhe serverët e komandimit të familjeve të njohura.

- **Baza e treguesve të stalkerware**: **Shkarko / Përditëso treguesit** e shkarkon në `tools\stalkerware-indicators`. Karta tregon sa familje përmban dhe datën e përditësimit, e gjelbër ose e verdhë si në faqet e tjera.
- **Familjet e njohura**: lista e familjeve, me fushën e kërkimit sipas emrit, paketës ose domenit.
- **Tregues të personalizuar**: një redaktor në të njëjtin format me skedarin zyrtar (`stalkerware_custom.yaml`) për të shtuar familje të hasura në rastet tuaja. **Ngarko**, **Verifiko** dhe **Ruaj** si te rregullat YARA.

Gjatë skanimit, çdo aplikacion krahasohet me paketat, certifikatat dhe serverët: një përputhje është sinjal i fortë, shfaqet që në [paraskanim](#8-skanimi-paraskanimi-dhe-zgjedhja-e-aplikacioneve) dhe e çon aplikacionin në nivelin I LARTË. Nëse treguesit nuk janë shkarkuar, kontrolli anashkalohet dhe raporti e thotë.

## 7. Threat Intel

![Threat Intel](09-intel.png)

Faqja mbledh kontrollet ndaj bazave të kërcënimeve të njohura dhe analizat opsionale më të ngadalta.

- **abuse.ch · ThreatFox, URLhaus, MalwareBazaar**: shkruani **Auth-Key** tuaj falas (merret në abuse.ch) dhe shtypni **Ruaj**. **Shkarko / Përditëso burimet** shkarkon në `tools\threat-intel` serverët e komandimit të malware, faqet që e shpërndajnë dhe gjurmët e skedarëve keqdashës të njohur; krahasimi bëhet në kompjuter, domenet me të cilat komunikojnë aplikacionet nuk dalin nga kompjuteri. Kutia **Kontrollet në linjë** shton, për çdo aplikacion, kërkimin e gjurmës së APK-së në MalwareBazaar dhe të domeneve të pazakonta në ThreatFox dhe URLhaus. Në faqet e ndarjes së skedarëve vlen vetëm lidhja e saktë, kurrë e gjithë faqja.
- **Mosha e domenit (RDAP)**: me kutinë aktive, për çdo aplikacion kërkohen datat e regjistrimit deri në 15 domene jo të zakonshme: një domen i regjistruar para pak ditësh është sinjal i dyshimtë. Rezultatet mbeten në cache 30 ditë.
- **Analiza e thellë e kodit**: rindërton, me androguard, kush thërret API-të e ndjeshme (SMS, regjistrim, vendndodhje, kontakte…). Është e ngadaltë: me fushën **MB** mund të anashkaloni aplikacionet kodi i të cilave e kalon atë madhësi.
- **Cache-t**: rezultatet e VirusTotal dhe të abuse.ch/RDAP ripërdoren për numrin e ditëve të caktuar, që skanimet e përsëritura të mos harxhojnë kuotat e çelësave. **Rifresko** rilexon madhësitë, dy butonat **Pastro** fshijnë cache-t.

Funksionet që kontaktojnë shërbime të jashtme janë të gjitha opsionale dhe dërgojnë vetëm të nevojshmen: gjurmë SHA-256 dhe emra domenesh, kurrë skedarë.

## 8. Skanimi: paraskanimi dhe zgjedhja e aplikacioneve

Faqja **Skanimi** (shihni figurën në [kapitullin 3](#3-dritarja-kryesore)) ka katër karta.

**Opsionet e skanimit**

- **Përfshi aplikacionet e sistemit**: analizon edhe aplikacionet e parainstaluara (shumë, dhe zakonisht me rrezik të ulët).
- **Kërko APK në /sdcard**: kërkon skedarë APK të ruajtur në memorien e telefonit, të painstaluar.
- **Kufiri i aplikacioneve**: analizon vetëm N aplikacionet e para të zgjedhura (0 = pa kufi).

**VirusTotal**: shkruani çelësin tuaj API, shtypni **Ruaj çelësin** dhe shënoni **Aktivizo kontrollin VirusTotal**. Dërgohet vetëm gjurma SHA-256 e çdo APK-je, kurrë skedari. Çelësat falas lejojnë 4 kontrolle në minutë: rezultatet mbeten në cache për ditët e caktuara në faqen Threat Intel.

**Ekzekuto skanimin**

1. Lidhni telefonin dhe prisni që koka të tregojë *ADB ready* me emrin e telefonit.
2. Shtypni **Paraskanim**: programi rendit aplikacionet e instaluara, sipas alfabetit, në skedën **Zgjedhja e aplikacioneve**. Aplikacionet e sistemit shfaqen vetëm nëse keni shënuar *Përfshi aplikacionet e sistemit*. Një aplikacion që përputhet me një stalkerware të njohur shënohet menjëherë me të kuqe.

   ![Zgjedhja e aplikacioneve pas paraskanimit](04-selection.png)

3. Shënoni aplikacionet për analizë. Butonat **Të gjitha**, **Asnjë** dhe **Jashtë dyqaneve** (vetëm aplikacionet e painstaluara nga një dyqan zyrtar, më të dyshimtat) ndihmojnë në zgjedhje; fusha **Filtër** ngushton listën sipas emrit ose instaluesit.
4. Shtypni **Nis skanimin**. Shiriti përparon dhe skeda **Regjistri** përshkruan çdo hap: modulet e përdorura ose të anashkaluara (`[USED]`, `[SKIPPED]`, `[OFF]`), aplikacionet e kopjuara, përputhjet e gjetura. Skanimi punon në sfond: dritarja mbetet e përdorshme. Mbyllja e programit gjatë një skanimi kërkon konfirmim.

Nëse e mbyllni dhe e rihapni programin, skanimi pasues i krahason aplikacionet me skanimin e mëparshëm të të njëjtit telefon dhe shënon në raport aplikacionet **e reja**, **të hequra** dhe **të ndryshuara**.

## 9. Rezultatet

![Rezultatet](05-results.png)

Në fund të skanimit karta **Rezultatet** tregon tabelën e aplikacioneve, me skedat **Të gjitha aplikacionet**, **I lartë**, **Mesatar** dhe **I ulët** (numri pranë tregon sa aplikacione ka në çdo grup). Për çdo aplikacion: niveli i rrezikut, vlerësimi, emri, paketa dhe sinjalet kryesore.

Me **klikim të dyfishtë** në një rresht hapen hollësitë e aplikacionit:

![Hollësitë e një aplikacioni](06-detail.png)

- **Sinjale të forta**: arsyet kryesore të nivelit të rrezikut (ikonë e fshehur, shërbim aksesueshmërie aktiv, stalkerware i njohur, kanal nxjerrjeje të dhënash…).
- **Provat**: të gjitha vëzhgimet, me pikët që i kanë shtuar vlerësimit.
- **YARA**: rregullat që e kanë njohur aplikacionin.
- **VirusTotal**, **SHA-256**, **Instaluar nga**, **Shtegu** në telefon.

**Hap PDF-në e hollësive** hap raportin e atij aplikacioni të vetëm; **Hap raportin** në kartën *Ekzekuto skanimin* hap përmbledhjen e gjithë skanimit.

## 10. Raportet

Çdo skanim krijon një dosje në `reports\` me:

| Skedari | Përmbajtja |
|---------|------------|
| `00_summary.pdf` | përmbledhje: gjendja e telefonit, aplikacionet sipas nivelit të rrezikut, sinjalet kritike, ndryshimet nga skanimi i mëparshëm, metoda dhe burimet, me lidhjet drejt PDF-ve të hollësive |
| `apps\*.pdf` | një PDF për çdo aplikacion të analizuar: lejet, komponentët, vargjet e dyshimta, YARA, treguesit, threat intel, hash-et e skedarëve dhe certifikatat |
| `scan.json` | të gjitha të dhënat e skanimit në format të lexueshëm nga programet |
| eksportet IOC | domenet, IP-të dhe hash-et e gjetura, për mjete të tjera |

Çdo PDF përmban seksionin **Motorët dhe bazat e të dhënave të përdorura**: për ApkScanner, ADB, androguard, YARA, rregullat YARA-Forge, treguesit e stalkerware, burimet abuse.ch, VirusTotal, RDAP dhe analizën e thellë tregon versionin ose datën dhe nëse moduli u **përdor**, u **anashkalua** (i pashkarkuar) ose ishte **i çaktivizuar**. Kështu një rezultat mund të lidhet gjithmonë me rregullat dhe treguesit në përdorim atë ditë.

Raportet janë në gjuhën e caktuar në momentin e skanimit.

## 11. Vlerësimi dhe nivelet e rrezikut

Çdo vëzhgim shton pikë në vlerësimin e aplikacionit: leje të rrezikshme, shërbime aksesueshmërie ose administrimi të pajisjes, nisje automatike, ikonë e fshehur, ngarkim dinamik i kodit, komanda shell, packer, kanale nxjerrjeje të dhënash (bote Telegram, webhook Discord, ngrok, pastebin…), përputhje YARA, tregues stalkerware, zbulime nga VirusTotal dhe abuse.ch, domene të regjistruara së fundmi, imitim i emrit të një aplikacioni të njohur.

| Niveli | Aplikacione të panjohura | Aplikacione nga botues të besuar |
|--------|--------------------------|----------------------------------|
| **I LARTË** (e kuqe) | vlerësim ≥ 35 | vlerësim ≥ 25 |
| **MESATAR** (e verdhë) | vlerësim ≥ 15 | vlerësim ≥ 12 |
| **I ULËT** | nën | nën |

Aplikacionet e sistemit janë gjithmonë I ULËT, përveç sinjaleve të forta. Disa sinjale (stalkerware i njohur, mostër keqdashëse e njohur, profil stalkerware me ikonë të fshehur dhe privilegje monitorimi aktive) çojnë drejtpërdrejt në nivelin I LARTË.

> Rezultatet janë tregues për t'u verifikuar, jo prova: një aplikacion në nivelin I LARTË meriton kontroll, nuk është automatikisht i dëmshëm, dhe një aplikacion në nivelin I ULËT nuk është i garantuar i padëmshëm.

## 12. Manuali dhe Informacione

![Manuali brenda programit](11-manual.png)

Faqja **Manuali** tregon këtë tekst në gjuhën e ndërfaqes. Majtas janë përmbajtja e kapitujve (klikoni për të kaluar) dhe fusha e kërkimit: shkruani të paktën dy shkronja, përputhjet theksohen në tekst dhe në tabela, **Enter** ose ▼ kalon te tjetra, **Shift+Enter** ose ▲ te e mëparshmja, **Esc** pastron kërkimin. Klikimi në një figurë e hap në madhësi të plotë. Skedarët e manualit janë në `docs\manual\<gjuha>\MANUAL.md`.

![Informacione](12-about.png)

Faqja **Informacione** tregon versionin, autorin dhe licencën, me lidhjet për të rilexuar **Kushtet e përdorimit**, për të hapur **Licencat e palëve të treta** dhe **Dosjen e licencave**, dhe datën kur i pranuat kushtet.

## 13. Privatësia dhe licencat

ApkScanner punon në mënyrë lokale dhe nuk i dërgon asgjë autorit. Funksionet opsionale që kontaktojnë shërbime të jashtme dërgojnë vetëm të dhënat e nevojshme: VirusTotal dhe MalwareBazaar marrin gjurmën SHA-256 të skedarëve, ThreatFox, URLhaus dhe RDAP emrat e domeneve. Skedarët APK të kopjuar nga telefoni fshihen në fund të skanimit; raportet mbeten në `reports\` derisa t'i fshini.

Programi shpërndahet me licencën GNU GPL v3 me kushte shtesë atribuimi (skedarët `LICENSE` dhe `NOTICE`). ADB, rregullat YARA-Forge, treguesit e stalkerware dhe burimet abuse.ch nuk përfshihen në program: shkarkohen nga burimet zyrtare dhe ruajnë licencat e tyre (`THIRD_PARTY_LICENSES.md` dhe dosja `licenses`).

## 14. Probleme të shpeshta

**Koka thotë "Asnjë pajisje e lidhur".** Kontrolloni kabllon (duhet të jetë kabllo për të dhëna), që korrigjimi USB të jetë aktiv dhe që në telefon t'i jeni përgjigjur *OK* kërkesës për autorizim. Pastaj shtypni ↻ ose **Rifresko pajisjen** në faqen Mjetet. Disa telefona kërkojnë që lidhja USB të vendoset në *Transferim skedarësh*.

**"Unauthorized" (i paautorizuar).** Zhbllokoni ekranin e telefonit dhe pranoni kërkesën e korrigjimit USB; nëse nuk shfaqet, çaktivizoni dhe riaktivizoni korrigjimin USB ose revokoni autorizimet USB te *Opsionet e zhvilluesit*.

**Zëri Mjetet është i kuq.** ADB nuk është shkarkuar: hapni Mjetet dhe shtypni **Shkarko / Përditëso ADB**.

**Një pikë është e verdhë.** Baza e të dhënave është më e vjetër se 30 ditë: hapni faqen dhe shtypni butonin e përditësimit. Skanimi punon gjithsesi me të dhënat që keni.

**Në raport një modul del "i anashkaluar".** Nuk ishte i shkarkuar në momentin e skanimit: shkarkojeni dhe përsërisni skanimin.

**VirusTotal përgjigjet me gabim kuote.** Çelësat falas lejojnë 4 kërkesa në minutë dhe 500 në ditë: zgjidhni më pak aplikacione ose prisni; rezultatet e marra tashmë mbeten në cache.

**Skanimi është i ngadaltë.** Analiza e thellë dhe kontrollet në linjë e zgjasin kohën: çaktivizojini në faqen Threat Intel, ose rritni kufirin në MB për të anashkaluar aplikacionet më të mëdha.

**Raportet janë në gjuhën e gabuar.** Gjuha vlen për skanimet e nisura pas ndryshimit: ndryshoni gjuhën te Mjetet dhe përsërisni skanimin.
