# ApkScanner — Podręcznik użytkownika

ApkScanner sprawdza aplikacje zainstalowane na telefonie z Androidem podłączonym do komputera kablem USB. Kopiuje na komputer pliki APK aplikacji, analizuje je **bez uruchamiania** (uprawnienia, kod, podpisy, reguły YARA, wskaźniki stalkerware i znanych zagrożeń), przypisuje każdej aplikacji ocenę ryzyka i tworzy raport PDF oraz JSON. Telefon nie jest modyfikowany: zapytania ADB służą wyłącznie do odczytu, a skopiowane pliki są usuwane po zakończeniu skanowania.

## Spis treści

1. [Zanim zaczniesz](#1-zanim-zaczniesz)
2. [Pierwsze uruchomienie: język i warunki użytkowania](#2-pierwsze-uruchomienie-język-i-warunki-użytkowania)
3. [Okno główne](#3-okno-główne)
4. [Narzędzia: ADB, raporty, telefon i język](#4-narzędzia-adb-raporty-telefon-i-język)
5. [Reguły YARA](#5-reguły-yara)
6. [Stalkerware](#6-stalkerware)
7. [Threat Intel](#7-threat-intel)
8. [Skanowanie: wstępne skanowanie i wybór aplikacji](#8-skanowanie-wstępne-skanowanie-i-wybór-aplikacji)
9. [Wyniki](#9-wyniki)
10. [Raporty](#10-raporty)
11. [Ocena i poziomy ryzyka](#11-ocena-i-poziomy-ryzyka)
12. [Podręcznik i Informacje](#12-podręcznik-i-informacje)
13. [Prywatność i licencje](#13-prywatność-i-licencje)
14. [Częste problemy](#14-częste-problemy)

---

## 1. Zanim zaczniesz

Potrzebujesz:

- komputera z Windows 10 lub 11 (ApkScanner działa też na Linuksie i macOS, bez ramki Windows 11);
- telefonu z Androidem i kabla USB **do transmisji danych** (niektóre kable tylko ładują);
- włączonego na telefonie **Debugowania USB**: *Ustawienia › Informacje o telefonie*, dotknij siedem razy *Numer kompilacji*, aby odblokować *Opcje programisty*, a następnie w *Opcjach programisty* włącz *Debugowanie USB*.

Przy pierwszym podłączeniu telefon pyta **„Zezwolić na debugowanie USB?”**: odblokuj ekran, zaznacz *Zawsze zezwalaj z tego komputera* i dotknij *OK*.

ApkScanner niczego nie instaluje w systemie: ADB i bazy danych znajdują się w folderze `tools` obok programu i są pobierane ze stron programu (zobacz rozdziały [4](#4-narzędzia-adb-raporty-telefon-i-język), [5](#5-reguły-yara), [6](#6-stalkerware) i [7](#7-threat-intel)). Bez ADB skanowanie nie jest możliwe: pobierz je najpierw.

> Używaj ApkScanner tylko na własnych telefonach lub na takich, do których analizy masz upoważnienie. Raporty mogą zawierać dane osobowe: przechowuj je starannie.

## 2. Pierwsze uruchomienie: język i warunki użytkowania

Przy pierwszym otwarciu pojawia się okno, którego nie można zamknąć ani schować za innymi.

1. **Wybierz język.** Przyciski pokazują dziewięć dostępnych języków: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά, Shqip. Język dotyczy interfejsu, tego podręcznika i raportów PDF; można go później zmienić na stronie Narzędzia.

   ![Wybór języka](01-language.png)

2. **Przeczytaj warunki użytkowania.** Tekst jest w wybranym języku. Przycisk **Akceptuję** uaktywnia się dopiero po przewinięciu tekstu do końca. **Odrzucam** zamyka program. Odnośnik *Wybierz język* w lewym dolnym rogu wraca do kroku 1.

   ![Warunki użytkowania](02-terms.png)

Akceptacja jest zapisywana w `config.json` razem z wersją warunków i datą: okno pojawia się ponownie tylko wtedy, gdy warunki zmienią wersję. Warunki można w każdej chwili przeczytać ponownie na stronie [Informacje](#12-podręcznik-i-informacje).

## 3. Okno główne

![Strona Skanowanie](03-scan.png)

Okno składa się z trzech części.

- **Nagłówek**: logo, wersja, a po prawej **stan ADB i telefonu**. Kropka pozostaje czerwona, dopóki telefon nie jest gotowy. Przycisk ↻ ponownie szuka telefonu.
- **Lewy pasek**: strony programu. Przycisk ≡ na dole zwęża go do samych skrótów.
- **Strona**: zawartość wybranej pozycji.

Przy czterech pozycjach paska znajduje się **kropka stanu**:

| Pozycja | Zielona | Żółta | Czerwona |
|---------|---------|-------|----------|
| Reguły YARA | reguły YARA-Forge zaktualizowane mniej niż 30 dni temu | pobrane ponad 30 dni temu | niepobrane |
| Stalkerware | wskaźniki zaktualizowane mniej niż 30 dni temu | starsze niż 30 dni | niepobrane |
| Threat Intel | źródła zaktualizowane mniej niż 30 dni temu | starsze niż 30 dni | niepobrane |
| Narzędzia | — | — | ADB niepobrane |

Te same daty, w tym samym kolorze, widać na kartach odpowiednich stron. Po najechaniu myszą na kropkę widać pełny opis stanu.

Na dole **stopka** pokazuje po lewej ostatni komunikat stanu, a po prawej autora programu.

## 4. Narzędzia: ADB, raporty, telefon i język

![Narzędzia](10-tools.png)

- **Android Platform-Tools (ADB)**: narzędzie, którym komputer komunikuje się z telefonem. **Pobierz / Aktualizuj ADB** pobiera je z oficjalnej strony Google do `tools\platform-tools`. Dopóki go brakuje, karta i pozycja *Narzędzia* są czerwone, a skanowanie się nie uruchamia. Jeśli ADB jest już zainstalowane w systemie, używane jest to systemowe.
- **Raporty**: każde skanowanie ma własny folder w `reports\` (zobacz [rozdział 10](#10-raporty)). **Otwórz folder raportów** otwiera go w Eksploratorze.
- **Urządzenie**: **Odśwież urządzenie** ponownie szuka telefonu, na przykład po zezwoleniu na debugowanie USB na ekranie.
- **Język · Language**: zmienia język interfejsu, podręcznika i raportów kolejnych skanowań. Okno jest od razu budowane na nowo, bez utraty dziennika i wyników.

## 5. Reguły YARA

![Reguły YARA](07-yara.png)

Reguły YARA opisują sekwencje bajtów i ciągi znaków typowe dla złośliwego i szpiegującego oprogramowania. ApkScanner stosuje je do każdego pliku APK i do zawartych w nim plików wykonywalnych.

- **Własne reguły YARA (yara.conf)**: edytor własnych reguł w pliku `yara.conf` obok programu. **Wczytaj** ponownie odczytuje plik, **Sprawdź** kompiluje go i zgłasza błędy z numerem wiersza, **Zapisz** zapisuje go. Obok przycisków widać, ile reguł zawiera, i datę ostatniej zmiany.
- **Reguły YARA-Forge**: publiczny zbiór YARAHQ, już przefiltrowany do sygnatur przydatnych dla Androida. **Pobierz reguły YARA dla Androida** pobiera (lub aktualizuje) go do `tools\yara-forge`. Karta pokazuje, ile reguł jest aktywnych, i datę ostatniej aktualizacji, zieloną, gdy jest świeża, i żółtą po 30 dniach. Każdy zbiór zachowuje własną licencję.

W raporcie każde dopasowanie YARA jest wymienione z nazwą reguły, a sekcja *Silniki i bazy danych* podaje wersję YARA i datę użytych reguł.

## 6. Stalkerware

![Stalkerware](08-stalkerware.png)

Stalkerware to ukryte aplikacje szpiegujące. Strona zarządza bazą **wskaźników** prowadzoną przez Echap (Coalition Against Stalkerware): nazwy pakietów, certyfikaty podpisów i serwery sterujące znanych rodzin.

- **Baza wskaźników stalkerware**: **Pobierz / Aktualizuj wskaźniki** pobiera ją do `tools\stalkerware-indicators`. Karta pokazuje, ile rodzin zawiera, i datę aktualizacji, zieloną lub żółtą jak na innych stronach.
- **Znane rodziny**: lista rodzin z polem wyszukiwania po nazwie, pakiecie lub domenie.
- **Własne wskaźniki**: edytor w tym samym formacie co plik oficjalny (`stalkerware_custom.yaml`), do dodawania rodzin spotkanych we własnych sprawach. **Wczytaj**, **Sprawdź** i **Zapisz** jak przy regułach YARA.

Podczas skanowania każda aplikacja jest porównywana z pakietami, certyfikatami i serwerami: dopasowanie to silny sygnał, widoczny już we [wstępnym skanowaniu](#8-skanowanie-wstępne-skanowanie-i-wybór-aplikacji), i podnosi aplikację do poziomu WYSOKI. Jeśli wskaźniki nie są pobrane, kontrola jest pomijana, a raport o tym informuje.

## 7. Threat Intel

![Threat Intel](09-intel.png)

Strona gromadzi kontrole względem baz znanych zagrożeń oraz wolniejsze analizy opcjonalne.

- **abuse.ch · ThreatFox, URLhaus, MalwareBazaar**: wpisz swój darmowy **Auth-Key** (do uzyskania na abuse.ch) i naciśnij **Zapisz**. **Pobierz / Aktualizuj źródła** pobiera do `tools\threat-intel` serwery sterujące złośliwego oprogramowania, strony je rozpowszechniające i odciski znanych złośliwych plików; porównanie odbywa się na komputerze, domeny kontaktowane przez aplikacje nie opuszczają komputera. Pole **Sprawdzanie online** dodaje dla każdej aplikacji wyszukanie odcisku APK w MalwareBazaar oraz nietypowych domen w ThreatFox i URLhaus. W serwisach do udostępniania plików liczy się tylko dokładny odnośnik, nigdy cała witryna.
- **Wiek domeny (RDAP)**: przy zaznaczonym polu dla każdej aplikacji wyszukiwane są daty rejestracji maksymalnie 15 nietypowych domen: domena zarejestrowana kilka dni temu to podejrzany sygnał. Wyniki pozostają w pamięci podręcznej 30 dni.
- **Głęboka analiza kodu**: odtwarza, za pomocą androguard, kto wywołuje wrażliwe API (SMS, nagrywanie, lokalizacja, kontakty…). Jest wolna: polem **MB** możesz pominąć aplikacje, których kod przekracza ten rozmiar.
- **Pamięci podręczne**: wyniki VirusTotal i abuse.ch/RDAP są używane ponownie przez wskazaną liczbę dni, aby powtarzane skanowania nie zużywały limitów kluczy. **Odśwież** ponownie odczytuje rozmiary, dwa przyciski **Wyczyść** usuwają pamięci podręczne.

Funkcje łączące się z usługami zewnętrznymi są opcjonalne i wysyłają tylko to, co niezbędne: odciski SHA-256 i nazwy domen, nigdy pliki.

## 8. Skanowanie: wstępne skanowanie i wybór aplikacji

Strona **Skanowanie** (zobacz ilustrację w [rozdziale 3](#3-okno-główne)) ma cztery karty.

**Opcje skanowania**

- **Uwzględnij aplikacje systemowe**: analizuje także aplikacje preinstalowane (jest ich dużo i zwykle są niskiego ryzyka).
- **Szukaj APK w /sdcard**: szuka plików APK zapisanych w pamięci telefonu, niezainstalowanych.
- **Limit aplikacji**: analizuje tylko pierwszych N wybranych aplikacji (0 = bez limitu).

**VirusTotal**: wpisz swój klucz API, naciśnij **Zapisz klucz** i zaznacz **Włącz sprawdzanie VirusTotal**. Wysyłany jest tylko odcisk SHA-256 każdego APK, nigdy plik. Darmowe klucze pozwalają na 4 sprawdzenia na minutę: wyniki pozostają w pamięci podręcznej przez liczbę dni ustawioną na stronie Threat Intel.

**Uruchom skanowanie**

1. Podłącz telefon i poczekaj, aż nagłówek pokaże *ADB ready* z nazwą telefonu.
2. Naciśnij **Wstępne skanowanie**: program wymienia zainstalowane aplikacje, alfabetycznie, na zakładce **Wybór aplikacji**. Aplikacje systemowe pojawiają się tylko wtedy, gdy zaznaczono *Uwzględnij aplikacje systemowe*. Aplikacja odpowiadająca znanemu stalkerware jest od razu oznaczona na czerwono.

   ![Wybór aplikacji po wstępnym skanowaniu](04-selection.png)

3. Zaznacz aplikacje do analizy. Przyciski **Wszystkie**, **Żadna** i **Spoza sklepu** (tylko aplikacje niezainstalowane z oficjalnego sklepu, najbardziej podejrzane) pomagają w wyborze; pole **Filtr** zawęża listę według nazwy lub instalatora.
4. Naciśnij **Rozpocznij skanowanie**. Pasek postępu się przesuwa, a zakładka **Dziennik** opisuje każdy krok: użyte lub pominięte moduły (`[USED]`, `[SKIPPED]`, `[OFF]`), skopiowane aplikacje, znalezione dopasowania. Skanowanie działa w tle: okno pozostaje używalne. Zamknięcie programu w trakcie skanowania wymaga potwierdzenia.

Jeśli zamkniesz i ponownie otworzysz program, kolejne skanowanie porówna aplikacje z poprzednim skanowaniem tego samego telefonu i wskaże w raporcie aplikacje **nowe**, **usunięte** i **zmienione**.

## 9. Wyniki

![Wyniki](05-results.png)

Po zakończeniu skanowania karta **Wyniki** pokazuje tabelę aplikacji z zakładkami **Wszystkie aplikacje**, **Wysoki**, **Średni** i **Niski** (liczba obok informuje, ile aplikacji jest w każdej grupie). Dla każdej aplikacji: poziom ryzyka, ocena, nazwa, pakiet i główne sygnały.

**Dwukrotne kliknięcie** wiersza otwiera szczegóły aplikacji:

![Szczegóły aplikacji](06-detail.png)

- **Silne sygnały**: główne powody poziomu ryzyka (ukryta ikona, aktywna usługa ułatwień dostępu, znane stalkerware, kanał wyprowadzania danych…).
- **Dowody**: wszystkie obserwacje wraz z punktami, które dodały do oceny.
- **YARA**: reguły, które rozpoznały aplikację.
- **VirusTotal**, **SHA-256**, **Zainstalowana przez**, **Ścieżka** na telefonie.

**Otwórz PDF szczegółów** otwiera raport pojedynczej aplikacji; **Otwórz raport** na karcie *Uruchom skanowanie* otwiera podsumowanie całego skanowania.

## 10. Raporty

Każde skanowanie tworzy folder w `reports\` zawierający:

| Plik | Zawartość |
|------|-----------|
| `00_summary.pdf` | podsumowanie: stan telefonu, aplikacje według poziomu ryzyka, sygnały krytyczne, zmiany względem poprzedniego skanowania, metoda i źródła, z odnośnikami do PDF-ów szczegółowych |
| `apps\*.pdf` | jeden PDF dla każdej przeanalizowanej aplikacji: uprawnienia, komponenty, podejrzane ciągi, YARA, wskaźniki, threat intel, skróty plików i certyfikaty |
| `scan.json` | wszystkie dane skanowania w formacie czytelnym dla programów |
| eksporty IOC | znalezione domeny, adresy IP i skróty, dla innych narzędzi |

Każdy PDF zawiera sekcję **Użyte silniki i bazy danych**: dla ApkScanner, ADB, androguard, YARA, reguł YARA-Forge, wskaźników stalkerware, źródeł abuse.ch, VirusTotal, RDAP i głębokiej analizy podaje wersję lub datę oraz czy moduł został **użyty**, **pominięty** (niepobrany) lub był **wyłączony**. Dzięki temu wynik zawsze można powiązać z regułami i wskaźnikami używanymi tego dnia.

Raporty są w języku ustawionym w chwili skanowania.

## 11. Ocena i poziomy ryzyka

Każda obserwacja dodaje punkty do oceny aplikacji: niebezpieczne uprawnienia, usługi ułatwień dostępu lub administratora urządzenia, automatyczne uruchamianie, ukryta ikona, dynamiczne ładowanie kodu, polecenia powłoki, packery, kanały wyprowadzania danych (boty Telegram, webhooki Discord, ngrok, pastebin…), dopasowania YARA, wskaźniki stalkerware, wykrycia VirusTotal i abuse.ch, niedawno zarejestrowane domeny, podszywanie się pod nazwę znanej aplikacji.

| Poziom | Aplikacje nieznane | Aplikacje zaufanych wydawców |
|--------|--------------------|------------------------------|
| **WYSOKI** (czerwony) | ocena ≥ 35 | ocena ≥ 25 |
| **ŚREDNI** (żółty) | ocena ≥ 15 | ocena ≥ 12 |
| **NISKI** | poniżej | poniżej |

Aplikacje systemowe są zawsze NISKIE, chyba że pojawią się silne sygnały. Niektóre sygnały (znane stalkerware, znana złośliwa próbka, profil stalkerware z ukrytą ikoną i aktywnymi uprawnieniami do śledzenia) prowadzą bezpośrednio do poziomu WYSOKI.

> Wyniki to wskazówki do zweryfikowania, a nie dowody: aplikacja na poziomie WYSOKI zasługuje na sprawdzenie, ale nie jest automatycznie szkodliwa, a aplikacja na poziomie NISKI nie ma gwarancji nieszkodliwości.

## 12. Podręcznik i Informacje

![Podręcznik w programie](11-manual.png)

Strona **Podręcznik** pokazuje ten tekst w języku interfejsu. Po lewej znajdują się spis rozdziałów (kliknij, aby przejść) i pole wyszukiwania: wpisz co najmniej dwie litery, dopasowania są podświetlane w tekście i w tabelach, **Enter** lub ▼ przechodzi do następnego, **Shift+Enter** lub ▲ do poprzedniego, **Esc** czyści wyszukiwanie. Kliknięcie obrazu otwiera go w pełnym rozmiarze. Pliki podręcznika znajdują się w `docs\manual\<język>\MANUAL.md`.

![Informacje](12-about.png)

Strona **Informacje** podaje wersję, autora i licencję, z odnośnikami do ponownego przeczytania **Warunków użytkowania**, otwarcia **Licencji stron trzecich** i **Folderu licencji**, oraz datę zaakceptowania warunków.

## 13. Prywatność i licencje

ApkScanner działa lokalnie i niczego nie wysyła do autora. Opcjonalne funkcje łączące się z usługami zewnętrznymi wysyłają tylko niezbędne dane: VirusTotal i MalwareBazaar otrzymują odcisk SHA-256 plików, ThreatFox, URLhaus i RDAP nazwy domen. Pliki APK skopiowane z telefonu są usuwane po zakończeniu skanowania; raporty pozostają w `reports\`, dopóki ich nie usuniesz.

Program jest rozpowszechniany na licencji GNU GPL v3 z dodatkowymi warunkami dotyczącymi uznania autorstwa (pliki `LICENSE` i `NOTICE`). ADB, reguły YARA-Forge, wskaźniki stalkerware i źródła abuse.ch nie są dołączone do programu: są pobierane z oficjalnych źródeł i zachowują własne licencje (`THIRD_PARTY_LICENSES.md` i folder `licenses`).

## 14. Częste problemy

**Nagłówek mówi „Brak podłączonego urządzenia”.** Sprawdź kabel (musi być kablem do transmisji danych), czy debugowanie USB jest włączone i czy na telefonie odpowiedziano *OK* na prośbę o zezwolenie. Następnie naciśnij ↻ lub **Odśwież urządzenie** na stronie Narzędzia. Niektóre telefony wymagają ustawienia połączenia USB na *Przesyłanie plików*.

**„Unauthorized” (brak autoryzacji).** Odblokuj ekran telefonu i zaakceptuj prośbę o debugowanie USB; jeśli się nie pojawia, wyłącz i włącz ponownie debugowanie USB albo cofnij autoryzacje USB w *Opcjach programisty*.

**Pozycja Narzędzia jest czerwona.** ADB nie zostało pobrane: otwórz Narzędzia i naciśnij **Pobierz / Aktualizuj ADB**.

**Kropka jest żółta.** Baza danych jest starsza niż 30 dni: otwórz stronę i naciśnij przycisk aktualizacji. Skanowanie i tak działa z posiadanymi danymi.

**W raporcie moduł jest „pominięty”.** Nie był pobrany w chwili skanowania: pobierz go i powtórz skanowanie.

**VirusTotal odpowiada błędem limitu.** Darmowe klucze pozwalają na 4 zapytania na minutę i 500 dziennie: wybierz mniej aplikacji lub poczekaj; już uzyskane wyniki pozostają w pamięci podręcznej.

**Skanowanie jest wolne.** Głęboka analiza i sprawdzanie online wydłużają czas: wyłącz je na stronie Threat Intel albo podnieś limit MB, aby pominąć największe aplikacje.

**Raporty są w niewłaściwym języku.** Język dotyczy skanowań rozpoczętych po zmianie: zmień język w Narzędziach i powtórz skanowanie.
