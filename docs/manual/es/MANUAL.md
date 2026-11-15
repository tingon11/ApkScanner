# ApkScanner — Manual de usuario

ApkScanner comprueba las aplicaciones instaladas en un teléfono Android conectado al PC con un cable USB. Copia al PC los archivos APK de las aplicaciones, los analiza **sin ejecutarlos** (permisos, código, firmas, reglas YARA, indicadores de stalkerware y de amenazas conocidas), asigna a cada aplicación una puntuación de riesgo y genera un informe PDF y JSON. El teléfono no se modifica: las consultas ADB son de solo lectura y los archivos copiados se eliminan al terminar el análisis.

## Índice

1. [Antes de empezar](#1-antes-de-empezar)
2. [Primer inicio: idioma y términos de uso](#2-primer-inicio-idioma-y-términos-de-uso)
3. [La ventana principal](#3-la-ventana-principal)
4. [Herramientas: ADB, informes, teléfono e idioma](#4-herramientas-adb-informes-teléfono-e-idioma)
5. [Reglas YARA](#5-reglas-yara)
6. [Stalkerware](#6-stalkerware)
7. [Threat Intel](#7-threat-intel)
8. [Análisis: preanálisis y elección de las aplicaciones](#8-análisis-preanálisis-y-elección-de-las-aplicaciones)
9. [Los resultados](#9-los-resultados)
10. [Los informes](#10-los-informes)
11. [Puntuación y niveles de riesgo](#11-puntuación-y-niveles-de-riesgo)
12. [Manual y Acerca de](#12-manual-y-acerca-de)
13. [Privacidad y licencias](#13-privacidad-y-licencias)
14. [Problemas frecuentes](#14-problemas-frecuentes)

---

## 1. Antes de empezar

Necesita:

- un PC con Windows 10 u 11 (ApkScanner también funciona en Linux y macOS, sin el marco de Windows 11);
- un teléfono Android y un cable USB **de datos** (algunos cables solo cargan);
- en el teléfono, la **Depuración USB** activada: *Ajustes › Información del teléfono*, toque siete veces *Número de compilación* para desbloquear las *Opciones de desarrollador* y, en *Opciones de desarrollador*, active *Depuración USB*.

En la primera conexión el teléfono pregunta **«¿Permitir la depuración USB?»**: desbloquee la pantalla, marque *Permitir siempre desde este ordenador* y toque *Aceptar*.

ApkScanner no instala nada en el sistema: ADB y las bases de datos están en la carpeta `tools` junto al programa y se descargan desde las páginas del programa (véanse los capítulos [4](#4-herramientas-adb-informes-teléfono-e-idioma), [5](#5-reglas-yara), [6](#6-stalkerware) y [7](#7-threat-intel)). Sin ADB no se puede analizar: descárguelo primero.

> Use ApkScanner solo en teléfonos propios o que esté autorizado a analizar. Los informes pueden contener datos personales: guárdelos con cuidado.

## 2. Primer inicio: idioma y términos de uso

Al abrir el programa por primera vez aparece una ventana que no se puede cerrar ni colocar detrás de las demás.

1. **Elija el idioma.** Los botones muestran los nueve idiomas disponibles: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά, Shqip. El idioma se aplica a la interfaz, a este manual y a los informes PDF; puede cambiarse más tarde en la página Herramientas.

   ![Elección del idioma](01-language.png)

2. **Lea los términos de uso.** El texto está en el idioma elegido. El botón **Acepto** solo se activa después de desplazar el texto hasta el final. **Rechazo** cierra el programa. El enlace *Elija el idioma*, abajo a la izquierda, vuelve al paso 1.

   ![Términos de uso](02-terms.png)

La aceptación se guarda en `config.json` con la versión de los términos y la fecha: la ventana solo vuelve a aparecer si los términos cambian de versión. Los términos pueden releerse en cualquier momento desde la página [Acerca de](#12-manual-y-acerca-de).

## 3. La ventana principal

![La página Análisis](03-scan.png)

La ventana tiene tres partes.

- **Cabecera**: el logotipo, la versión y, a la derecha, el **estado de ADB y del teléfono**. El punto permanece rojo hasta que hay un teléfono listo. El botón ↻ vuelve a buscar el teléfono.
- **Barra izquierda**: las páginas del programa. El botón ≡ de abajo la reduce a las siglas.
- **Página**: el contenido de la entrada elegida.

Cuatro entradas de la barra tienen un **punto de estado**:

| Entrada | Verde | Amarillo | Rojo |
|---------|-------|----------|------|
| Reglas YARA | reglas YARA-Forge actualizadas hace menos de 30 días | descargadas hace más de 30 días | no descargadas |
| Stalkerware | indicadores actualizados hace menos de 30 días | con más de 30 días | no descargados |
| Threat Intel | feeds actualizados hace menos de 30 días | con más de 30 días | no descargados |
| Herramientas | — | — | ADB no descargado |

Las mismas fechas aparecen, con el mismo color, en las tarjetas de las páginas respectivas. Al pasar el ratón sobre el punto se lee el estado completo.

Abajo, el **pie** muestra el último mensaje de estado a la izquierda y el autor del programa a la derecha.

## 4. Herramientas: ADB, informes, teléfono e idioma

![Herramientas](10-tools.png)

- **Android Platform-Tools (ADB)**: la herramienta con la que el PC habla con el teléfono. **Descargar / Actualizar ADB** lo descarga del sitio oficial de Google en `tools\platform-tools`. Mientras falte, la tarjeta y la entrada *Herramientas* están en rojo y el análisis no arranca. Si ADB ya está instalado en el sistema, se usa ese.
- **Informes**: cada análisis tiene su propia carpeta en `reports\` (véase el [capítulo 10](#10-los-informes)). **Abrir carpeta de informes** la abre en el Explorador.
- **Dispositivo**: **Actualizar dispositivo** vuelve a buscar el teléfono, por ejemplo después de autorizar la depuración USB en la pantalla.
- **Idioma · Language**: cambia el idioma de la interfaz, del manual y de los informes de los análisis siguientes. La ventana se reconstruye al instante, sin perder el registro ni los resultados.

## 5. Reglas YARA

![Reglas YARA](07-yara.png)

Las reglas YARA describen secuencias de bytes y cadenas típicas de malware y spyware. ApkScanner las aplica a cada APK y a los archivos ejecutables que contiene.

- **Reglas YARA personalizadas (yara.conf)**: un editor para sus propias reglas, en el archivo `yara.conf` junto al programa. **Cargar** relee el archivo, **Validar** lo compila e indica los errores con el número de línea, **Guardar** lo escribe. Junto a los botones se ve cuántas reglas contiene y la fecha de la última modificación.
- **Reglas YARA-Forge**: la colección pública de YARAHQ, ya filtrada a las firmas útiles para Android. **Descargar reglas YARA Android** la descarga (o la actualiza) en `tools\yara-forge`. La tarjeta muestra cuántas reglas están activas y la fecha de la última actualización, verde si es reciente y amarilla pasados 30 días. Cada colección conserva su propia licencia.

En el informe, cada coincidencia YARA se enumera por nombre de regla, y la sección *Motores y bases de datos* indica la versión de YARA y la fecha de las reglas usadas.

## 6. Stalkerware

![Stalkerware](08-stalkerware.png)

Los stalkerware son aplicaciones de vigilancia ocultas. La página gestiona la base de datos de **indicadores** mantenida por Echap (Coalition Against Stalkerware): nombres de paquetes, certificados de firma y servidores de mando de las familias conocidas.

- **Base de datos de indicadores de stalkerware**: **Descargar / Actualizar indicadores** la descarga en `tools\stalkerware-indicators`. La tarjeta muestra cuántas familias contiene y la fecha de la actualización, verde o amarilla como en las demás páginas.
- **Familias conocidas**: la lista de las familias, con el cuadro de búsqueda por nombre, paquete o dominio.
- **Indicadores personalizados**: un editor con el mismo formato que el archivo oficial (`stalkerware_custom.yaml`) para añadir familias vistas en sus propios casos. **Cargar**, **Validar** y **Guardar** como en las reglas YARA.

Durante el análisis, cada aplicación se compara con paquetes, certificados y servidores: una coincidencia es una señal fuerte, aparece ya en el [preanálisis](#8-análisis-preanálisis-y-elección-de-las-aplicaciones) y lleva la aplicación al nivel ALTO. Si los indicadores no están descargados, la comprobación se omite y el informe lo indica.

## 7. Threat Intel

![Threat Intel](09-intel.png)

La página reúne las comprobaciones contra bases de datos de amenazas conocidas y los análisis opcionales más lentos.

- **abuse.ch · ThreatFox, URLhaus, MalwareBazaar**: introduzca su **Auth-Key** gratuita (se obtiene en abuse.ch) y pulse **Guardar**. **Descargar / Actualizar feeds** descarga en `tools\threat-intel` los servidores de mando del malware, los sitios que lo distribuyen y las huellas de los archivos maliciosos conocidos; la comparación se hace en el PC, los dominios contactados por las aplicaciones no salen del ordenador. La casilla **Consultas en línea** añade, para cada aplicación, la búsqueda de la huella del APK en MalwareBazaar y de los dominios inusuales en ThreatFox y URLhaus. En los sitios de intercambio de archivos solo cuenta el enlace exacto, nunca el sitio entero.
- **Antigüedad del dominio (RDAP)**: con la casilla activada, para cada aplicación se buscan las fechas de registro de hasta 15 dominios poco comunes: un dominio registrado hace pocos días es una señal sospechosa. Los resultados quedan en caché 30 días.
- **Análisis profundo del código**: reconstruye, con androguard, quién llama a las API sensibles (SMS, grabación, ubicación, contactos…). Es lento: con el campo **MB** puede omitir las aplicaciones cuyo código supere ese tamaño.
- **Cachés**: los resultados de VirusTotal y de abuse.ch/RDAP se reutilizan durante el número de días indicado, para que los análisis repetidos no consuman las cuotas de las claves. **Actualizar** relee los tamaños, los dos botones **Vaciar** borran las cachés.

Las funciones que contactan servicios externos son todas opcionales y envían solo lo necesario: huellas SHA-256 y nombres de dominio, nunca los archivos.

## 8. Análisis: preanálisis y elección de las aplicaciones

La página **Análisis** (véase la figura del [capítulo 3](#3-la-ventana-principal)) tiene cuatro tarjetas.

**Opciones de análisis**

- **Incluir aplicaciones del sistema**: analiza también las aplicaciones preinstaladas (muchas y, por lo general, de bajo riesgo).
- **Buscar APK en /sdcard**: busca archivos APK guardados en la memoria del teléfono, no instalados.
- **Límite de aplicaciones**: analiza solo las primeras N aplicaciones elegidas (0 = sin límite).

**VirusTotal**: introduzca su clave API, pulse **Guardar clave** y marque **Activar comprobación VirusTotal**. Solo se envía la huella SHA-256 de cada APK, nunca el archivo. Las claves gratuitas permiten 4 comprobaciones por minuto: los resultados quedan en caché los días configurados en la página Threat Intel.

**Ejecutar análisis**

1. Conecte el teléfono y espere a que la cabecera muestre *ADB ready* con el nombre del teléfono.
2. Pulse **Preanálisis**: el programa enumera las aplicaciones instaladas, en orden alfabético, en la pestaña **Selección de aplicaciones**. Las aplicaciones del sistema solo aparecen si marcó *Incluir aplicaciones del sistema*. Una aplicación que coincide con un stalkerware conocido se marca en rojo de inmediato.

   ![Selección de aplicaciones tras el preanálisis](04-selection.png)

3. Marque las aplicaciones que desea analizar. Los botones **Todas**, **Ninguna** y **Fuera de las tiendas** (solo las aplicaciones no instaladas desde una tienda oficial, las más sospechosas) ayudan a elegir; el campo **Filtro** reduce la lista por nombre o por instalador.
4. Pulse **Iniciar análisis**. La barra avanza y la pestaña **Registro** cuenta cada paso: los módulos usados u omitidos (`[USED]`, `[SKIPPED]`, `[OFF]`), las aplicaciones copiadas, las coincidencias encontradas. El análisis se ejecuta en segundo plano: la ventana sigue siendo utilizable. Cerrar el programa durante un análisis pide confirmación.

Si cierra y vuelve a abrir el programa, el análisis siguiente compara las aplicaciones con el análisis anterior del mismo teléfono e indica en el informe las aplicaciones **nuevas**, **eliminadas** y **modificadas**.

## 9. Los resultados

![Resultados](05-results.png)

Al terminar el análisis, la tarjeta **Resultados** muestra la tabla de las aplicaciones, con las pestañas **Todas las aplicaciones**, **Alto**, **Medio** y **Bajo** (el número al lado indica cuántas aplicaciones hay en cada grupo). Para cada aplicación: nivel de riesgo, puntuación, nombre, paquete y las señales principales.

Con un **doble clic** en una fila se abre el detalle de la aplicación:

![Detalle de una aplicación](06-detail.png)

- **Señales fuertes**: los motivos principales del nivel de riesgo (icono oculto, servicio de accesibilidad activo, stalkerware conocido, canal de exfiltración…).
- **Evidencias**: todas las observaciones, con los puntos que han sumado a la puntuación.
- **YARA**: las reglas que han reconocido la aplicación.
- **VirusTotal**, **SHA-256**, **Instalada por**, **Ruta** en el teléfono.

**Abrir PDF de detalle** abre el informe de esa aplicación; **Abrir informe**, en la tarjeta *Ejecutar análisis*, abre el resumen de todo el análisis.

## 10. Los informes

Cada análisis crea una carpeta en `reports\` con:

| Archivo | Contenido |
|---------|-----------|
| `00_summary.pdf` | resumen: estado del teléfono, aplicaciones por nivel de riesgo, señales críticas, cambios respecto al análisis anterior, método y fuentes, con los enlaces a los PDF de detalle |
| `apps\*.pdf` | un PDF por cada aplicación analizada: permisos, componentes, cadenas sospechosas, YARA, indicadores, threat intel, hashes de los archivos y certificados |
| `scan.json` | todos los datos del análisis en formato legible por programas |
| exportaciones IOC | dominios, IP y hashes encontrados, para otras herramientas |

Cada PDF contiene la sección **Motores y bases de datos usados**: para ApkScanner, ADB, androguard, YARA, las reglas YARA-Forge, los indicadores de stalkerware, los feeds de abuse.ch, VirusTotal, RDAP y el análisis profundo indica versión o fecha y si el módulo se **usó**, se **omitió** (no descargado) o estaba **desactivado**. Así un resultado siempre puede relacionarse con las reglas y los indicadores en uso ese día.

Los informes están en el idioma configurado en el momento del análisis.

## 11. Puntuación y niveles de riesgo

Cada observación suma puntos a la puntuación de la aplicación: permisos peligrosos, servicios de accesibilidad o de administración del dispositivo, inicio automático, icono oculto, carga dinámica de código, comandos de shell, packers, canales de exfiltración (bots de Telegram, webhooks de Discord, ngrok, pastebin…), coincidencias YARA, indicadores de stalkerware, detecciones de VirusTotal y abuse.ch, dominios registrados recientemente, imitación del nombre de una aplicación famosa.

| Nivel | Aplicaciones desconocidas | Aplicaciones de editores de confianza |
|-------|---------------------------|----------------------------------------|
| **ALTO** (rojo) | puntuación ≥ 35 | puntuación ≥ 25 |
| **MEDIO** (amarillo) | puntuación ≥ 15 | puntuación ≥ 12 |
| **BAJO** | por debajo | por debajo |

Las aplicaciones del sistema son siempre BAJO, salvo señales fuertes. Algunas señales (stalkerware conocido, muestra maliciosa conocida, perfil de stalkerware con icono oculto y privilegios de vigilancia activos) llevan directamente al nivel ALTO.

> Los resultados son indicaciones que hay que verificar, no pruebas: una aplicación en el nivel ALTO merece una comprobación, no es automáticamente dañina, y una aplicación en el nivel BAJO no tiene garantía de ser inofensiva.

## 12. Manual y Acerca de

![El manual dentro del programa](11-manual.png)

La página **Manual** muestra este texto en el idioma de la interfaz. A la izquierda están el índice de los capítulos (clic para saltar) y el cuadro de búsqueda: escriba al menos dos letras, las coincidencias se resaltan en el texto y en las tablas, **Intro** o ▼ va a la siguiente, **Mayús+Intro** o ▲ a la anterior, **Esc** vacía la búsqueda. Un clic en una imagen la abre a tamaño real. Los archivos del manual están en `docs\manual\<idioma>\MANUAL.md`.

![Acerca de](12-about.png)

La página **Acerca de** indica versión, autor y licencia, con los enlaces para releer los **Términos de uso**, abrir las **Licencias de terceros** y la **Carpeta de licencias**, y la fecha en la que aceptó los términos.

## 13. Privacidad y licencias

ApkScanner trabaja en local y no envía nada al autor. Las funciones opcionales que contactan servicios externos envían solo los datos necesarios: VirusTotal y MalwareBazaar reciben la huella SHA-256 de los archivos, ThreatFox, URLhaus y RDAP los nombres de dominio. Los archivos APK copiados del teléfono se eliminan al final del análisis; los informes permanecen en `reports\` hasta que los borre.

El programa se distribuye bajo la licencia GNU GPL v3 con términos adicionales de atribución (archivos `LICENSE` y `NOTICE`). ADB, las reglas YARA-Forge, los indicadores de stalkerware y los feeds de abuse.ch no están incluidos en el programa: se descargan de las fuentes oficiales y conservan sus propias licencias (`THIRD_PARTY_LICENSES.md` y carpeta `licenses`).

## 14. Problemas frecuentes

**La cabecera dice «Ningún dispositivo conectado».** Compruebe el cable (debe ser un cable de datos), que la depuración USB esté activada y que en el teléfono haya respondido *Aceptar* a la solicitud de autorización. Luego pulse ↻ o **Actualizar dispositivo** en la página Herramientas. Algunos teléfonos requieren poner la conexión USB en *Transferencia de archivos*.

**«No autorizado» (unauthorized).** Desbloquee la pantalla del teléfono y acepte la solicitud de depuración USB; si no aparece, desactive y vuelva a activar la depuración USB o revoque las autorizaciones USB en las *Opciones de desarrollador*.

**La entrada Herramientas está en rojo.** ADB no se ha descargado: abra Herramientas y pulse **Descargar / Actualizar ADB**.

**Un punto está amarillo.** La base de datos tiene más de 30 días: abra la página y pulse el botón de actualización. El análisis funciona igualmente con los datos que tiene.

**En el informe un módulo aparece «omitido».** No estaba descargado en el momento del análisis: descárguelo y repita el análisis.

**VirusTotal responde con un error de cuota.** Las claves gratuitas permiten 4 peticiones por minuto y 500 al día: elija menos aplicaciones o espere; los resultados ya obtenidos quedan en caché.

**El análisis es lento.** El análisis profundo y las consultas en línea alargan el tiempo: desactívelos en la página Threat Intel, o suba el límite en MB para omitir las aplicaciones más grandes.

**Los informes están en el idioma equivocado.** El idioma se aplica a los análisis iniciados después del cambio: cambie el idioma en Herramientas y repita el análisis.
