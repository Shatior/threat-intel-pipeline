# Informe de Ciberinteligencia — 2026-12-07 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-07 18:29:22
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 27.2 h
  - `threatfox`: 27.2 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**7 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 3195 indicadores nuevos y 29 reaparecidos, y 2900 caídos.

Intervalo real cubierto: difiere entre fuentes — 27.2 h en `cisa-kev`, 27.2 h en `threatfox`.

## 3. Juicios clave

- **109 de las 143 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**7 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-139934` ⏰ | Microsoft | Azure API Management (APIM) | Unknown | 2026-12-07 |
| `CVE-2026-80325` ⏰ | Ping Identity | PingIDM | Unknown | 2026-12-07 |
| `CVE-2026-80326` ⏰ | Ping Identity | PingIDM | Unknown | 2026-12-07 |
| `CVE-2025-41450` ⏰ | Danfoss | AK-SM 800A Series | Unknown | 2026-12-09 |
| `CVE-2026-133311` ⏰ | Mitel | MiCollab | Unknown | 2026-12-09 |
| `CVE-2026-145693` ⏰ | Microsoft | Exchange Server | Unknown | 2026-12-10 |
| `CVE-2026-125160` ⏰ | TYPO3 | TYPO3 CMS | Unknown | 2026-12-14 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-07 18:29 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | -249 |
| `vbs.gammaload` | +249 |
| `js.iclickfix` | -235 |
| `win.coinminer` | +179 |
| `elf.mozi` | +172 |
| `win.strelastealer` | +153 |
| `win.amadey` | +133 |
| `php.shin_webshell` | +100 |
| `py.stealler` | -85 |
| `win.vshell` | +78 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **143 familias observadas**, **34** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **143 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 25 de las 143 familias observadas | 17% |
| `T1082` System Information Discovery | 21 de las 143 familias observadas | 14% |
| `T1113` Screen Capture | 17 de las 143 familias observadas | 11% |
| `T1083` File and Directory Discovery | 15 de las 143 familias observadas | 10% |
| `T1016` System Network Configuration Discovery | 15 de las 143 familias observadas | 10% |
| `T1106` Native API | 14 de las 143 familias observadas | 9% |
| `T1140` Deobfuscate/Decode Files or Information | 13 de las 143 familias observadas | 9% |
| `T1057` Process Discovery | 13 de las 143 familias observadas | 9% |
| `T1033` System Owner/User Discovery | 13 de las 143 familias observadas | 9% |
| `T1027` Obfuscated Files or Information | 12 de las 143 familias observadas | 8% |

### Técnicas ATT&CK inferidas (unidad: **entrada KEV**; denominador: entradas KEV **nuevas** del periodo)

Sobre **1 entrada KEV nueva del periodo**. La confianza de toda esta ruta es `low` sin excepciones: la etiqueta califica el método —inferencia desde categoría de producto—, no el caso concreto. **Nunca se mezclan con las derivadas**: son dos rutas con denominadores distintos.

| Técnica | Entradas KEV | Proporción |
|---|---|---|
| `T1190` Exploit Public-Facing Application | 1 de la 1 entrada KEV nueva del periodo | 100% |

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 2291 |
| `file-md5` | 260 |
| `file-sha1` | 210 |
| `file-sha256` | 3737 |
| `ipv4-addr` | 4651 |
| `url` | 3262 |
| `vulnerability` | 1815 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `equalopportunitygivers[.]com` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |
| `6c0ab85f06246d4559845658226422dd` | `file-md5` | `threatfox` | 100 | INC | — |
| `hxxp://143[.]14[.]189[.]23:83/?a=l32&h=143[.]14[.]189[.]23&t=ws_&p=83` | `url` | `threatfox` | 100 | VShell | — |
| `hxxp://119[.]42[.]148[.]186/?h=119[.]42[.]148[.]186&p=80&t=ws&a=m64&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `hxxp://119[.]91[.]208[.]61:8888/?h=119[.]91[.]208[.]61&p=8888&t=ws&a=l32&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `foenfispopka1130[.]live` | `domain-name` | `threatfox` | 100 | SalatStealer | — |
| `hxxp://202[.]79[.]169[.]158:8084/?h=202[.]79[.]169[.]158&p=8084&t=ws&a=a64&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `foenfispopka1101[.]live` | `domain-name` | `threatfox` | 100 | SalatStealer | — |
| `hxxps://github[.]com/leviathangrawharf/zapretdiscord/releases/download/1[.]9[.]9c/zapret-discord-youtube-1[.]9[.]9c[.]zip` | `url` | `threatfox` | 100 | SalatStealer | — |
| `hxxp://118[.]196[.]123[.]204:8092/?h=118[.]196[.]123[.]204&p=8092&t=tcp&a=a64&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `lishu[.]lol` | `domain-name` | `threatfox` | 100 | Unknown Stealer | — |
| `15b1883a9284ab293ddb05b373cfa544` | `file-md5` | `threatfox` | 100 | INC | — |
| `hxxp://47[.]108[.]71[.]104:2222/?h=47[.]108[.]71[.]104&p=2222&t=ws&a=w64&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `hxxp://182[.]16[.]98[.]94:8080/?h=182[.]16[.]98[.]94&p=8080&t=tcp&a=d64&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `hxxp://47[.]108[.]71[.]104:2222/?h=47[.]108[.]71[.]104&p=2222&t=ws&a=l32&stage=true` | `url` | `threatfox` | 100 | VShell | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 7 entradas KEV con plazo en los próximos 7 días: `CVE-2026-139934` (2026-12-07), `CVE-2026-80325` (2026-12-07), `CVE-2026-80326` (2026-12-07).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1815 | 0 | 0 | sí |
| `threatfox` | correcta | 14411 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **143 familias observadas**.

- `familia_sin_entrada`: 109 de 143 familias

**Nivel indicador** — denominador: **14411 indicadores de ThreatFox**.

- `sin_atribucion`: 5721 de 14411

**Nivel entrada KEV** — denominador: **1815 entradas KEV procesadas**.

- `producto_inespecifico`: 134 de 1815
- `producto_sin_clasificar`: 1137 de 1815


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1815 entradas KEV procesadas** en esta ejecución (2026-12-07), no proyectada:

- **Con vector inferido:** 544 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1137 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 134 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
