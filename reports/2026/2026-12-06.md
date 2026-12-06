# Informe de Ciberinteligencia — 2026-12-06 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-06 15:15:43
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 24.0 h
  - `threatfox`: 24.0 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**5 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 2467 indicadores nuevos y 61 reaparecidos, y 1667 caídos.

Intervalo real cubierto: difiere entre fuentes — 24.0 h en `cisa-kev`, 24.0 h en `threatfox`.

## 3. Juicios clave

- **111 de las 144 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**5 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-139934` ⏰ | Microsoft | Azure API Management (APIM) | Unknown | 2026-12-07 |
| `CVE-2026-80325` ⏰ | Ping Identity | PingIDM | Unknown | 2026-12-07 |
| `CVE-2026-80326` ⏰ | Ping Identity | PingIDM | Unknown | 2026-12-07 |
| `CVE-2025-41450` ⏰ | Danfoss | AK-SM 800A Series | Unknown | 2026-12-09 |
| `CVE-2026-133311` ⏰ | Mitel | MiCollab | Unknown | 2026-12-09 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-06 15:15 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `unknown_loader` | +461 |
| `Unknown malware` | +374 |
| `js.iclickfix` | -246 |
| `win.strelastealer` | +162 |
| `py.stealler` | -56 |
| `win.warden_stealer` | -49 |
| `unknown_rat` | +47 |
| `elf.mirai` | +41 |
| `win.vshell` | +41 |
| `win.vidar` | +39 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **144 familias observadas**, **33** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **144 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 25 de las 144 familias observadas | 17% |
| `T1082` System Information Discovery | 22 de las 144 familias observadas | 15% |
| `T1113` Screen Capture | 18 de las 144 familias observadas | 12% |
| `T1083` File and Directory Discovery | 16 de las 144 familias observadas | 11% |
| `T1016` System Network Configuration Discovery | 15 de las 144 familias observadas | 10% |
| `T1140` Deobfuscate/Decode Files or Information | 14 de las 144 familias observadas | 9% |
| `T1033` System Owner/User Discovery | 14 de las 144 familias observadas | 9% |
| `T1106` Native API | 14 de las 144 familias observadas | 9% |
| `T1057` Process Discovery | 14 de las 144 familias observadas | 9% |
| `T1005` Data from Local System | 12 de las 144 familias observadas | 8% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1908 |
| `file-md5` | 272 |
| `file-sha1` | 222 |
| `file-sha256` | 4162 |
| `ipv4-addr` | 4515 |
| `url` | 3068 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `equalopportunitygivers[.]com` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |
| `6c0ab85f06246d4559845658226422dd` | `file-md5` | `threatfox` | 100 | INC | — |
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
| `hxxp://82[.]22[.]62[.]147:8080/bot[.]armv4l` | `url` | `threatfox` | 100 | Mirai | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 5 entradas KEV con plazo en los próximos 7 días: `CVE-2026-139934` (2026-12-07), `CVE-2026-80325` (2026-12-07), `CVE-2026-80326` (2026-12-07).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 14147 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **144 familias observadas**.

- `familia_sin_entrada`: 111 de 144 familias

**Nivel indicador** — denominador: **14147 indicadores de ThreatFox**.

- `sin_atribucion`: 5933 de 14147


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
