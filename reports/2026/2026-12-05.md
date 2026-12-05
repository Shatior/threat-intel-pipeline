# Informe de Ciberinteligencia — 2026-12-05 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-05 15:13:25
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 24.9 h
  - `threatfox`: 24.9 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**5 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 2534 indicadores nuevos y 33 reaparecidos, y 1411 caídos.

Intervalo real cubierto: difiere entre fuentes — 24.9 h en `cisa-kev`, 24.9 h en `threatfox`.

## 3. Juicios clave

- **108 de las 139 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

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

*Las familias se observan en la ventana de 5 días que termina en 2026-12-05 15:13 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | +437 |
| `win.vshell` | +291 |
| `elf.mirai` | +224 |
| `elf.snowlight` | +192 |
| `win.salatstealer` | +120 |
| `win.mirai` | +81 |
| `win.vidar` | -65 |
| `unknown_loader` | +60 |
| `win.coinminer` | -56 |
| `unknown_rat` | +32 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **139 familias observadas**, **31** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **139 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 23 de las 139 familias observadas | 16% |
| `T1082` System Information Discovery | 20 de las 139 familias observadas | 14% |
| `T1113` Screen Capture | 17 de las 139 familias observadas | 12% |
| `T1083` File and Directory Discovery | 16 de las 139 familias observadas | 11% |
| `T1016` System Network Configuration Discovery | 15 de las 139 familias observadas | 10% |
| `T1033` System Owner/User Discovery | 14 de las 139 familias observadas | 10% |
| `T1057` Process Discovery | 13 de las 139 familias observadas | 9% |
| `T1140` Deobfuscate/Decode Files or Information | 13 de las 139 familias observadas | 9% |
| `T1005` Data from Local System | 12 de las 139 familias observadas | 8% |
| `T1027` Obfuscated Files or Information | 12 de las 139 familias observadas | 8% |

### Técnicas ATT&CK inferidas (unidad: **entrada KEV**; denominador: entradas KEV **nuevas** del periodo)

Sobre **3 entradas KEV nuevas del periodo**. La confianza de toda esta ruta es `low` sin excepciones: la etiqueta califica el método —inferencia desde categoría de producto—, no el caso concreto. **Nunca se mezclan con las derivadas**: son dos rutas con denominadores distintos.

Ninguna entrada KEV del periodo tiene vector de explotación inferido.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1626 |
| `file-md5` | 262 |
| `file-sha1` | 212 |
| `file-sha256` | 3773 |
| `ipv4-addr` | 4316 |
| `url` | 3132 |
| `vulnerability` | 1814 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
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
| `c079a8a21e1c343f9a734f6e9a938a48bfc7d4adf5c1d84ad0357d65a4ead3ef` | `file-sha256` | `threatfox` | 100 | AMOS | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 5 entradas KEV con plazo en los próximos 7 días: `CVE-2026-139934` (2026-12-07), `CVE-2026-80325` (2026-12-07), `CVE-2026-80326` (2026-12-07).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1814 | 0 | 0 | sí |
| `threatfox` | correcta | 13321 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **139 familias observadas**.

- `familia_sin_entrada`: 108 de 139 familias

**Nivel indicador** — denominador: **13321 indicadores de ThreatFox**.

- `sin_atribucion`: 5572 de 13321

**Nivel entrada KEV** — denominador: **1814 entradas KEV procesadas**.

- `producto_inespecifico`: 134 de 1814
- `producto_sin_clasificar`: 1137 de 1814


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1814 entradas KEV procesadas** en esta ejecución (2026-12-05), no proyectada:

- **Con vector inferido:** 543 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1137 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 134 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**3** entradas nuevas del periodo sin clasificar.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-139934` | Microsoft | Azure API Management (APIM) | Unknown | 2026-12-07 |
| `CVE-2026-80325` | Ping Identity | PingIDM | Unknown | 2026-12-07 |
| `CVE-2026-80326` | Ping Identity | PingIDM | Unknown | 2026-12-07 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
