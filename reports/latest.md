# Informe de Ciberinteligencia — 2026-12-04 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-04 14:20:53
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 32.1 h
  - `threatfox`: 32.1 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**2 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 4200 indicadores nuevos y 39 reaparecidos, y 2980 caídos.

Intervalo real cubierto: difiere entre fuentes — 32.1 h en `cisa-kev`, 32.1 h en `threatfox`.

## 3. Juicios clave

- **115 de las 150 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**3 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2025-41450` ⏰ | Danfoss | AK-SM 800A Series | Unknown | 2026-12-09 |
| `CVE-2026-133311` ⏰ | Mitel | MiCollab | Unknown | 2026-12-09 |
| `CVE-2026-87887` | Acronis | Acronis Backup | Unknown | 2026-12-17 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-04 14:20 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `win.vshell` | +1543 |
| `Unknown malware` | -567 |
| `unknown_stealer` | -236 |
| `win.salatstealer` | +183 |
| `elf.mirai` | +149 |
| `win.zstealer` | -141 |
| `elf.snowlight` | +135 |
| `js.clearfake` | -113 |
| `win.cobalt_strike` | +68 |
| `win.warden_stealer` | -63 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **150 familias observadas**, **32** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **150 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 24 de las 150 familias observadas | 16% |
| `T1082` System Information Discovery | 19 de las 150 familias observadas | 12% |
| `T1113` Screen Capture | 17 de las 150 familias observadas | 11% |
| `T1140` Deobfuscate/Decode Files or Information | 14 de las 150 familias observadas | 9% |
| `T1083` File and Directory Discovery | 13 de las 150 familias observadas | 8% |
| `T1033` System Owner/User Discovery | 13 de las 150 familias observadas | 8% |
| `T1057` Process Discovery | 13 de las 150 familias observadas | 8% |
| `T1016` System Network Configuration Discovery | 13 de las 150 familias observadas | 8% |
| `T1027` Obfuscated Files or Information | 12 de las 150 familias observadas | 8% |
| `T1106` Native API | 11 de las 150 familias observadas | 7% |

### Técnicas ATT&CK inferidas (unidad: **entrada KEV**; denominador: entradas KEV **nuevas** del periodo)

Sobre **1 entrada KEV nueva del periodo**. La confianza de toda esta ruta es `low` sin excepciones: la etiqueta califica el método —inferencia desde categoría de producto—, no el caso concreto. **Nunca se mezclan con las derivadas**: son dos rutas con denominadores distintos.

Ninguna entrada KEV del periodo tiene vector de explotación inferido.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1423 |
| `file-md5` | 395 |
| `file-sha1` | 353 |
| `file-sha256` | 3025 |
| `ipv4-addr` | 4146 |
| `url` | 2721 |
| `vulnerability` | 1811 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `hxxp://202[.]79[.]169[.]158:8084/?h=202[.]79[.]169[.]158&p=8084&t=ws&a=a64&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `hxxps://github[.]com/leviathangrawharf/zapretdiscord/releases/download/1[.]9[.]9c/zapret-discord-youtube-1[.]9[.]9c[.]zip` | `url` | `threatfox` | 100 | SalatStealer | — |
| `hxxp://118[.]196[.]123[.]204:8092/?h=118[.]196[.]123[.]204&p=8092&t=tcp&a=a64&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `lishu[.]lol` | `domain-name` | `threatfox` | 100 | Unknown Stealer | — |
| `hxxp://47[.]108[.]71[.]104:2222/?h=47[.]108[.]71[.]104&p=2222&t=ws&a=w64&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `hxxp://182[.]16[.]98[.]94:8080/?h=182[.]16[.]98[.]94&p=8080&t=tcp&a=d64&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `hxxp://47[.]108[.]71[.]104:2222/?h=47[.]108[.]71[.]104&p=2222&t=ws&a=l32&stage=true` | `url` | `threatfox` | 100 | VShell | — |
| `c079a8a21e1c343f9a734f6e9a938a48bfc7d4adf5c1d84ad0357d65a4ead3ef` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `hxxp://101[.]42[.]255[.]92:2234/8iyb` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `139[.]224[.]72[.]151` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `139[.]224[.]72[.]151` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `bulancahaya[.]com` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `hxxps://github[.]com/capitalwithforce/zapret-youtube-discord-telegram/releases/download/1[.]12[.]2/zapret-discord-youtube-telegram[.]zip` | `url` | `threatfox` | 100 | SalatStealer | — |
| `hxxps://github[.]com/handcuffnaclamp/zapret-youtube-discord_telegram/releases/download/1[.]12[.]4/zapret-discord-youtube-telegram[.]zip` | `url` | `threatfox` | 100 | SalatStealer | — |
| `hxxps://raw[.]githubusercontent[.]com/tumblerclasspinopsida594/tumblerclasspinopsida594[.]github[.]io/refs/heads/main/[.]github/workflows/dist-3[.]2-beta[.]1[.]zip` | `url` | `threatfox` | 100 | SmartLoader | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 2 entradas KEV con plazo en los próximos 7 días: `CVE-2025-41450` (2026-12-09), `CVE-2026-133311` (2026-12-09).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1811 | 0 | 0 | sí |
| `threatfox` | correcta | 12063 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **150 familias observadas**.

- `ambiguedad_candidatos`: 1 de 150 familias
- `ambiguedad_origen`: 2 de 150 familias
- `familia_sin_entrada`: 115 de 150 familias

**Nivel indicador** — denominador: **12063 indicadores de ThreatFox**.

- `sin_atribucion`: 5154 de 12063

**Nivel entrada KEV** — denominador: **1811 entradas KEV procesadas**.

- `producto_inespecifico`: 134 de 1811
- `producto_sin_clasificar`: 1134 de 1811


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1811 entradas KEV procesadas** en esta ejecución (2026-12-04), no proyectada:

- **Con vector inferido:** 543 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1134 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 134 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**1** entradas nuevas del periodo sin clasificar.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-87887` | Acronis | Acronis Backup | Unknown | 2026-12-17 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
