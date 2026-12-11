# Informe de Ciberinteligencia — 2026-12-11 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-11 22:53:48
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 24.9 h
  - `threatfox`: 2.1 días
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)
- ⚠️ **Frescura de `threatfox`:** el intervalo real (2.1 días) supera el umbral de advertencia (36.0 h). Causa: su marca de agua no avanzó: el estado no incorporó observación de esta fuente.

## 2. BLUF

**10 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 4059 indicadores nuevos y 156 reaparecidos, y 5232 caídos.

Intervalo real cubierto: difiere entre fuentes — 24.9 h en `cisa-kev`, 2.1 días en `threatfox`.

## 3. Juicios clave

- Es **probable** que 1 de las 10 vulnerabilidades con plazo próximo sigan siendo objetivo activo: CISA les atribuye uso conocido en campañas de ransomware. *(confianza: alta — fuente autoritativa con explotación confirmada)*
- **100 de las 131 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**10 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-142748` ⏰ | Microsoft | .NET Framework | Known | 2026-12-12 |
| `CVE-2026-131530` ⏰ | Cisco | Secure Email Gateway | Unknown | 2026-12-12 |
| `CVE-2026-145717` ⏰ | F5 | BIG-IP APM | Unknown | 2026-12-12 |
| `CVE-2026-52910` ⏰ | Linux | Kernel | Unknown | 2026-12-12 |
| `CVE-2026-105519` ⏰ | Microsoft | Windows | Unknown | 2026-12-13 |
| `CVE-2026-136858` ⏰ | JetBrains | TeamCity | Unknown | 2026-12-13 |
| `CVE-2026-147577` ⏰ | Fortinet | FortiAnalyzer and FortiManager | Unknown | 2026-12-13 |
| `CVE-2026-125160` ⏰ | TYPO3 | TYPO3 CMS | Unknown | 2026-12-14 |
| `CVE-2026-140097` ⏰ | Vite | Vite | Unknown | 2026-12-14 |
| `CVE-2026-87887` ⏰ | Acronis | Acronis Backup | Unknown | 2026-12-17 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-11 22:53 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | +464 |
| `unknown_loader` | -360 |
| `win.vshell` | -272 |
| `win.strelastealer` | -252 |
| `win.coinminer` | -210 |
| `elf.mirai` | -203 |
| `win.zstealer` | +168 |
| `win.cobalt_strike` | +152 |
| `win.salatstealer` | -138 |
| `elf.snowlight` | -123 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **131 familias observadas**, **30** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **131 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 25 de las 131 familias observadas | 19% |
| `T1082` System Information Discovery | 19 de las 131 familias observadas | 14% |
| `T1140` Deobfuscate/Decode Files or Information | 14 de las 131 familias observadas | 10% |
| `T1113` Screen Capture | 13 de las 131 familias observadas | 9% |
| `T1016` System Network Configuration Discovery | 13 de las 131 familias observadas | 9% |
| `T1057` Process Discovery | 13 de las 131 familias observadas | 9% |
| `T1083` File and Directory Discovery | 11 de las 131 familias observadas | 8% |
| `T1033` System Owner/User Discovery | 11 de las 131 familias observadas | 8% |
| `T1027` Obfuscated Files or Information | 11 de las 131 familias observadas | 8% |
| `T1055` Process Injection | 11 de las 131 familias observadas | 8% |

### Técnicas ATT&CK inferidas (unidad: **entrada KEV**; denominador: entradas KEV **nuevas** del periodo)

Sobre **1 entrada KEV nueva del periodo**. La confianza de toda esta ruta es `low` sin excepciones: la etiqueta califica el método —inferencia desde categoría de producto—, no el caso concreto. **Nunca se mezclan con las derivadas**: son dos rutas con denominadores distintos.

Ninguna entrada KEV del periodo tiene vector de explotación inferido.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1382 |
| `file-md5` | 176 |
| `file-sha1` | 167 |
| `file-sha256` | 2921 |
| `ipv4-addr` | 7518 |
| `url` | 950 |
| `vulnerability` | 1826 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `167[.]99[.]218[.]144` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `167[.]99[.]218[.]144` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `hxxp://143[.]14[.]189[.]23:83/?a=l32&h=143[.]14[.]189[.]23&t=ws_&p=83` | `url` | `threatfox` | 100 | VShell | — |
| `vml[.]bdy108[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `muckdeveloper[.]com` | `domain-name` | `threatfox` | 100 | PureRAT | — |
| `fs7[.]beka200[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `45[.]207[.]231[.]59` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `hxxp://117[.]216[.]185[.]74:58462/mozi[.]a` | `url` | `threatfox` | 100 | Mozi | — |
| `6cc6746630ce22ec176c9ec171b5d260910f07d82b43b7611a9d179c73786aa2` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `pixeloy[.]top` | `domain-name` | `threatfox` | 100 | ValleyRAT | — |
| `51[.]210[.]65[.]36` | `ipv4-addr` | `threatfox` | 100 | BeaverTail | `T1041`, `T1654`, `T1217`, `T1082`, `T1005`, `T1124`, `T1571`, `T1555`, `T1105`, `T1083`, `T1036`, `T1657` |
| `togasukseskaryamandiri[.]com` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |
| `56731252b5a96236d35cbb9532bb534401602ebb7f7b9620b2a3799c9025ef23` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `rni[.]bebengtoto[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `obsession[.]dk` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 10 entradas KEV con plazo en los próximos 7 días: `CVE-2026-131530` (2026-12-12), `CVE-2026-142748` (2026-12-12), `CVE-2026-145717` (2026-12-12).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1826 | 0 | 0 | sí |
| `threatfox` | correcta | 13114 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **131 familias observadas**.

- `ambiguedad_candidatos`: 1 de 131 familias
- `familia_sin_entrada`: 100 de 131 familias

**Nivel indicador** — denominador: **13114 indicadores de ThreatFox**.

- `sin_atribucion`: 8574 de 13114

**Nivel entrada KEV** — denominador: **1826 entradas KEV procesadas**.

- `producto_inespecifico`: 134 de 1826
- `producto_sin_clasificar`: 1145 de 1826


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1826 entradas KEV procesadas** en esta ejecución (2026-12-11), no proyectada:

- **Con vector inferido:** 547 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1145 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 134 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**1** entradas nuevas del periodo sin clasificar.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-140097` | Vite | Vite | Unknown | 2026-12-14 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
