# Informe de Ciberinteligencia — 2026-12-16 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-16 01:55:07
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 25.3 h
  - `threatfox`: 25.3 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**5 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1842 indicadores nuevos y 25 reaparecidos, y 2418 caídos.

Intervalo real cubierto: difiere entre fuentes — 25.3 h en `cisa-kev`, 25.3 h en `threatfox`.

## 3. Juicios clave

- **88 de las 124 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**5 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-87887` ⏰ | Acronis | Acronis Backup | Unknown | 2026-12-17 |
| `CVE-2026-123903` ⏰ | Broadcom | VMware vCenter Server | Unknown | 2026-12-18 |
| `CVE-2026-142119` ⏰ | ONLYOFFICE | Workspace | Unknown | 2026-12-18 |
| `CVE-2026-144435` ⏰ | F5 | AI Guardrails and Red Team | Unknown | 2026-12-23 |
| `CVE-2026-23871` ⏰ | Meta Platforms | WhatsApp | Unknown | 2026-12-23 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-16 01:55 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | -516 |
| `win.zstealer` | -171 |
| `js.clearfake` | +55 |
| `win.njrat` | -45 |
| `elf.mirai` | +42 |
| `osx.amos` | +41 |
| `win.salatstealer` | -35 |
| `win.danabot` | +30 |
| `elf.bashlite` | +21 |
| `win.warden_stealer` | -21 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **124 familias observadas**, **32** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **124 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 24 de las 124 familias observadas | 19% |
| `T1082` System Information Discovery | 21 de las 124 familias observadas | 16% |
| `T1083` File and Directory Discovery | 16 de las 124 familias observadas | 12% |
| `T1140` Deobfuscate/Decode Files or Information | 15 de las 124 familias observadas | 12% |
| `T1016` System Network Configuration Discovery | 15 de las 124 familias observadas | 12% |
| `T1057` Process Discovery | 15 de las 124 familias observadas | 12% |
| `T1113` Screen Capture | 14 de las 124 familias observadas | 11% |
| `T1027` Obfuscated Files or Information | 13 de las 124 familias observadas | 10% |
| `T1106` Native API | 13 de las 124 familias observadas | 10% |
| `T1685` Disable or Modify Tools | 12 de las 124 familias observadas | 9% |

### Técnicas ATT&CK inferidas (unidad: **entrada KEV**; denominador: entradas KEV **nuevas** del periodo)

Sobre **2 entradas KEV nuevas del periodo**. La confianza de toda esta ruta es `low` sin excepciones: la etiqueta califica el método —inferencia desde categoría de producto—, no el caso concreto. **Nunca se mezclan con las derivadas**: son dos rutas con denominadores distintos.

Ninguna entrada KEV del periodo tiene vector de explotación inferido.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1049 |
| `file-md5` | 162 |
| `file-sha1` | 161 |
| `file-sha256` | 3017 |
| `ipv4-addr` | 4838 |
| `url` | 818 |
| `vulnerability` | 1828 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `167[.]99[.]218[.]144` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `167[.]99[.]218[.]144` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `muckdeveloper[.]com` | `domain-name` | `threatfox` | 100 | PureRAT | — |
| `bh[.]belati188[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `45[.]207[.]231[.]59` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `6cc6746630ce22ec176c9ec171b5d260910f07d82b43b7611a9d179c73786aa2` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `dcc8bbe470944952485750a908fc2805fafe464429ef6bea40ed0d1e55437bca` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `94[.]183[.]151[.]123` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `94[.]183[.]151[.]123` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `94[.]183[.]151[.]123` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `wwras798[.]killsect[.]co[.]uk` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `56731252b5a96236d35cbb9532bb534401602ebb7f7b9620b2a3799c9025ef23` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `5[.]231[.]240[.]40` | `ipv4-addr` | `threatfox` | 100 | SnappyClient | — |
| `5[.]231[.]240[.]40` | `ipv4-addr` | `threatfox` | 100 | SnappyClient | — |
| `154[.]36[.]160[.]79` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 5 entradas KEV con plazo en los próximos 7 días: `CVE-2026-87887` (2026-12-17), `CVE-2026-123903` (2026-12-18), `CVE-2026-142119` (2026-12-18).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1828 | 0 | 0 | sí |
| `threatfox` | correcta | 10045 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **124 familias observadas**.

- `ambiguedad_candidatos`: 2 de 124 familias
- `ambiguedad_origen`: 2 de 124 familias
- `familia_sin_entrada`: 88 de 124 familias

**Nivel indicador** — denominador: **10045 indicadores de ThreatFox**.

- `sin_atribucion`: 6203 de 10045

**Nivel entrada KEV** — denominador: **1828 entradas KEV procesadas**.

- `producto_inespecifico`: 134 de 1828
- `producto_sin_clasificar`: 1147 de 1828


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1828 entradas KEV procesadas** en esta ejecución (2026-12-16), no proyectada:

- **Con vector inferido:** 547 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1147 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 134 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**2** entradas nuevas del periodo sin clasificar.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-123903` | Broadcom | VMware vCenter Server | Unknown | 2026-12-18 |
| `CVE-2026-142119` | ONLYOFFICE | Workspace | Unknown | 2026-12-18 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
