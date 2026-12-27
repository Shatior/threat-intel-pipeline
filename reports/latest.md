# Informe de Ciberinteligencia — 2026-12-27 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-27 12:41:22
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 24.2 h
  - `threatfox`: 24.2 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**6 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 3156 indicadores nuevos y 58 reaparecidos, y 1474 caídos.

Intervalo real cubierto: difiere entre fuentes — 24.2 h en `cisa-kev`, 24.2 h en `threatfox`.

## 3. Juicios clave

- **80 de las 110 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**6 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2024-25608` ⏰ | Liferay | Portal and DXP | Unknown | 2026-12-30 |
| `CVE-2024-3157` ⏰ | Google | Chromium | Unknown | 2026-12-30 |
| `CVE-2025-4123` ⏰ | Grafana | Grafana | Unknown | 2026-12-30 |
| `CVE-2025-54249` ⏰ | Adobe | Experience Manager | Unknown | 2026-12-30 |
| `CVE-2026-152070` ⏰ | Acronis | Acronis Backup | Unknown | 2027-01-01 |
| `CVE-2026-152079` ⏰ | Acronis | Acronis Backup | Unknown | 2027-01-01 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-27 12:41 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | +1963 |
| `js.iclickfix` | -211 |
| `unknown_stealer` | -83 |
| `win.vidar` | -31 |
| `win.bundestrojaner` | -28 |
| `win.vshell` | +27 |
| `win.njrat` | +26 |
| `py.stealler` | +24 |
| `win.sidewinder` | -24 |
| `js.clearfake` | -22 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **110 familias observadas**, **25** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **110 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 20 de las 110 familias observadas | 18% |
| `T1082` System Information Discovery | 16 de las 110 familias observadas | 14% |
| `T1140` Deobfuscate/Decode Files or Information | 13 de las 110 familias observadas | 11% |
| `T1113` Screen Capture | 13 de las 110 familias observadas | 11% |
| `T1112` Modify Registry | 12 de las 110 familias observadas | 10% |
| `T1083` File and Directory Discovery | 12 de las 110 familias observadas | 10% |
| `T1033` System Owner/User Discovery | 11 de las 110 familias observadas | 10% |
| `T1016` System Network Configuration Discovery | 11 de las 110 familias observadas | 10% |
| `T1005` Data from Local System | 10 de las 110 familias observadas | 9% |
| `T1057` Process Discovery | 10 de las 110 familias observadas | 9% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 2528 |
| `file-md5` | 243 |
| `file-sha1` | 238 |
| `file-sha256` | 911 |
| `ipv4-addr` | 5261 |
| `url` | 1134 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `zl87v184[.]aafinamutadi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `e5acc73c4e4a0066ee8076e36c90b2a9018707e1856aa944ab0191632ccdb82b` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `craw[.]pandoyo[.]cloud` | `domain-name` | `threatfox` | 100 | Unknown malware | — |
| `aviaryventures[.]top` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `47[.]84[.]249[.]161` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `47055fa7a308c3e1dcac3ccb32db8f2128ac3feda2fe08688e74b6f1e80820a2` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `179[.]66[.]156[.]195` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `hxxps://ukrineis[.]great-site[.]net/uploads/` | `url` | `threatfox` | 100 | Unknown malware | — |
| `4dbe61dae6686d1cd857ba0c9b33c7845f52ba6e132dcf8a363210065d4b818c` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `artex[.]nniff[.]de` | `domain-name` | `threatfox` | 100 | Unknown malware | — |
| `artex[.]sbs` | `domain-name` | `threatfox` | 100 | Unknown malware | — |
| `artex[.]doudouio[.]com` | `domain-name` | `threatfox` | 100 | Unknown malware | — |
| `game[.]test-access[.]top` | `domain-name` | `threatfox` | 100 | Unknown malware | — |
| `hxxps://api[.]verify-security[.]cc/api/unlock` | `url` | `threatfox` | 100 | Unknown malware | — |
| `fj[.]borong4dlink[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 6 entradas KEV con plazo en los próximos 7 días: `CVE-2024-25608` (2026-12-30), `CVE-2024-3157` (2026-12-30), `CVE-2025-4123` (2026-12-30).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 10315 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **110 familias observadas**.

- `ambiguedad_candidatos`: 1 de 110 familias
- `ambiguedad_origen`: 4 de 110 familias
- `familia_sin_entrada`: 80 de 110 familias

**Nivel indicador** — denominador: **10315 indicadores de ThreatFox**.

- `sin_atribucion`: 7317 de 10315


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
