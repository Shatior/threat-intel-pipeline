# Informe de Ciberinteligencia — 2026-12-26 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-26 12:27:55
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 23.4 h
  - `threatfox`: 23.4 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**10 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1234 indicadores nuevos y 27 reaparecidos, y 1231 caídos.

Intervalo real cubierto: difiere entre fuentes — 23.4 h en `cisa-kev`, 23.4 h en `threatfox`.

## 3. Juicios clave

- **77 de las 105 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**10 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-125615` ⏰ | Six Apart | Movable Type | Unknown | 2026-12-26 |
| `CVE-2026-144980` ⏰ | Six Apart | Movable Type | Unknown | 2026-12-26 |
| `CVE-2026-156441` ⏰ | Quantum | CatDV | Unknown | 2026-12-26 |
| `CVE-2026-156442` ⏰ | Quantum | CatDV | Unknown | 2026-12-26 |
| `CVE-2024-25608` ⏰ | Liferay | Portal and DXP | Unknown | 2026-12-30 |
| `CVE-2024-3157` ⏰ | Google | Chromium | Unknown | 2026-12-30 |
| `CVE-2025-4123` ⏰ | Grafana | Grafana | Unknown | 2026-12-30 |
| `CVE-2025-54249` ⏰ | Adobe | Experience Manager | Unknown | 2026-12-30 |
| `CVE-2026-152070` ⏰ | Acronis | Acronis Backup | Unknown | 2027-01-01 |
| `CVE-2026-152079` ⏰ | Acronis | Acronis Backup | Unknown | 2027-01-01 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-26 12:27 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | +545 |
| `unknown_stealer` | -88 |
| `win.warden_stealer` | -65 |
| `win.vidar` | -55 |
| `js.magecart` | +54 |
| `elf.mirai` | -51 |
| `unknown_loader` | -35 |
| `win.ravenstealer` | -30 |
| `win.exilerat` | -24 |
| `win.revstealer` | -22 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **105 familias observadas**, **23** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **105 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 18 de las 105 familias observadas | 17% |
| `T1082` System Information Discovery | 15 de las 105 familias observadas | 14% |
| `T1140` Deobfuscate/Decode Files or Information | 12 de las 105 familias observadas | 11% |
| `T1113` Screen Capture | 12 de las 105 familias observadas | 11% |
| `T1016` System Network Configuration Discovery | 11 de las 105 familias observadas | 10% |
| `T1112` Modify Registry | 11 de las 105 familias observadas | 10% |
| `T1083` File and Directory Discovery | 11 de las 105 familias observadas | 10% |
| `T1106` Native API | 11 de las 105 familias observadas | 10% |
| `T1033` System Owner/User Discovery | 10 de las 105 familias observadas | 9% |
| `T1005` Data from Local System | 10 de las 105 familias observadas | 9% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1140 |
| `file-md5` | 185 |
| `file-sha1` | 180 |
| `file-sha256` | 904 |
| `ipv4-addr` | 4960 |
| `url` | 1186 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `zl87v184[.]aafinamutadi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `47055fa7a308c3e1dcac3ccb32db8f2128ac3feda2fe08688e74b6f1e80820a2` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `hxxps://ukrineis[.]great-site[.]net/uploads/` | `url` | `threatfox` | 100 | Unknown malware | — |
| `hxxps://api[.]verify-security[.]cc/api/unlock` | `url` | `threatfox` | 100 | Unknown malware | — |
| `fj[.]borong4dlink[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `e58ced046d29eaadda14050e8956a924b4eff0b0c3e20a4c2f89b1567db2e8e9` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `sharp-config-server[.]fly[.]dev` | `domain-name` | `threatfox` | 100 | Unknown malware | — |
| `c3091818b00e2fa43e3e2fa0dbedd8ea2dc9b9f63a8ee08cda2502b5b29a4086` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `forneriacarioca[.]com[.]br` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `hxxps://captcha[.]hotwall[.]dev/` | `url` | `threatfox` | 100 | Unknown malware | — |
| `c20bc05274d6537ce50f5a10f5ddbc6ffc88809d2f8ca953b3b9741c2bce2960` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `105[.]157[.]105[.]121` | `ipv4-addr` | `threatfox` | 100 | Unknown RAT | — |
| `45[.]225[.]135[.]185` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `cawoodfloor[.]com` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `e6a88bcdc2daf46475cced61cc617b38b093df119699c73b21a0dcbdb75fa80e` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 10 entradas KEV con plazo en los próximos 7 días: `CVE-2026-125615` (2026-12-26), `CVE-2026-144980` (2026-12-26), `CVE-2026-156441` (2026-12-26).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 8555 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **105 familias observadas**.

- `ambiguedad_candidatos`: 1 de 105 familias
- `ambiguedad_origen`: 4 de 105 familias
- `familia_sin_entrada`: 77 de 105 familias

**Nivel indicador** — denominador: **8555 indicadores de ThreatFox**.

- `sin_atribucion`: 5304 de 8555


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
