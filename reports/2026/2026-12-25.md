# Informe de Ciberinteligencia — 2026-12-25 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-25 13:04:26
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 23.8 h
  - `threatfox`: 23.8 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**12 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1674 indicadores nuevos y 24 reaparecidos, y 1156 caídos.

Intervalo real cubierto: difiere entre fuentes — 23.8 h en `cisa-kev`, 23.8 h en `threatfox`.

## 3. Juicios clave

- **90 de las 120 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**12 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-138442` ⏰ | ServiceNow | ServiceNow AI Platform | Unknown | 2026-12-25 |
| `CVE-2026-145459` ⏰ | Apple | iOS and iPadOS | Unknown | 2026-12-25 |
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

*Las familias se observan en la ventana de 5 días que termina en 2026-12-25 13:04 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | +261 |
| `win.phorpiex` | +72 |
| `elf.mozi` | +42 |
| `unknown_stealer` | -41 |
| `win.vidar` | +32 |
| `osx.amos` | +24 |
| `unknown_loader` | +24 |
| `elf.mirai` | +22 |
| `unknown_rat` | +21 |
| `win.netwire` | +21 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **120 familias observadas**, **25** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **120 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 20 de las 120 familias observadas | 16% |
| `T1082` System Information Discovery | 16 de las 120 familias observadas | 13% |
| `T1112` Modify Registry | 13 de las 120 familias observadas | 10% |
| `T1140` Deobfuscate/Decode Files or Information | 13 de las 120 familias observadas | 10% |
| `T1083` File and Directory Discovery | 13 de las 120 familias observadas | 10% |
| `T1016` System Network Configuration Discovery | 12 de las 120 familias observadas | 10% |
| `T1113` Screen Capture | 12 de las 120 familias observadas | 10% |
| `T1106` Native API | 12 de las 120 familias observadas | 10% |
| `T1005` Data from Local System | 11 de las 120 familias observadas | 9% |
| `T1057` Process Discovery | 11 de las 120 familias observadas | 9% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1179 |
| `file-md5` | 250 |
| `file-sha1` | 245 |
| `file-sha256` | 1052 |
| `ipv4-addr` | 4431 |
| `url` | 1357 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `zl87v184[.]aafinamutadi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `47055fa7a308c3e1dcac3ccb32db8f2128ac3feda2fe08688e74b6f1e80820a2` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `hxxps://ukrineis[.]great-site[.]net/uploads/` | `url` | `threatfox` | 100 | Unknown malware | — |
| `159225b292e4250a1c8e92e89ae66541f6b82aaab9a68c2add998913c29245c0` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `hxxps://api[.]verify-security[.]cc/api/unlock` | `url` | `threatfox` | 100 | Unknown malware | — |
| `fj[.]borong4dlink[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `192[.]253[.]226[.]114` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `192[.]253[.]226[.]114` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `876be0b7628e8c43df5cb5acea770ec8e7a2d6bb841644587021ae261f17f865` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `2fa84eff0507268cbd1138e1b128c86cdd9c129d24ee14d167a59442fb278921` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `q[.]piv77[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `nova-client[.]st` | `domain-name` | `threatfox` | 100 | Unknown Stealer | — |
| `c3091818b00e2fa43e3e2fa0dbedd8ea2dc9b9f63a8ee08cda2502b5b29a4086` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `forneriacarioca[.]com[.]br` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `hxxps://captcha[.]hotwall[.]dev/` | `url` | `threatfox` | 100 | Unknown malware | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 12 entradas KEV con plazo en los próximos 7 días: `CVE-2026-138442` (2026-12-25), `CVE-2026-145459` (2026-12-25), `CVE-2026-125615` (2026-12-26).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 8514 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **120 familias observadas**.

- `ambiguedad_candidatos`: 1 de 120 familias
- `ambiguedad_origen`: 4 de 120 familias
- `familia_sin_entrada`: 90 de 120 familias

**Nivel indicador** — denominador: **8514 indicadores de ThreatFox**.

- `sin_atribucion`: 4742 de 8514


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
