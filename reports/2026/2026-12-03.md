# Informe de Ciberinteligencia — 2026-12-03 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-03 06:16:29
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 29.0 h
  - `threatfox`: 29.0 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**3 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 2730 indicadores nuevos y 60 reaparecidos, y 4224 caídos.

Intervalo real cubierto: difiere entre fuentes — 29.0 h en `cisa-kev`, 29.0 h en `threatfox`.

## 3. Juicios clave

- **100 de las 132 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**3 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-61500` ⏰ | Rejetto | HTTP File Server (HFS) | Unknown | 2026-12-03 |
| `CVE-2025-41450` ⏰ | Danfoss | AK-SM 800A Series | Unknown | 2026-12-09 |
| `CVE-2026-133311` ⏰ | Mitel | MiCollab | Unknown | 2026-12-09 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-03 06:16 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | -498 |
| `js.iclickfix` | -375 |
| `js.clearfake` | -238 |
| `unknown_loader` | -225 |
| `win.zstealer` | -132 |
| `py.stealler` | +97 |
| `unknown_stealer` | +79 |
| `osx.amos` | +69 |
| `win.vshell` | +56 |
| `elf.mirai` | -48 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **132 familias observadas**, **29** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **132 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 21 de las 132 familias observadas | 15% |
| `T1082` System Information Discovery | 16 de las 132 familias observadas | 12% |
| `T1113` Screen Capture | 15 de las 132 familias observadas | 11% |
| `T1057` Process Discovery | 13 de las 132 familias observadas | 9% |
| `T1083` File and Directory Discovery | 11 de las 132 familias observadas | 8% |
| `T1016` System Network Configuration Discovery | 11 de las 132 familias observadas | 8% |
| `T1027` Obfuscated Files or Information | 11 de las 132 familias observadas | 8% |
| `T1106` Native API | 11 de las 132 familias observadas | 8% |
| `T1033` System Owner/User Discovery | 10 de las 132 familias observadas | 7% |
| `T1140` Deobfuscate/Decode Files or Information | 10 de las 132 familias observadas | 7% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1558 |
| `file-md5` | 369 |
| `file-sha1` | 369 |
| `file-sha256` | 3761 |
| `ipv4-addr` | 3958 |
| `url` | 786 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `c079a8a21e1c343f9a734f6e9a938a48bfc7d4adf5c1d84ad0357d65a4ead3ef` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `139[.]224[.]72[.]151` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `139[.]224[.]72[.]151` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `bulancahaya[.]com` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `c[.]jsv88[.]net` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `altonconvent[.]org[.]uk` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `hxxp://217[.]69[.]174[.]99` | `url` | `threatfox` | 100 | Stealc | — |
| `182[.]16[.]98[.]94` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `182[.]16[.]98[.]94` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `630676f49b9c59b128110e4428544353dafde1b0806502f89d97bc8843494019` | `file-sha256` | `threatfox` | 100 | Quasar RAT | `T1082`, `T1105`, `T1614`, `T1112`, `T1033`, `T1005`, `T1095`, `T1016`, `T1555`, `T1090`, `T1571`, `T1010`, `T1125` |
| `6d2223211046fbe335bf0e303e3ec9a52933e50ac01e1c80a0557817c3592a38` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `j6j9nyql[.]aafimopi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `aafimuarojambi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `bahlil[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `browse-gh-codes[.]beer` | `domain-name` | `threatfox` | 100 | IClickFix | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 3 entradas KEV con plazo en los próximos 7 días: `CVE-2026-61500` (2026-12-03), `CVE-2025-41450` (2026-12-09), `CVE-2026-133311` (2026-12-09).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 10801 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **132 familias observadas**.

- `ambiguedad_candidatos`: 1 de 132 familias
- `ambiguedad_origen`: 2 de 132 familias
- `familia_sin_entrada`: 100 de 132 familias

**Nivel indicador** — denominador: **10801 indicadores de ThreatFox**.

- `sin_atribucion`: 5721 de 10801


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
