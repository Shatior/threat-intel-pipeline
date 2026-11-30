# Informe de Ciberinteligencia — 2026-11-30 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-11-30 18:23:52
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-11-01 12:42:09 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 27.3 h
  - `threatfox`: 27.3 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**5 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1498 indicadores nuevos y 40 reaparecidos, y 2351 caídos.

Intervalo real cubierto: difiere entre fuentes — 27.3 h en `cisa-kev`, 27.3 h en `threatfox`.

## 3. Juicios clave

- **92 de las 122 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**5 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-120705` ⏰ | OSGeo | GeoServer | Unknown | 2026-11-30 |
| `CVE-2026-129243` ⏰ | OSGeo | GeoServer | Unknown | 2026-11-30 |
| `CVE-2026-136716` ⏰ | Drupal | Core | Unknown | 2026-11-30 |
| `CVE-2026-115731` ⏰ | Perforce | Puppet Enterprise | Unknown | 2026-12-01 |
| `CVE-2026-40217` ⏰ | BerriAI | LiteLLM | Unknown | 2026-12-02 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-11-30 18:23 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `win.zstealer` | -465 |
| `Unknown malware` | -417 |
| `js.iclickfix` | +178 |
| `js.clearfake` | -153 |
| `win.strelastealer` | +26 |
| `osx.amos` | +23 |
| `apk.tgtoxic` | +18 |
| `unknown_stealer` | +18 |
| `win.sigloader` | +18 |
| `win.vidar` | -18 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **122 familias observadas**, **27** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **122 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 20 de las 122 familias observadas | 16% |
| `T1082` System Information Discovery | 14 de las 122 familias observadas | 11% |
| `T1113` Screen Capture | 13 de las 122 familias observadas | 10% |
| `T1057` Process Discovery | 12 de las 122 familias observadas | 9% |
| `T1106` Native API | 12 de las 122 familias observadas | 9% |
| `T1016` System Network Configuration Discovery | 11 de las 122 familias observadas | 9% |
| `T1027` Obfuscated Files or Information | 11 de las 122 familias observadas | 9% |
| `T1140` Deobfuscate/Decode Files or Information | 11 de las 122 familias observadas | 9% |
| `T1083` File and Directory Discovery | 10 de las 122 familias observadas | 8% |
| `T1033` System Owner/User Discovery | 10 de las 122 familias observadas | 8% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1949 |
| `file-md5` | 348 |
| `file-sha1` | 348 |
| `file-sha256` | 2670 |
| `ipv4-addr` | 3928 |
| `url` | 540 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `139[.]224[.]72[.]151` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `118[.]193[.]68[.]161` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `43[.]166[.]200[.]49` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `altonconvent[.]org[.]uk` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `182[.]16[.]98[.]94` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `182[.]16[.]98[.]94` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `630676f49b9c59b128110e4428544353dafde1b0806502f89d97bc8843494019` | `file-sha256` | `threatfox` | 100 | Quasar RAT | `T1082`, `T1105`, `T1614`, `T1112`, `T1033`, `T1005`, `T1095`, `T1016`, `T1555`, `T1090`, `T1571`, `T1010`, `T1125` |
| `6d2223211046fbe335bf0e303e3ec9a52933e50ac01e1c80a0557817c3592a38` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `j6j9nyql[.]aafimopi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `aafimuarojambi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `bahlil[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `hxxps://zimzar[.]site/info[.]exe` | `url` | `threatfox` | 100 | Remcos | `T1082`, `T1115`, `T1055`, `T1090`, `T1112`, `T1027`, `T1113`, `T1070`, `T1105`, `T1568`, `T1125`, `T1012`, `T1564`, `T1083`, `T1123`, `T1057`, `T1614`, `T1010`, `T1529`, `T1033` |
| `52[.]69[.]99[.]198` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `31886f03d99ed48fcf1cb597b662b8b04af54314ac3f92098d2c7af383784681` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `vqv[.]baber168[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 5 entradas KEV con plazo en los próximos 7 días: `CVE-2026-120705` (2026-11-30), `CVE-2026-129243` (2026-11-30), `CVE-2026-136716` (2026-11-30).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 9783 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **122 familias observadas**.

- `ambiguedad_candidatos`: 1 de 122 familias
- `ambiguedad_origen`: 2 de 122 familias
- `familia_sin_entrada`: 92 de 122 familias

**Nivel indicador** — denominador: **9783 indicadores de ThreatFox**.

- `sin_atribucion`: 5029 de 9783


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
