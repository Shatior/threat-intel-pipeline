# Informe de Ciberinteligencia — 2027-01-02 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2027-01-02 13:01:29
- **Modo del informe:** diferencial
- **Línea base vigente:** 2027-01-01 14:31:03 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 22.5 h
  - `threatfox`: 22.5 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**7 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 2148 indicadores nuevos y 32 reaparecidos, y 4358 caídos.

Intervalo real cubierto: difiere entre fuentes — 22.5 h en `cisa-kev`, 22.5 h en `threatfox`.

## 3. Juicios clave

- **98 de las 123 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**7 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-107101` ⏰ | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-107105` ⏰ | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-13403` ⏰ | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-149566` ⏰ | Broadcom | VMware vCenter | Unknown | 2027-01-02 |
| `CVE-2026-160619` ⏰ | PaperCut | MF | Unknown | 2027-01-02 |
| `CVE-2026-94182` ⏰ | PaperCut | PaperCut NG/MF | Unknown | 2027-01-02 |
| `CVE-2026-160777` ⏰ | Halo Service Solutions | HaloPSA | Unknown | 2027-01-03 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2027-01-02 13:01 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | -1949 |
| `ios.coruna` | +86 |
| `elf.mirai` | -75 |
| `unknown_loader` | -64 |
| `elf.mozi` | +51 |
| `unknown_rat` | -41 |
| `js.clearfake` | -38 |
| `win.vshell` | -29 |
| `win.remcos` | -27 |
| `js.iclickfix` | -26 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **123 familias observadas**, **24** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **123 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 20 de las 123 familias observadas | 16% |
| `T1082` System Information Discovery | 17 de las 123 familias observadas | 13% |
| `T1016` System Network Configuration Discovery | 14 de las 123 familias observadas | 11% |
| `T1057` Process Discovery | 13 de las 123 familias observadas | 10% |
| `T1113` Screen Capture | 13 de las 123 familias observadas | 10% |
| `T1033` System Owner/User Discovery | 12 de las 123 familias observadas | 9% |
| `T1027` Obfuscated Files or Information | 12 de las 123 familias observadas | 9% |
| `T1140` Deobfuscate/Decode Files or Information | 12 de las 123 familias observadas | 9% |
| `T1083` File and Directory Discovery | 11 de las 123 familias observadas | 8% |
| `T1112` Modify Registry | 11 de las 123 familias observadas | 8% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1691 |
| `file-md5` | 331 |
| `file-sha1` | 331 |
| `file-sha256` | 1773 |
| `ipv4-addr` | 3402 |
| `url` | 1838 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `831bb064e5c627dab948ed380bd0366069cc3f79a7b13707dbb9122705f1249b` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `94daaefd00507fe7f86f9c4601c08e059c95afc129c923aaad9af62a56f9f82a` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `7e21e7b058845d3b5bd695464f5c54303797322b0b3028f03da63148da73b078` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `134c1920b075181fd9320237ea9ef800e4b3c32c56b53fc99ef0942bf792d621` | `file-sha256` | `threatfox` | 100 | BTMOB RAT | — |
| `d904a8b245fa57d3d971b53fec6623650087d6f057741e9fed004ff8695e3e64` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `69c56d12ed7024696936fb69b4c6bee58174a275cb53fa966646a0b092d9626b` | `file-sha256` | `threatfox` | 100 | Hakbit | — |
| `14500f32c4cf60ca4129197f85144e860a6d0f29f7c5262900489443eb0dda1b` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `78[.]17[.]25[.]15` | `ipv4-addr` | `threatfox` | 100 | Aisuru | — |
| `v[.]bulan1001[.]com` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `22cc2f82cc3933f1f0f9ff56abae2db5591fba60c211b53cb06fb5a2694220e6` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `ddcdec04a7c4ae8e9f345857b8c8cb716438e130698b0266df4840ce62cd8380` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `7378tz01[.]vip` | `domain-name` | `threatfox` | 100 | Unknown malware | — |
| `0z1nc5h5qrbp5qaeknae[.]866680272[.]xyz` | `domain-name` | `threatfox` | 100 | Unknown malware | — |
| `191[.]216[.]113[.]18` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `artex[.]luvz[.]top` | `domain-name` | `threatfox` | 100 | Unknown malware | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 7 entradas KEV con plazo en los próximos 7 días: `CVE-2026-107101` (2027-01-02), `CVE-2026-107105` (2027-01-02), `CVE-2026-13403` (2027-01-02).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 9366 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **123 familias observadas**.

- `ambiguedad_candidatos`: 1 de 123 familias
- `familia_sin_entrada`: 98 de 123 familias

**Nivel indicador** — denominador: **9366 indicadores de ThreatFox**.

- `sin_atribucion`: 4959 de 9366


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
