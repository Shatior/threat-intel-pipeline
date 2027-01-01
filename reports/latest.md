# Informe de Ciberinteligencia — 2027-01-01 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2027-01-01 14:31:03
- **Modo del informe:** línea base
- **Motivo de la línea base:** `regeneracion_periodica`
- **Línea base anterior:** 2026-12-02 01:15:12 UTC
- **Intervalo real:** indefinido (un censo no cubre un periodo).
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

### Cálculos no publicados en esta ejecución

- **No se publican** los indicadores nuevos, los caídos ni los reaparecidos: este informe es una línea base, un retrato de situación, y esos tres cálculos se definen por comparación con una ejecución anterior.
- **No se publica** la tabla de técnicas inferidas: su denominador son las entradas KEV nuevas del periodo, y un censo no tiene periodo.

## 2. BLUF

**13 vulnerabilidades explotadas activamente tienen fecha límite de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

Se han observado **10499 indicadores**: **1883** en `cisa-kev`, **8616** en `threatfox`. Entre ellos, **125 familias de malware**.

**Este informe es un retrato de situación, no un parte de novedades:** publica el censo
del panorama observado en la ventana de recolección declarada, y no informa de cambios
respecto a ninguna ejecución anterior, porque no hay una con la que comparar.

## 3. Juicios clave

- **98 de las 125 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente (vigentes en el catálogo)

Se publican **20 de 1885** entradas, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2020-15175` ⏰ | GLPI Project / Teclib | GLPI | Unknown | 2027-01-01 |
| `CVE-2026-149358` ⏰ | CAREL | boss Supervisors | Unknown | 2027-01-01 |
| `CVE-2026-152070` ⏰ | Acronis | Acronis Backup | Unknown | 2027-01-01 |
| `CVE-2026-152079` ⏰ | Acronis | Acronis Backup | Unknown | 2027-01-01 |
| `CVE-2026-161211` ⏰ | Validator | Nu.Validator | Unknown | 2027-01-01 |
| `CVE-2026-52728` ⏰ | pluginsGLPI | GenericObject | Unknown | 2027-01-01 |
| `CVE-2026-107101` ⏰ | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-107105` ⏰ | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-13403` ⏰ | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-149566` ⏰ | Broadcom | VMware vCenter | Unknown | 2027-01-02 |
| `CVE-2026-160619` ⏰ | PaperCut | MF | Unknown | 2027-01-02 |
| `CVE-2026-94182` ⏰ | PaperCut | PaperCut NG/MF | Unknown | 2027-01-02 |
| `CVE-2026-160777` ⏰ | Halo Service Solutions | HaloPSA | Unknown | 2027-01-03 |
| `CVE-2026-160616` | PaperCut | PaperCut NG/MF | Unknown | 2027-01-13 |
| `CVE-2026-160618` | PaperCut | NG/MF | Unknown | 2027-01-13 |
| `CVE-2026-139968` | Six Apart | Movable Type | Unknown | 2026-12-31 |
| `CVE-2026-152654` | SonicWall | SMA1000 Appliances | Unknown | 2026-12-31 |
| `CVE-2026-155261` | Rocket Software | Rocket Terminal Emulator | Unknown | 2026-12-31 |
| `CVE-2024-25608` | Liferay | Portal and DXP | Unknown | 2026-12-30 |
| `CVE-2024-3157` | Google | Chromium | Unknown | 2026-12-30 |

## 5. Panorama de amenazas

### Familias observadas en la ventana de 5 días que termina en 2027-01-01 14:31 UTC

Censo de **125 familias** distintas. La ventana es un agregado deslizante, no un periodo: un día y el siguiente devuelven un conjunto casi idéntico.

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **125 familias observadas**, **26** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **125 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 21 de las 125 familias observadas | 16% |
| `T1082` System Information Discovery | 16 de las 125 familias observadas | 12% |
| `T1140` Deobfuscate/Decode Files or Information | 13 de las 125 familias observadas | 10% |
| `T1106` Native API | 13 de las 125 familias observadas | 10% |
| `T1057` Process Discovery | 12 de las 125 familias observadas | 9% |
| `T1016` System Network Configuration Discovery | 12 de las 125 familias observadas | 9% |
| `T1027` Obfuscated Files or Information | 12 de las 125 familias observadas | 9% |
| `T1113` Screen Capture | 12 de las 125 familias observadas | 9% |
| `T1033` System Owner/User Discovery | 11 de las 125 familias observadas | 8% |
| `T1112` Modify Registry | 11 de las 125 familias observadas | 8% |

### Técnicas ATT&CK inferidas

**Suprimidas en modo línea base.** Su denominador son las entradas KEV **del periodo**, y un censo no tiene periodo. Publicarlas sobre el catálogo completo mezclaría dos magnitudes que difieren en dos órdenes de magnitud.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1627 |
| `file-md5` | 248 |
| `file-sha1` | 248 |
| `file-sha256` | 1756 |
| `ipv4-addr` | 3198 |
| `url` | 1539 |
| `vulnerability` | 1883 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `d39ceab4a80dc5646f6aad2925818814ab68958a399061968c016afb5b72619e` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `831bb064e5c627dab948ed380bd0366069cc3f79a7b13707dbb9122705f1249b` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `94daaefd00507fe7f86f9c4601c08e059c95afc129c923aaad9af62a56f9f82a` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `7e21e7b058845d3b5bd695464f5c54303797322b0b3028f03da63148da73b078` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `134c1920b075181fd9320237ea9ef800e4b3c32c56b53fc99ef0942bf792d621` | `file-sha256` | `threatfox` | 100 | BTMOB RAT | — |
| `e7599410ae1532c4800c9d348436353bf5dd805ba8bade2b51c380765b3cf196` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `d904a8b245fa57d3d971b53fec6623650087d6f057741e9fed004ff8695e3e64` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `69c56d12ed7024696936fb69b4c6bee58174a275cb53fa966646a0b092d9626b` | `file-sha256` | `threatfox` | 100 | Hakbit | — |
| `14500f32c4cf60ca4129197f85144e860a6d0f29f7c5262900489443eb0dda1b` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `78[.]17[.]25[.]15` | `ipv4-addr` | `threatfox` | 100 | Aisuru | — |
| `v[.]bulan1001[.]com` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `22cc2f82cc3933f1f0f9ff56abae2db5591fba60c211b53cb06fb5a2694220e6` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `4a6b5f38107a3cc75b4026a71241b50deb3138e822c181eb9dff8d50a70f4a30` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `ddcdec04a7c4ae8e9f345857b8c8cb716438e130698b0266df4840ce62cd8380` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 13 entradas KEV con plazo en los próximos 7 días: `CVE-2020-15175` (2027-01-01), `CVE-2026-149358` (2027-01-01), `CVE-2026-152070` (2027-01-01).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1883 | 0 | 0 | sí |
| `threatfox` | correcta | 8616 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **125 familias observadas**.

- `ambiguedad_candidatos`: 1 de 125 familias
- `familia_sin_entrada`: 98 de 125 familias

**Nivel indicador** — denominador: **8616 indicadores de ThreatFox**.

- `sin_atribucion`: 4496 de 8616

**Nivel entrada KEV** — denominador: **1883 entradas KEV procesadas**.

- `producto_inespecifico`: 137 de 1883
- `producto_sin_clasificar`: 1190 de 1883


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1883 entradas KEV procesadas** en esta ejecución (2027-01-01), no proyectada:

- **Con vector inferido:** 556 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1190 (63%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 137 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **vigentes del catálogo** sin clasificar

Se publica la **cabecera** de la cola: las primeras 20 de **1190** entradas sin clasificar en el catálogo completo. Una lista de mil no es una cola de trabajo.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2020-15175` | GLPI Project / Teclib | GLPI | Unknown | 2027-01-01 |
| `CVE-2026-149358` | CAREL | boss Supervisors | Unknown | 2027-01-01 |
| `CVE-2026-152070` | Acronis | Acronis Backup | Unknown | 2027-01-01 |
| `CVE-2026-152079` | Acronis | Acronis Backup | Unknown | 2027-01-01 |
| `CVE-2026-161211` | Validator | Nu.Validator | Unknown | 2027-01-01 |
| `CVE-2026-52728` | pluginsGLPI | GenericObject | Unknown | 2027-01-01 |
| `CVE-2026-107101` | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-107105` | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-13403` | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-149566` | Broadcom | VMware vCenter | Unknown | 2027-01-02 |
| `CVE-2026-160619` | PaperCut | MF | Unknown | 2027-01-02 |
| `CVE-2026-94182` | PaperCut | PaperCut NG/MF | Unknown | 2027-01-02 |
| `CVE-2026-160777` | Halo Service Solutions | HaloPSA | Unknown | 2027-01-03 |
| `CVE-2026-160616` | PaperCut | PaperCut NG/MF | Unknown | 2027-01-13 |
| `CVE-2026-160618` | PaperCut | NG/MF | Unknown | 2027-01-13 |
| `CVE-2026-139968` | Six Apart | Movable Type | Unknown | 2026-12-31 |
| `CVE-2026-152654` | SonicWall | SMA1000 Appliances | Unknown | 2026-12-31 |
| `CVE-2026-155261` | Rocket Software | Rocket Terminal Emulator | Unknown | 2026-12-31 |
| `CVE-2024-25608` | Liferay | Portal and DXP | Unknown | 2026-12-30 |
| `CVE-2025-4123` | Grafana | Grafana | Unknown | 2026-12-30 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
