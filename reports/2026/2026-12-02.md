# Informe de Ciberinteligencia — 2026-12-02 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-02 01:15:12
- **Modo del informe:** línea base
- **Motivo de la línea base:** `regeneracion_periodica`
- **Línea base anterior:** 2026-11-01 12:42:09 UTC
- **Intervalo real:** indefinido (un censo no cubre un periodo).
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

### Cálculos no publicados en esta ejecución

- **No se publican** los indicadores nuevos, los caídos ni los reaparecidos: este informe es una línea base, un retrato de situación, y esos tres cálculos se definen por comparación con una ejecución anterior.
- **No se publica** la tabla de técnicas inferidas: su denominador son las entradas KEV nuevas del periodo, y un censo no tiene periodo.

## 2. BLUF

**4 vulnerabilidades explotadas activamente tienen fecha límite de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

Se han observado **11877 indicadores**: **1810** en `cisa-kev`, **10067** en `threatfox`. Entre ellos, **126 familias de malware**.

**Este informe es un retrato de situación, no un parte de novedades:** publica el censo
del panorama observado en la ventana de recolección declarada, y no informa de cambios
respecto a ninguna ejecución anterior, porque no hay una con la que comparar.

## 3. Juicios clave

- **96 de las 126 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente (vigentes en el catálogo)

Se publican **20 de 1810** entradas, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-40217` ⏰ | BerriAI | LiteLLM | Unknown | 2026-12-02 |
| `CVE-2026-61500` ⏰ | Rejetto | HTTP File Server (HFS) | Unknown | 2026-12-03 |
| `CVE-2025-41450` ⏰ | Danfoss | AK-SM 800A Series | Unknown | 2026-12-09 |
| `CVE-2026-133311` ⏰ | Mitel | MiCollab | Unknown | 2026-12-09 |
| `CVE-2026-125160` | TYPO3 | TYPO3 CMS | Unknown | 2026-12-14 |
| `CVE-2026-115731` | Perforce | Puppet Enterprise | Unknown | 2026-12-01 |
| `CVE-2026-120705` | OSGeo | GeoServer | Unknown | 2026-11-30 |
| `CVE-2026-129243` | OSGeo | GeoServer | Unknown | 2026-11-30 |
| `CVE-2026-136716` | Drupal | Core | Unknown | 2026-11-30 |
| `CVE-2023-25914` | Danfoss | AK-SM 800A Series | Unknown | 2026-11-28 |
| `CVE-2023-25915` | Danfoss | AK-SM 800A Series | Unknown | 2026-11-28 |
| `CVE-2026-103406` | Hewlett Packard Enterprise (HPE) | Juniper Session Smart Conductor and Session Smart Router | Unknown | 2026-11-28 |
| `CVE-2026-133275` | Mitel | MiCollab | Unknown | 2026-11-28 |
| `CVE-2026-133303` | Mitel | MiCollab | Unknown | 2026-11-28 |
| `CVE-2026-133323` | Mitel | MiCollab | Unknown | 2026-11-28 |
| `CVE-2026-133324` | Mitel | MiCollab | Unknown | 2026-11-28 |
| `CVE-2026-133469` | Vates | Xen Orchestra | Unknown | 2026-11-28 |
| `CVE-2026-131914` | Idunno | AntiCsrf | Unknown | 2026-11-27 |
| `CVE-2026-132165` | Drupal | Core | Unknown | 2026-11-27 |
| `CVE-2026-132224` | Optimizely | Web Experimentation | Unknown | 2026-11-27 |

## 5. Panorama de amenazas

### Familias observadas en la ventana de 5 días que termina en 2026-12-02 01:15 UTC

Censo de **126 familias** distintas. La ventana es un agregado deslizante, no un periodo: un día y el siguiente devuelven un conjunto casi idéntico.

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **126 familias observadas**, **27** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **126 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 20 de las 126 familias observadas | 15% |
| `T1082` System Information Discovery | 15 de las 126 familias observadas | 11% |
| `T1113` Screen Capture | 13 de las 126 familias observadas | 10% |
| `T1083` File and Directory Discovery | 11 de las 126 familias observadas | 8% |
| `T1016` System Network Configuration Discovery | 11 de las 126 familias observadas | 8% |
| `T1057` Process Discovery | 11 de las 126 familias observadas | 8% |
| `T1027` Obfuscated Files or Information | 11 de las 126 familias observadas | 8% |
| `T1106` Native API | 11 de las 126 familias observadas | 8% |
| `T1140` Deobfuscate/Decode Files or Information | 10 de las 126 familias observadas | 7% |
| `T1112` Modify Registry | 10 de las 126 familias observadas | 7% |

### Técnicas ATT&CK inferidas

**Suprimidas en modo línea base.** Su denominador son las entradas KEV **del periodo**, y un censo no tiene periodo. Publicarlas sobre el catálogo completo mezclaría dos magnitudes que difieren en dos órdenes de magnitud.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1546 |
| `file-md5` | 315 |
| `file-sha1` | 315 |
| `file-sha256` | 3031 |
| `ipv4-addr` | 4290 |
| `url` | 570 |
| `vulnerability` | 1810 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `139[.]224[.]72[.]151` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `bulancahaya[.]com` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `118[.]193[.]68[.]161` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `altonconvent[.]org[.]uk` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `182[.]16[.]98[.]94` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `182[.]16[.]98[.]94` | `ipv4-addr` | `threatfox` | 100 | VShell | — |
| `630676f49b9c59b128110e4428544353dafde1b0806502f89d97bc8843494019` | `file-sha256` | `threatfox` | 100 | Quasar RAT | `T1082`, `T1105`, `T1614`, `T1112`, `T1033`, `T1005`, `T1095`, `T1016`, `T1555`, `T1090`, `T1571`, `T1010`, `T1125` |
| `6d2223211046fbe335bf0e303e3ec9a52933e50ac01e1c80a0557817c3592a38` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `j6j9nyql[.]aafimopi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `aafimuarojambi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `bahlil[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `browse-gh-codes[.]beer` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `hxxp://190[.]102[.]42[.]119/yaarsa/private/log_error[.]php` | `url` | `threatfox` | 100 | BTMOB RAT | — |
| `hxxps://zimzar[.]site/info[.]exe` | `url` | `threatfox` | 100 | Remcos | `T1082`, `T1115`, `T1055`, `T1090`, `T1112`, `T1027`, `T1113`, `T1070`, `T1105`, `T1568`, `T1125`, `T1012`, `T1564`, `T1083`, `T1123`, `T1057`, `T1614`, `T1010`, `T1529`, `T1033` |
| `31886f03d99ed48fcf1cb597b662b8b04af54314ac3f92098d2c7af383784681` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 4 entradas KEV con plazo en los próximos 7 días: `CVE-2026-40217` (2026-12-02), `CVE-2026-61500` (2026-12-03), `CVE-2025-41450` (2026-12-09).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1810 | 0 | 0 | sí |
| `threatfox` | correcta | 10067 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **126 familias observadas**.

- `ambiguedad_candidatos`: 1 de 126 familias
- `ambiguedad_origen`: 2 de 126 familias
- `familia_sin_entrada`: 96 de 126 familias

**Nivel indicador** — denominador: **10067 indicadores de ThreatFox**.

- `sin_atribucion`: 5416 de 10067

**Nivel entrada KEV** — denominador: **1810 entradas KEV procesadas**.

- `producto_inespecifico`: 134 de 1810
- `producto_sin_clasificar`: 1133 de 1810


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1810 entradas KEV procesadas** en esta ejecución (2026-12-02), no proyectada:

- **Con vector inferido:** 543 (30%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1133 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 134 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **vigentes del catálogo** sin clasificar

Se publica la **cabecera** de la cola: las primeras 20 de **1133** entradas sin clasificar en el catálogo completo. Una lista de mil no es una cola de trabajo.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-40217` | BerriAI | LiteLLM | Unknown | 2026-12-02 |
| `CVE-2026-61500` | Rejetto | HTTP File Server (HFS) | Unknown | 2026-12-03 |
| `CVE-2025-41450` | Danfoss | AK-SM 800A Series | Unknown | 2026-12-09 |
| `CVE-2026-125160` | TYPO3 | TYPO3 CMS | Unknown | 2026-12-14 |
| `CVE-2026-115731` | Perforce | Puppet Enterprise | Unknown | 2026-12-01 |
| `CVE-2026-120705` | OSGeo | GeoServer | Unknown | 2026-11-30 |
| `CVE-2026-129243` | OSGeo | GeoServer | Unknown | 2026-11-30 |
| `CVE-2026-136716` | Drupal | Core | Unknown | 2026-11-30 |
| `CVE-2023-25914` | Danfoss | AK-SM 800A Series | Unknown | 2026-11-28 |
| `CVE-2023-25915` | Danfoss | AK-SM 800A Series | Unknown | 2026-11-28 |
| `CVE-2026-103406` | Hewlett Packard Enterprise (HPE) | Juniper Session Smart Conductor and Session Smart Router | Unknown | 2026-11-28 |
| `CVE-2026-133469` | Vates | Xen Orchestra | Unknown | 2026-11-28 |
| `CVE-2026-131914` | Idunno | AntiCsrf | Unknown | 2026-11-27 |
| `CVE-2026-132165` | Drupal | Core | Unknown | 2026-11-27 |
| `CVE-2026-132224` | Optimizely | Web Experimentation | Unknown | 2026-11-27 |
| `CVE-2026-133968` | Project MONAI | MONAI Label | Unknown | 2026-11-26 |
| `CVE-2026-134624` | N-able | MailAssure | Unknown | 2026-11-26 |
| `CVE-2026-111793` | Openwave Messaging Limited | Webtop Media Transcoder | Unknown | 2026-11-24 |
| `CVE-2026-20320` | Cisco | BroadWorks | Unknown | 2026-11-24 |
| `CVE-2026-123890` | Broadcom | VMware vCenter | Unknown | 2026-11-23 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
