# Informe de Ciberinteligencia — 2026-12-31 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-31 13:54:50
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 24.2 h
  - `threatfox`: 24.2 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**15 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1534 indicadores nuevos y 41 reaparecidos, y 1882 caídos.

Intervalo real cubierto: difiere entre fuentes — 24.2 h en `cisa-kev`, 24.2 h en `threatfox`.

## 3. Juicios clave

- **94 de las 122 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**17 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-139968` ⏰ | Six Apart | Movable Type | Unknown | 2026-12-31 |
| `CVE-2026-152654` ⏰ | SonicWall | SMA1000 Appliances | Unknown | 2026-12-31 |
| `CVE-2026-155261` ⏰ | Rocket Software | Rocket Terminal Emulator | Unknown | 2026-12-31 |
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
| `CVE-2026-160616` | PaperCut | PaperCut NG/MF | Unknown | 2027-01-13 |
| `CVE-2026-160618` | PaperCut | NG/MF | Unknown | 2027-01-13 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-31 13:54 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | -628 |
| `elf.mozi` | +92 |
| `elf.sowat` | +78 |
| `js.magecart` | -50 |
| `win.amadey` | +28 |
| `unknown_loader` | -26 |
| `unknown_stealer` | -26 |
| `win.vidar` | +26 |
| `elf.mirai` | +23 |
| `js.clearfake` | +19 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **122 familias observadas**, **27** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **122 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 23 de las 122 familias observadas | 18% |
| `T1082` System Information Discovery | 17 de las 122 familias observadas | 13% |
| `T1140` Deobfuscate/Decode Files or Information | 14 de las 122 familias observadas | 11% |
| `T1057` Process Discovery | 13 de las 122 familias observadas | 10% |
| `T1106` Native API | 13 de las 122 familias observadas | 10% |
| `T1033` System Owner/User Discovery | 13 de las 122 familias observadas | 10% |
| `T1016` System Network Configuration Discovery | 12 de las 122 familias observadas | 9% |
| `T1027` Obfuscated Files or Information | 12 de las 122 familias observadas | 9% |
| `T1083` File and Directory Discovery | 12 de las 122 familias observadas | 9% |
| `T1113` Screen Capture | 12 de las 122 familias observadas | 9% |

### Técnicas ATT&CK inferidas (unidad: **entrada KEV**; denominador: entradas KEV **nuevas** del periodo)

Sobre **8 entradas KEV nuevas del periodo**. La confianza de toda esta ruta es `low` sin excepciones: la etiqueta califica el método —inferencia desde categoría de producto—, no el caso concreto. **Nunca se mezclan con las derivadas**: son dos rutas con denominadores distintos.

Ninguna entrada KEV del periodo tiene vector de explotación inferido.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 2444 |
| `file-md5` | 241 |
| `file-sha1` | 241 |
| `file-sha256` | 1567 |
| `ipv4-addr` | 3800 |
| `url` | 1315 |
| `vulnerability` | 1882 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `d39ceab4a80dc5646f6aad2925818814ab68958a399061968c016afb5b72619e` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `e5acc73c4e4a0066ee8076e36c90b2a9018707e1856aa944ab0191632ccdb82b` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `7e21e7b058845d3b5bd695464f5c54303797322b0b3028f03da63148da73b078` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `aviaryventures[.]top` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `47[.]84[.]249[.]161` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `e7599410ae1532c4800c9d348436353bf5dd805ba8bade2b51c380765b3cf196` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `d904a8b245fa57d3d971b53fec6623650087d6f057741e9fed004ff8695e3e64` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `14500f32c4cf60ca4129197f85144e860a6d0f29f7c5262900489443eb0dda1b` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `78[.]17[.]25[.]15` | `ipv4-addr` | `threatfox` | 100 | Aisuru | — |
| `4dbe61dae6686d1cd857ba0c9b33c7845f52ba6e132dcf8a363210065d4b818c` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `v[.]bulan1001[.]com` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `22cc2f82cc3933f1f0f9ff56abae2db5591fba60c211b53cb06fb5a2694220e6` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `4a6b5f38107a3cc75b4026a71241b50deb3138e822c181eb9dff8d50a70f4a30` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |
| `ddcdec04a7c4ae8e9f345857b8c8cb716438e130698b0266df4840ce62cd8380` | `file-sha256` | `threatfox` | 100 | Unknown malware | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 15 entradas KEV con plazo en los próximos 7 días: `CVE-2026-139968` (2026-12-31), `CVE-2026-152654` (2026-12-31), `CVE-2026-155261` (2026-12-31).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1882 | 0 | 0 | sí |
| `threatfox` | correcta | 9608 | 0 | 0 | sí |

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
- `familia_sin_entrada`: 94 de 122 familias

**Nivel indicador** — denominador: **9608 indicadores de ThreatFox**.

- `sin_atribucion`: 6010 de 9608

**Nivel entrada KEV** — denominador: **1882 entradas KEV procesadas**.

- `producto_inespecifico`: 137 de 1882
- `producto_sin_clasificar`: 1189 de 1882


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1882 entradas KEV procesadas** en esta ejecución (2026-12-31), no proyectada:

- **Con vector inferido:** 556 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1189 (63%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 137 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**8** entradas nuevas del periodo sin clasificar.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-107101` | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-107105` | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-13403` | Trellix | Trellix HX Console | Unknown | 2027-01-02 |
| `CVE-2026-149566` | Broadcom | VMware vCenter | Unknown | 2027-01-02 |
| `CVE-2026-160619` | PaperCut | MF | Unknown | 2027-01-02 |
| `CVE-2026-94182` | PaperCut | PaperCut NG/MF | Unknown | 2027-01-02 |
| `CVE-2026-160616` | PaperCut | PaperCut NG/MF | Unknown | 2027-01-13 |
| `CVE-2026-160618` | PaperCut | NG/MF | Unknown | 2027-01-13 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
