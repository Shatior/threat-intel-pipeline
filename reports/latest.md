# Informe de Ciberinteligencia — 2026-12-24 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-24 13:15:48
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 24.1 h
  - `threatfox`: 24.1 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**11 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1284 indicadores nuevos y 47 reaparecidos, y 1729 caídos.

Intervalo real cubierto: difiere entre fuentes — 24.1 h en `cisa-kev`, 24.1 h en `threatfox`.

## 3. Juicios clave

- **86 de las 115 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**11 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-0342` ⏰ | Palo Alto Networks | PAN-OS | Unknown | 2026-12-24 |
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

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-24 13:15 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | -282 |
| `ios.coruna` | -61 |
| `win.ghost_rat` | -49 |
| `unknown_loader` | -37 |
| `js.magecart` | -33 |
| `elf.xmrig` | -25 |
| `elf.mozi` | +24 |
| `win.valley_rat` | +22 |
| `osx.amos` | +20 |
| `win.netwire` | +18 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **115 familias observadas**, **24** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **115 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 19 de las 115 familias observadas | 16% |
| `T1082` System Information Discovery | 16 de las 115 familias observadas | 13% |
| `T1112` Modify Registry | 13 de las 115 familias observadas | 11% |
| `T1140` Deobfuscate/Decode Files or Information | 13 de las 115 familias observadas | 11% |
| `T1016` System Network Configuration Discovery | 12 de las 115 familias observadas | 10% |
| `T1057` Process Discovery | 12 de las 115 familias observadas | 10% |
| `T1106` Native API | 12 de las 115 familias observadas | 10% |
| `T1033` System Owner/User Discovery | 11 de las 115 familias observadas | 9% |
| `T1113` Screen Capture | 11 de las 115 familias observadas | 9% |
| `T1083` File and Directory Discovery | 11 de las 115 familias observadas | 9% |

### Técnicas ATT&CK inferidas (unidad: **entrada KEV**; denominador: entradas KEV **nuevas** del periodo)

Sobre **4 entradas KEV nuevas del periodo**. La confianza de toda esta ruta es `low` sin excepciones: la etiqueta califica el método —inferencia desde categoría de producto—, no el caso concreto. **Nunca se mezclan con las derivadas**: son dos rutas con denominadores distintos.

Ninguna entrada KEV del periodo tiene vector de explotación inferido.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1174 |
| `file-md5` | 210 |
| `file-sha1` | 208 |
| `file-sha256` | 989 |
| `ipv4-addr` | 4146 |
| `url` | 1198 |
| `vulnerability` | 1867 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `zl87v184[.]aafinamutadi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `47055fa7a308c3e1dcac3ccb32db8f2128ac3feda2fe08688e74b6f1e80820a2` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `yr[.]blctoto[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `159225b292e4250a1c8e92e89ae66541f6b82aaab9a68c2add998913c29245c0` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `fj[.]borong4dlink[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `192[.]253[.]226[.]114` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `192[.]253[.]226[.]114` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `876be0b7628e8c43df5cb5acea770ec8e7a2d6bb841644587021ae261f17f865` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `2fa84eff0507268cbd1138e1b128c86cdd9c129d24ee14d167a59442fb278921` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `q[.]piv77[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `nova-client[.]st` | `domain-name` | `threatfox` | 100 | Unknown Stealer | — |
| `forneriacarioca[.]com[.]br` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `hxxps://captcha[.]hotwall[.]dev/` | `url` | `threatfox` | 100 | Unknown malware | — |
| `goadfloancraei[.]pro` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `45[.]225[.]135[.]185` | `ipv4-addr` | `threatfox` | 100 | VShell | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 11 entradas KEV con plazo en los próximos 7 días: `CVE-2026-0342` (2026-12-24), `CVE-2026-138442` (2026-12-25), `CVE-2026-145459` (2026-12-25).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1867 | 0 | 0 | sí |
| `threatfox` | correcta | 7925 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **115 familias observadas**.

- `ambiguedad_candidatos`: 1 de 115 familias
- `ambiguedad_origen`: 4 de 115 familias
- `familia_sin_entrada`: 86 de 115 familias

**Nivel indicador** — denominador: **7925 indicadores de ThreatFox**.

- `sin_atribucion`: 4424 de 7925

**Nivel entrada KEV** — denominador: **1867 entradas KEV procesadas**.

- `producto_inespecifico`: 137 de 1867
- `producto_sin_clasificar`: 1174 de 1867


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1867 entradas KEV procesadas** en esta ejecución (2026-12-24), no proyectada:

- **Con vector inferido:** 556 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1174 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 137 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**4** entradas nuevas del periodo sin clasificar.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-125615` | Six Apart | Movable Type | Unknown | 2026-12-26 |
| `CVE-2026-144980` | Six Apart | Movable Type | Unknown | 2026-12-26 |
| `CVE-2026-156441` | Quantum | CatDV | Unknown | 2026-12-26 |
| `CVE-2026-156442` | Quantum | CatDV | Unknown | 2026-12-26 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
