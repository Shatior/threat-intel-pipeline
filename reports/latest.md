# Informe de Ciberinteligencia — 2026-12-23 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-23 13:08:00
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 23.6 h
  - `threatfox`: 23.6 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**9 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1514 indicadores nuevos y 40 reaparecidos, y 3441 caídos.

Intervalo real cubierto: difiere entre fuentes — 23.6 h en `cisa-kev`, 23.6 h en `threatfox`.

## 3. Juicios clave

- **87 de las 111 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**9 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-144435` ⏰ | F5 | AI Guardrails and Red Team | Unknown | 2026-12-23 |
| `CVE-2026-23871` ⏰ | Meta Platforms | WhatsApp | Unknown | 2026-12-23 |
| `CVE-2026-0342` ⏰ | Palo Alto Networks | PAN-OS | Unknown | 2026-12-24 |
| `CVE-2026-138442` ⏰ | ServiceNow | ServiceNow AI Platform | Unknown | 2026-12-25 |
| `CVE-2026-145459` ⏰ | Apple | iOS and iPadOS | Unknown | 2026-12-25 |
| `CVE-2024-25608` ⏰ | Liferay | Portal and DXP | Unknown | 2026-12-30 |
| `CVE-2024-3157` ⏰ | Google | Chromium | Unknown | 2026-12-30 |
| `CVE-2025-4123` ⏰ | Grafana | Grafana | Unknown | 2026-12-30 |
| `CVE-2025-54249` ⏰ | Adobe | Experience Manager | Unknown | 2026-12-30 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-23 13:08 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | -648 |
| `js.iclickfix` | -501 |
| `win.cobalt_strike` | -488 |
| `win.zstealer` | +210 |
| `win.darkcomet` | -154 |
| `elf.mirai` | -73 |
| `win.valley_rat` | +55 |
| `elf.xmrig` | -48 |
| `js.clearfake` | -41 |
| `win.gcleaner` | -41 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **111 familias observadas**, **24** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **111 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 19 de las 111 familias observadas | 17% |
| `T1082` System Information Discovery | 15 de las 111 familias observadas | 13% |
| `T1016` System Network Configuration Discovery | 13 de las 111 familias observadas | 11% |
| `T1112` Modify Registry | 12 de las 111 familias observadas | 10% |
| `T1083` File and Directory Discovery | 12 de las 111 familias observadas | 10% |
| `T1140` Deobfuscate/Decode Files or Information | 11 de las 111 familias observadas | 9% |
| `T1106` Native API | 11 de las 111 familias observadas | 9% |
| `T1027` Obfuscated Files or Information | 11 de las 111 familias observadas | 9% |
| `T1057` Process Discovery | 11 de las 111 familias observadas | 9% |
| `T1033` System Owner/User Discovery | 10 de las 111 familias observadas | 9% |

### Técnicas ATT&CK inferidas (unidad: **entrada KEV**; denominador: entradas KEV **nuevas** del periodo)

Sobre **2 entradas KEV nuevas del periodo**. La confianza de toda esta ruta es `low` sin excepciones: la etiqueta califica el método —inferencia desde categoría de producto—, no el caso concreto. **Nunca se mezclan con las derivadas**: son dos rutas con denominadores distintos.

Ninguna entrada KEV del periodo tiene vector de explotación inferido.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1331 |
| `file-md5` | 153 |
| `file-sha1` | 151 |
| `file-sha256` | 983 |
| `ipv4-addr` | 4438 |
| `url` | 1282 |
| `vulnerability` | 1863 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `zl87v184[.]aafinamutadi[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `yr[.]blctoto[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `159225b292e4250a1c8e92e89ae66541f6b82aaab9a68c2add998913c29245c0` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `192[.]253[.]226[.]114` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `192[.]253[.]226[.]114` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `876be0b7628e8c43df5cb5acea770ec8e7a2d6bb841644587021ae261f17f865` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `2fa84eff0507268cbd1138e1b128c86cdd9c129d24ee14d167a59442fb278921` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `q[.]piv77[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `34[.]210[.]2[.]59` | `ipv4-addr` | `threatfox` | 100 | AdaptixC2 | — |
| `34[.]210[.]2[.]59` | `ipv4-addr` | `threatfox` | 100 | AdaptixC2 | — |
| `34[.]210[.]2[.]59` | `ipv4-addr` | `threatfox` | 100 | AdaptixC2 | — |
| `nova-client[.]st` | `domain-name` | `threatfox` | 100 | Unknown Stealer | — |
| `forneriacarioca[.]com[.]br` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `hxxps://captcha[.]hotwall[.]dev/` | `url` | `threatfox` | 100 | Unknown malware | — |
| `goadfloancraei[.]pro` | `domain-name` | `threatfox` | 100 | IClickFix | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 9 entradas KEV con plazo en los próximos 7 días: `CVE-2026-144435` (2026-12-23), `CVE-2026-23871` (2026-12-23), `CVE-2026-0342` (2026-12-24).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1863 | 0 | 0 | sí |
| `threatfox` | correcta | 8338 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **111 familias observadas**.

- `familia_sin_entrada`: 87 de 111 familias

**Nivel indicador** — denominador: **8338 indicadores de ThreatFox**.

- `sin_atribucion`: 4720 de 8338

**Nivel entrada KEV** — denominador: **1863 entradas KEV procesadas**.

- `producto_inespecifico`: 137 de 1863
- `producto_sin_clasificar`: 1170 de 1863


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1863 entradas KEV procesadas** en esta ejecución (2026-12-23), no proyectada:

- **Con vector inferido:** 556 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1170 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 137 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**2** entradas nuevas del periodo sin clasificar.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-138442` | ServiceNow | ServiceNow AI Platform | Unknown | 2026-12-25 |
| `CVE-2026-145459` | Apple | iOS and iPadOS | Unknown | 2026-12-25 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
