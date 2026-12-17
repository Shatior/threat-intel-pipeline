# Informe de Ciberinteligencia — 2026-12-17 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-17 12:23:43
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 19.7 h
  - `threatfox`: 19.7 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**24 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1165 indicadores nuevos y 40 reaparecidos, y 1392 caídos.

Intervalo real cubierto: difiere entre fuentes — 19.7 h en `cisa-kev`, 19.7 h en `threatfox`.

## 3. Juicios clave

- **77 de las 114 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**28 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-87887` ⏰ | Acronis | Acronis Backup | Unknown | 2026-12-17 |
| `CVE-2026-123903` ⏰ | Broadcom | VMware vCenter Server | Unknown | 2026-12-18 |
| `CVE-2026-142119` ⏰ | ONLYOFFICE | Workspace | Unknown | 2026-12-18 |
| `CVE-2022-0342` ⏰ | Zyxel | Multiple Firewalls | Unknown | 2026-12-19 |
| `CVE-2022-26771` ⏰ | Apple | Multiple Products | Unknown | 2026-12-19 |
| `CVE-2022-32793` ⏰ | Apple | Multiple Products | Unknown | 2026-12-19 |
| `CVE-2023-45648` ⏰ | Apache | Tomcat | Unknown | 2026-12-19 |
| `CVE-2024-37152` ⏰ | Argo Project | Argo CD | Unknown | 2026-12-19 |
| `CVE-2024-38474` ⏰ | Apache | HTTP Server | Unknown | 2026-12-19 |
| `CVE-2025-29927` ⏰ | Vercel | Next.js | Unknown | 2026-12-19 |
| `CVE-2025-4388` ⏰ | Liferay | Portal and DXP | Unknown | 2026-12-19 |
| `CVE-2025-4576` ⏰ | Liferay | Portal and DXP | Unknown | 2026-12-19 |
| `CVE-2025-46337` ⏰ | ADOdb | ADOdb | Unknown | 2026-12-19 |
| `CVE-2026-120017` ⏰ | SAP | NetWeaver AS ABAP and ABAP Platform | Unknown | 2026-12-19 |
| `CVE-2026-131524` ⏰ | Cisco | Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software | Unknown | 2026-12-19 |
| `CVE-2026-142383` ⏰ | Fortinet | FortiWeb | Unknown | 2026-12-19 |
| `CVE-2026-145705` ⏰ | Microsoft | Windows | Unknown | 2026-12-19 |
| `CVE-2026-41225` ⏰ | F5 | BIG-IP | Unknown | 2026-12-19 |
| `CVE-2026-58072` ⏰ | Veeam | Service Provider Console | Unknown | 2026-12-19 |
| `CVE-2026-58073` ⏰ | Veeam | Service Provider Console | Unknown | 2026-12-19 |
| `CVE-2026-86934` ⏰ | Claris | FileMaker Server | Unknown | 2026-12-19 |
| `CVE-2026-144435` ⏰ | F5 | AI Guardrails and Red Team | Unknown | 2026-12-23 |
| `CVE-2026-23871` ⏰ | Meta Platforms | WhatsApp | Unknown | 2026-12-23 |
| `CVE-2026-0342` ⏰ | Palo Alto Networks | PAN-OS | Unknown | 2026-12-24 |
| `CVE-2024-25608` | Liferay | Portal and DXP | Unknown | 2026-12-30 |
| `CVE-2024-3157` | Google | Chromium | Unknown | 2026-12-30 |
| `CVE-2025-4123` | Grafana | Grafana | Unknown | 2026-12-30 |
| `CVE-2025-54249` | Adobe | Experience Manager | Unknown | 2026-12-30 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-17 12:23 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | -107 |
| `osx.amos` | -90 |
| `win.agent_tesla` | +34 |
| `elf.potassium` | -27 |
| `elf.mirai` | +25 |
| `win.vidar` | +19 |
| `win.vshell` | -19 |
| `win.strelastealer` | -17 |
| `win.coinminer` | -16 |
| `unknown_stealer` | +14 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **114 familias observadas**, **33** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **114 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 25 de las 114 familias observadas | 21% |
| `T1082` System Information Discovery | 24 de las 114 familias observadas | 21% |
| `T1140` Deobfuscate/Decode Files or Information | 16 de las 114 familias observadas | 14% |
| `T1057` Process Discovery | 16 de las 114 familias observadas | 14% |
| `T1083` File and Directory Discovery | 16 de las 114 familias observadas | 14% |
| `T1016` System Network Configuration Discovery | 16 de las 114 familias observadas | 14% |
| `T1113` Screen Capture | 15 de las 114 familias observadas | 13% |
| `T1033` System Owner/User Discovery | 14 de las 114 familias observadas | 12% |
| `T1106` Native API | 13 de las 114 familias observadas | 11% |
| `T1112` Modify Registry | 12 de las 114 familias observadas | 10% |

### Técnicas ATT&CK inferidas (unidad: **entrada KEV**; denominador: entradas KEV **nuevas** del periodo)

Sobre **22 entradas KEV nuevas del periodo**. La confianza de toda esta ruta es `low` sin excepciones: la etiqueta califica el método —inferencia desde categoría de producto—, no el caso concreto. **Nunca se mezclan con las derivadas**: son dos rutas con denominadores distintos.

| Técnica | Entradas KEV | Proporción |
|---|---|---|
| `T1203` Exploitation for Client Execution | 1 de las 22 entradas KEV nuevas del periodo | 4% |
| `T1190` Exploit Public-Facing Application | 1 de las 22 entradas KEV nuevas del periodo | 4% |

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1178 |
| `file-md5` | 162 |
| `file-sha1` | 161 |
| `file-sha256` | 2629 |
| `ipv4-addr` | 4500 |
| `url` | 1036 |
| `vulnerability` | 1850 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `hxxps://212[.]129[.]4[.]209/c2[.]ashx` | `url` | `threatfox` | 100 | Unknown RAT | — |
| `hxxps://212[.]129[.]4[.]209/c2[.]ashx?op=getbuild&name=c2node[.]ashx[.]txt` | `url` | `threatfox` | 100 | Unknown RAT | — |
| `94[.]183[.]151[.]123` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `94[.]183[.]151[.]123` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `94[.]183[.]151[.]123` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `wwras798[.]killsect[.]co[.]uk` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `5[.]231[.]240[.]40` | `ipv4-addr` | `threatfox` | 100 | SnappyClient | — |
| `5[.]231[.]240[.]40` | `ipv4-addr` | `threatfox` | 100 | SnappyClient | — |
| `154[.]36[.]160[.]79` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `hxxp://cfcher[.]biz:8531/teams` | `url` | `threatfox` | 100 | Remus | — |
| `hxxp://apedlow[.]help:9932/files` | `url` | `threatfox` | 100 | Remus | — |
| `176[.]65[.]148[.]211` | `ipv4-addr` | `threatfox` | 100 | Aisuru | — |
| `federalentity[.]literalshowdownmevsfeds[.]tr` | `domain-name` | `threatfox` | 100 | Mirai | — |
| `cjlh7qb7[.]belkidesensin[.]org` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `115[.]29[.]234[.]105` | `ipv4-addr` | `threatfox` | 100 | VShell | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 24 entradas KEV con plazo en los próximos 7 días: `CVE-2026-87887` (2026-12-17), `CVE-2026-123903` (2026-12-18), `CVE-2026-142119` (2026-12-18).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1850 | 0 | 0 | sí |
| `threatfox` | correcta | 9666 | 0 | 0 | sí |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **114 familias observadas**.

- `ambiguedad_candidatos`: 2 de 114 familias
- `ambiguedad_origen`: 2 de 114 familias
- `familia_sin_entrada`: 77 de 114 familias

**Nivel indicador** — denominador: **9666 indicadores de ThreatFox**.

- `sin_atribucion`: 5987 de 9666

**Nivel entrada KEV** — denominador: **1850 entradas KEV procesadas**.

- `producto_inespecifico`: 137 de 1850
- `producto_sin_clasificar`: 1164 de 1850


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1850 entradas KEV procesadas** en esta ejecución (2026-12-17), no proyectada:

- **Con vector inferido:** 549 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1164 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 137 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**17** entradas nuevas del periodo sin clasificar.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2024-37152` | Argo Project | Argo CD | Unknown | 2026-12-19 |
| `CVE-2024-38474` | Apache | HTTP Server | Unknown | 2026-12-19 |
| `CVE-2025-29927` | Vercel | Next.js | Unknown | 2026-12-19 |
| `CVE-2025-4388` | Liferay | Portal and DXP | Unknown | 2026-12-19 |
| `CVE-2025-4576` | Liferay | Portal and DXP | Unknown | 2026-12-19 |
| `CVE-2025-46337` | ADOdb | ADOdb | Unknown | 2026-12-19 |
| `CVE-2026-120017` | SAP | NetWeaver AS ABAP and ABAP Platform | Unknown | 2026-12-19 |
| `CVE-2026-131524` | Cisco | Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software | Unknown | 2026-12-19 |
| `CVE-2026-142383` | Fortinet | FortiWeb | Unknown | 2026-12-19 |
| `CVE-2026-145705` | Microsoft | Windows | Unknown | 2026-12-19 |
| `CVE-2026-41225` | F5 | BIG-IP | Unknown | 2026-12-19 |
| `CVE-2026-58072` | Veeam | Service Provider Console | Unknown | 2026-12-19 |
| `CVE-2026-58073` | Veeam | Service Provider Console | Unknown | 2026-12-19 |
| `CVE-2026-86934` | Claris | FileMaker Server | Unknown | 2026-12-19 |
| `CVE-2024-25608` | Liferay | Portal and DXP | Unknown | 2026-12-30 |
| `CVE-2025-4123` | Grafana | Grafana | Unknown | 2026-12-30 |
| `CVE-2025-54249` | Adobe | Experience Manager | Unknown | 2026-12-30 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
