# Informe de Ciberinteligencia — 2026-12-21 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-21 14:16:04
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 26.6 h
  - `threatfox`: 26.6 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**11 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1404 indicadores nuevos y 35 reaparecidos, y 1944 caídos.

Intervalo real cubierto: difiere entre fuentes — 26.6 h en `cisa-kev`, 26.6 h en `threatfox`.

## 3. Juicios clave

- **92 de las 120 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**11 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-146857` ⏰ | Mitel | MiCollab | Unknown | 2026-12-21 |
| `CVE-2026-146859` ⏰ | Mitel | MiCollab | Unknown | 2026-12-21 |
| `CVE-2026-146868` ⏰ | Mitel | MiCollab and MiVoice | Unknown | 2026-12-21 |
| `CVE-2026-146879` ⏰ | Mitel | MiCollab | Unknown | 2026-12-21 |
| `CVE-2026-146888` ⏰ | Mitel | MiCollab | Unknown | 2026-12-21 |
| `CVE-2026-155111` ⏰ | Mitel | MiCollab | Unknown | 2026-12-21 |
| `CVE-2026-155112` ⏰ | Mitel | MiCollab | Unknown | 2026-12-21 |
| `CVE-2026-155117` ⏰ | Mitel | MiCollab | Unknown | 2026-12-21 |
| `CVE-2026-144435` ⏰ | F5 | AI Guardrails and Red Team | Unknown | 2026-12-23 |
| `CVE-2026-23871` ⏰ | Meta Platforms | WhatsApp | Unknown | 2026-12-23 |
| `CVE-2026-0342` ⏰ | Palo Alto Networks | PAN-OS | Unknown | 2026-12-24 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-21 14:16 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `Unknown malware` | -625 |
| `unknown_stealer` | +83 |
| `elf.bashlite` | -63 |
| `unknown_loader` | +48 |
| `win.danabot` | -32 |
| `win.ravenstealer` | +28 |
| `win.revstealer` | +22 |
| `win.exilerat` | +21 |
| `win.strelastealer` | -19 |
| `elf.mirai` | +18 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **120 familias observadas**, **27** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **120 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 21 de las 120 familias observadas | 17% |
| `T1082` System Information Discovery | 18 de las 120 familias observadas | 15% |
| `T1016` System Network Configuration Discovery | 15 de las 120 familias observadas | 12% |
| `T1113` Screen Capture | 13 de las 120 familias observadas | 10% |
| `T1106` Native API | 13 de las 120 familias observadas | 10% |
| `T1057` Process Discovery | 12 de las 120 familias observadas | 10% |
| `T1033` System Owner/User Discovery | 12 de las 120 familias observadas | 10% |
| `T1112` Modify Registry | 12 de las 120 familias observadas | 10% |
| `T1140` Deobfuscate/Decode Files or Information | 12 de las 120 familias observadas | 10% |
| `T1027` Obfuscated Files or Information | 12 de las 120 familias observadas | 10% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1786 |
| `file-md5` | 156 |
| `file-sha1` | 152 |
| `file-sha256` | 1211 |
| `ipv4-addr` | 5106 |
| `url` | 1845 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `brisk-grove-gassliaor[.]pro` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `uq[.]bintang018[.]com` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `hxxp://8[.]212[.]181[.]6/ptj` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `yr[.]blctoto[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `hxxps://vpnet[.]mooo[.]com/frca` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `digitalsnowmad[.]com` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |
| `vncheater[.]com` | `domain-name` | `threatfox` | 100 | Unknown RAT | — |
| `159225b292e4250a1c8e92e89ae66541f6b82aaab9a68c2add998913c29245c0` | `file-sha256` | `threatfox` | 100 | Unknown Stealer | — |
| `hxxp://64[.]118[.]128[.]131:9899/api/v1/report` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `hxxp://207[.]180[.]236[.]247:443/submit[.]php` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `hxxp://cfcher[.]biz:8531/teams` | `url` | `threatfox` | 100 | Remus | — |
| `hxxp://apedlow[.]help:9932/files` | `url` | `threatfox` | 100 | Remus | — |
| `hxxp://203[.]91[.]75[.]89:5005/cx` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `ehvl9eu1[.]angieeverhart[.]com` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `192[.]253[.]226[.]114` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 11 entradas KEV con plazo en los próximos 7 días: `CVE-2026-146857` (2026-12-21), `CVE-2026-146859` (2026-12-21), `CVE-2026-146868` (2026-12-21).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 10256 | 0 | 0 | sí |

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
- `familia_sin_entrada`: 92 de 120 familias

**Nivel indicador** — denominador: **10256 indicadores de ThreatFox**.

- `sin_atribucion`: 5342 de 10256


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
