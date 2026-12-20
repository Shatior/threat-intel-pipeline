# Informe de Ciberinteligencia — 2026-12-20 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-20 11:39:38
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 24.2 h
  - `threatfox`: 24.2 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**14 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 1085 indicadores nuevos y 20 reaparecidos, y 1699 caídos.

Intervalo real cubierto: difiere entre fuentes — 24.2 h en `cisa-kev`, 24.2 h en `threatfox`.

## 3. Juicios clave

- **91 de las 125 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**14 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-133146` ⏰ | Ping Identity | PingAM | Unknown | 2026-12-20 |
| `CVE-2026-151754` ⏰ | Barracuda Networks | Email Security Gateway (ESG) | Unknown | 2026-12-20 |
| `CVE-2026-154269` ⏰ | Drupal | Core | Unknown | 2026-12-20 |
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

*Las familias se observan en la ventana de 5 días que termina en 2026-12-20 11:39 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `win.zstealer` | -228 |
| `Unknown malware` | -190 |
| `win.vidar` | -43 |
| `js.clearfake` | -42 |
| `unknown_loader` | +42 |
| `elf.mirai` | -32 |
| `osx.amos` | -27 |
| `elf.xmrig` | +26 |
| `unknown_stealer` | +22 |
| `apk.spynote` | -15 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **125 familias observadas**, **31** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **125 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 26 de las 125 familias observadas | 20% |
| `T1082` System Information Discovery | 23 de las 125 familias observadas | 18% |
| `T1140` Deobfuscate/Decode Files or Information | 17 de las 125 familias observadas | 13% |
| `T1113` Screen Capture | 16 de las 125 familias observadas | 12% |
| `T1016` System Network Configuration Discovery | 15 de las 125 familias observadas | 12% |
| `T1057` Process Discovery | 15 de las 125 familias observadas | 12% |
| `T1033` System Owner/User Discovery | 14 de las 125 familias observadas | 11% |
| `T1106` Native API | 14 de las 125 familias observadas | 11% |
| `T1112` Modify Registry | 12 de las 125 familias observadas | 9% |
| `T1027` Obfuscated Files or Information | 12 de las 125 familias observadas | 9% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 1840 |
| `file-md5` | 157 |
| `file-sha1` | 154 |
| `file-sha256` | 1329 |
| `ipv4-addr` | 5609 |
| `url` | 1813 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `brisk-grove-gassliaor[.]pro` | `domain-name` | `threatfox` | 100 | IClickFix | — |
| `uq[.]bintang018[.]com` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `hxxps://212[.]129[.]4[.]209/c2[.]ashx` | `url` | `threatfox` | 100 | Unknown RAT | — |
| `hxxp://8[.]212[.]181[.]6/ptj` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `hxxps://212[.]129[.]4[.]209/c2[.]ashx?op=getbuild&name=c2node[.]ashx[.]txt` | `url` | `threatfox` | 100 | Unknown RAT | — |
| `yr[.]blctoto[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `hxxps://vpnet[.]mooo[.]com/frca` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `digitalsnowmad[.]com` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |
| `vncheater[.]com` | `domain-name` | `threatfox` | 100 | Unknown RAT | — |
| `hxxp://64[.]118[.]128[.]131:9899/api/v1/report` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `hxxp://207[.]180[.]236[.]247:443/submit[.]php` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `hxxp://cfcher[.]biz:8531/teams` | `url` | `threatfox` | 100 | Remus | — |
| `hxxp://apedlow[.]help:9932/files` | `url` | `threatfox` | 100 | Remus | — |
| `hxxp://203[.]91[.]75[.]89:5005/cx` | `url` | `threatfox` | 100 | Cobalt Strike | `T1106`, `T1016`, `T1005`, `T1197`, `T1518`, `T1068`, `T1113`, `T1112`, `T1049`, `T1055`, `T1007`, `T1083`, `T1029`, `T1620`, `T1018`, `T1685`, `T1012`, `T1030`, `T1046`, `T1135`, `T1185`, `T1140`, `T1572`, `T1095`, `T1105`, `T1047`, `T1203`, `T1057`, `T1027` |
| `ehvl9eu1[.]angieeverhart[.]com` | `domain-name` | `threatfox` | 100 | ClearFake | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 14 entradas KEV con plazo en los próximos 7 días: `CVE-2026-133146` (2026-12-20), `CVE-2026-151754` (2026-12-20), `CVE-2026-154269` (2026-12-20).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 10902 | 0 | 0 | sí |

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
- `ambiguedad_origen`: 2 de 125 familias
- `familia_sin_entrada`: 91 de 125 familias

**Nivel indicador** — denominador: **10902 indicadores de ThreatFox**.

- `sin_atribucion`: 6073 de 10902


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
