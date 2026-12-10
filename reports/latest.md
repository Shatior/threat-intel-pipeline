# Informe de Ciberinteligencia — 2026-12-10 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-10 21:58:01
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 26.0 h
  - `threatfox`: 26.0 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (parcial)

### Cálculos no publicados en esta ejecución

- **No se publican los caídos de `threatfox`:** la fuente no alcanzó estado correcta (parcial), de modo que su diferencial no es publicable. Lo que sí se publica queda **sesgado en un solo sentido**: altas sí, bajas no.
- **No se publica el panorama de familias:** ThreatFox no alcanzó estado `correcta`, y un denominador de «familias observadas» calculado sobre una recolección truncada produce una cifra que aparenta medir el panorama y mide otra cosa.

## 2. BLUF

**10 vulnerabilidades explotadas activamente vencen su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 6 indicadores nuevos y 0 reaparecidos, y 0 caídos en `cisa-kev`. Los caídos de `threatfox` **no son calculables** en esta ejecución, de modo que lo publicado solo puede crecer.

Intervalo real cubierto: difiere entre fuentes — 26.0 h en `cisa-kev`, 26.0 h en `threatfox`.

## 3. Juicios clave

- Es **probable** que 1 de las 10 vulnerabilidades con plazo próximo sigan siendo objetivo activo: CISA les atribuye uso conocido en campañas de ransomware. *(confianza: alta — fuente autoritativa con explotación confirmada)*
- Es **improbable** que la evolución publicada refleje el panorama completo: los caídos de `threatfox` no son calculables en esta ejecución, de modo que lo publicado solo puede crecer. *(confianza: alta — es una propiedad del cálculo, no una estimación)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**12 entradas**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-145693` ⏰ | Microsoft | Exchange Server | Unknown | 2026-12-10 |
| `CVE-2026-142748` ⏰ | Microsoft | .NET Framework | Known | 2026-12-12 |
| `CVE-2026-131530` ⏰ | Cisco | Secure Email Gateway | Unknown | 2026-12-12 |
| `CVE-2026-145717` ⏰ | F5 | BIG-IP APM | Unknown | 2026-12-12 |
| `CVE-2026-52910` ⏰ | Linux | Kernel | Unknown | 2026-12-12 |
| `CVE-2026-105519` ⏰ | Microsoft | Windows | Unknown | 2026-12-13 |
| `CVE-2026-136858` ⏰ | JetBrains | TeamCity | Unknown | 2026-12-13 |
| `CVE-2026-147577` ⏰ | Fortinet | FortiAnalyzer and FortiManager | Unknown | 2026-12-13 |
| `CVE-2026-125160` ⏰ | TYPO3 | TYPO3 CMS | Unknown | 2026-12-14 |
| `CVE-2026-87887` ⏰ | Acronis | Acronis Backup | Unknown | 2026-12-17 |
| `CVE-2026-23871` | Meta Platforms | WhatsApp | Unknown | 2026-12-23 |
| `CVE-2026-0342` | Palo Alto Networks | PAN-OS | Unknown | 2026-12-24 |

## 5. Panorama de amenazas

**El panorama de familias no está disponible en esta ejecución.** ThreatFox no alcanzó estado `correcta`, y un denominador de «familias observadas» calculado sobre una recolección truncada produce una cifra que aparenta medir el panorama y mide una recolección incompleta. No se publica, en lugar de publicarse con una advertencia.

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `equalopportunitygivers[.]com` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |
| `hxxp://143[.]14[.]189[.]23:83/?a=l32&h=143[.]14[.]189[.]23&t=ws_&p=83` | `url` | `threatfox` | 100 | VShell | — |
| `vml[.]bdy108[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `fs7[.]beka200[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `hxxp://117[.]216[.]185[.]74:58462/mozi[.]a` | `url` | `threatfox` | 100 | Mozi | — |
| `pixeloy[.]top` | `domain-name` | `threatfox` | 100 | ValleyRAT | — |
| `51[.]210[.]65[.]36` | `ipv4-addr` | `threatfox` | 100 | BeaverTail | `T1041`, `T1654`, `T1217`, `T1082`, `T1005`, `T1124`, `T1571`, `T1555`, `T1105`, `T1083`, `T1036`, `T1657` |
| `togasukseskaryamandiri[.]com` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |
| `rni[.]bebengtoto[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `obsession[.]dk` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |
| `hxxp://45[.]230[.]66[.]97:11925/mozi[.]a` | `url` | `threatfox` | 100 | Mozi | — |
| `forropvcbh[.]atualpisos[.]com[.]br` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |
| `hxxp://42[.]203[.]68[.]72:49042/mozi[.]a` | `url` | `threatfox` | 100 | Mozi | — |
| `89up7fq8[.]fabricabombillasmate[.]com` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `soft[.]rubypdf[.]com` | `domain-name` | `threatfox` | 100 | StrelaStealer | `T1001`, `T1041`, `T1622`, `T1027`, `T1480`, `T1518`, `T1497`, `T1036`, `T1140`, `T1105`, `T1082`, `T1119`, `T1020` |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de las 10 entradas KEV con plazo en los próximos 7 días: `CVE-2026-145693` (2026-12-10), `CVE-2026-131530` (2026-12-12), `CVE-2026-142748` (2026-12-12).
2. **Revisar la recolección** de `threatfox`: no alcanzó estado `correcta`, y mientras dure, su parte del panorama y de la evolución no se publica. Plazo: antes de la siguiente ejecución diaria.

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 1825 | 0 | 0 | sí |
| `threatfox` | parcial | 13617 | 0 | 0 | sí |
| | ↳ campos por debajo de su umbral: `malware_alias` al 8.9% | | | | |

### Catálogo ATT&CK

- **Versión del bundle:** 19.1
- **Digest:** `a6c366439edee3a87b79cf90dc0b93f5d7975956`
- **Procedencia:** caché local
- **Objetos Software indexados:** 821 (3 excluidos por revocados o deprecados)
- **Canons distintos:** 1096
- **Canons ambiguos:** 2 — coincide con la línea base declarada del catálogo
- **Cambio respecto a la ejecución anterior:** no se puede declarar todavía. El estado no persiste la versión ni el digest usados la vez anterior, de modo que este informe no sabe si el catálogo cambió. Es una laguna declarada, no un «no cambió»: un cambio de catálogo puede hacer aparecer o desaparecer un mapeo sin que la amenaza se haya movido.

### Motivos de mapeo ausente, cada uno a su nivel

**Nivel familia** — denominador: **128 familias observadas**.

- `ambiguedad_candidatos`: 1 de 128 familias
- `familia_sin_entrada`: 97 de 128 familias

**Nivel indicador** — denominador: **13617 indicadores de ThreatFox**.

- `sin_atribucion`: 8563 de 13617

**Nivel entrada KEV** — denominador: **1825 entradas KEV procesadas**.

- `producto_inespecifico`: 134 de 1825
- `producto_sin_clasificar`: 1144 de 1825


### Cobertura de la tabla de vectores de explotación

Medida sobre las **1825 entradas KEV procesadas** en esta ejecución (2026-12-10), no proyectada:

- **Con vector inferido:** 547 (29%)
- **Sin clasificar** (trabajo pendiente, alimenta la cola de abajo): 1144 (62%)
- **Producto inespecífico** (no es trabajo pendiente: no puede clasificarse por la vía del par fabricante-producto): 134 (7%)

Las dos últimas no se suman: una mide lo que falta por curar y la otra lo que no puede curarse así. Confundirlas dejaría la cobertura con un suelo que nunca se alcanza.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**3** entradas nuevas del periodo sin clasificar.

Ordenada por valor de decisión, no alfabéticamente ni por frecuencia: ordenada por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

| CVE | Fabricante | Producto | Ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-105519` | Microsoft | Windows | Unknown | 2026-12-13 |
| `CVE-2026-147577` | Fortinet | FortiAnalyzer and FortiManager | Unknown | 2026-12-13 |
| `CVE-2026-23871` | Meta Platforms | WhatsApp | Unknown | 2026-12-23 |

**Parte de esta cola no es atendible por esta vía**, y se declara: las entradas cuyo par (fabricante, producto) no determina por sí solo la clase de vector —un sistema operativo completo, el nombre de una suite— no pueden curarse con la tabla de pares, y nadie las curará así. No se cuantifica: medirlo exigiría una clasificación que hoy no existe.
