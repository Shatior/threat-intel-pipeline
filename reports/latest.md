# Informe de Ciberinteligencia — 2026-12-15 (UTC)

**TLP:CLEAR**

## 1. Cabecera

- **Fecha (UTC):** 2026-12-15 00:35:08
- **Modo del informe:** diferencial
- **Línea base vigente:** 2026-12-02 01:15:12 UTC
- **Intervalo real** (difiere entre fuentes):
  - `cisa-kev`: 27.7 h
  - `threatfox`: 27.7 h
- **Fuentes consultadas:** `cisa-kev` (correcta), `threatfox` (correcta)

## 2. BLUF

**1 vulnerabilidad explotada activamente vence su plazo de corrección en los próximos 7 días.** Es lo accionable de este informe; el detalle está en la sección 4.

**Cambio del periodo:** 2560 indicadores nuevos y 59 reaparecidos, y 2215 caídos.

Intervalo real cubierto: difiere entre fuentes — 27.7 h en `cisa-kev`, 27.7 h en `threatfox`.

## 3. Juicios clave

- **87 de las 111 familias observadas** no tienen entrada en ATT&CK. Es **posible** que esa parte del panorama activo corresponda a crimeware commodity, que el catálogo describe peor que el instrumental dirigido. *(confianza: media — medición propia sobre un catálogo con sesgo de cobertura conocido)*

## 4. Vulnerabilidades explotadas activamente incorporadas en este periodo o con plazo próximo

**1 entrada**, ordenadas por fecha límite: primero lo que aún no ha vencido, de lo que vence antes a lo que vence después; después lo vencido, de lo más reciente a lo más antiguo. A igualdad de plazo, primero las de uso conocido en campañas de ransomware.

El uso conocido en campañas de ransomware lo declara CISA. Las de plazo dentro de los próximos 7 días van marcadas con ⏰.

| CVE | Fabricante | Producto | Uso en ransomware | Fecha límite |
|---|---|---|---|---|
| `CVE-2026-87887` ⏰ | Acronis | Acronis Backup | Unknown | 2026-12-17 |

## 5. Panorama de amenazas

### Familias con mayor variación

*Las familias se observan en la ventana de 5 días que termina en 2026-12-15 00:35 UTC. La variación compara ese agregado con el de la ejecución anterior.*

| Familia | Variación de indicadores |
|---|---|
| `win.zstealer` | +228 |
| `Unknown malware` | +152 |
| `win.vidar` | +68 |
| `osx.amos` | +62 |
| `elf.mirai` | -32 |
| `win.astaroth` | -30 |
| `unknown_webinject` | -27 |
| `unknown_loader` | -17 |
| `js.clearfake` | -16 |
| `js.iclickfix` | -16 |

### Técnicas ATT&CK derivadas (unidad: **familia**; denominador: familias observadas)

De las **111 familias observadas**, **23** tienen entrada en ATT&CK. El porcentaje de cada técnica es la proporción de familias observadas cuyo mapeo la incluye, sobre el total de **111 familias observadas**.

**Los porcentajes no suman 100:** una familia emplea varias técnicas.

| Técnica | Familias | Proporción |
|---|---|---|
| `T1105` Ingress Tool Transfer | 18 de las 111 familias observadas | 16% |
| `T1082` System Information Discovery | 12 de las 111 familias observadas | 10% |
| `T1016` System Network Configuration Discovery | 12 de las 111 familias observadas | 10% |
| `T1083` File and Directory Discovery | 11 de las 111 familias observadas | 9% |
| `T1027` Obfuscated Files or Information | 11 de las 111 familias observadas | 9% |
| `T1057` Process Discovery | 11 de las 111 familias observadas | 9% |
| `T1113` Screen Capture | 10 de las 111 familias observadas | 9% |
| `T1055` Process Injection | 10 de las 111 familias observadas | 9% |
| `T1112` Modify Registry | 9 de las 111 familias observadas | 8% |
| `T1140` Deobfuscate/Decode Files or Information | 8 de las 111 familias observadas | 7% |

### Técnicas ATT&CK inferidas

El catálogo KEV no incorporó entradas en este periodo, de modo que no hay denominador sobre el que calcular la tabla. No es que ninguna entrada tenga vector inferido: es que no hay entradas del periodo que contar.

### Infraestructura observada (unidad: **indicador**)

**El recuento de indicadores mide infraestructura observada, no comportamiento.** No es comparable con los recuentos de familias de más arriba.

| Tipo | Indicadores |
|---|---|
| `domain-name` | 758 |
| `file-md5` | 237 |
| `file-sha1` | 237 |
| `file-sha256` | 3269 |
| `ipv4-addr` | 5513 |
| `url` | 689 |

## 6. Indicadores destacados

Infraestructura observada de mayor confianza, con los valores **defanged** para evitar clics accidentales. Las vulnerabilidades no figuran aquí: tienen su propia sección, con producto, plazo y uso en ransomware. Los indicadores sin mapeo ATT&CK compiten en igualdad: el enriquecimiento es enriquecimiento, no una puerta de calidad.

| Indicador | Tipo | Fuente | Confianza | Familia | Técnicas |
|---|---|---|---|---|---|
| `167[.]99[.]218[.]144` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `167[.]99[.]218[.]144` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `muckdeveloper[.]com` | `domain-name` | `threatfox` | 100 | PureRAT | — |
| `bh[.]belati188[.]org` | `domain-name` | `threatfox` | 100 | Vidar | — |
| `45[.]207[.]231[.]59` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |
| `6cc6746630ce22ec176c9ec171b5d260910f07d82b43b7611a9d179c73786aa2` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `dcc8bbe470944952485750a908fc2805fafe464429ef6bea40ed0d1e55437bca` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `94[.]183[.]151[.]123` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `94[.]183[.]151[.]123` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `94[.]183[.]151[.]123` | `ipv4-addr` | `threatfox` | 100 | Potassium | — |
| `wwras798[.]killsect[.]co[.]uk` | `domain-name` | `threatfox` | 100 | ClearFake | — |
| `56731252b5a96236d35cbb9532bb534401602ebb7f7b9620b2a3799c9025ef23` | `file-sha256` | `threatfox` | 100 | AMOS | — |
| `5[.]231[.]240[.]40` | `ipv4-addr` | `threatfox` | 100 | SnappyClient | — |
| `5[.]231[.]240[.]40` | `ipv4-addr` | `threatfox` | 100 | SnappyClient | — |
| `154[.]36[.]160[.]79` | `ipv4-addr` | `threatfox` | 100 | Unknown malware | — |

## 7. Recomendaciones y ventanas de decisión

1. **Priorizar el parcheo** de la entrada KEV con plazo en los próximos 7 días: `CVE-2026-87887` (2026-12-17).

## 8. Nota metodológica

La metodología de mapeo a ATT&CK, con sus dos rutas y sus reglas de abstención, está en la documentación del proyecto. Ningún dato aparece en este informe sin una fuente identificable y sin un nivel de confianza declarado.

### Estado de recolección por fuente

| Fuente | Estado | Registros | Inválidos | No soportados | Cobertura evaluada |
|---|---|---|---|---|---|
| `cisa-kev` | correcta | 0 | 0 | 0 | no |
| `threatfox` | correcta | 10703 | 0 | 0 | sí |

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

- `ambiguedad_candidatos`: 1 de 111 familias
- `familia_sin_entrada`: 87 de 111 familias

**Nivel indicador** — denominador: **10703 indicadores de ThreatFox**.

- `sin_atribucion`: 6859 de 10703


### Cobertura de la tabla de vectores de explotación

El catálogo KEV no aportó entradas en esta ejecución, de modo que la cobertura no se ha medido hoy. **No es 0%**: es que no hubo denominador sobre el que medirla.

### Cola de trabajo: entradas KEV **nuevas del periodo** sin clasificar

**0** entradas nuevas del periodo sin clasificar.

La cola está vacía en esta ejecución. Si el catálogo respondió que no hay novedades, eso no significa que la tabla esté al día: significa que no hubo entradas nuevas.
