# Standar_align

Decide qué requisitos de un estándar o ley aplican a un proyecto, a partir de su documento de contexto, y deja el
resultado listo para el kit DevSecOps. La IA solo clasifica; numerar hechos, citar, validar e informar lo hace el script.

Necesita Python 3 y el kit en `../devsecops` (dentro del repositorio del kit) (u otra ruta en `DEVSECOPS_KIT`).

## Paso 1: PDF a biblioteca (una vez por documento, reutilizable en cualquier proyecto)

```
python convert.py detect <pdf>                                  # qué formato tiene
python convert.py build <pdf> <biblioteca> --tag LOPDP          # leyes (--unit article), regex propia; --pages 1-86 si trae varias leyes
#    revisar <biblioteca>/MAPA.md: cobertura, lo que quedó fuera, ids repetidos y saltos de numeración
python convert.py enrich <biblioteca> work/enrich-lopdp         # qué es verificable en código
python align.py run work/enrich-lopdp                           # pagado, una sola vez
python convert.py apply work/enrich-lopdp <biblioteca>
```

Formatos sin patrón (tablas, catálogos, prosa, MASVS, NIST): la IA solo dice dónde empieza y termina cada requisito.

```
python convert.py lines <pdf> work/x            # work/x/request.md: tu prompt de mapa + el texto numerado
#    dar request.md a Claude (chat o agente, no `align.py run`) y guardar su respuesta como work/x/map.json
python convert.py cut <pdf> work/x/map.json libraries/X --tag X      # rechaza líneas sin asignar o solapadas
python convert.py verify <pdf> libraries/X
```

Un archivo con varias leyes o numeraciones se convierte por partes con `--pages`.
Los PDF escaneados necesitan OCR antes. Las bibliotecas instaladas quedan en `ExternalLibraries/` del kit (no se publica).

## Uso

```
# 0. Solo para una norma nueva ya convertida a bloques "### [TAG] id" (ver ExternalLibraries/README.md del kit)
python align.py pack <carpeta_biblioteca> ecu-lopdp --prefix LOPDP
python <kit>/scripts/standards.py seal ecu-lopdp          # después de revisar los archivos

# 1. Hechos numerados y preguntas de alcance (sin IA)
python align.py init work/ecu-lopdp ecu-lopdp --context <contexto_proyecto.md>
#    responder yes|no|unknown en work/ecu-lopdp/gates.json; un "no" debe citar hechos

# 2. Lotes y clasificación (run cuesta dinero; --budget es el tope por lote)
python align.py batches work/ecu-lopdp
python align.py run work/ecu-lopdp --model sonnet --budget 1

#    preguntas abiertas: escribir "reply" en work/<pack>/questions.json (lo crea `check`) y repetir batches + run;
#    solo se vuelven a consultar los requisitos afectados, igual que al cambiar una respuesta de gates.json
# 3. Validar, informar, generar el borrador de perfil (sin IA)
python align.py check work/ecu-lopdp
python align.py report work/ecu-lopdp                      # applicability.md y preguntas abiertas
python align.py profile work/ecu-lopdp --project <repo>    # borrador; no escribe en el proyecto
python align.py compare work/ecu-lopdp --profile <perfil_aprobado.md>
```

El borrador se revisa, se copia a `<repo>/.devsecops/requirements/<pack>-profile.md` y se aprueba con el kit.
`work/` contiene texto licenciado y datos del proyecto: no la publiques.

## Paso 3: controles mientras se desarrolla (sin IA)

```
python guardrails.py --project <repo> --out work/guardrails      # usa los perfiles aprobados; --draft incluye los no aprobados
```
Genera la lista de requisitos por estándar (con dónde mirar), la regla para el agente que programa, un workflow de GitHub Actions y un hook
`pre-push`. El control automático bloquea solo lo que un cambio añade. El gate no demuestra que un requisito se cumpla; ver `INSTALL.md`.

## Cruce entre estándares (después de alinear, antes de correr el kit)

```
python cross.py plan --project <repo> --library <kit>/references/asvs/5.0.0 --library <kit>/ExternalLibraries/<pack> --work work/cruce   # sin IA; solo lo aplicable
python align.py run work/cruce                                                      # PAGADO
python cross.py review --work work/cruce                      # lotes para un segundo modelo
python align.py run work/cruce/review                  # PAGADO: lista lo que se omitió
python cross.py build --work work/cruce                       # cross.json + CRUCE.md (con los textos originales)
```

El script rechaza fuentes inventadas y deja como control propio todo requisito que el modelo no cruzó. No puede saber
si una comprobación perdió un detalle: para eso está la segunda revisión, que reduce el riesgo sin eliminarlo. `build --project <repo>` instala el resultado en `<repo>/.devsecops/standards/` y el kit lo usa solo (`--no-cross` para
ignorarlo). Cada control trae la exigencia más segura; el resultado se sigue reportando por norma.

Para llevar todo a otro equipo (contexto, perfiles, cruce, paquetes y bibliotecas) en una sola carpeta:
`python bundle.py export --project <repo> --out <carpeta>` y `python bundle.py import <carpeta> --project <repo>`.
Contiene texto con licencia: moverla en privado.

ASVS no es un paquete: su perfil se realinea con el kit (`/devsecops:asvs-profile`), no con `align.py`.

## Límites

- La división automática solo sirve para documentos con unidades numeradas o con identificador.
- `pack` crea una sola pregunta de alcance (`all`); con `--gate nombre=pregunta` los bloques que usen ese
  `software-type` quedan detrás de ella. No interpreta segmentos, fechas ni listas separadas por `;`.
- Una ley procesal (mayoría de COMF, SEPS, LOPDP) produce sobre todo evidencia documental, no verificación de código.
- No redacta recomendaciones para desarrolladores: entrega la aplicabilidad con sus citas.
- Volver a generar el perfil no conserva ediciones manuales: usa `compare` contra el perfil aprobado.
- `run` no se ha probado todavía con el Claude real.

Tests: `python -m unittest discover -s tests`

Guía del flujo completo (Standar_align, kit y CISO): [GUIA_FLUJO_COMPLETO.md](GUIA_FLUJO_COMPLETO.md).
