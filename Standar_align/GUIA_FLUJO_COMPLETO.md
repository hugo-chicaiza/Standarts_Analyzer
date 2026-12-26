# Guía del flujo completo: Standar_align → Kit DevSecOps → CISO Assistant

```
PDF ─► biblioteca ─► paquete ─► perfil (alineación) ─► cruce ─► controles de desarrollo ─► análisis del kit ─► CISO
       convert.py    align.py    align.py / kit        cross.py    guardrails.py              pipeline.py
```

**PAGADO** = llama a un modelo y consume dinero o cuota. También consumen todos los comandos `/devsecops:...`, porque
abren una sesión con modelo. Los comandos `python` sin esa marca son gratis.

Orden acordado: primero recopilar **todos** los estándares (pasos 1 y 2), después alinear (paso 3) y recién entonces
cruzar (paso 4).

## 0. Preparación (una vez por equipo)

PowerShell:

```powershell
$BASE = "$HOME\Documents\0_DevSecOps"
$SA   = "$BASE\KIT_DevSecOps\Standar_align"
$KIT  = "$BASE\KIT_DevSecOps\devsecops"
$REPO = "C:\ruta\al\proyecto"          # el código que se audita
```

Hace falta:
- Python 3, Git (trae `pdftotext`) y Claude Code con sesión iniciada.
- Escáneres, **solo en el equipo que corre el análisis del kit** (no en el de cada desarrollador):

```powershell
python -m venv $BASE\KIT_DevSecOps\.tools
& $BASE\KIT_DevSecOps\.tools\Scripts\pip install semgrep bandit pip-audit zizmor
winget install gitleaks; winget install Google.OSVScanner; winget install AquaSecurity.Trivy; winget install GitHub.cli
$env:PATH = "$BASE\KIT_DevSecOps\.tools\Scripts;" + $env:PATH      # en cada terminal nueva
```

El contexto del proyecto (`$REPO\.devsecops\PROJECT_CONTEXT.md`) se crea con `/devsecops:init` en Claude Code, abierto
en el proyecto (`cd $REPO; & $BASE\KIT_DevSecOps\dso.cmd`). Revísalo: de él dependen las alineaciones.

## 1. PDF a biblioteca (una vez por documento, sirve para cualquier proyecto)

`python convert.py list` muestra las bibliotecas de `libraries\` (no se suben a git; pásalas con `bundle.py`). Si ya están convertidas pero sin el paso `enrich`, salta directo a
*Completar "¿es verificable en código?"*. Sin ese paso, todo queda como evidencia manual. `build` no sobrescribe una
carpeta existente: usa un nombre nuevo si cambia la norma.

```powershell
cd $SA
python convert.py detect <pdf>
python convert.py build <pdf> libraries\LOPDP --tag LOPDP        # --split-numerals para partir artículos largos
python convert.py list
```

Abre `libraries\LOPDP\MAPA.md` y revisa lo que quedó fuera, los ids repetidos y los saltos de numeración. Si un PDF trae
varias leyes, conviértelas por partes con `--pages 1-86`.

**Tablas, catálogos, NIST, MASVS** (no tienen un patrón): la IA solo marca dónde empieza y termina cada requisito.

```powershell
python convert.py lines <pdf> work\x                   # crea work\x\request.md
# entrega request.md a Claude (chat o agente) y guarda su respuesta como work\x\map.json      (PAGADO)
python convert.py cut <pdf> work\x\map.json libraries\X --tag X
python convert.py verify <pdf> libraries\X
```

Los PDF escaneados necesitan OCR antes.

**Completar "¿es verificable en código?"**

```powershell
python convert.py enrich libraries\LOPDP work\enrich-lopdp
python align.py run work\enrich-lopdp --model sonnet --budget 1       # PAGADO (tope por lote)
python convert.py apply work\enrich-lopdp libraries\LOPDP
```

## 2. Biblioteca a paquete del kit

```powershell
python align.py pack libraries\LOPDP ecu-lopdp --prefix LOPDP
python $KIT\scripts\standards.py seal ecu-lopdp        # solo después de revisar los archivos
python $KIT\scripts\standards.py packs
```

Los paquetes instalados no se suben a git. ASVS viene dentro del kit: no se convierte.

## 3. Alineación al proyecto (qué aplica)

### 3a. Leyes y normas (paquetes propios)

```powershell
python align.py init work\ecu-lopdp ecu-lopdp --context $REPO\.devsecops\PROJECT_CONTEXT.md
# responde yes|no|unknown en work\ecu-lopdp\gates.json  (un "no" debe citar hechos de facts.json)
python align.py batches work\ecu-lopdp
python align.py run work\ecu-lopdp --model sonnet --budget 1          # PAGADO
python align.py check work\ecu-lopdp
python align.py report work\ecu-lopdp                                 # applicability.md y preguntas abiertas
```

Si hay preguntas: escribe `"reply"` en `work\ecu-lopdp\questions.json` y repite `batches` y `run` (solo se consultan los
requisitos afectados). Cuando no quede ninguna:

```powershell
python align.py profile work\ecu-lopdp --project $REPO
New-Item -ItemType Directory -Force $REPO\.devsecops\requirements
copy work\ecu-lopdp\ecu-lopdp-profile.draft.md $REPO\.devsecops\requirements\ecu-lopdp-profile.md     # tras revisarlo
python $KIT\scripts\standards.py validate ecu-lopdp $REPO
python $KIT\scripts\standards.py approve ecu-lopdp $REPO --by "Tu nombre"
```

### 3b. ASVS y PCI (con el kit, en Claude Code abierto en el proyecto)

```
/devsecops:asvs-profile                        (PAGADO; el nivel sale del contexto, sección 11)
/devsecops:asvs-profile validate
/devsecops:asvs-profile approve
/devsecops:standards-profile generate pci-sss  (PAGADO)
/devsecops:standards-profile validate pci-sss
/devsecops:standards-profile approve pci-sss
```

Aprueba siempre una persona.

## 4. Cruce entre estándares (revisar cada aspecto una sola vez)

```powershell
cd $SA
python cross.py plan --project $REPO --work work\cruce `
  --library $KIT\references\asvs\5.0.0 `
  --library $KIT\ExternalLibraries\pci-sss `
  --library $KIT\ExternalLibraries\ecu-lopdp
python align.py run work\cruce --model sonnet --budget 2       # PAGADO: propone el cruce
python cross.py review --work work\cruce
python align.py run work\cruce\review --model sonnet --budget 2    # PAGADO: un segundo modelo busca omisiones
python cross.py build --work work\cruce --project $REPO
```

- Las carpetas deben llamarse como el paquete (`pci-sss`, `ecu-lopdp`); `--project` deja solo lo aplicable.
- Lee `work\cruce\CRUCE.md`: cada control trae la **exigencia más segura**, sus comprobaciones por norma, los textos
  originales y, al final, las **contradicciones que debes decidir tú**.
- El kit lee `$REPO\.devsecops\standards\cross.json` automáticamente.
- Si cambias perfiles o bibliotecas, repite el cruce en una carpeta `work` nueva.

## 5. Controles mientras se desarrolla (sin IA)

```powershell
python guardrails.py --project $REPO --out work\guardrails            # --python 3.12 si el proyecto usa otra versión
```

Sigue `work\guardrails\INSTALL.md`:

| Archivo | Destino | Para qué |
|---|---|---|
| `DEV_REQUIREMENTS.md` | `docs/security/` | Lo que el código debe cumplir |
| `CLAUDE.snippet.md` | pegar en `CLAUDE.md` | Regla para el agente que programa |
| `devsecops-gate.yml` | `.github/workflows/` | Revisa secretos y hallazgos graves **nuevos**; solo bloquea si lo marcas como *required check* |
| `devsecops_*.py`, `devsecops_requirements.txt` | `.github/` | Los usa el workflow |
| `pre-push` (opcional) | `.git/hooks/` | Solo secretos; solo pide `gitleaks` |

Si el repositorio del kit es privado, el workflow necesita un token para descargarlo (no probado).
Marca las pruebas con `REQ <norma> <id>` (por ejemplo `REQ asvs 1.2.4`): el workflow lista los requisitos sin prueba.
El control **no demuestra cumplimiento**; eso lo hace el análisis del kit.

## 6. Análisis del kit

```powershell
cd $REPO
python $KIT\scripts\pipeline.py . --dry-run      # ver los pasos (en un proyecto sin corridas previas puede fallar al final)
python $KIT\scripts\pipeline.py .                # PAGADO; si se corta, repite el mismo comando
python $KIT\scripts\pipeline.py . --incremental  # después: solo lo que cambió
```

Opciones útiles: `--no-cross` (ignorar el cruce), `--asvs-only`, `--standards-only`, `--fresh`.
Reportes en `$REPO\.devsecops\out\`: `report.html`, `REPORT.md`, `findings.sarif`.

Con cruce, los requisitos compartidos se verifican una vez y el resultado sale **por norma**: un requisito cumple solo
si pasan todas las comprobaciones que lo citan. Si instalas o cambias `cross.json` después de una corrida, el kit vuelve
a verificar los requisitos (con su costo).

## 7. CISO Assistant

**Arrancar** (la primera vez tarda más de 7 minutos; si dice "unhealthy", espera y repite):

```powershell
cd $BASE\CISO_Assistant
docker compose up -d                              # https://localhost:8443
docker compose exec backend python manage.py createsuperuser     # solo en un equipo nuevo: crea tu usuario
```

**Cargar los marcos** (una vez, y cuando cambie un paquete):

```powershell
python $KIT\scripts\standards.py ciso-library pci-sss      # genera ExternalLibraries\pci-sss\ciso\*.yaml
python $KIT\scripts\standards.py ciso-library ecu-lopdp    # --version 2, 3... al regenerar
```

En CISO: *Catalog → Libraries*, sube y carga los `.yaml`. ASVS 5.0.0 ya viene incluido (solo cargarlo). La librería de
mapeo (si el paquete tiene `crosswalk.json`) se carga al final.

**Cargar los resultados:**

```powershell
python $KIT\scripts\asvs.py export $REPO --grc ciso                  # out\asvs-ciso.csv
python $KIT\scripts\standards.py export pci-sss $REPO --grc ciso     # out\std-pci-sss-ciso.csv
python $KIT\scripts\standards.py export ecu-lopdp $REPO --grc ciso
python $KIT\scripts\standards.py export ecu-lopdp $REPO              # sin --grc: std-ecu-lopdp-evidence.csv
```

Crea una auditoría por marco e impórtalos con *Data wizard → Compliance assessment*. La evidencia de lo que no se ve en
código está en `out\std-<paquete>-evidence.csv`.

`cross.json` **no** se carga en CISO: los mapeos de CISO salen del `crosswalk.json` de cada paquete.

## 8. Llevar todo a otro equipo

```powershell
cd $SA
python bundle.py export --project $REPO --out C:\ruta\entrega       # carpeta nueva o vacía
# en el otro equipo:
python bundle.py import C:\ruta\entrega --project $REPO
```

Incluye contexto, perfiles, cruce, paquetes usados y bibliotecas. No sobrescribe archivos distintos. **No incluye las
herramientas:** instala antes Standar_align, el kit y CISO en el otro equipo.
**Contiene texto con licencia:** muévela en privado. Los datos de CISO (`CISO_Assistant\db`) no van en ella.

## Cuando algo cambie

| Cambió | Repetir |
|---|---|
| El contexto del proyecto | 3, 4, 5, 6 y 7 (volver a exportar e importar resultados) |
| Una norma (nueva versión) | 1, 2, 3 de esa norma, luego 4, 5, 6 y 7 (`ciso-library --version N`, cargarla y los resultados) |
| Solo el código | 6 (`--incremental`) y 7 |

`init`, `build`, `enrich`, `pack` y `cross.py plan` no sobrescriben: usa carpetas `work` y de biblioteca **nuevas** (una
carpeta `work` vieja conserva los hechos del contexto anterior) y borra `$KIT\ExternalLibraries\<paquete>` antes de
repetir `pack`.

## Lo que todavía no está probado

- `align.py run` nunca se ha ejecutado con el Claude real: las pruebas usaron agentes o un modelo simulado.
  Empieza con un solo paquete pequeño.
- El workflow de GitHub Actions no se ha ejecutado en GitHub.
- La carga en CISO de paquetes de leyes: se generó el `.yaml`, pero no se cargó ni se importó.
- El cruce se probó con sesiones (ASVS y PCI). Une poco cuando las normas hablan de cosas distintas.
