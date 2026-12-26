# DevSecOps Kit — Guía de uso completa

Kit para Claude Code que revisa la seguridad de un proyecto. Combina:
- **escáneres deterministas**: secretos, SAST, dependencias, IaC y CI;
- **controles de cadena de suministro** (NIST SSDF);
- **pruebas sobre la app en ejecución** (DAST y ZAP);
- **verificación de requisitos OWASP ASVS 5.0**;
- **agentes de IA** que entienden la lógica de negocio.

Cada hallazgo se verifica mecánicamente contra el código antes de reportarse.

> Es apoyo a la decisión, **no** evidencia de cumplimiento ni una attestation. Que no aparezca un hallazgo no prueba que
> el código sea seguro.

Documentación complementaria:
- [`docs/QUE_HACE.md`](docs/QUE_HACE.md): qué es y cómo funciona por dentro.
- [`docs/CONTROLES_DE_SEGURIDAD.md`](docs/CONTROLES_DE_SEGURIDAD.md): qué revisa cada componente, control por control.
- [`docs/CONFIGURACION.md`](docs/CONFIGURACION.md): referencia de todos los archivos y parámetros configurables.

En esta guía, `KIT` es la carpeta del plugin: `$HOME\Documents\0_DevSecOps\KIT_DevSecOps\devsecops`.

---

## Índice

1. [Requisitos e instalación](#1-requisitos-e-instalación)
2. [Preparar un proyecto](#2-preparar-un-proyecto)
3. [Configurar el proyecto (`config.json`, permisos de Claude, CODEOWNERS)](#3-configurar-el-proyecto)
4. [Perfil ASVS](#4-perfil-asvs) · [4.1 Estándares externos (PCI SSS / Secure SLC)](#41-estándares-externos-pci-sss--secure-slc) · [4.1.1 Solapamiento entre estándares](#411-solapamiento-entre-estándares-crosswalk)
5. [Activar y configurar DAST y ZAP](#5-activar-y-configurar-dast-y-zap)
6. [Activar CodeQL (opcional)](#6-activar-codeql-opcional)
7. [Controles SSDF / cadena de suministro y SLA](#7-controles-ssdf--cadena-de-suministro-y-sla)
8. [Ejecutar el análisis completo (pipeline)](#8-ejecutar-el-análisis-completo-pipeline)
9. [Comandos interactivos (dentro de Claude Code)](#9-comandos-interactivos-dentro-de-claude-code)
10. [Scripts individuales (sin IA)](#10-scripts-individuales-sin-ia)
11. [Flujo completo de ejemplo](#11-flujo-completo-de-ejemplo)
12. [Leer los resultados y decidir](#12-leer-los-resultados-y-decidir)
13. [Integración con CI](#13-integración-con-ci)
14. [Mantener el kit](#14-mantener-el-kit)
15. [Costos y cuota](#15-costos-y-cuota)
16. [Problemas comunes](#16-problemas-comunes)

---

## 1. Requisitos e instalación

| Requisito | Para qué | ¿Obligatorio? |
|---|---|---|
| Python 3.9+ | Todos los scripts del kit (solo librería estándar) | Sí |
| Claude Code (`claude`) con sesión iniciada | Agentes de IA y comandos `/devsecops:*` | Sí |
| semgrep, bandit, pip-audit, zizmor | SAST, dependencias Python, workflows de GitHub | Recomendado |
| gitleaks, osv-scanner, trivy | Secretos (incluye el historial de git), dependencias de todos los ecosistemas, IaC | Recomendado |
| GitHub CLI (`gh`) autenticado | Controles SSDF de configuración de GitHub (protección de rama, secret scanning, releases…) | Recomendado |
| Docker Desktop | ZAP (DAST avanzado) | Para ZAP |
| CodeQL CLI | Análisis de flujo de datos profundo | Opcional |

### 1.1 Instalar el plugin

```bash
# Opción A — permanente (recomendada)
claude plugin marketplace add $HOME\Documents\0_DevSecOps\KIT_DevSecOps
claude plugin install devsecops@devsecops-local

# Opción B — solo para una sesión
claude --plugin-dir $HOME\Documents\0_DevSecOps\KIT_DevSecOps\devsecops
```

**Lanzador `dso.cmd` (opción B sin escribir la ruta).** Desde la carpeta del proyecto, en PowerShell o cmd:
```
$HOME\Documents\0_DevSecOps\KIT_DevSecOps\dso.cmd
```
Abre Claude Code con el kit cargado desde su carpeta, de modo que los cambios en el kit se aplican sin reinstalar, y
con los escáneres de `.tools` en el PATH. `pipeline.py` no necesita el plugin instalado: carga el kit por su cuenta
con `--plugin-dir`.

Comprueba la instalación: dentro de Claude Code escribe `/devsecops:` y deben aparecer `init`, `assess`, `review`, `asvs-profile`, `standards-profile`, `threat-model`, `fix` y `report`.

### 1.2 Instalar los escáneres

Se instalan en un entorno aislado, sin tocar tu Python global:

```bash
python -m venv $HOME\Documents\0_DevSecOps\KIT_DevSecOps\.tools
$HOME\Documents\0_DevSecOps\KIT_DevSecOps\.tools\Scripts\pip install semgrep bandit pip-audit zizmor
winget install GitHub.cli                       # gh, para los controles SSDF de GitHub
winget install gitleaks; winget install Google.OSVScanner; winget install AquaSecurity.Trivy
# si winget no encuentra alguno: descárgalo de la página de releases del proyecto y agrégalo al PATH
gh auth login          # una vez, para los controles SSDF de GitHub
```

Antes de cada análisis, agrega los escáneres al PATH de la terminal:

```bash
export PATH="$HOME/Documents/0_DevSecOps/KIT_DevSecOps/.tools/Scripts:$PATH"        # Git Bash
$env:PATH = "$HOME\Documents\0_DevSecOps\KIT_DevSecOps\.tools\Scripts;" + $env:PATH  # PowerShell
```

Si falta algún escáner, el análisis **no falla**: el reporte lo muestra como brecha de cobertura, con la forma de instalarlo.

---

## 2. Preparar un proyecto

Se hace **una vez por proyecto**. Abre Claude Code en la carpeta del proyecto.

### 2.1 Contexto del proyecto: tu intención + el código

El kit juzga cada riesgo según **qué protege el sistema**. Para eso necesita dos fuentes:

| Fuente | Qué aporta | Cómo se marca |
|---|---|---|
| **Tu documento de contexto** (opcional, recomendado) | Intención: propósito, usuarios, roles, alcance, arquitectura, lo **planificado aunque aún no exista** | `[owner-provided]`, `[target]` |
| **El código** | Lo que realmente existe | `[verified fecha]` |

```
/devsecops:init docs/mi-contexto.md     # con tu documento (recomendado)
/devsecops:init                         # solo a partir del código
```

Qué hace `init`:
1. Crea `.devsecops/` con `PROJECT_CONTEXT.md`, `config.json` y `decisions.json` (desde las plantillas del kit).
2. Copia tu documento **tal cual** a `.devsecops/context/owner-context.md`. Los agentes no pueden modificarlo.
3. Ejecuta los escáneres para detectar el stack.
4. Explora el código: rutas, autenticación, datos, CI.
5. Te hace hasta 4 preguntas:
   - **Perfil de dominio:** fintech, salud, defensa…
   - **Exposición:** internet, red interna, aislado.
   - **Datos más sensibles** y el peor resultado posible si se exponen.
   - **Si se permite enviar el código al modelo.** Si la respuesta es no, solo correrán los escáneres.
6. Redacta `PROJECT_CONTEXT.md`, incluida la sección **13. Intención vs implementación**:
   - `NOT FOUND`: está documentado pero no existe en el código.
   - `DIFFERS`: se implementó distinto a lo diseñado.
   - `UNDOCUMENTED`: existe en el código pero no en tu intención.
7. Ofrece generar el perfil ASVS (ver [sección 4](#4-perfil-asvs)).

> Un control **planificado** se trata como **ausente** hasta que se verifica en el código. Lo **no documentado** se
> revisa como superficie de ataque.

### 2.2 Revisar `PROJECT_CONTEXT.md`

Es el archivo más importante. Revísalo y corrígelo; las secciones están en [`docs/CONFIGURACION.md`](docs/CONFIGURACION.md#project_contextmd).

Lo esencial:
- **§1 Perfil de dominio:** `fintech`, `defense-aerospace`, `health`, `media-streaming`, `saas-multitenant`, `ics-iot` o `ecommerce`. Activa el conocimiento del sector: atacantes, invariantes, abusos típicos y calibración de severidad.
- **§1 Exposición y "AI review constraints":** si el código **no** puede salir de tu máquina, escríbelo ahí.
- **§4 Comandos:** los comandos exactos de tests y lint. `/devsecops:fix` los usa.
- **§7 y §8 Flujos críticos e invariantes:** "lo que nunca debe pasar". Los revisores intentan romper cada uno.
- **§11 Nivel ASVS objetivo:** L1, L2 o L3.
- **§12 Preguntas abiertas:** reglas de negocio que el kit no debe inventar.

Si después cambias tu documento de contexto, cópialo de nuevo a `.devsecops/context/owner-context.md` y ejecuta
`/devsecops:init` otra vez: el kit pregunta si quieres refrescar el contexto conservando lo que editaste a mano.

---

## 3. Configurar el proyecto

### 3.1 `.devsecops/config.json`

Todo lo configurable de un proyecto está en este archivo; el kit no se toca. La referencia completa, clave por clave, está en
[`docs/CONFIGURACION.md`](docs/CONFIGURACION.md#configjson). Resumen:

| Bloque | Para qué | Por defecto |
|---|---|---|
| `project`, `exclude` | Nombre y carpetas que no se analizan | `node_modules`, `.venv`, `dist`… |
| `scanners` | Activar/desactivar cada escáner | Todos activos, salvo `codeql` |
| `codeql` | Lenguajes, suite y `license_ack` | Desactivado |
| `models` | Modelo de IA por etapa | `opus` en todas |
| `pipeline` | `max_loc`, `budget_per_step`, `verify_batch`, `timeout_minutes` | 3000 · 4 · 8 · 45 |
| `ssdf_params` | SLA del proyecto (días para corregir) | Sin definir |
| `dast` | Objetivos, autorización y ZAP | **Activo**, objetivo `http://127.0.0.1:8000` |
| `fail_on` | Severidad que bloquea el gate de CI | `high` |

Precedencia: **flags de línea de comandos > `config.json` > valores del kit**.

### 3.2 Permisos de Claude (`.claude/settings.json`)

Son el **control principal** sobre lo que puede hacer Claude en el proyecto: bloquean la lectura de secretos, los
comandos destructivos y la red, y permiten los scripts del kit. Copia la plantilla:

```bash
mkdir -p .claude
cp "$KIT/templates/settings.json" .claude/settings.json
```

Contenido y cómo ampliarlo: [`docs/CONFIGURACION.md`](docs/CONFIGURACION.md#claudesettingsjson). Además, el plugin trae un
**hook** (`guard.py`) que bloquea esas mismas acciones como segunda línea de defensa, aunque no copies la plantilla.

### 3.3 CODEOWNERS y control de versiones

```bash
cat "$KIT/templates/CODEOWNERS" >> .github/CODEOWNERS     # ajusta el equipo responsable
echo ".devsecops/out/" >> .gitignore
```

| Se versiona | No se versiona |
|---|---|
| `.devsecops/PROJECT_CONTEXT.md`, `context/`, `config.json`, `decisions.json`, `requirements/`, `history/` | `.devsecops/out/` |

Los archivos versionados cambian cómo se juzga el riesgo. Con CODEOWNERS, un pull request no puede modificarlos sin
revisión del responsable de seguridad.

### 3.4 ¿Y el `settings.py` de mi aplicación?

El kit **no** necesita que cambies la configuración de tu aplicación. Solo la consulta para dos cosas:
- **Puerto de la app** para DAST. En FastAPI suele estar en `settings.py` (por ejemplo, `app_port: int = 8471`). Copia ese puerto a `dast.targets[].url`.
- **Comandos de tests** para `PROJECT_CONTEXT.md` §4.

Los agentes sí **revisan** `settings.py` como parte del análisis (modo debug, CORS, secretos por defecto, cookies). Lo
que encuentren aparece como hallazgo; el kit nunca lo modifica salvo con `/devsecops:fix` y tu aprobación.

---

## 4. Perfil ASVS

El perfil define **qué requisitos de OWASP ASVS 5.0.0 debe cumplir este proyecto**, según su contexto y nivel. El kit
trae el texto oficial completo: 345 requisitos, verificado por hash.

```
/devsecops:asvs-profile                    # genera el perfil (L1/L2/L3 según PROJECT_CONTEXT §11)
/devsecops:asvs-profile import mi.md       # o importa uno hecho a mano (valida cada ID)
/devsecops:asvs-profile validate           # revisa errores y avisos
/devsecops:asvs-profile approve            # lo aprueba una persona: queda fijo
```

Resultado: `.devsecops/requirements/asvs-profile.md`, con una fila por requisito que indica estado, responsable y motivo.

| Estado | Significado | Qué hace el análisis |
|---|---|---|
| `applicable` | Exigible a esta arquitectura | Si el responsable es `BE` (backend), un agente lo verifica en el código. Si es FE, Infra, Doc o un proveedor, queda como evidencia manual |
| `delegated` | Lo ejecuta un proveedor (IdP, WAF/CDN) | Evidencia manual: configuración del proveedor |
| `conditional` | Aplica si se confirma una decisión pendiente | El agente comprueba en el código si la condición se cumple |
| `not_applicable` | La tecnología no existe | No se verifica |
| `needs_info` | Falta una respuesta | Queda como "no verificable" |

Reglas:
- **Revisa el perfil antes de aprobarlo.** Puedes editar el estado, el responsable y el motivo de cualquier fila.
- **Ante la duda, se incluye.** Se aplica por analogía cuando corresponde; por ejemplo, las agencias funcionan como particiones de datos para el requisito 8.4.1.
- **Si cambias `PROJECT_CONTEXT.md`,** `validate` avisa que el perfil puede estar desactualizado.
- **Para re-verificar solo ASVS:** `python "$KIT/scripts/pipeline.py" . --asvs-only`.

### 4.1 Estándares externos (PCI SSS / Secure SLC)

Los estándares con licencia propia o que solo aplican en un contexto (PCI SSC, regulación de un país) no forman parte
del kit: se instalan como **packs** en `devsecops/ExternalLibraries/<pack>/`. Esa carpeta está en `.gitignore` y nunca
se distribuye; su formato está en `devsecops/ExternalLibraries/README.md`. Un pack no afecta a ningún proyecto hasta
que ese proyecto crea su perfil.

Packs instalados: `pci-sss` (PCI Secure Software Standard v2.0: Core + módulos A–D) y `pci-sslc` (PCI Secure SLC v2.0).

**Instalar o actualizar un pack** (una vez, lo hace una persona):
```bash
# copia los .md a devsecops/ExternalLibraries/<pack>/ y crea pack.json (id, name, version, gates)
python devsecops/scripts/standards.py seal <pack>       # tras revisarlo: fija los hashes (MANIFEST.sha256)
python devsecops/scripts/standards.py library <pack>    # integridad y conteos por gate
python devsecops/scripts/standards.py packs             # lista los packs y su estado
```

**Por proyecto:**
```
/devsecops:standards-profile generate pci-sss    # pregunta los gates, genera y juzga el perfil
/devsecops:standards-profile validate pci-sss
/devsecops:standards-profile approve pci-sss     # lo aprueba una persona
/devsecops:standards-profile export pci-sss      # tras un análisis: CSV de evidencia manual para el GRC
```

- **Gates:** cada pack define preguntas de aplicabilidad. En `pci-sss`: `all` (Core, siempre), `account-data`
  (módulo A), `poi` (módulo B, terminales), `public` (módulo C, interfaz pública), `sdk` (módulo D). Los requisitos
  de un gate no elegido quedan `not_applicable` automáticamente y `validate` impide marcarlos de otra forma.
- **Qué se verifica en código:** solo filas `applicable`/`conditional` con responsable `BE` y que el pack marca como
  verificables en código (`code` = `yes` o `partial`). El resto sale como evidencia manual, con la evidencia que el
  estándar espera, lista para cargar en la herramienta GRC (CISO Assistant).
- **Resultado:** `.devsecops/requirements/<pack>-profile.md`, `out/std-<pack>.json` y una sección en `REPORT.md`/`report.html`.
- **Para re-verificar solo los packs:** `python "$KIT/scripts/pipeline.py" . --standards-only`.

#### 4.1.1 Solapamiento entre estándares (crosswalk)

Un mismo control suele aparecer en varios estándares (por ejemplo, gestión de claves en ASVS V11 y en PCI SSS SO08).
Regla del kit: **se verifica una vez en el código y el cumplimiento entre marcos lo consolida el GRC.**

1. **Tabla de equivalencias revisada por una persona:** `devsecops/ExternalLibraries/<pack>/crosswalk.json` (formato en
   `devsecops/ExternalLibraries/README.md`). Cada entrada dice cómo se relaciona un requisito del pack con uno de ASVS
   o de otro pack: `equal`, `subset` (el del pack está contenido en el otro), `superset` (es más amplio) o `intersect`.
   Se sella con el pack (`standards.py seal`); cualquier edición posterior detiene el pack hasta que se vuelva a revisar.
   ```bash
   python devsecops/scripts/standards.py crosswalk pci-sss   # valida el crosswalk y lista las pistas "Cross-standard" sin mapear
   ```
2. **Reutilización (`equal`):** el verificador del pack recibe el veredicto y la evidencia del requisito equivalente
   ya verificado en la misma ejecución y lo confirma en vez de buscar desde cero. Su veredicto sigue necesitando
   evidencia propia.
3. **Inferencia solo en los sentidos seguros** (para filas que el agente dejó "no verificable"): un PASS del otro
   estándar implica PASS si la relación es `equal`/`subset`; un FAIL implica FAIL si es `equal`/`superset`;
   `intersect` no implica nada. Lo inferido nunca alimenta otra inferencia, y las filas de evidencia manual no se tocan.
   Si el veredicto propio contradice al equivalente, **gana el más restrictivo (FAIL)** y el conflicto aparece en el reporte.
4. **Etiquetas en los hallazgos:** cada hallazgo lleva `standards: {"pci-sss": ["SO08-1.1"]}` además de `asvs`. El
   motor deriva estas etiquetas de las ASVS mediante el crosswalk (relaciones `equal`/`superset`). Un hallazgo abierto
   etiquetado hace FAIL al requisito en `std-<pack>.json`.
5. **Exportación al GRC:** CISO Assistant consolida entre marcos con su motor de mapeos.
   ```bash
   python devsecops/scripts/standards.py export pci-sss . --grc ciso   # out/std-pci-sss-ciso.csv
   python devsecops/scripts/asvs.py export . --grc ciso                # out/asvs-ciso.csv (ref_id V<id>)
   ```
   Se importa en CISO Assistant con *Data wizard → Compliance assessment* (columnas `ref_id`, `compliance_result`,
   `requirement_progress`, `observations`).
6. **Cargar los frameworks y el mapeo en CISO Assistant** (una vez, y de nuevo cada vez que cambie el pack o el crosswalk):
   ```bash
   python devsecops/scripts/standards.py ciso-library pci-sss    # ExternalLibraries/pci-sss/ciso/pci-sss.yaml + mapping-pci-sss-and-asvs-5.0.0.yaml
   python devsecops/scripts/standards.py ciso-library pci-sslc
   ```
   - En CISO Assistant, ve a *Catalog → Libraries*. OWASP ASVS 5.0.0 ya viene incluido: solo hay que cargarlo.
   - Sube y carga `pci-sss.yaml` y `pci-sslc.yaml`. Los gates del pack aparecen como *implementation groups*.
   - Al final, la librería de mapeo, que depende de las dos anteriores.
   - Los `ref_id` son los IDs del pack, así que los CSV de `--grc ciso` encajan directamente.
   - El mapeo trae dos conjuntos: PCI → ASVS, y `-revert` (ASVS → PCI, con la relación invertida). CISO propaga del
     origen al destino, así que el `-revert` es el que permite que una auditoría ASVS alimente la de PCI SSS.
   - Al regenerar tras un cambio, sube el número con `--version N` para que CISO lo trate como actualización.
   - Los YAML contienen el texto con licencia: quedan dentro de `ExternalLibraries/` (git-ignorado) y no se distribuyen.

---

### Cruce entre estándares

Si existe `.devsecops/standards/cross.json` (lo genera `Standar_align/cross.py build --project`), `pipeline.py` verifica una sola vez
los requisitos compartidos y reporta el resultado por norma: cada requisito cumple solo si pasan todas las comprobaciones que
lo citan. `--no-cross` lo ignora.

## 5. Activar y configurar DAST y ZAP

DAST prueba la aplicación **en ejecución**. Es gratuito, está **activo por defecto** y es **pasivo**: solo usa
GET, HEAD, OPTIONS y TRACE, sin enviar ataques. Qué revisa exactamente: [`docs/CONTROLES_DE_SEGURIDAD.md`](docs/CONTROLES_DE_SEGURIDAD.md#4-dastpy--pruebas-sobre-la-app-en-ejecución).

### 5.1 Paso a paso (objetivo local)

1. **Configura el puerto de tu app** en `.devsecops/config.json`:
   ```json
   "dast": {
     "enabled": true,
     "targets": [
       {"name": "local", "url": "http://127.0.0.1:8471", "environment": "local",
        "openapi": "/api/openapi.json", "paths": ["/", "/api/v1/catalogos"]}
     ]
   }
   ```
   - `paths`: rutas a revisar. Incluye al menos la raíz y una ruta de la API.
   - `openapi`: ruta del esquema OpenAPI, si existe.
2. **Levanta tu aplicación** en otra terminal (el kit no la inicia). Por ejemplo: `uvicorn app.main:app --port 8471`.
3. **Abre Docker Desktop** si quieres ZAP. ZAP viene activo; si Docker está cerrado, se omite y el análisis continúa.
4. **Ejecuta** el pipeline completo, o solo DAST:
   ```bash
   python "$KIT/scripts/pipeline.py" .          # incluye DAST
   python "$KIT/scripts/dast.py" .              # solo DAST → .devsecops/out/dast.json
   ```

### 5.2 Objetivo remoto (staging, por ejemplo detrás de Cloudflare)

¿Cuándo usar cada URL?

| URL | Qué prueba |
|---|---|
| **Local** (`http://127.0.0.1:<puerto>`) | La aplicación: cabeceras del framework, cookies, CORS, documentación expuesta, errores |
| **Staging pública (HTTPS)** | Lo que agrega el borde (Cloudflare, proxy, Worker): HSTS, versiones de TLS, caché, cabeceras inyectadas |

Lo ideal es configurar **las dos**. Los objetivos remotos exigen **autorización registrada**:

```json
"dast": {
  "enabled": true,
  "authorized_by": "Nombre Apellido — Responsable de seguridad",
  "authorized_on": "2026-11-11",
  "targets": [
    {"name": "local",   "url": "http://127.0.0.1:8471",          "environment": "local",   "paths": ["/", "/api/v1/catalogos"]},
    {"name": "staging", "url": "https://staging.midominio.com",   "environment": "staging", "paths": ["/", "/api/v1/catalogos"]}
  ],
  "allow_production": false
}
```

| Regla de seguridad | Detalle |
|---|---|
| Objetivos locales | Corren sin trámite (son tu máquina) |
| Objetivos remotos | Requieren `authorized_by` y `authorized_on` (fecha ISO). Sin ellos se rechazan |
| Producción (`"environment": "production"`) | Se rechaza salvo `"allow_production": true` con autorización explícita |
| ZAP en modo activo (`api`, `full`) | Nunca contra producción |
| App caída o Docker cerrado | Se registra en Cobertura y el análisis continúa |

### 5.3 Rutas autenticadas

Para revisar rutas que requieren sesión, define una variable de entorno con la cabecera. **Su valor nunca se escribe
en los reportes.**

```json
"dast": { "auth_header_env": "DAST_AUTH" }
```
```bash
export DAST_AUTH="Cookie: wos-session=<valor de una sesión de prueba>"
```

Usa siempre una cuenta de **prueba**, nunca credenciales reales de producción.

### 5.4 Opciones de ZAP

```json
"dast": { "zap": { "enabled": true, "mode": "baseline", "image": "ghcr.io/zaproxy/zaproxy:stable", "max_minutes": 10 } }
```

| `mode` | Tipo | Uso |
|---|---|---|
| `baseline` (por defecto) | Pasivo | Seguro para cualquier entorno autorizado |
| `api` | **Activo** (envía pruebas) usando el OpenAPI | Solo local o staging |
| `full` | **Activo** completo | Solo local o staging, con autorización |

En Windows, el kit traduce `localhost` y `127.0.0.1` a `host.docker.internal`, para que el contenedor de ZAP llegue a tu app.

### 5.5 Desactivar

```json
"dast": { "enabled": false }          // todo DAST
"dast": { "zap": { "enabled": false } } // solo ZAP
```
O, para una sola ejecución: `python "$KIT/scripts/pipeline.py" . --no-dast`.

---

## 6. Activar CodeQL (opcional)

CodeQL hace análisis de flujo de datos más profundo que semgrep. **Corre en local** sobre tus archivos y no sube nada.
Viene desactivado por la licencia:

- **Gratis** para código open source y para investigación académica.
- Para **otro código privado** requiere GitHub Advanced Security, que es de pago.

Pasos:
1. Instala el CLI: descarga el *CodeQL bundle* de `github.com/github/codeql-action/releases` y agrega la carpeta `codeql` al PATH.
2. Actívalo en `config.json`:
   ```json
   "scanners": { "codeql": true },
   "codeql": { "license_ack": "academic", "languages": [], "suite": "security-extended" }
   ```
   - `license_ack`: bajo qué caso lo usas (`open-source`, `academic` o `ghas`). Sin este campo, CodeQL no corre.
   - `languages`: vacío significa detección automática (python, javascript, java, csharp, go, ruby, cpp, swift).
   - `suite`: `security-extended` (por defecto) o `security-and-quality`.
3. Ejecuta el pipeline o `python "$KIT/scripts/scan.py" .`. La primera vez descarga los paquetes de consultas.

---

## 7. Controles SSDF / cadena de suministro y SLA

`ssdf.py` revisa **39 controles** del catálogo NIST SSDF y de tus notas de supply chain, **sin IA**. Lista completa:
[`docs/CONTROLES_DE_SEGURIDAD.md`](docs/CONTROLES_DE_SEGURIDAD.md#3-ssdfpy--controles-ssdf-y-de-cadena-de-suministro).

- Con `gh` autenticado, consulta además la configuración del repositorio en GitHub: protección de rama, secret scanning, releases, Dependabot…
- **Sin `gh`, o con `--no-api`,** esos controles quedan como "no verificable", sin inventar nada.

**SLA:** los plazos de corrección son **del proyecto**, los define tu organización. Mientras no existan, esas reglas
quedan como "no verificable".

```json
"ssdf_params": { "sla_days_critical": 7, "sla_days_high": 30, "triage_sla_days": 14 }
```

Ejecutar solo SSDF: `python "$KIT/scripts/ssdf.py" .` (agrega `--no-api` para usar solo los archivos del repositorio).

---

## 8. Ejecutar el análisis completo (pipeline)

```bash
cd <tu-proyecto>
export PATH="$HOME/Documents/0_DevSecOps/KIT_DevSecOps/.tools/Scripts:$PATH"
python "$KIT/scripts/pipeline.py" .
```

`[py]` es Python (0 tokens) e `[IA]` es un agente en un proceso corto que libera memoria al terminar. Los pasos `[IA]`
independientes (fragmentos de appsec y platform, lotes de ASVS, de cada pack y del verificador) se ejecutan **en
paralelo**, 4 a la vez (`pipeline.jobs`; usa `--jobs 1` en equipos con poca memoria). El script entrega a cada lote el texto de sus requisitos y su fila del
perfil; no hay que configurar nada.

```
[py] scan → [py] sbom → [py] ssdf → [py] dast → [py] plan → [IA] recon → [IA] appsec ×fragmento → [IA] platform
→ [IA] asvs ×capítulo → [IA] std-<pack> ×grupo → [py] prepare → [IA] verify → [py] finalize → [py] resumen → [py] asvs-score → [py] std-<pack>-score → [py] reportes
```

**Sin supervisión:** un paso que falla se reintenta una vez y no detiene a los demás de su grupo. Ante el límite de uso
de claude.ai, el pipeline espera hasta la hora de reinicio y continúa solo (hasta 6 h; un límite semanal no se espera).
Deja el equipo encendido y sin suspensión. Paralelizar **no reduce el consumo**: alcanza antes el límite.

**Si se interrumpe** (memoria, cierre del equipo, cuota), ejecuta **el mismo comando**: continúa desde lo que faltaba. El
progreso está en `.devsecops/out/state.json`.

| Flag | Efecto | Por defecto (`config.json`) |
|---|---|---|
| `--incremental` | Audita solo lo que cambió desde la última corrida completada (ver abajo) | — |
| `--fresh` | Empieza de cero, ignorando el progreso guardado. Las salidas anteriores de los agentes pasan a `.devsecops/out/parts-<fecha>/` | — |
| `--max-loc N` | Líneas de código por fragmento de revisión | `pipeline.max_loc` (3000) |
| `--budget N` | Tope por paso de IA, en USD equivalentes | `pipeline.budget_per_step` (4) |
| `--verify-batch N` | Hallazgos por lote del verificador | `pipeline.verify_batch` (8) |
| `--timeout N` | Minutos máximos por paso de IA | `pipeline.timeout_minutes` (45) |
| `--jobs N` | Pasos de IA en paralelo | `pipeline.jobs` (4) |
| `--verify-scope high\|all` | Hallazgos que revisa el verificador: solo alto y crítico, o todos | `pipeline.verify_scope` (`high`) |
| `--max-wait-hours N` | Espera máxima por el límite de uso; `0` detiene la corrida | `pipeline.limit_wait_hours` (6) |
| `--model-review M` | Modelo para recon, revisores, ASVS y packs externos | `models.*` (opus) |
| `--model-verify M` | Modelo para el verificador | `models.verify_*` (opus) |
| `--asvs-only` | Solo re-verifica el perfil ASVS y regenera los reportes | — |
| `--no-asvs` | Omite la verificación ASVS | — |
| `--standards-only` | Solo re-verifica los perfiles de packs externos (PCI SSS/SLC) y regenera los reportes | — |
| `--no-standards` | Omite los packs externos aunque el proyecto tenga perfiles | — |
| `--no-dast` | Omite DAST (y ZAP) | — |
| `--no-api` | SSDF sin la API de GitHub | — |
| `--llm-summary` | Resumen ejecutivo redactado por IA (por defecto lo arma Python) | — |
| `--dry-run` | Muestra el plan sin ejecutar nada | — |

### Repetir una auditoría: modo incremental

```bash
python "$KIT/scripts/pipeline.py" . --incremental
```

Necesita **una corrida completada antes** con esta versión (deja `.devsecops/out/baseline.json`). Compara la huella de cada
archivo, así que incluye cambios sin commit.

| Qué | Cuando cambió algo |
|---|---|
| Revisión de código (appsec) | Solo los archivos cambiados (y los problemas que causen en otros) |
| Platform | Solo si cambió CI, infraestructura, configuración o dependencias |
| Recon | Se reutiliza `inventory.md` |
| Requisito ASVS o de pack: nada relevante cambió, o es un FAIL cuyo código sigue igual | Se reutiliza **sin IA** (`source: carried`) |
| Requisito: cambió otro código de producción | Re-revisión corta, en lotes de 25: el agente responde `UNCHANGED` o da un veredicto nuevo |
| Requisito: cambió su evidencia, su texto, el perfil, `PROJECT_CONTEXT` o el agente | Verificación completa |

- Sin cambios, no lanza ningún agente. Si cambió más del 40 % de los archivos, hace una corrida completa.
- Documentación, imágenes y tests no invalidan veredictos.
- **Límite:** un FAIL reutilizado puede haberse corregido desde otro archivo (por ejemplo, un middleware nuevo). Haz una
  corrida completa (sin `--incremental`) antes de cada release.

---

## 9. Comandos interactivos (dentro de Claude Code)

| Comando | Argumentos | Qué hace |
|---|---|---|
| `/devsecops:init` | `[contexto.md] [nombre]` | Prepara el proyecto (ver [§2](#2-preparar-un-proyecto)) |
| `/devsecops:asvs-profile` | `generate` · `import <archivo>` · `validate` · `approve` | Perfil ASVS (ver [§4](#4-perfil-asvs)) |
| `/devsecops:standards-profile` | `packs` · `generate <pack>` · `validate <pack>` · `approve <pack>` · `export <pack>` | Perfil de un pack externo (ver [§4.1](#41-estándares-externos-pci-sss--secure-slc)) |
| `/devsecops:assess` | `[full \| ruta,ruta]` | Análisis completo en una sola sesión. Para repos pequeños; en proyectos reales usa el pipeline |
| `/devsecops:review` | `<ruta(s) \| funcionalidad \| changes>` | Revisión rápida y económica. `changes` = lo modificado en git. Los hallazgos fuera del alcance se conservan |
| `/devsecops:threat-model` | `<funcionalidad \| sistema>` | Modelo de amenazas (STRIDE + abusos del dominio) con diagrama, controles existentes con evidencia, requisitos y casos de prueba |
| `/devsecops:fix` | `DSO-###` | Corrige un hallazgo: muestra el plan, escribe la prueba primero, aplica un cambio mínimo y ejecuta tests y escáneres |
| `/devsecops:report` | `status` · `gate` · `accept DSO-###` · `false-positive DSO-###` | Estado, gate de CI y decisiones de riesgo |

---

## 10. Scripts individuales (sin IA)

Todos se ejecutan desde la carpeta del proyecto, con `python "$KIT/scripts/<script>" ...`. No consumen tokens.

| Script | Comando | Salida |
|---|---|---|
| `scan.py` | `scan.py . [--keep-intermediate]` | `out/candidates.json`, `out/scan-summary.json` |
| `sbom.py` | `sbom.py . [--native]` (`--native` ignora syft aunque esté instalado) | `out/sbom.cdx.json` |
| `ssdf.py` | `ssdf.py . [--no-api]` · `ssdf.py compile` (tras editar el catálogo YAML) | `out/ssdf-report.json`, `out/ssdf.json` |
| `dast.py` | `dast.py .` | `out/dast.json`, `out/dast-candidates.json` |
| `plan.py` | `plan.py . [--max-loc N] [--changed-since <rama>]` | `out/shards.json` |
| `asvs.py` | `library` · `list [--level L2] [--ids a,b] [--chapter V8] [--json]` · `skeleton . --level L2 [--force]` · `validate .` · `import <archivo> . --level L2` · `compare <a> <b>` · `approve . --by "<nombre>"` · `plan .` · `score .` · `export . --grc ciso` | `requirements/asvs-profile.md`, `out/asvs-plan.json`, `out/asvs.json`, `out/asvs-ciso.csv` |
| `standards.py` | `packs` · `seal <pack>` · `library <pack>` · `list <pack> [--ids a,b] [--gate g] [--json]` · `skeleton <pack> . --gates g1,g2 [--force]` · `validate <pack> .` · `approve <pack> . --by "<nombre>"` · `plan <pack> .` · `score <pack> .` · `export <pack> . [--grc ciso]` · `crosswalk <pack>` · `ciso-library <pack> [--out dir] [--version N]` | `requirements/<pack>-profile.md`, `out/std-<pack>-plan.json`, `out/std-<pack>.json`, `out/std-<pack>-evidence.csv`, `out/std-<pack>-ciso.csv` |
| `findings.py` | `prepare . [--scope full\|ruta,ruta]` · `finalize .` · `render .` · `gate . [--fail-on high] [--strict]` | `out/draft.json`, `out/findings.json`, reportes, `history/` |
| `pipeline.py` | Ver [§8](#8-ejecutar-el-análisis-completo-pipeline) | Todo lo anterior |
| `guard.py`, `trace.py` | Hooks automáticos del plugin (no se ejecutan a mano) | Bloqueos y registro de lecturas |

Ejemplos útiles:
```bash
python "$KIT/scripts/asvs.py" list --ids 8.2.2,15.3.4          # texto oficial de requisitos ASVS
python "$KIT/scripts/plan.py" . --changed-since origin/develop  # qué revisar en los cambios de una rama
python "$KIT/scripts/findings.py" gate . --fail-on medium       # gate más estricto
```

---

## 11. Flujo completo de ejemplo

```bash
# ── Una vez en tu máquina ──────────────────────────────────────────────────
claude plugin marketplace add $HOME\Documents\0_DevSecOps\KIT_DevSecOps
claude plugin install devsecops@devsecops-local
gh auth login
KIT="$HOME/Documents/0_DevSecOps/KIT_DevSecOps/devsecops"
export PATH="$HOME/Documents/0_DevSecOps/KIT_DevSecOps/.tools/Scripts:$PATH"

# ── Una vez por proyecto ───────────────────────────────────────────────────
cd <proyecto> && claude
  /devsecops:init docs/contexto.md         # 1. contexto (intención + código)
  #   → revisa .devsecops/PROJECT_CONTEXT.md
  /devsecops:asvs-profile                  # 2. perfil ASVS
  #   → revisa .devsecops/requirements/asvs-profile.md
  /devsecops:asvs-profile approve          # 3. apruébalo
  #   → edita .devsecops/config.json: dast.targets (puerto), ssdf_params (SLA), codeql si aplica
cp "$KIT/templates/settings.json" .claude/settings.json      # 4. permisos de Claude
echo ".devsecops/out/" >> .gitignore

# ── Análisis completo ──────────────────────────────────────────────────────
uvicorn app.main:app --port 8471 &       # 5. levanta la app (para DAST); abre Docker Desktop (para ZAP)
python "$KIT/scripts/pipeline.py" .      # 6. análisis (si se corta, repite el comando)
start .devsecops/out/report.html         # 7. revisa el reporte

# ── Día a día (Claude Code) ────────────────────────────────────────────────
  /devsecops:review changes                # antes de cada PR
  /devsecops:threat-model "transferencias" # al diseñar algo nuevo
  /devsecops:fix DSO-012                   # corregir un hallazgo
  /devsecops:report accept DSO-007         # aceptar un riesgo (dueño, motivo, vencimiento)

# ── CI (sin IA) ────────────────────────────────────────────────────────────
python "$KIT/scripts/scan.py" . && python "$KIT/scripts/ssdf.py" .
python "$KIT/scripts/findings.py" gate . --fail-on high --strict

# ── Periódicamente ─────────────────────────────────────────────────────────
python "$KIT/scripts/pipeline.py" . --fresh       # por release
python "$KIT/scripts/pipeline.py" . --asvs-only   # tras cambiar el perfil ASVS
```

---

## 12. Leer los resultados y decidir

Todo queda en `<proyecto>/.devsecops/out/`:

| Archivo | Contenido |
|---|---|
| `report.html` | Tablero: indicadores, filtros por severidad, evidencia y corrección de cada hallazgo, postura SSDF y ASVS, cobertura |
| `REPORT.md` | Lo mismo en texto: resumen → plan de remediación → postura SSDF → postura ASVS → cobertura → hallazgos → preguntas abiertas → anexos |
| `findings.json` | Fuente de verdad: IDs `DSO-###` estables, estado, tendencia (nuevo / persistente / sin confirmar / resuelto), manifiesto de la ejecución |
| `findings.sarif` | Para importar en el IDE o en code scanning |
| `ssdf-report.json` / `ssdf.json` | Veredicto por control SSDF ("N de M pasaron"), con evidencia |
| `asvs.json` | Veredicto por requisito ASVS, con el texto oficial y la evidencia |
| `std-<pack>.json` · `std-<pack>-evidence.csv` · `std-<pack>-ciso.csv` · `asvs-ciso.csv` | Veredicto por requisito de cada pack externo · evidencia manual para el GRC · importación de auditoría para CISO Assistant |
| `dast.json` | Resultados de las pruebas en ejecución, por objetivo |
| `sbom.cdx.json` | Inventario de dependencias (CycloneDX 1.5) |
| `state.json` | Progreso, costo y errores de cada paso |

**Tendencias:**
- **resuelto:** solo cuando el código vulnerable ya **no existe**.
- **sin confirmar:** la IA no lo volvió a reportar, pero el código sigue igual.
- **arrastrado:** quedó fuera del alcance de una revisión parcial.

**Decisiones humanas:**
```
/devsecops:report accept DSO-007          # riesgo aceptado: dueño, motivo, vencimiento (máximo 12 meses)
/devsecops:report false-positive DSO-009  # falso positivo: dueño, motivo, vencimiento
```
Quedan en `decisions.json`. Al vencer, el hallazgo se reabre solo. Los secretos y los CVEs de dependencias **solo**
se pueden cerrar así: la IA no puede descartarlos.

---

## 13. Integración con CI

En CI, lo recomendado es usar solo los pasos sin IA. Son deterministas y no consumen tokens:

```yaml
- run: python devsecops/scripts/scan.py .
- run: python devsecops/scripts/ssdf.py . --no-api
- run: python devsecops/scripts/findings.py gate . --fail-on high --strict
```
- **`gate`** devuelve exit 1 si hay hallazgos abiertos con severidad igual o mayor a `--fail-on`.
- **`--strict`** además falla con advertencias: escáneres desactivados, o cambios en archivos que solo deben tocar personas.
- **Para usar la IA en CI**, que sea solo en ramas de confianza. Nunca en PRs de forks con secretos disponibles:
  ```bash
  claude -p "/devsecops:review changes" --plugin-dir ./devsecops --permission-mode dontAsk \
    --allowedTools "Read,Grep,Glob,Write,Agent,Bash(python *)" --max-budget-usd 5
  ```

---

## 14. Mantener el kit

```bash
cd $HOME/Documents/0_DevSecOps/KIT_DevSecOps
claude plugin validate ./devsecops                  # estructura del plugin
python -m unittest discover -s tests -v             # pruebas de regresión del kit
python tests/benchmark/score.py <copia-de-vulnbank> # precisión y recall contra el benchmark
python devsecops/scripts/ssdf.py compile            # tras editar references/ssdf/rules/ssdf-1.1.yaml (requiere pyyaml)
python devsecops/scripts/asvs.py library            # integridad de la librería ASVS
python devsecops/scripts/standards.py packs          # integridad de los packs externos (ExternalLibraries/)
```

- **Nuevo perfil de dominio:** copia uno de `devsecops/references/domains/`, mantén sus 7 secciones y decláralo en `PROJECT_CONTEXT.md` §1.
- **Nunca edites** `references/asvs/5.0.0/`. Es el texto oficial y está protegido por hash.
- **Packs externos:** nunca se versionan (`.gitignore`). Si actualizas uno, revísalo y vuelve a sellarlo con `standards.py seal`; los perfiles existentes avisarán que el pack cambió.
- **Estructura:** `0_DevSecOps/KIT_DevSecOps/` (este kit) y `0_DevSecOps/CISO_Assistant/` (GRC para procesos y evidencia).

---

## 15. Costos y cuota

- **El `cost` que reporta cada paso** (en `state.json`) es una **estimación a precio de API**, no un cobro.
- **Con sesión de claude.ai** (Pro/Max): consume la **cuota del plan**. Solo pagas si tienes *uso adicional* y superas el límite.
- **Con `ANTHROPIC_API_KEY`:** se factura ese consumo.
- **Referencia:** un proyecto de unas 12k líneas cuesta 4–5 USD equivalentes por análisis completo, más unos 0.3 por capítulo ASVS. Una revisión de un cambio cuesta 0.5–3. Los pasos `[py]` no consumen nada.
- **Para ahorrar cuota,** cambia algunas etapas a `sonnet` en `config.json` → `models`. Por ejemplo, `"verify_other": "sonnet"`.

---

## 16. Problemas comunes

| Síntoma | Causa / solución |
|---|---|
| `tools missing: gitleaks…` | Instala el escáner ([§1.2](#12-instalar-los-escáneres)) o acepta la brecha |
| DAST: `local=unreachable` | La app no está levantada o el puerto en `dast.targets` es incorrecto |
| ZAP: `not run … Docker` | Abre Docker Desktop |
| DAST remoto rechazado | Falta `authorized_by` o `authorized_on`, o el objetivo es producción |
| SSDF: muchos "no verificable" | `gh` no está instalado o autenticado (`gh auth login`), o usaste `--no-api` |
| SLA "no verificable" | Define `ssdf_params` en `config.json` |
| CodeQL omitido | Falta `"codeql": true` en `scanners`, `license_ack` o el CLI |
| Paso del pipeline fallido | Revisa `state.json` y repite el mismo comando |
| Proceso detenido por memoria | Baja `--jobs` (a 1) y, si persiste, `--max-loc` |
| "permission denied" al ejecutar python | Permite `Bash(python *)` y `PowerShell(python *)` |
| Hallazgo rechazado (`snippet_mismatch`) | La IA citó mal el código: es el control antialucinaciones funcionando |
| "PROJECT_CONTEXT changed since this profile…" | Revisa o regenera el perfil ASVS |
| `asvs.py`: "integrity check failed" | Alguien editó `references/asvs/5.0.0/`; restaura los archivos originales |
| `standards.py`: "integrity check failed" | Un archivo del pack (incluido `crosswalk.json`) cambió o se agregó sin sellar; revísalo y ejecuta `standards.py seal <pack>` |
| `standards.py seal`: "crosswalk.json has errors" | Un mapeo apunta a un ID inexistente o usa un `rel` inválido; `standards.py crosswalk <pack>` lista cada error |
| "the pack changed since this profile was generated" | Se actualizó el pack; revisa los requisitos nuevos o cambiados del perfil |
