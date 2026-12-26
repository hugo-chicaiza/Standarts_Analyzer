# Referencia de configuración

Todos los archivos que puedes ajustar por proyecto, campo por campo. Las plantillas están en `devsecops/templates/`.

| Archivo (en el proyecto) | Lo edita | Propósito |
|---|---|---|
| [`.devsecops/config.json`](#configjson) | Tú | Parámetros técnicos: escáneres, modelos, pipeline, SLA, DAST, CodeQL |
| [`.devsecops/PROJECT_CONTEXT.md`](#project_contextmd) | `init` + tú | Qué protege el sistema y cómo juzgar el riesgo |
| [`.devsecops/context/owner-context.md`](#owner-contextmd) | Tú | Tu documento de intención, sin cambios |
| [`.devsecops/requirements/asvs-profile.md`](#asvs-profilemd) | `asvs-profile` + tú | Requisitos ASVS del proyecto |
| [`.devsecops/requirements/<pack>-profile.md`](#pack-profilemd-packs-externos) | `standards-profile` + tú | Requisitos de un pack externo (PCI SSS/SLC), opcional |
| [`devsecops/ExternalLibraries/<pack>/pack.json`](#packjson-en-el-kit) (en el kit) | Tú | Definición de un pack externo y sus gates |
| [`.devsecops/decisions.json`](#decisionsjson) | `/devsecops:report` | Riesgos aceptados y falsos positivos |
| [`.claude/settings.json`](#claudesettingsjson) | Tú (desde la plantilla) | Permisos de Claude en el proyecto |
| [`CODEOWNERS`](#codeowners) | Tú | Revisión obligatoria de los archivos de `.devsecops/` |

---

## config.json

```json
{
  "project": "mi-proyecto",
  "exclude": ["node_modules", ".venv", "dist", "build", "generated/proto"],
  "scanners": { "gitleaks": true, "semgrep": true, "bandit": true, "pip-audit": true, "npm-audit": true,
                "osv-scanner": true, "trivy": true, "builtin-secrets": true, "codeql": false },
  "semgrep_configs": ["p/default"],
  "codeql": { "languages": [], "suite": "security-extended", "license_ack": "" },
  "max_candidates": 400,
  "fail_on": "high",
  "models": { "recon": "opus", "review": "opus", "asvs": "opus", "standards": "opus", "verify_high": "opus", "verify_other": "opus", "summary": "opus" },
  "pipeline": { "max_loc": 3000, "budget_per_step": 4, "verify_batch": 8, "timeout_minutes": 45, "jobs": 4, "retries": 1, "limit_wait_hours": 6, "verify_scope": "high" },
  "ssdf_params": { "sla_days_critical": null, "sla_days_high": null, "triage_sla_days": null },
  "dast": {
    "enabled": true,
    "targets": [{ "name": "local", "url": "http://127.0.0.1:8000", "environment": "local",
                  "openapi": "/openapi.json", "paths": ["/", "/api/v1/"] }],
    "authorized_by": "", "authorized_on": "", "allow_production": false,
    "zap": { "enabled": true, "mode": "baseline", "image": "ghcr.io/zaproxy/zaproxy:stable", "max_minutes": 10 },
    "auth_header_env": "", "request_timeout_seconds": 10
  }
}
```

| Clave | Tipo | Por defecto | Significado |
|---|---|---|---|
| `project` | texto | carpeta | Nombre en los reportes |
| `exclude` | lista | `node_modules`, `.venv`, `venv`, `dist`, `build`, `.git`, `.devsecops`, `__pycache__`, `coverage`, `.next`, `vendor`, `.terraform`… | Carpetas que no se analizan. Un nombre suelto excluye esa carpeta a cualquier profundidad; una ruta con `/` excluye esa ruta. Siempre se suman a las del kit |
| `scanners.<nombre>` | bool | `true` (`codeql`: `false`) | `false` desactiva el escáner. Desactivar `builtin-secrets` o `gitleaks` genera una advertencia (y hace fallar `gate --strict`) |
| `semgrep_configs` | lista | `["p/default"]` | Reglas de semgrep (*rulesets* de su registro o rutas locales) |
| `codeql.license_ack` | texto | `""` | `open-source`, `academic` o `ghas`. Sin este campo, CodeQL no corre |
| `codeql.languages` | lista | `[]` (automático) | `python`, `javascript`, `java`, `csharp`, `go`, `ruby`, `cpp`, `swift` |
| `codeql.suite` | texto | `security-extended` | Suite de consultas |
| `max_candidates` | número | 400 (mínimo 50) | Tope de candidatos; los altos y críticos nunca se truncan |
| `fail_on` | severidad | `high` | Umbral de `findings.py gate` |
| `models.recon` / `review` / `asvs` | modelo | `opus` | Modelo de recon, de los revisores AppSec y plataforma, y del verificador ASVS |
| `models.standards` | modelo | igual que `models.asvs` | Modelo del verificador de packs externos (`standards-verifier`) |
| `models.verify_high` / `verify_other` | modelo | `opus` | Verificador para hallazgos alto/crítico / para el resto |
| `models.summary` | modelo | `opus` | Solo con `--llm-summary` |
| `pipeline.max_loc` | número | 3000 | Líneas por fragmento de revisión (menos = más fragmentos, mayor profundidad) |
| `pipeline.budget_per_step` | número | 4 | Tope por paso de IA, en USD equivalentes |
| `pipeline.verify_batch` | número | 8 | Hallazgos por lote del verificador |
| `pipeline.timeout_minutes` | número | 45 | Tiempo máximo por paso de IA |
| `pipeline.jobs` | número | 4 | Pasos de IA en paralelo (1 = en serie) |
| `pipeline.retries` | número | 1 | Reintentos de un paso fallido (no se reintenta un tope de presupuesto) |
| `pipeline.limit_wait_hours` | horas | 6 | Espera máxima al reinicio del límite de uso; `0` = no esperar |
| `pipeline.verify_scope` | `high` / `all` | `high` | Con `high`, los hallazgos medio/bajo/info no pasan por el verificador y quedan marcados como no revisados (`verify_other` solo se usa con `all`) |
| `ssdf_params.*` | días o `null` | `null` | SLA del proyecto. `null` = "no verificable" (nunca se inventa) |
| `dast.enabled` | bool | `true` | DAST (y ZAP) activos |
| `dast.targets[]` | lista | local:8000 | `name`, `url`, `environment` (`local`/`dev`/`test`/`staging`/`production`), `openapi` (ruta del esquema), `paths` (rutas a revisar) |
| `dast.authorized_by` / `authorized_on` | texto / fecha ISO | `""` | Obligatorios para objetivos **remotos** |
| `dast.allow_production` | bool | `false` | Permite objetivos de producción (con autorización explícita) |
| `dast.zap.enabled` / `mode` / `image` / `max_minutes` | — | `true` / `baseline` / `ghcr.io/zaproxy/zaproxy:stable` / 10 | ZAP en Docker. `api` y `full` son activos |
| `dast.auth_header_env` | texto | `""` | Variable de entorno con la cabecera de sesión de prueba (por ejemplo, `Cookie: …`). Nunca se guarda en los reportes |
| `dast.request_timeout_seconds` | número | 10 | Tiempo máximo por petición |

Precedencia: **flags de `pipeline.py` > `config.json` > valores del kit**.

El modo incremental se activa con `--incremental` (no tiene clave de configuración). Usa los mismos `exclude` de los
escáneres para comparar archivos.

---

## PROJECT_CONTEXT.md

Lo redacta `/devsecops:init` y lo completas tú. Etiquetas de cada dato:
- `[verified fecha]`: visto en el código.
- `[owner-provided]`: de tu documento.
- `[owner-confirmed fecha]`: respondido por ti.
- `[target]`: planificado.
- `[assumed]`: no confirmado.

| Sección | Contenido | Para qué la usa el kit |
|---|---|---|
| 1. Identidad y dominio | Propósito, **perfil(es) de dominio**, regulación, exposición, criticidad, restricciones para el uso de IA | Severidad; activa los conocimientos del sector; decide si se puede usar IA |
| 2. Modelo de adversario | Quién ataca y desde dónde | Prioridad de las revisiones |
| 3. Stack y estructura | Tecnologías y rutas | Orientación de los agentes |
| 4. Comandos | Instalar, tests, lint | `/devsecops:fix` los ejecuta tal cual |
| 5. Activos críticos y clasificación | Datos sensibles y dónde viven | Severidad e impacto |
| 6. Actores, roles, fronteras de confianza | Roles, fronteras y segregación de funciones | Revisión de autorización |
| 7. Flujos críticos | "Lo que nunca debe pasar" por flujo | Los revisores intentan romperlos |
| 8. Invariantes | Reglas de negocio que siempre deben cumplirse | Ídem |
| 9. Ajustes de severidad | Diferencias respecto al perfil de dominio | Calibración |
| 10. Integraciones | Sistemas externos y su autenticación | SSRF, secretos, confianza |
| 11. Requisitos y restricciones | Nivel ASVS objetivo, limitaciones del entorno | Perfil ASVS |
| 12. Preguntas abiertas | Reglas que nadie definió todavía | El kit no las inventa |
| 13. Intención vs implementación | `NOT FOUND` / `DIFFERS` / `UNDOCUMENTED` | Los controles planificados cuentan como ausentes; lo no documentado es superficie de ataque |

---

## owner-context.md

Tu documento de intención, escrito con tus palabras: qué es el sistema, para quién, roles, alcance, arquitectura y
planes. `/devsecops:init <archivo>` lo copia **tal cual**, y los agentes no pueden modificarlo. Si lo actualizas,
vuelve a copiarlo y ejecuta `/devsecops:init` para refrescar `PROJECT_CONTEXT.md`.

---

## asvs-profile.md

```markdown
- **target_level**: L2
- **dictionary**: OWASP ASVS 5.0.0 (manifest …)
- **project_context_sha256**: …          ← detecta si PROJECT_CONTEXT cambió
- **approved_by**: Nombre — rol           ← lo completa `approve`
- **approved_on**: 2026-11-11

| id | level | status | owner | reason |
|---|---|---|---|---|
| 8.2.2 | L1 | applicable | BE | /cuentas/{id}: verificar agencia y propiedad |
```

- **`status`:** `applicable`, `delegated`, `conditional`, `not_applicable` o `needs_info`.
- **`owner`:** `BE`, `FE`, `Infra`, `Doc` o el nombre de un proveedor. Solo las filas con `BE` se verifican en el código.
- **Al editarlo:** ejecuta `asvs.py validate`, que rechaza IDs inventados, niveles incorrectos y requisitos faltantes.

## <pack>-profile.md (packs externos)

```markdown
- **pack**: pci-sss
- **dictionary**: PCI Secure Software Standard v2.0 (January 2026) (manifest …)   ← detecta si el pack cambió
- **gates**: all, public, account-data                                            ← respuestas a las preguntas del pack
- **project_context_sha256**: …
- **approved_by**: Nombre — rol
- **approved_on**: 2026-11-17

| id | gate | code | status | owner | reason |
|---|---|---|---|---|---|
| 5-3.1 | all | yes | applicable | BE | errores de la API: no exponer trazas |
| B2-1 | poi | yes | not_applicable |  | gate 'poi' not selected (...) |
```

- **`gate` y `code`** los escribe el script desde el pack; no se editan (`validate` rechaza un gate distinto).
- **`status` / `owner` / `reason`:** igual que en ASVS. Solo `BE` con `code` = `yes`/`partial` se verifica en el código.
- **Cambiar los gates:** regenera con `standards.py skeleton <pack> . --gates ... --force` (descarta las ediciones).

## pack.json (en el kit)

`devsecops/ExternalLibraries/<pack>/pack.json` — carpeta ignorada por git; formato completo en `ExternalLibraries/README.md`.

| Clave | Tipo | Obligatoria | Uso |
|---|---|---|---|
| `id` | texto | sí | Igual al nombre de la carpeta (`[a-z0-9-]`) |
| `name` / `version` | texto | `name` recomendado | Aparecen en el perfil y en los reportes |
| `owner` / `license` | texto | no | Recordatorio de la licencia del texto |
| `gates` | objeto | sí, con `all` | Gate → pregunta de aplicabilidad. Los requisitos usan `software_type_gate` (frontmatter) o `software-type=[...]` |

Tras crear o editar un pack: `standards.py seal <pack>` (escribe `MANIFEST.sha256`). Sin sello, el pack no se usa.

---

## decisions.json

```json
[
  {"id": "DSO-007", "fingerprint": "a1b2c3d4e5f6a7b8", "status": "accepted",
   "owner": "Nombre — CISO", "reason": "WAF compensa; ticket SEC-42", "expires": "2027-03-01", "recorded": "2026-11-11"}
]
```

Para que una decisión sea válida:
- `status` es `accepted` o `false-positive`;
- tiene `owner` y `reason` (de al menos 10 caracteres);
- `expires` es una fecha ISO de **máximo 12 meses**;
- `fingerprint` coincide con el del hallazgo.

Las decisiones inválidas se ignoran y se avisa. Al vencer, el hallazgo se reabre.

---

## .claude/settings.json

Copia `devsecops/templates/settings.json` a `.claude/settings.json` en el proyecto. Contiene:
- **Bloqueo de lectura:** `.env*`, `*.pem`, `*.key`, `*.pfx`, `*.tfvars`, `*.tfstate`, `id_rsa*`, `.npmrc`, `.git-credentials`, `credentials*`, `~/.aws`, `~/.ssh`, `~/.kube`…
- **Comandos bloqueados:** `rm -rf`, `git push --force`, `git reset --hard`, `git clean`, `curl`, `wget`, `scp`, `ssh`, `terraform apply/destroy`, `kubectl delete/apply`, `helm`.
- **Herramienta bloqueada:** `WebFetch`.
- **Permitidos:** los scripts del kit (`python …/scan.py`, `findings.py`…).

Para agregar reglas propias, añade entradas a `permissions.deny` o `permissions.allow` con la sintaxis de Claude Code
(por ejemplo, `"Bash(docker push *)"`). El hook `guard.py` del plugin aplica protecciones equivalentes aunque no copies este archivo.

---

## CODEOWNERS

`devsecops/templates/CODEOWNERS` exige que el responsable de seguridad revise los cambios en `PROJECT_CONTEXT.md`,
`decisions.json`, `config.json`, `history/` y `.claude/`. Esos archivos pueden bajar la severidad de un hallazgo, así
que un pull request no debe poder cambiarlos sin revisión.

---

## Otros

- **`CLAUDE.snippet.md`:** reglas de codificación segura (unas 150 líneas de tokens) para pegar en el `CLAUDE.md` del proyecto, si quieres que se apliquen siempre mientras programas.
- **Variables de entorno:** `PATH` con `.tools/Scripts` (escáneres); `dast.auth_header_env` (sesión de prueba para DAST); `ANTHROPIC_API_KEY` solo si usas la API en lugar de la suscripción.
