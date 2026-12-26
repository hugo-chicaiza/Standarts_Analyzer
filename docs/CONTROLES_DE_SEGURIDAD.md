# Controles de seguridad incluidos

Qué revisa exactamente cada componente del kit. El formato es **"ejecutas X → revisa A, B, C"**. La columna
**Tipo** indica si lo hace Python de forma determinista (`[py]`, 0 tokens) o un agente de IA (`[IA]`).

| # | Componente | Tipo | Se ejecuta con |
|---|---|---|---|
| 1 | `scan.py` — escáneres de código, secretos y dependencias | [py] | `scan.py .` o el pipeline |
| 2 | `sbom.py` — inventario de dependencias | [py] | `sbom.py .` o el pipeline |
| 3 | `ssdf.py` — controles SSDF y de cadena de suministro | [py] | `ssdf.py .` o el pipeline |
| 4 | `dast.py` — pruebas sobre la app en ejecución (+ ZAP) | [py] | `dast.py .` o el pipeline |
| 5 | Agentes de revisión (recon, appsec, platform) | [IA] | pipeline, `/devsecops:assess`, `/devsecops:review` |
| 6 | `asvs.py` + `asvs-verifier` — requisitos OWASP ASVS 5.0 | [py] + [IA] | `/devsecops:asvs-profile` y el pipeline |
| 6.1 | `standards.py` + `standards-verifier` — packs externos (PCI SSS, PCI Secure SLC) | [py] + [IA] | `/devsecops:standards-profile` y el pipeline |
| 7 | `findings.py` + `verifier` — control de calidad de hallazgos | [py] + [IA] | pipeline |
| 8 | `guard.py` — protecciones durante la ejecución | [py] | automático (hook del plugin) |
| 9 | Perfiles de dominio | — | declarados en `PROJECT_CONTEXT.md` |

Al final: [mapa a estándares](#10-mapa-a-estándares).

---

## 1. `scan.py` — escáneres de código, secretos y dependencias

`python scan.py .` ejecuta todos los escáneres instalados y aplicables al stack detectado, y unifica sus resultados en
`candidates.json`. Un candidato no es todavía un hallazgo: luego lo confirma o lo descarta un revisor.

### 1.1 Escáneres base

| Escáner | Revisa | Se activa si |
|---|---|---|
| **builtin-secrets** (propio, sin instalación) | Secretos en el código: 15 reglas (ver 1.2) | Siempre |
| **gitleaks** | Secretos en el árbol de trabajo **y en todo el historial de git** | Instalado |
| **semgrep** (`p/default`) | SAST multilenguaje: inyección SQL y de comandos, XSS, deserialización insegura, criptografía débil, configuraciones peligrosas, GitHub Actions | Instalado |
| **bandit** | SAST para Python: `subprocess` con shell, `eval`/`exec`, `pickle`, hashes débiles, SQL armado con strings, TLS sin verificar | Hay código Python |
| **osv-scanner** | CVEs en dependencias de todos los ecosistemas (todos los lockfiles) | Instalado |
| **pip-audit** | CVEs en dependencias Python (`requirements*.txt`) | Hay `requirements.txt` |
| **npm audit** | CVEs en dependencias Node (`package-lock.json`); se ejecuta sin scripts de instalación | Hay `package-lock.json` |
| **trivy** | CVEs y configuraciones inseguras (IaC, Dockerfiles, Kubernetes) | Instalado |

### 1.2 Reglas del escáner de secretos propio

| Regla | Detecta | Severidad |
|---|---|---|
| `private-key` | Llaves privadas PEM (RSA, EC, OPENSSH, cifradas) | crítica |
| `aws-access-key` / `aws-secret-key` | Credenciales de AWS | alta / crítica |
| `github-token` / `github-pat` / `gitlab-token` | Tokens de GitHub y GitLab | alta |
| `slack-token` | Tokens de Slack | alta |
| `stripe-live-key` | Llaves *live* de Stripe | crítica |
| `google-api-key` | API keys de Google | alta |
| `llm-api-key` | API keys de OpenAI y Anthropic | alta |
| `azure-storage-key` | `AccountKey=` de Azure Storage | crítica |
| `jwt` | Tokens JWT incrustados | media |
| `url-credentials` | `esquema://usuario:clave@host` | alta |
| `conn-string-password` | `Password=…;` en cadenas de conexión | alta |
| `hardcoded-secret-assignment` | `password = "…"`, `api_key = "…"`, `token = "…"` y similares | media |
| `env-file-present` | Archivos `.env` en el árbol (alta si **no** están ignorados por git) | alta / info |

### 1.3 Escáneres por lenguaje y plataforma (se activan solos según el stack)

| Escáner | Revisa | Se activa si |
|---|---|---|
| **zizmor** | Seguridad de GitHub Actions: actions sin fijar, permisos excesivos, credenciales persistidas, triggers peligrosos, inyección en scripts | Hay `.github/workflows/` |
| **hadolint** | Buenas prácticas y seguridad en Dockerfiles | Hay Dockerfile |
| **checkov** | IaC: Terraform, Kubernetes, Bicep, CloudFormation | Hay IaC |
| **gosec** / **govulncheck** | SAST de Go / CVEs alcanzables en Go | Hay Go / `go.mod` |
| **cargo-audit** | CVEs en dependencias de Rust | Hay `Cargo.lock` |
| **brakeman** | SAST de Ruby on Rails | Rails |
| **composer audit** | CVEs en dependencias de PHP | Hay `composer.lock` |
| **dotnet list --vulnerable** | CVEs en paquetes NuGet | Hay proyecto .NET |
| **cppcheck** | Análisis estático de C/C++ | Hay código C/C++ |
| **CodeQL** (opcional) | Análisis de flujo de datos profundo (suite `security-extended`) | `scanners.codeql: true` + `license_ack` |

### 1.4 Filtros de ruido y protecciones del propio escáner

**Filtros de ruido:**
- **Carpetas excluidas** (dependencias de terceros como `.venv` o `node_modules`) se descartan a cualquier profundidad, aunque el escáner no respete la exclusión.
- **`assert` en tests** (bandit B101) no se reportan: así funciona pytest.
- **Archivos ignorados por git** (`.env` locales) bajan a severidad baja/info: no están comprometidos en el repositorio.
- **Valores de ejemplo** (`changeme`, `${VAR}`, `os.environ[...]`, `SecretStr("")`) no cuentan como secretos. En código fuente, el valor tiene que ser un literal entre comillas.

**Honestidad de los resultados:**
- Un escáner que no pudo producir un resultado válido se reporta como **fallido**, nunca como "0 resultados".

**Protecciones del propio escáner:**
- No sigue enlaces simbólicos ni *junctions*.
- No ejecuta binarios que estén dentro del proyecto analizado.
- No usa `shell=True`.
- Enmascara todos los secretos en sus salidas.

---

## 2. `sbom.py` — inventario de dependencias

`python sbom.py .` genera `sbom.cdx.json` (CycloneDX 1.5):
- **Contenido de cada componente:** `purl`, versión, *scope* (runtime o dev), archivo de origen y hashes si el lockfile los tiene.
- **Lockfiles soportados:** `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`, `go.sum`, `Cargo.lock`, `Gemfile.lock`, `composer.lock` y `packages.lock.json`.
- **Con syft instalado,** lo usa en su lugar (`--native` lo evita).

---

## 3. `ssdf.py` — controles SSDF y de cadena de suministro

`python ssdf.py .` evalúa el catálogo `references/ssdf` (NIST SP 800-218 más tus notas *SSC-NOTES*) **sin IA**:
- **Fuentes:** los archivos del repositorio y la configuración de GitHub mediante `gh`.
- **Veredictos:** PASS, FAIL, NOT_VERIFIABLE, NOT_APPLICABLE o MANUAL_REVIEW, cada uno con evidencia.
- **Resultado:** "N de M controles pasaron". **No** es una declaración de cumplimiento.

| Regla | Control | Cómo se verifica |
|---|---|---|
| PS.1.1.01 | La rama principal solo cambia por PR; sin force-push ni borrado | API: protección clásica + rulesets |
| PS.1.1.02 | Existe CODEOWNERS y la revisión del dueño es obligatoria | Archivo + API |
| PS.1.1.03 | Commits firmados (obligatorio, o todos los muestreados verificados) | API: muestra de 50 commits sin merge |
| PS.1.1.04 | Mínimo privilegio en colaboradores | API: lista de colaboradores (lo confirma una persona) |
| PS.1.1.05 | Ejecutables e imágenes firmados | Releases + workflows (cosign, signtool, gpg…) |
| PS.1.1.06 | Token de workflows con mínimo privilegio | `permissions:` en workflows + permiso por defecto del repo |
| PS.2.1.01 | Releases con checksums o firmas | API: assets de releases |
| PS.3.1.01 | Tags de release protegidos | API: rulesets sobre tags |
| PS.3.2.01 | SBOM adjunto en el último release | API: assets |
| PS.3.2.02 | SBOM y procedencia regenerados en CI | Workflows (syft, cyclonedx, attest, slsa) |
| PO.3.2.01 | Pipelines definidos como código | Archivos de CI |
| PO.3.2.02 | Actions de terceros fijadas a SHA de 40 caracteres | Cada `uses:` de los workflows |
| PO.3.2.03 | Builds reproducibles | Pregunta manual |
| PO.3.3.01 | El CI conserva la evidencia de seguridad | upload-artifact, upload-sarif, sonar |
| PO.5.1.01 | MFA obligatorio en la organización | API (no aplica a repos personales) |
| PO.5.1.02 | Código de PR no confiable sin acceso a secretos | `pull_request_target`/`workflow_run` + checkout del head del PR |
| PO.5.1.03 | Secret scanning y push protection activados | API |
| PO.5.1.04 | Sin secretos en el árbol ni en el historial | Resultados de gitleaks/builtin + alertas de GitHub |
| PW.1.1.01 | Existe un modelo de amenazas | Archivos `threat-model*`, `THREAT*` |
| PW.1.2.01 | Decisiones de diseño registradas (ADR) | Carpetas `adr/`, `decisions/` |
| PW.2.1.01 | Revisión de diseño independiente | Pregunta manual |
| PW.4.1.01 | Cada manifiesto tiene lockfile | Pares manifiesto/lockfile por ecosistema |
| PW.4.4.01 | Detección automática de dependencias vulnerables | Dependabot (API) o paso SCA en CI |
| PW.4.4.02 | Alertas críticas/altas dentro del SLA | API Dependabot + `ssdf_params` |
| PW.4.4.03 | Integridad verificable (hashes en lockfiles) | `--hash=`, `integrity`, `checksum` |
| PW.4.4.04 | Dependencias mantenidas, no EOL | Manual, con el SBOM como apoyo |
| PW.5.1.01 | Linters y formatters configurados y exigidos | Configuración + CI o pre-commit |
| PW.5.1.02 | Prácticas de codificación segura | Pregunta manual (lo cubren los agentes AppSec) |
| PW.6.1.01 | Versiones del toolchain fijadas | `python-version`, `.nvmrc`, `FROM` en Dockerfiles… |
| PW.6.2.01 | Endurecimiento del compilador | Solo si hay código nativo |
| PW.7.2.01 | SAST automático | Workflows (CodeQL, semgrep, bandit, sonar…) o API de code scanning |
| PW.7.2.02 | Revisión por pares obligatoria (≥ 1 aprobación) | API |
| PW.7.2.03 | Hallazgos SAST atendidos dentro del SLA | API code scanning + `ssdf_params` |
| PW.8.2.01 | Tests automáticos en CI (y de seguridad si corresponde) | Workflows |
| PW.9.2.01 | Configuración segura por defecto documentada | Archivos de configuración (lo confirma una persona) |
| RV.1.2.01 | Escaneos programados (`schedule:`) | Workflows de escaneo |
| RV.1.3.01 | SECURITY.md con un canal de reporte | Archivo |
| RV.1.3.02 | Reporte privado de vulnerabilidades activado | API |
| RV.2.2.01 | Advisories publicados para vulnerabilidades corregidas | API (lo confirma una persona) |

Además, **19 preguntas manuales** (PO.1–PO.5, PW.1.3, PW.4.2, PW.7.1, PW.8.1, PW.9.1, RV.1.3, RV.2.1, RV.3)
quedan como MANUAL_REVIEW, con la evidencia esperada.

**Reglas del contrato:**
- PASS o FAIL solo con evidencia obtenida en esta ejecución.
- La ausencia de algo se marca como FAIL solo después de listar dónde se buscó.
- Los SLA nunca se inventan.
- Nunca dice "cumple" ni "certificado".
- Los secretos se enmascaran.
- Los comentarios del código no cuentan como evidencia.

---

## 4. `dast.py` — pruebas sobre la app en ejecución

`python dast.py .` prueba cada objetivo de `config.json → dast.targets`.
- **Solo peticiones pasivas:** GET, HEAD, OPTIONS y TRACE, sin ataques.
- **Está activo por defecto.**

| Check | Revisa | ASVS 5.0 |
|---|---|---|
| `x-content-type-options` | `X-Content-Type-Options: nosniff` en todas las respuestas | 3.4.4 |
| `cache-control-no-store` | `Cache-Control: no-store` en respuestas de la API | 14.3.2 |
| `content-type-charset` | `Content-Type` con charset en respuestas con cuerpo | 4.1.1 |
| `csp` | `Content-Security-Policy` en respuestas HTML | 3.4.3 |
| `csp-frame-ancestors` | Directiva `frame-ancestors` (contra clickjacking) | 3.4.6 |
| `referrer-policy` | `Referrer-Policy` en respuestas HTML | 3.4.5 |
| `hsts` | `Strict-Transport-Security` de al menos 1 año con `includeSubDomains` (solo HTTPS) | 3.4.1 |
| cookies (`secure`, `httponly`, `samesite`, `host-prefix`) | Atributos `Secure`, `HttpOnly`, `SameSite` y prefijos `__Host-`/`__Secure-` | 3.3.1–3.3.4 |
| `cors-origin` | Que CORS no refleje un `Origin` arbitrario, sobre todo con credenciales | 3.4.2 |
| `exposed-api-docs` | `/docs`, `/redoc`, `/openapi.json`, `/swagger`, `/actuator`, `/metrics`, `/debug` accesibles | 13.4.5 |
| `http-trace` | Método TRACE habilitado | 13.4.4 |
| `error-leakage` | Errores que muestran stack traces, SQL o detalles internos | 16.5.1 |
| `api-http-redirect` | Que la API no redirija HTTP→HTTPS de forma transparente (solo HTTPS) | 4.1.2 |
| `tls-versions` | Que no se acepten TLS 1.0 ni 1.1 (solo HTTPS) | 12.1.1 |

**ZAP baseline** (activo por defecto; necesita Docker) agrega los avisos pasivos de OWASP ZAP. Los modos `api` y `full`
son activos y nunca se ejecutan contra producción.

**Cómo se usan los resultados:**
- Se suman al registro de hallazgos.
- **Resuelven requisitos ASVS** que con el código solo quedaban como "manual".

**Reglas de seguridad:**
- Los objetivos locales corren sin trámite.
- Los remotos necesitan `authorized_by` y `authorized_on`.
- Producción se rechaza salvo `allow_production`.
- Un objetivo caído queda como "no alcanzable", nunca como PASS.

---

## 5. Agentes de revisión

Cada agente corre en un proceso propio, es de solo lectura y solo puede escribir su archivo de salida.

| Agente | Revisa |
|---|---|
| **recon** | Mapa de ataque: rutas y su autenticación, validación de tokens y roles, acceso a datos y SQL armado con strings, llamadas salientes (SSRF), carga de configuración y secretos, CI e infraestructura, flujos críticos de PROJECT_CONTEXT, diferencias entre lo documentado y el código |
| **appsec-reviewer** (por fragmento) | Ver la lista de abajo |
| **platform-reviewer** | Triage de CVEs y secretos, configuración en ejecución (debug, CORS, cookies, cabeceras, TLS), contenedores, IaC, inyección en scripts de CI, integridad de la cadena de suministro. No repite lo que ya decidió SSDF |

Revisiones del **appsec-reviewer**, en orden de prioridad:
1. Invariantes y abusos del dominio: doble cobro, carreras, montos negativos, saltarse aprobaciones, reversos repetidos…
2. Autorización en cada ruta: función, objeto (BOLA/IDOR) y tenencia o agencia.
3. Inyección y manejo inseguro: SQL, comandos, plantillas, deserialización, *path traversal*, SSRF, subida de archivos.
4. Exposición de datos en respuestas, errores y logs.
5. Tokens y sesión: firma, algoritmo, `iss`/`aud`/`exp`.
6. Fallos que "abren" ante excepciones (OWASP A10:2025).

Las listas de revisión detalladas están en `references/checklist-appsec.md` y `checklist-platform.md`. Incluyen OWASP Top 10:2025,
API Top 10:2023, OWASP LLM Top 10 (si la app usa IA) y SLSA/OpenSSF.

---

## 6. `asvs.py` + `asvs-verifier` — requisitos OWASP ASVS 5.0

- **Librería:** el texto oficial de ASVS 5.0.0 (345 requisitos: L1 70, L2 183, L3 92), verificado por hash. El texto nunca sale de la memoria del modelo.
- **Perfil por proyecto:** qué requisitos aplican según el nivel y el contexto (ver la guía, §4).
- **Verificación:**

| Responsable del requisito | Cómo se verifica |
|---|---|
| `BE` (backend) | `asvs-verifier` revisa el código, un capítulo a la vez |
| Runtime: cabeceras, TLS, cookies, docs… | DAST (si corrió) |
| FE / Infra / Doc / proveedor | MANUAL_REVIEW: evidencia fuera del repositorio |
| Condicional | El agente comprueba si la condición se cumple en el código |

- **Reglas mecánicas del puntaje:**
  - Un PASS exige una cita exacta del código (los comentarios no cuentan).
  - Un FAIL exige el código que viola el requisito, o el rastro de búsqueda de al menos 2 lugares si el control no existe.
  - Si no se cumple lo anterior, el veredicto baja a "no verificable".
  - Un FAIL de DAST prevalece sobre un PASS del código.

### 6.1 `standards.py` + `standards-verifier` — packs externos (PCI SSS, PCI Secure SLC)

Solo se ejecuta si el proyecto tiene `.devsecops/requirements/<pack>-profile.md`. Mismas reglas de puntaje que ASVS, más:

| Control | Qué impide |
|---|---|
| Integridad del pack (`MANIFEST.sha256`) | Archivos editados, faltantes o agregados sin sellar → el script se niega a usar el pack |
| IDs de pack válidos (`[a-z0-9-]`) | Rutas como `../asvs` para leer fuera de `ExternalLibraries/` |
| IDs duplicados en el pack | `seal` se niega a sellar |
| Gates obligatorios | `skeleton` no asume aplicabilidad: exige `--gates` y muestra las preguntas |
| Gates coherentes | `validate` rechaza filas de un gate no elegido que no estén `not_applicable`, o con un gate distinto al del pack |
| Completitud | `validate` rechaza IDs inventados, duplicados y requisitos faltantes |
| Pack o contexto cambiados | `validate` avisa si cambió el manifest del pack o `PROJECT_CONTEXT.md` desde que se generó el perfil |
| Verificable en código | Solo filas `BE` con `code` = yes/partial van al agente; las demás son MANUAL_REVIEW con la evidencia que exige el estándar |
| Veredicto en el lote correcto | Un veredicto solo cuenta en el archivo del lote dueño del requisito (un lote no puede sobrescribir otro) |
| Agente no puede devolver MANUAL_REVIEW | Si lo hace, el veredicto baja a "no verificable" |
| Aprobación | `approve` exige un perfil válido; el nombre se sanea para no romper la tabla |
| Exportación CSV | Celdas que empiezan con `= + - @` se neutralizan (inyección de fórmulas en Excel/GRC); aplica también a `--grc ciso` y a `asvs.py export` |
| Crosswalk sellado | `crosswalk.json` entra en `MANIFEST.sha256`; editarlo sin volver a sellar detiene el pack |
| Crosswalk válido | `seal` se niega si un mapeo apunta a un requisito inexistente (del pack, de ASVS o de otro pack instalado), usa un `rel` fuera de `equal/subset/superset/intersect`, se apunta a sí mismo o está duplicado |
| Inferencia solo en sentidos seguros | PASS del objetivo → PASS solo si `equal`/`subset`; FAIL → FAIL solo si `equal`/`superset`; `intersect` nunca infiere |
| Sin cadenas de inferencia | Solo se usan veredictos directos del objetivo (código, DAST o perfil); uno inferido por crosswalk no propaga |
| Solo filas verificadas en código | La inferencia toca únicamente filas que el plan envió al agente; MANUAL_REVIEW, N/A y needs_info del perfil no cambian |
| Conflictos | Veredicto propio vs equivalente distinto → gana el más restrictivo (FAIL) y se registra `conflict` en `std-<pack>.json` y en el reporte |
| Pistas al verificador | Solo para `equal` y con veredicto PASS/FAIL directo del objetivo en esta ejecución; el veredicto del agente sigue exigiendo evidencia propia |
| Etiquetas `standards` en hallazgos | Se sanean (ID de pack `[a-z0-9-]`, IDs ≤60 caracteres); en `finalize` se descartan IDs que no existen en el pack o packs sin perfil; se derivan de `asvs` solo por relaciones `equal`/`superset` y nunca hacia requisitos `not_applicable` |
| Hallazgos abiertos | Un hallazgo abierto etiquetado con un requisito lo deja en FAIL (salvo `not_applicable` del perfil, que solo recibe el enlace) |
| Librerías para CISO Assistant (`ciso-library`) | Solo desde un pack íntegro; el crosswalk con errores se rechaza; URNs saneados a la regla de CISO; el mapeo inverso invierte `subset`/`superset`; el texto con licencia se escribe dentro de `ExternalLibraries/` (git-ignorado) |

---

## 7. `findings.py` + `verifier` — control de calidad de hallazgos

Estas reglas las aplica **Python**, no la IA:

- **Veredictos reutilizados (`--incremental`):** solo se reutiliza un veredicto si su texto, fila de perfil, contexto,
  agente y archivos de evidencia no cambiaron y, para PASS, N/A o FAIL por ausencia, si no cambió ningún archivo de
  producción. La evidencia reutilizada se vuelve a comprobar en el código. Un requisito no evaluado nunca se guarda.

- **Alcance del verificador:** en el pipeline, por defecto revisa solo hallazgos altos y críticos. Todo hallazgo sin
  veredicto lleva `verified_by_agent: false` y la nota "Not reviewed by the AI verifier" en los reportes. Los veredictos
  de corridas anteriores se borran antes de verificar, porque los IDs de borrador se reutilizan.

| Riesgo | Control |
|---|---|
| Hallazgos inventados | La evidencia debe ser una cita **exacta, consecutiva y de al menos 20 caracteres**, en la línea indicada y en el archivo del hallazgo. Si no, se rechaza |
| Un escáner encuentra algo y nadie lo revisa | Los candidatos altos o críticos se promueven solos. Los secretos y CVEs **solo** los cierra una persona |
| Un revisor "pasa la pelota" | Solo el revisor dueño del área puede descartar un candidato, y el motivo no puede ser "lo ve otro" |
| El verificador descarta algo real | Para descartar, debe citar código que lo mitigue (un comentario no basta). Un alto o crítico baja como máximo un nivel |
| Falso "resuelto" | Solo se marca resuelto cuando el código vulnerable ya no existe (se comprueba por hash). Las revisiones parciales no resuelven lo que queda fuera de su alcance |
| Supresión mediante un PR | Las decisiones exigen dueño, motivo y vencimiento de máximo 12 meses. Se avisa si cambian archivos que solo deben tocar personas |
| Secretos en los reportes | Se enmascaran en todas las salidas |
| Inyección en los reportes | El HTML se escapa y lleva una CSP estricta; el Markdown se escapa |
| Manipulación del historial | Cada ejecución guarda el hash de la anterior (cadena) |

El **verificador** (Opus) intenta refutar cada hallazgo: comprueba si es real, si es alcanzable, si la severidad es
correcta y si la corrección propuesta funciona.

---

## 8. `guard.py` — protecciones durante la ejecución

Es un hook que se ejecuta antes de cada acción de Claude. **Bloquea** (exit 2) y, si él mismo falla, bloquea también.

| Bloquea | Ejemplos |
|---|---|
| Borrados recursivos | `rm -rf`, `find -delete`, `Remove-Item -Recurse`, `rd /s` |
| Git destructivo | `push --force`/`+rama`/`--delete`, `reset --hard`, `clean -f`, `checkout --`, `restore`, `branch -D`, reescritura de historial |
| Cambios de infraestructura | `terraform apply/destroy`, `kubectl delete/apply`, `helm install/uninstall`, borrados en `aws`/`az`/`gcloud` |
| SQL destructivo | `DROP`, `TRUNCATE`, `DELETE FROM` en clientes SQL |
| Ejecutar código descargado | `curl … \| sh`, `iex (iwr …)`, descargar y luego ejecutar |
| Exfiltración por red | `curl -F f=@…`, `scp`, `nc`, `rsync` |
| Leer secretos | `.env*`, `*.pem`, `*.key`, `id_rsa`, `.aws/credentials`, `*.tfvars`, `.npmrc`, `.git-credentials`, nombres cortos 8.3 de Windows, *alternate data streams* |
| Código inline peligroso | `python -c "shutil.rmtree…"`, `node -e readFileSync('.env')`, PowerShell codificado |
| Agentes fuera de su rol | Los agentes no tienen terminal; cada uno solo escribe su archivo. Ninguno toca `decisions.json`, `config.json`, `PROJECT_CONTEXT.md`, `context/`, `requirements/` ni `history/`. `standards-verifier` solo escribe `out/parts/std-*.json` |
| Modificar packs con licencia | Ningún subagente puede escribir en `ExternalLibraries/` |

`trace.py`, el otro hook, registra qué archivos abrió cada agente. Con eso se calcula la **cobertura medida**: el
porcentaje de archivos que la IA realmente leyó.

---

## 9. Perfiles de dominio

Cada perfil aporta los atacantes típicos, los activos críticos, los invariantes que nunca deben romperse, los abusos
típicos, la calibración de severidad y los estándares aplicables del sector.

| Perfil | Foco |
|---|---|
| `fintech` | Doble partida, inmutabilidad contable, idempotencia, carreras de saldo, maker-checker, PCI DSS, IFRS 9 |
| `defense-aerospace` | Mando y control autenticado, separación de dominios, *fail-safe*, procedencia de builds, STIG, NPR 7150.2, DO-178C |
| `health` | Acceso por relación de cuidado, auditoría de lecturas de PHI, *break-glass*, FHIR/SMART, HIPAA |
| `media-streaming` | Derechos de reproducción, DRM, tokens de corta vida, origen protegido, abuso de pruebas gratuitas |
| `saas-multitenant` | Aislamiento entre tenants (caché, búsqueda, jobs), impersonación auditada, SSRF en webhooks |
| `ics-iot` | Límites de seguridad en el dispositivo, firmware firmado, zonas y conductos IEC 62443 |
| `ecommerce` | Precios calculados en el servidor, cupones atómicos, reembolsos, scripts en la página de pago (PCI 6.4.3) |

---

## 10. Mapa a estándares

| Estándar | Dónde se usa |
|---|---|
| OWASP Top 10:2025 / API Security Top 10:2023 | Etiquetas `owasp` de los hallazgos; listas de revisión de los agentes |
| OWASP ASVS 5.0.0 | Perfil y verificación por requisito (`asvs.json`); etiqueta `asvs` en los hallazgos |
| PCI Secure Software Standard v2.0 / PCI Secure SLC v2.0 | Packs externos opcionales (`std-pci-sss.json`, `std-pci-sslc.json`); etiqueta `standards` en los hallazgos; equivalencias con ASVS en `crosswalk.json`; lo no verificable en código se exporta al GRC (`--grc ciso` para CISO Assistant) |
| NIST SP 800-218 (SSDF) + notas SSC | `ssdf.py` (39 controles + 19 preguntas manuales) |
| CWE | Etiqueta `cwe` de los hallazgos |
| CycloneDX 1.5 (SBOM) | `sbom.py` |
| SARIF 2.1.0 | `findings.sarif` |
| SLSA / OpenSSF Scorecard | Checks de procedencia, firma y fijado de actions (SSDF + platform-reviewer) |
| OWASP Top 10 para aplicaciones LLM | Lista de revisión de AppSec, si el proyecto usa IA |

> Ninguna salida del kit afirma cumplimiento. Muestra qué se verificó, con qué evidencia y qué quedó sin verificar.
