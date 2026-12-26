# Qué es y cómo funciona el DevSecOps Kit

## En una frase

Un plugin de Claude Code que **evalúa la seguridad de cualquier proyecto**. Pone en un solo registro de hallazgos,
verificable y con historial:
- herramientas deterministas: escáneres, controles de cadena de suministro y pruebas sobre la app en ejecución;
- agentes de IA que entienden el negocio del proyecto.

## Qué problema resuelve

| Problema habitual | Cómo lo resuelve el kit |
|---|---|
| Los escáneres no entienden el negocio: no ven un doble cobro ni una auto-aprobación | Agentes que leen el contexto del proyecto y el perfil del sector e intentan romper sus invariantes |
| La IA inventa vulnerabilidades | Cada hallazgo debe citar el código **exacto**; Python lo comprueba y rechaza lo que no coincide |
| Los reportes no se pueden comparar entre ejecuciones | IDs estables (`DSO-###`), tendencias (nuevo / persistente / resuelto) e historial encadenado |
| Nadie sabe qué **no** se revisó | Sección de cobertura: escáneres faltantes, áreas no revisadas y porcentaje de archivos que la IA realmente abrió |
| Cada proyecto exige estándares distintos | Contexto, perfil de dominio, perfil ASVS, perfiles de packs externos (PCI SSS/SLC) y `config.json` **por proyecto**; el kit no cambia |
| Ejecutar todo junto agota la memoria | Pipeline progresivo: un paso a la vez, con checkpoints y reanudación |

## Componentes

```
devsecops/                          (el plugin, igual para todos los proyectos)
├── skills/        comandos /devsecops:*  → init, asvs-profile, standards-profile, assess, review, threat-model, fix, report (+ core: reglas comunes)
├── agents/        recon, appsec-reviewer, platform-reviewer, asvs-verifier, standards-verifier, verifier   (IA, solo lectura)
├── scripts/       scan, sbom, ssdf, dast, plan, incremental, asvs, standards, findings, pipeline            (Python, deterministas)
│                  guard, trace                                                          (hooks automáticos)
├── hooks/         activa guard (antes de cada acción) y trace (después de cada lectura)
├── references/    asvs/5.0.0 (texto oficial) · ssdf (catálogo NIST + contrato) · domains (7 perfiles) · checklists · esquema de hallazgos
├── templates/     PROJECT_CONTEXT, config.json, decisions.json, settings.json, CODEOWNERS
└── ExternalLibraries/  packs con licencia propia (pci-sss, pci-sslc…): NO se distribuyen (.gitignore), sellados por hash

<proyecto>/.devsecops/              (lo propio de cada proyecto)
├── PROJECT_CONTEXT.md              qué protege el sistema (intención + código)
├── context/owner-context.md        tu documento original, sin cambios
├── config.json                     parámetros del proyecto (modelos, escáneres, DAST, SLA…)
├── requirements/asvs-profile.md    requisitos ASVS aprobados para este proyecto
├── requirements/<pack>-profile.md  requisitos aprobados de cada pack externo que el proyecto adoptó (opcional)
├── decisions.json                  riesgos aceptados y falsos positivos (decisiones humanas)
├── history/                        una instantánea por ejecución (encadenadas por hash)
└── out/                            resultados de la última ejecución (no se versiona)
```

## Flujo de un análisis

```
 1 [py] scan        escáneres → candidatos (todavía no son hallazgos)
 2 [py] sbom        inventario de dependencias
 3 [py] ssdf        39 controles de cadena de suministro (repositorio + GitHub)
 4 [py] dast        pruebas pasivas sobre la app en ejecución (+ ZAP)
 5 [py] plan        divide el código en fragmentos ordenados por riesgo
 6 [IA] recon       mapa de ataque
 7 [IA] appsec ×N   revisión de lógica de negocio y seguridad, por fragmento
 8 [IA] platform    configuración, CI, contenedores, IaC, triage de CVEs y secretos
 9 [IA] asvs ×N     verificación en el código de los requisitos ASVS de backend, por capítulo
   [IA] std ×N      igual para cada pack externo con perfil (PCI SSS/SLC), por grupo de requisitos; los requisitos
                    `equal` a uno ya verificado reciben su veredicto y evidencia para confirmarlos
10 [py] prepare     validación mecánica de evidencia; promueve lo que nadie revisó
11 [IA] verify      intenta refutar los hallazgos altos y críticos (para descartar, tiene que citar código); el resto
                    queda marcado "no revisado por el verificador" (`verify_scope: all` los incluye)
12 [py] finalize    IDs estables, decisiones humanas, resueltos, historial
13 [py] resumen     resumen ejecutivo a partir de los datos
   [py] asvs-score  veredicto por requisito ASVS (código + DAST); se puntúa antes de los packs para que lo reutilicen
14 [py] std-score   veredicto por requisito de cada pack (+ crosswalk + hallazgos etiquetados); lo no verificable en
                    código queda como evidencia manual
15 [py] render      reportes HTML, Markdown y SARIF
```

Los pasos 7–8, los lotes de 9 y los de 11 se ejecutan en paralelo (`pipeline.jobs`), con reintento del paso fallido y
reanudación automática al reiniciarse el límite de uso.

Cada lote de ASVS o de un pack recibe en el prompt (por entrada estándar) el texto exacto de sus requisitos y la fila
del perfil, insertados por el script (sin IA y sin copiarlos a archivos del proyecto), para que el agente no gaste turnos leyéndolos.

Con `--incremental` solo se revisan los archivos cambiados desde `baseline.json`; los veredictos de requisitos no afectados
se reutilizan desde `out/asvs-cache.json` y `out/std-<pack>-cache.json` (`scripts/incremental.py`, sin IA).

Cada paso de IA es un proceso corto con un solo agente. Todo se comunica mediante archivos en `.devsecops/out/`, y el
progreso queda en `state.json`, lo que permite reanudar después de una interrupción.

## Principios de diseño

1. **Python decide todo lo mecánico; la IA solo lo que necesita criterio.** Así se ahorran tokens y se evitan alucinaciones.
2. **Toda afirmación lleva evidencia verificable.** Sin evidencia, el veredicto es "no verificable", nunca "pasa".
3. **Lo que no se revisó se dice.** La cobertura forma parte del reporte.
4. **Las decisiones son humanas.** Aceptar un riesgo, aprobar el perfil ASVS y definir SLA o reglas de negocio lo hacen personas.
5. **Mínimo privilegio para la IA.** Los agentes son de solo lectura, sin terminal, y cada uno escribe un solo archivo. Un hook bloquea lo destructivo y la lectura de secretos.
6. **Contexto antes que reglas genéricas.** Un mismo fallo pesa distinto en un banco, en un sistema militar o en un servicio de streaming.

## Dos carpetas: kit (código) y GRC (procesos)

```
0_DevSecOps/
├── KIT_DevSecOps/    este kit: verifica lo que tiene reflejo en el repositorio (código, CI, configuración)
└── CISO_Assistant/   GRC open source (intuitem): controles de proceso, evidencias, responsables, auditorías
```

El kit no evalúa procesos ni políticas: no puede verificarlos leyendo código. Los requisitos que un pack marca como no
verificables en código salen como evidencia manual (`standards.py export <pack>` → CSV) y se gestionan en el GRC, junto
con la regulación de procesos (COMF/LOEPS, norma SEPS de riesgo operativo, LOPDP, PCI DSS operativo).

**Solapamiento entre estándares.** Reparto de responsabilidades: el kit verifica cada control **una vez** en el código y
el GRC consolida el cumplimiento entre marcos.
- **En el kit:** `crosswalk.json` (por pack, revisado por una persona y sellado con el pack) declara equivalencias con
  ASVS u otro pack. Se usa para tres cosas:
  - Pasar al verificador la evidencia del requisito `equal`.
  - Inferir veredictos solo en los sentidos lógicamente seguros, sin cadenas y con FAIL como resultado en caso de conflicto.
  - Etiquetar hallazgos por estándar (`standards`).
- **En el GRC:** `ciso-library` genera, a partir del pack sellado, el framework para CISO Assistant y la librería de
  mapeo con ASVS, en los dos sentidos y salida del mismo crosswalk. `export --grc ciso` produce la importación de
  resultados. Con eso, el motor de mapeos de CISO propaga resultados entre frameworks usando las mismas equivalencias
  que el kit.

Un mapeo mal hecho produciría cumplimiento falso. Por eso el kit solo infiere en los sentidos seguros y el crosswalk lo
revisa siempre una persona.

## Qué **no** es

- **No es una certificación ni una attestation.** No firma nada ni declara cumplimiento. Sus reportes pueden servir de **evidencia** para una attestation (por ejemplo, in-toto o SLSA), que tendría que firmar un responsable.
- **No reemplaza** un pentest, una verificación y validación independiente (IV&V), herramientas calificadas (DO-330) ni la revisión de un experto.
- **No inicia tu aplicación ni modifica tu código** salvo con `/devsecops:fix`, con tu aprobación, test-first.
- **No ejecuta ataques activos** salvo que lo configures (modos `api`/`full` de ZAP), y nunca contra producción.

## Nivel de uso recomendado

| Tipo de sistema | Uso |
|---|---|
| Startups / SaaS / apps internas | Asistente de revisión y gate de CI |
| Empresas / aplicaciones grandes | Capa de pre-revisión y lógica de negocio junto a SAST/SCA empresarial; revisión por fragmentos |
| Finanzas y salud reguladas | Actividad complementaria; nunca evidencia única de cumplimiento |
| Defensa / aeroespacial / infraestructura crítica | Pre-revisión del desarrollador, solo donde la revisión asistida por IA y el alojamiento del modelo estén autorizados |
