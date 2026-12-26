# Standards Analyzer (DevSecOps Kit)

Analizador de código contra estándares de seguridad: escáneres deterministas, agentes revisores, verificador adversarial y
registro de hallazgos. Funciona como plugin de Claude Code.

- [Guía de usuario](USER_GUIDE.md) · [Arquitectura](docs/QUE_HACE.md) · [Controles](docs/CONTROLES_DE_SEGURIDAD.md) ·
  [Configuración](docs/CONFIGURACION.md)
- Código: [`devsecops/`](devsecops/README.md) · Tests: `python -m unittest discover -s tests`
- [`Standar_align/`](Standar_align/README.md): PDF de normas y leyes a bibliotecas, alineación al proyecto, cruce y controles
  de desarrollo ([guía del flujo completo](Standar_align/GUIA_FLUJO_COMPLETO.md)).

## Licencias

- Código del kit: MIT ([`devsecops/LICENSE`](devsecops/LICENSE)).
- Texto de OWASP ASVS 5.0.0 (`devsecops/references/asvs/`): © OWASP Foundation, CC BY-SA 4.0.
- Los estándares con licencia restringida (por ejemplo PCI SSC) no se distribuyen: cada usuario instala su copia en
  `devsecops/ExternalLibraries/`.
