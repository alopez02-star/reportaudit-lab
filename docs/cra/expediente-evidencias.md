# Expediente de evidencias — ReportAudit 1.0.0

- Repositorio: https://github.com/alopez02-star/reportaudit-lab
- Versión: v1.0.0
- Fecha: 2026-11-29
- Responsable: Antonio López Ros

> Índice de evidencias frente a la Cyber Resilience Act (Reglamento (UE) 2024/2847).
> No es una declaración de conformidad: dice qué está demostrado y cómo comprobarlo.

| # | Requisito | Referencia | Evidencia en ReportAudit | Enlace | Cómo lo verifica un tercero |
|---|---|---|---|---|---|
| 1 | Sin vulnerabilidades explotables conocidas al publicar | Anexo I, Parte I, 2.a | Checks SAST y SCA en verde en el commit de v1.0.0; Grype y Trivy «después»; VEX | https://github.com/alopez02-star/reportaudit-lab/releases/tag/v1.0.0 · [grype-despues.txt](../evidencias/grype-despues.txt) · [VEX](../evidencias/reportaudit.openvex.json) | Abrir el commit de la etiqueta v1.0.0 y ver sus checks; `./tools/grype sbom:docs/evidencias/sbom-despues.cyclonedx.json` → *No vulnerabilities found* |
| 2 | Configuración segura por defecto | Anexo I, Parte I, 2.b | PR de auditoría (yaml.safe_load, secretos fuera del código); hotspots revisados | https://github.com/alopez02-star/reportaudit-lab/pull/22 | `grep -n "safe_load\|os.environ" app/reporte_auditoria.py`; SonarQube Cloud, rama main: 0 vulnerabilidades y 0 hotspots por revisar |
| 3 | Protección frente a accesos no autorizados | Anexo I, Parte I, 2.d | Credenciales en variables de entorno; regla propia de Gitleaks; push protection | https://github.com/alopez02-star/reportaudit-lab/pull/24 · [.gitleaks.toml](../../.gitleaks.toml) | `gitleaks git . -c .gitleaks.toml` → *no leaks found*; Settings → Advanced Security → Push protection: On |
| 4 | Identificar y documentar los componentes (SBOM) | Anexo I, Parte II, 1 | SBOM CycloneDX atestado en la Release v1.0.0 | https://github.com/alopez02-star/reportaudit-lab/releases/tag/v1.0.0 | `gh attestation verify reportaudit-1.0.0.tar.gz --repo alopez02-star/reportaudit-lab --predicate-type https://cyclonedx.org/bom` |
| 5 | Corregir las vulnerabilidades sin demora | Anexo I, Parte II, 2 | Dependabot activo; PR de dependencias fusionado; puerta SCA obligatoria | https://github.com/alopez02-star/reportaudit-lab/pull/21 · https://github.com/alopez02-star/reportaudit-lab/pull/26 | Security → Dependabot: 0 abiertas, 13 cerradas; PR #26 con `SCA - pip-audit` en rojo y cerrado sin fusionar |
| 6 | Pruebas y revisiones periódicas | Anexo I, Parte II, 3 | Pipeline en cada PR; Scorecard semanal | https://github.com/alopez02-star/reportaudit-lab/actions · https://scorecard.dev/viewer/?uri=github.com/alopez02-star/reportaudit-lab | Pestaña Actions: ejecuciones de «Cadena de suministro segura» en cada PR y de Scorecard en main; visor de Scorecard: 7/10 |
| 7 | Información sobre vulnerabilidades corregidas | Anexo I, Parte II, 4 | Borrador de aviso del simulacro (en un caso real, se publicaría con la versión corregida) | https://github.com/alopez02-star/reportaudit-lab/security/advisories/GHSA-p4h6-9c2j-94gv (visible solo para colaboradores) | Security → Advisories → borrador GHSA-p4h6-9c2j-94gv: CWE-89, `< 1.0.0`, corregida en `1.0.0` |
| 8 | Política de divulgación coordinada | Anexo I, Parte II, 5 | SECURITY.md y canal privado activado | https://github.com/alopez02-star/reportaudit-lab/security/policy | Pestaña Security → Policy muestra la política; aparece el botón *Report a vulnerability* |
| 9 | Dirección de contacto para vulnerabilidades | Anexo I, Parte II, 6 | SECURITY.md → Report a vulnerability | https://github.com/alopez02-star/reportaudit-lab/security/advisories/new | Abrir el enlace con otra cuenta: abre el formulario privado de informe |
| 10 | Distribución segura de las actualizaciones | Anexo I, Parte II, 7 | Release firmada: SHA256SUMS y procedencia Sigstore | https://github.com/alopez02-star/reportaudit-lab/releases/tag/v1.0.0 | `gh release download v1.0.0 --repo alopez02-star/reportaudit-lab && sha256sum -c SHA256SUMS && gh attestation verify reportaudit-1.0.0.tar.gz --repo alopez02-star/reportaudit-lab` |
| 11 | Período de soporte declarado | Art. 13.8 | SECURITY.md → Supported versions | https://github.com/alopez02-star/reportaudit-lab/blob/main/SECURITY.md#supported-versions | La tabla indica soporte de seguridad para 1.x hasta 2031-10-31 (5 años desde 1.0.0) |
| 12 | Trazabilidad: cada cambio nace de un Issue y entra por un PR revisado | Buena práctica (no es un requisito literal) | Milestone «Lab 1 - Secure supply chain» con sus Issues cerrados; PRs aprobados; protección de main | https://github.com/alopez02-star/reportaudit-lab/milestone/1?closed=1 · https://github.com/alopez02-star/reportaudit-lab/pulls?q=is%3Apr+is%3Amerged | `gh pr list --state merged`; Settings → Branches: PR, 1 aprobación, conversaciones resueltas y 4 checks obligatorios |

## Lo que este expediente todavía no incluye

La evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE
de conformidad y el marcado CE. Los estudiaste en la Práctica 2.
