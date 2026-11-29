# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Antonio López Ros
- **Repositorio:** https://github.com/alopez02-star/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Windows 11 Home + WSL2 con Ubuntu 24.04.5 LTS; Python 3.12.3

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` (`app/reporte_auditoria.py`) | 41–42 | **Inyección SQL** (SAST): la consulta se construye concatenando `nombre_cliente` dentro del texto SQL, sin parametrizar. | Parámetro `cliente` de `GET /reportes?cliente=…` (`request.args.get("cliente")`, `servicio.py` l. 41) | `cursor.execute(query)` (l. 42) |
| 2 | `convertir_a_pdf` (`app/reporte_auditoria.py`) | 50–51 | **Inyección de comandos del SO** (SAST): el nombre de archivo se concatena en una orden que ejecuta la *shell* con `os.system`; un `;`, `&` o `\|` en el nombre añade órdenes nuevas. El `except ValueError` de `servicio.py` (l. 56) no filtra nada: `convertir_a_pdf` nunca lanza `ValueError`. | Parámetro `archivo` de `GET /convertir?archivo=…` (`request.args.get("archivo")`, `servicio.py` l. 53) | `os.system(comando)` (l. 51) |
| 3 | `cargar_configuracion` (`app/reporte_auditoria.py`) | 33 | **Deserialización YAML insegura** (SAST): `yaml.load` con `Loader=yaml.Loader` (el *Loader* completo) puede construir objetos Python arbitrarios (p. ej. etiquetas `!!python/object/apply:os.system`), es decir, ejecutar código al leer el archivo. | Contenido del archivo YAML leído (`app/config.yaml`, ruta `RUTA_CONFIG` en `servicio.py` l. 22–23) | `yaml.load(f, Loader=yaml.Loader)` (l. 33) |
| 4 | `hash_password_legacy` (`app/reporte_auditoria.py`) | 57 | **Hash criptográfico débil** (SAST): MD5 para contraseñas y **sin sal**; MD5 es rapidísimo de calcular por fuerza bruta y, sin sal, dos contraseñas iguales dan el mismo hash (tablas *rainbow*). | Parámetro `password` de la función (contraseñas de clientes del sistema legado) | `hashlib.md5(password.encode()).hexdigest()` (l. 57) |
| 5 | Constantes del módulo (`app/reporte_auditoria.py`) | 21–22 | **Secretos expuestos** (secreto): `NOTIFICATION_API_KEY` y `SMTP_PASSWORD` están escritas en claro en el código, que ya está en un repositorio **público** y en su historial de Git. Además, `notificar_cliente` (l. 62) imprime el prefijo de la clave en el log. | El propio código fuente / historial de Git (cualquiera que lea el repositorio) | Uso de las credenciales: servicio de notificaciones (l. 62) y servidor SMTP |

**Síntoma observado (Paso C.2):** `GET /reportes?cliente=o'brien_ltd` —un cliente
legítimo que existe en la base de datos— devuelve **500 Internal Server Error**, y
en la terminal del servicio aparece `sqlite3.OperationalError: near "brien_ltd":
syntax error`. El traceback recorre exactamente la ruta *source → sink* de la
sospecha 1: `servicio.py` l. 42 → `reporte_auditoria.py` l. 42 (`cursor.execute`).
El apóstrofo cierra antes de tiempo la cadena SQL y el resto del nombre se
interpreta como parte de la orden: los datos se mezclan con las órdenes.
(Capturas: `11_parteC2_navegador_obrien_500.png` y
`12_parteC2_terminal_operationalerror.png`.)

**Impacto en el negocio:** para cada sospecha, explica en una frase qué
consecuencia tendría para ReportAudit y sus clientes si fuera real (qué datos,
qué sistema o qué credencial quedarían expuestos).

1. **Inyección SQL:** un atacante podría leer los reportes de auditoría de
   **todos** los clientes (p. ej. `' OR '1'='1`), no solo los suyos, rompiendo la
   confidencialidad que es la base del negocio de una empresa de auditoría; hoy
   ya deja sin servicio a clientes legítimos como `o'brien_ltd`.
2. **Inyección de comandos:** ejecución de órdenes arbitrarias en el servidor con
   los permisos del servicio: robo de `reportes.db` y de las credenciales,
   borrado de reportes o uso del servidor como punto de entrada a la red interna.
3. **YAML inseguro:** quien consiga modificar (o hacer cargar) un archivo de
   configuración ejecuta código en el servidor al arrancar el servicio; el mismo
   *Loader* reutilizado con un YAML subido por un usuario sería ejecución remota
   directa.
4. **MD5 sin sal:** si se filtra la tabla de contraseñas del sistema legado, las
   contraseñas de los clientes se recuperan en minutos, y como la gente reutiliza
   contraseñas, el daño se extiende a otras cuentas de esos clientes.
5. **Secretos en el código:** cualquiera que vea el repositorio (público) puede
   usar la API de notificaciones y el correo SMTP en nombre de la empresa:
   *phishing* a los clientes con remitente legítimo, costes y pérdida de
   reputación. Borrar la línea no basta: siguen en el historial; hay que
   **rotarlas**.

---

## Parte F — SonarQube Cloud: organización, proyecto y claves

| Dato | Valor |
|---|---|
| Organization Key (`sonar.organization`) | `alopez02-star` (plan Free) |
| Project Key (`sonar.projectKey`) | `alopez02-star_reportaudit-lab` |
| Definición de código nuevo | *Previous version* |
| Automatic Analysis | **Desactivado** (el análisis lo hará el pipeline de GitHub Actions, Parte G) |

(Capturas: `15_parteF1_organizacion_sonarcloud.png`, `16_parteF3_claves_proyecto.png`,
`17_parteF3_automatic_analysis_off.png`.)

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ (sospecha 1, confirmada con `o'brien_ltd`) | ✗ | ✓ `pythonsecurity:S3649` (l. 42, *Taint Vulnerability*: flujo desde `servicio.py`) | ✓ `pythonsecurity:S3649` (l. 42) | ✓ `py/sql-injection`, high (l. 42) | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ (sospecha 2) | ✗ | ✓ `pythonsecurity:S2076` (l. 51, *Taint Vulnerability*: flujo desde `servicio.py`) | ✓ `pythonsecurity:S2076` (l. 51) | ✓ `py/command-line-injection`, critical (l. 51) | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ (sospecha 3) | ✗ | ✗ | ✗ | ✗ | ✓ `python.lang.security.deserialization.avoid-pyyaml-load` (l. 33) | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ (sospecha 4) | ✓ `python:S4790` (l. 57, *Security Hotspot*: "Make sure that hashing data is safe here") | ✓ `python:S4790` (l. 57) | ✓ `python:S4790`, hotspot (l. 57) | ✓ `py/weak-sensitive-data-hashing`, high (l. 57) | ✓ `insecure-hash-algorithm-md5` y `md5-used-as-password` (l. 57) | n/a |
| H5 Clave de API escrita en el código | ✓ (sospecha 5) | ✗ | ✗ | ✗ | ✗ (solo `py/clear-text-logging-sensitive-data` en l. 62: detecta el log, no la clave) | ✗ | ✗ (Trivy no encontró ningún secreto) |
| H6 Contraseña SMTP escrita en el código | ✓ (sospecha 5) | ✓ `python:S2068` (l. 22, *Security Hotspot*: "'password' detected here, review this potentially hard-coded credential") | ✓ `python:S2068` + `secrets:S7552` (l. 22, "Make sure this SMTP password gets revoked…") | ✓ `python:S2068` + `secrets:S7552` (l. 22) | ✗ | ✗ | ✗ (Trivy no encontró ningún secreto) |

**Parte E (SonarQube for IDE sin conexión) — observación:** en
`app/reporte_auditoria.py` el panel *Problems* muestra solo **2 de los 6**
hallazgos, ambos como *Security Hotspots* (a revisar, no vulnerabilidades
confirmadas): la contraseña SMTP (H6, `S2068`, detectada porque la variable se
llama `SMTP_PASSWORD`) y el MD5 (H4, `S4790`). **No ve** la inyección SQL (H1) ni
la de comandos (H2): son hallazgos de *taint analysis* que siguen el dato desde
`servicio.py` hasta el *sink* en otro archivo y se calculan en el servidor de
SonarQube Cloud. Tampoco marca el `yaml.load` con `Loader=yaml.Loader` (H3):
el juego de reglas genérico sin conexión no lo señala. Tampoco ve la clave de API (H5): el
nombre `NOTIFICATION_API_KEY` no casa con la heurística de `S2068` y la regla de
secretos no reconoce ese formato de clave. Mi auditoría manual encontró los 6.
(Captura: `14_parteE_sonarqube_ide_sin_conexion.png`.)

**Parte F (SonarQube for IDE en Connected Mode) — qué ve ahora el editor que antes no veía:**
tras vincular la carpeta al proyecto `alopez02-star_reportaudit-lab`, el editor pasa de 2 a
**5 hallazgos** en `app/reporte_auditoria.py`, porque ahora usa el perfil del proyecto
(*Sonar way comprehensive*) y descarga los resultados que calcula el servidor:
las dos **inyecciones** (H1 `pythonsecurity:S3649`, H2 `pythonsecurity:S2076`), marcadas
como *Taint Vulnerability* con el recorrido completo (*+9 locations*) desde el
`request.args.get(...)` de `servicio.py` hasta el *sink*, y una regla de **secretos**
(`secrets:S7552`) que reconoce la contraseña SMTP como credencial real y pide rotarla.
Siguen sin aparecer el `yaml.load` inseguro (H3) y la clave de API (H5): ninguna
herramienta de Sonar los señala por ahora. (En el servidor aparece además
`python:S4502`, CSRF desactivado en `servicio.py` l. 25, que no estaba en mi lista.)
(Captura: `22_parteF6_connected_mode_hallazgos.png`.)

**Parte G.8 — primera auditoría de main:** CodeQL abre 4 alertas y SonarQube Cloud 6 issues.
El *Show paths* de CodeQL coincide con mi auditoría manual: la inyección SQL va de `servicio.py`
l. 41 (`request.args.get`) a `cursor.execute` en `reporte_auditoria.py` l. 42, y la de comandos de
`servicio.py` l. 53 a `os.system` en l. 51. Los dos motores coinciden en H1, H2 y H4. SonarQube ve la
contraseña SMTP (H6) y CodeQL no. CodeQL avisa de que la clave de API se escribe en el log (l. 62), pero
no marca la clave escrita en el código (H5). Ninguno de los dos ve el YAML inseguro (H3), que solo detecta
Semgrep. SonarQube añade `python:S4502` (CSRF desactivado en `servicio.py` l. 25).

**Revisor (G.1):** Tubolimones.

**Conclusión de la matriz:** ninguna herramienta lo encontró todo. La clave de API (H5) solo la
vi yo en la auditoría manual, el YAML inseguro (H3) solo Semgrep y la contraseña SMTP (H6) solo
SonarQube. Depender de una sola herramienta habría dejado fuera al menos un hallazgo.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2: `flask` y `pyyaml` |
| Componentes Python en el SBOM | 9: las 2 directas + 7 transitivas (`werkzeug`, `jinja2`, `markupsafe`, `itsdangerous`, `click`, `blinker`, `colorama`) |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 de tipo `github-action` (`actions/checkout` v6, `SonarSource/sonarqube-scan-action` v7, `github/codeql-action/init` y `/analyze` v4): salen del workflow del pipeline |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX, `specVersion` 1.7 |

**Iceberg:** elegimos 2 dependencias y se instalan 9. Las 13 vulnerabilidades que encuentra Grype están en `werkzeug`, `jinja2` y `flask`, y 12 de ellas caen en dependencias transitivas que nadie eligió.

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-34069 / GHSA-2g68-c3qc-8985 | High | 3.0.3 | No: el depurador está desactivado (`debug=False`, `servicio.py` l. 64) | Actualizar con el PR de Dependabot + VEX |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-49767 / GHSA-q34m-jh98-gwm2 | Medium | 3.0.6 | No: solo lee `request.args`, nunca formularios multipart | Actualizar con el PR de Dependabot |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2024-49766 / GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 | No: afecta a `safe_join` en Windows; no se usa y el servicio corre en Linux | Actualizar con el PR de Dependabot |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2025-66221 / GHSA-hgf8-39gv-g3f2 | Medium | 3.1.4 | No: `safe_join` en Windows, igual que la anterior | Actualizar con el PR de Dependabot |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-27199 / GHSA-29vq-49wr-vm6x | Medium | 3.1.6 | No: `safe_join` en Windows | Actualizar con el PR de Dependabot |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-21860 / GHSA-87hc-h4r5-73f7 | Medium | 3.1.5 | No: `safe_join` en Windows | Actualizar con el PR de Dependabot |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | CVE-2026-102598 / GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 | No: `safe_join` en Windows | Actualizar con el PR de Dependabot |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-22195 / GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 | No: ReportAudit no renderiza plantillas, responde con `jsonify` | Actualizar con el PR de Dependabot |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-34064 / GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 | No: no renderiza plantillas | Actualizar con el PR de Dependabot |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-56326 / GHSA-q2x7-8rv6-6q7h | Medium | 3.1.5 | No: no usa el sandbox de plantillas | Actualizar con el PR de Dependabot |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2024-56201 / GHSA-gmj6-6f8f-6699 | Medium | 3.1.5 | No: no compila plantillas | Actualizar con el PR de Dependabot |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | CVE-2025-27516 / GHSA-cpwx-vrp4-4pq7 | Medium | 3.1.6 | No: no usa el sandbox de plantillas | Actualizar con el PR de Dependabot |
| flask | 3.0.0 | Directa (`# via -r requirements.in`) | CVE-2026-27205 / GHSA-68rp-wp8r-4726 | Low | 3.1.3 | No: el servicio no usa `session` | Actualizar con el PR de Dependabot |

**Comparación con Dependabot:** coincide con Grype: 13 alertas, en los mismos paquetes y con los
mismos GHSA.

**Documento VEX:** [`docs/evidencias/reportaudit.openvex.json`](evidencias/reportaudit.openvex.json):
CVE-2024-34069 de werkzeug no afecta porque el depurador nunca se activa (`debug=False`).

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 | 0 (Passed) |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 | 0 (4 *Fixed*) |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 | 0 (1, `S4502`, aceptada como no aplicable) |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 | 0 |
| Alertas abiertas de Dependabot | 13 | 0 (13 *fixed*) |

En la fila de hotspots: SonarQube Cloud ya no trata `S2068` y `S4790` como hotspots, sino como
vulnerabilidades (etiqueta *former-hotspot*), y por eso salen 0.

---

## Preguntas de comprobación (Sección 7 de la guía)

1. En Windows están VS Code (el programa), el navegador y el Word de evidencias. En Ubuntu (WSL2) están el repositorio, el venv con Python, Git, las herramientas de `tools/`, pre-commit con Semgrep y el servicio en 127.0.0.1:8087. En GitHub están el repo remoto, los Issues y los PRs, Actions (donde corren SonarQube Cloud y CodeQL), Dependabot y la pestaña Security. Se trabaja en Ubuntu porque el pipeline corre en `ubuntu-latest`: lo que funciona en WSL funciona igual en la nube.
2. Una dependencia directa la elige el equipo y está en `requirements.in`; por ejemplo flask, con `# via -r requirements.in`. Una transitiva la trae otra dependencia; por ejemplo werkzeug 3.0.1, con `# via flask`. En el SBOM aparecen las 9 por igual (`pkg:pypi/werkzeug@3.0.1`), y werkzeug, que nadie eligió, tenía 7 de las 13 vulnerabilidades.
3. El source es el punto por donde entra un dato que controla el usuario, y el sink es donde ese dato se usa de forma peligrosa. Ejemplo: `request.args.get("cliente")` en `servicio.py` l. 41 → `buscar_reportes_cliente` → `cursor.execute(query)` en `reporte_auditoria.py` l. 42.
4. El apóstrofo de `o'brien_ltd` cerraba la cadena SQL antes de tiempo, y `brien_ltd'` pasaba a ser parte de la orden, lo que daba error de sintaxis. Si un dato puede cambiar la sintaxis de la consulta, un atacante puede meter SQL a propósito (`' OR '1'='1`). Eso es una inyección.
5. El hook actúa en mi equipo antes del commit, así que el código inseguro no llega ni a crearse. Además, fue el único que vio el YAML inseguro (H3). No basta solo porque cada persona tiene que ejecutar `pre-commit install` y cualquiera se lo puede saltar con `--no-verify`. La barrera que no se puede saltar es el pipeline obligatorio en GitHub.
6. No es un error de ninguna: cada una usa técnicas y reglas distintas. CodeQL y SonarQube siguen el dato (taint) y vieron H1 y H2. Semgrep busca patrones y vio H3 y H4. SonarQube vio la contraseña por el nombre de la variable (H6). Trivy solo reconoce formatos de claves de proveedores conocidos, así que no vio ningún secreto. La clave de API (H5) solo la encontré a mano. Por eso se combinan.
7. Porque miden cosas distintas. CodeQL analiza mi código (SAST) y Dependabot las versiones de las librerías (SCA). Mi PR cambió el código pero no `requirements.txt`, y el de Dependabot cambió las versiones pero no el código. Cada alerta se cierra sola cuando el análisis de `main` deja de encontrar su problema.
8. Borrar la línea quita el secreto de la versión actual, pero sigue en el historial de un repo público y cualquiera lo puede recuperar. Corregirlo de verdad es rotar la credencial en el proveedor, para que la antigua deje de valer, y sacarla del código a variables de entorno.
9. Ignorar una alerta no deja constancia de quién decidió, cuándo ni por qué, así que vuelve a salir y se ignora por costumbre. El VEX es un documento que se puede revisar. El mío dice que CVE-2024-34069 (werkzeug 3.0.1) es `not_affected` con `vulnerable_code_not_in_execute_path`, porque el depurador nunca se activa (`debug=False`, `servicio.py` l. 64). Aun así, el paquete se actualizó.
10. El instalador descarga una versión fijada, calcula su SHA-256 y lo compara con el que publica el proyecto; si no coincide, no instala. Lo que no puede garantizar es que la publicación oficial no esté comprometida: en el caso Trivy de 2026, el binario malicioso salió del canal oficial con su propio checksum. Para eso hacen falta firmas o procedencia, y fijar versiones ya revisadas.
11. El código actual lee las credenciales del entorno, así que `gitleaks dir app` no encuentra nada; pero el commit de importación `355fb8b` sigue en el historial con las dos credenciales, y `gitleaks git .` lo recorre. Lo que cierra el riesgo es rotarlas: las antiguas dejan de servir. Sacarlas del código evita fugas nuevas, pero no borra las que ya están publicadas.
12. Porque con las dependencias antiguas habría fallado en todos los PRs (13 vulnerabilidades) y no habría podido fusionar ni el de Semgrep ni el de Dependabot. Primero dejé `main` limpio (PRs #21 y #22) y después, con el #25 y P.4, exigí la puerta. Es el trinquete: en G.6 exigí SAST, en P.4 SCA y secretos, y la exigencia solo sube.
13. Dependabot avisa y propone un PR, pero no impide fusionar: la alerta se queda en la pestaña Security. `SCA - pip-audit` es un check obligatorio: si el lockfile de un PR tiene una versión vulnerable, el PR no entra en `main`, como pasó con el #26.
14. Demuestra que ese archivo exacto lo construyó el workflow `publicar-version.yml` de mi repositorio desde la etiqueta v1.0.0, con una firma de Sigstore ligada a esa identidad. No demuestra que el código sea seguro ni que el workflow no tenga fallos. `SHA256SUMS` solo dice que el archivo coincide con la lista, y quien pueda cambiar el paquete en el mismo sitio puede cambiar también la lista; la atestación no se puede falsificar sin la identidad del workflow.
15. Un Issue es público: la vulnerabilidad quedaría expuesta antes de que exista el parche y cualquiera podría aprovecharla. El canal privado deja que el responsable confirme, corrija y publique el aviso de forma coordinada. `SECURITY.md` dice dónde y cómo avisar, los plazos de respuesta, el periodo de soporte y que no habrá acciones legales contra quien avise de buena fe.
16. No es un problema de seguridad: Maintained da 0 porque el repositorio se creó hace menos de 90 días, no porque esté abandonado. Una métrica hay que leerla con su motivo: un número bajo puede no tener que ver con el riesgo real, y uno alto no garantiza que el código sea seguro.
17. En la B5 propuse SAST y SCA como puerta en cada PR con VEX, SBOM CycloneDX en cada versión, Dependabot y `SECURITY.md` con canal privado. Todo eso existe ahora de verdad: checks obligatorios, VEX, SBOM atestado en v1.0.0, PR #21 de Dependabot, `SECURITY.md` y el borrador GHSA. Siguen sin existir los tests de configuración con pytest (configuración segura por defecto), el modelado de amenazas y el DAST con OWASP ZAP (superficie de ataque), y el registro de tiempos de corrección (MTTR) de los PRs de seguridad.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #2 | Adopt an international pull request template | PR #15 |
| #3 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #16 |
| #4 | Block insecure commits with a Semgrep pre-commit hook | PR #17 |
| #5 | Enable Dependabot alerts and security updates | PR #18 + Dependabot activado (cierre manual) |
| #6 | Remediate the findings of the security audit | PR #22 |
| #7 | Upgrade the vulnerable dependencies | PR #21 (Dependabot) |
| #8 | Publish the audit log and the before/after evidence | PR de esta parte (docs: add lab 1 log and evidence) |
| #9 | Detect ReportAudit credentials in the whole Git history | PR #24 |
| #10 | Make SCA and secret scanning required checks on main | PR #25 + puertas exigidas (cierre manual) |
| #11 | Publish a security policy and a private vulnerability reporting channel | PR #27 + canal privado y simulacro (cierre manual) |
| #12 | Release v1.0.0 with an SBOM and signed provenance | PR #28 + Release v1.0.0 (cierre manual) |
| #13 | Measure supply-chain maturity with OpenSSF Scorecard | PR #29 |
| #14 | Build the CRA evidence index | PR del expediente (Parte T) |

---

## Bloque final — Publicar y demostrar (Partes O–T)

### O. Secretos en el historial (Gitleaks)

| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 | — |
| Historial, reglas por defecto | `gitleaks git .` | 1 (`generic-api-key`, solo la clave de API) | `355fb8b` (importación), l. 21 |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 2 (`reportaudit-hardcoded-credential`) | `355fb8b`, l. 21 y 22 |
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` | 0 | — |

El código actual lee las credenciales del entorno, así que `gitleaks dir app` no encuentra nada. El
historial sigue teniendo el commit de importación con las dos credenciales, y `gitleaks git .` recorre
todos los commits. Lo que cierra el riesgo es la rotación: las credenciales antiguas dejan de servir.
Sacarlas del código evita fugas nuevas, pero no borra las que ya están en el historial. Registrar los
dos hallazgos en `.gitleaksignore` no es desactivar la regla: apunta a dos fingerprints concretos de
credenciales ya rotadas, y cualquier secreto nuevo sigue haciendo fallar el análisis.

### P. Puertas obligatorias en main

| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | Sí (G.6) | Verde |
| SAST - CodeQL | Sí (G.6) | Verde |
| SCA - pip-audit | Sí (P.4) | **Rojo**: werkzeug 3.0.1 y flask 3.0.0 vulnerables (PR #26, cerrado sin fusionar) |
| Secretos - Gitleaks | Sí (P.4) | Verde |

Nota: con solo `werkzeug==3.0.1`, pip no podía resolver las dependencias (flask 3.1.3 exige werkzeug ≥ 3.1) y
pip-audit fallaba por *ResolutionImpossible*, no por la vulnerabilidad. Bajé también flask a 3.0.0
(la pareja original de la Parte K) y entonces sí falló por las vulnerabilidades.

### Q. Divulgación coordinada (simulacro)

- Informe recibido de (usuario de GitHub): Tubolimones
- Identificador del borrador de aviso (GHSA-…): GHSA-p4h6-9c2j-94gv (borrador, sin CVE ni publicación)
- Severidad y vector CVSS: High, 8.2 — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L`
- CWE: CWE-89 (SQL Injection)
- Versiones afectadas / versión corregida: `< 1.0.0` / `1.0.0`

### R. Versión 1.0.0 verificable

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | OK para el paquete y el SBOM |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo …` | Verification succeeded! (`publicar-version.yml@refs/tags/v1.0.0`) |
| SBOM atestado | `gh attestation verify … --predicate-type https://cyclonedx.org/bom` | Verification succeeded! |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo …` | Falla: no existe ninguna atestación para su huella (HTTP 404) |

Nota: el `gh` 2.45 de Ubuntu no tiene `attestation`; instalé gh 2.106.0 en `~/.local/bin` comprobando su SHA-256.

### S. Madurez (OpenSSF Scorecard)

| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | 7 | Media de los checks, ponderada por riesgo |
| Maintained | 0 | El repositorio se creó hace menos de 90 días; no indica abandono |
| Pinned-Dependencies | 0 | Las acciones están fijadas por etiqueta (`@v6`), no por hash de commit |
| Code-Review | 8 | 11 de 13 cambios aprobados (los dos primeros commits no pasaron por PR) |
| Signed-Releases | 8 | La Release v1.0.0 lleva artefactos firmados (Sigstore) |
| License | 0 | El repositorio no tiene archivo LICENSE |

Branch-Protection sale como `-1`: el token del workflow no puede leer las reglas clásicas de protección,
así que Scorecard no la puede medir (pero `main` sí está protegida).

### T. Expediente de evidencias

Ver `docs/cra/expediente-evidencias.md`.

Comparación con la B5 de la Práctica 2: ver la respuesta 17.
