"""Human-facing message catalog, English and Spanish of Spain.

``MESSAGES[key] = {"en": ..., "es": ...}`` and the ``Translator`` in ``i18n``
looks strings up here. Every key MUST carry both languages (a test enforces it),
and any ``{placeholder}`` must match across the two so a formatted string never
crashes in one language and not the other.

This is a seed catalog for the phase-0 skeleton: only the strings the current
CLI emits are present. It grows key by key as the scanning, reporting, wizard,
web and MCP surfaces land.
"""

from __future__ import annotations

from typing import Dict

MESSAGES: Dict[str, Dict[str, str]] = {
    "cli.description": {
        "en": (
            "Audit the security of mail servers: TLS/STARTTLS on SMTP, IMAP and "
            "POP3, the certificate, and the email security layer (SPF, DKIM, "
            "DMARC, DANE, MTA-STS, TLS-RPT)."
        ),
        "es": (
            "Audita la seguridad de servidores de correo: TLS/STARTTLS en SMTP, "
            "IMAP y POP3, el certificado, y la capa de seguridad del email (SPF, "
            "DKIM, DMARC, DANE, MTA-STS, TLS-RPT)."
        ),
    },
    "cli.help.targets": {
        "en": "The mail domains or hosts to audit (e.g. example.com).",
        "es": "Los dominios o hosts de correo a auditar (p. ej. example.com).",
    },
    "cli.help.lang": {
        "en": "Language of the help, wizard and human-readable reports (en|es).",
        "es": "Idioma de la ayuda, el asistente y los informes legibles (en|es).",
    },
    "cli.help.file": {
        "en": "Read targets from a file, one per line ('-' for stdin). Repeatable.",
        "es": "Lee objetivos de un fichero, uno por línea ('-' = entrada estándar). Repetible.",
    },
    "cli.help.port": {
        "en": "Ports to probe, comma-separated (e.g. 25,465,587). Default: 25.",
        "es": "Puertos a sondear, separados por comas (p. ej. 25,465,587). Por defecto: 25.",
    },
    "cli.help.timeout": {
        "en": "Per-connection timeout in seconds (default 6).",
        "es": "Tiempo de espera por conexión, en segundos (por defecto 6).",
    },
    "cli.help.active": {
        "en": "Send active, potentially disruptive probes (Heartbleed, CCS, ROBOT, "
              "renegotiation, Logjam, revocation, open relay). Only against servers you may test.",
        "es": "Envía sondas activas y potencialmente disruptivas (Heartbleed, CCS, ROBOT, "
              "renegociación, Logjam, revocación, open relay). Solo contra servidores que puedas "
              "probar.",
    },
    "cli.help.sni": {
        "en": "Send NAME in the TLS SNI extension, to audit an address by IP with the "
              "name the server expects.",
        "es": "Envía NAME en la extensión SNI de TLS, para auditar una dirección por IP "
              "con el nombre que el servidor espera.",
    },
    "cli.help.concurrency": {
        "en": "Scan up to N targets at once (default 1). Each target is independent.",
        "es": "Escanea hasta N objetivos a la vez (por defecto 1). Cada objetivo es independiente.",
    },
    "cli.active_warning": {
        "en": "WARNING: --active sends crafted, potentially disruptive traffic. Use it only "
              "against mail servers you are authorised to test.",
        "es": "AVISO: --active envía tráfico manipulado y potencialmente disruptivo. Úsalo solo "
              "contra servidores de correo que estés autorizado a probar.",
    },
    "cli.help.format": {
        "en": "Report format(s), comma-separated: console, text, json (default console).",
        "es": "Formato(s) de informe, por comas: console, text, json (por defecto console).",
    },
    "cli.help.output": {
        "en": "Write the report to this file instead of standard output.",
        "es": "Escribe el informe en este fichero en vez de en la salida estándar.",
    },
    "cli.help.compare": {
        "en": "Compare the scan against an earlier JSON report and print what changed.",
        "es": "Compara el escaneo con un informe JSON anterior e imprime qué cambió.",
    },
    "cli.help.history": {
        "en": "Append this run to a JSON-Lines history file and print each service's grade trend.",
        "es": "Añade esta ejecución a un fichero de histórico (JSON-Lines) y muestra la "
              "tendencia de nota de cada servicio.",
    },
    "cli.help.fail_on_regression": {
        "en": "With --compare, exit non-zero if any service or domain got worse.",
        "es": "Con --compare, termina con código ≠ 0 si algún servicio o dominio empeoró.",
    },
    "cli.help.fail_on_insecure": {
        "en": "Exit non-zero if any scanned service graded insecure (for CI gating).",
        "es": "Termina con código ≠ 0 si algún servicio escaneado resultó inseguro (para CI).",
    },
    "cli.help.fail_on": {
        "en": "Exit non-zero if any finding at or above this severity is reported: "
              "never, critical, high, medium, low or info (default never).",
        "es": "Termina con código ≠ 0 si se informa de algún hallazgo de esta gravedad o "
              "superior: never, critical, high, medium, low o info (por defecto never).",
    },
    "cli.help.require_profile": {
        "en": "Require every target to conform to this profile (repeatable); exit non-zero if "
              "any target does not. Implies evaluating it, as --profile does.",
        "es": "Exige que cada objetivo cumpla este perfil (repetible); termina con código ≠ 0 si "
              "algún objetivo no lo cumple. Implica evaluarlo, como --profile.",
    },
    "cli.help.quiet": {
        "en": "Suppress the per-target progress printed on standard error.",
        "es": "Silencia el progreso por objetivo que se imprime en la salida de error.",
    },
    "cli.help.verbose": {
        "en": "Print a progress line per service on standard error, with its grade, once the "
              "scan finishes.",
        "es": "Imprime una línea de progreso por servicio en la salida de error, con su nota, "
              "cuando termina el escaneo.",
    },
    "cli.help.color": {
        "en": "Colour the terminal report (overrides the automatic terminal detection).",
        "es": "Colorea el informe en la terminal (anula la detección automática de terminal).",
    },
    "cli.help.no_color": {
        "en": "Never colour the terminal report, even when writing to a terminal.",
        "es": "No colorea nunca el informe en la terminal, aunque se escriba a una terminal.",
    },
    "cli.help.summary_only": {
        "en": "Print only the one-line summary per service, without the per-service detail.",
        "es": "Imprime solo el resumen de una línea por servicio, sin el detalle de cada servicio.",
    },
    "cli.help.notes": {
        "en": "Add the policy's per-algorithm explanations to the text report.",
        "es": "Añade al informe de texto las explicaciones por algoritmo de la política.",
    },
    "cli.help.history_report": {
        "en": "With --history, print how the estate's grades moved across the recorded scans.",
        "es": "Con --history, imprime cómo se movieron las notas del parque entre los escaneos "
              "registrados.",
    },
    "cli.help.export_policy": {
        "en": "Write the effective policy to this file and exit (--config chooses the source).",
        "es": "Escribe la política efectiva en este fichero y termina (--config elige el origen).",
    },
    "cli.help.retries": {
        "en": "Retry a target up to this many times while it stays unreachable "
              "(default 1, i.e. no retry).",
        "es": "Reintenta un objetivo hasta estas veces mientras siga inalcanzable "
              "(por defecto 1, es decir, sin reintento).",
    },
    "cli.help.dns_server": {
        "en": "Resolver to use for the MX/SPF/DKIM/DMARC/DANE/DNSSEC lookups (repeatable; "
              "overrides the system resolver).",
        "es": "Resolutor a usar para las consultas MX/SPF/DKIM/DMARC/DANE/DNSSEC (repetible; "
              "anula el resolutor del sistema).",
    },
    "cli.scan_start": {
        "en": "Scanning {n} target(s)...",
        "es": "Escaneando {n} objetivo(s)...",
    },
    "cli.export_exists": {
        "en": "{path} already exists; not overwriting it.",
        "es": "{path} ya existe; no se sobrescribe.",
    },
    "cli.export_wrote": {
        "en": "wrote the policy to {path}",
        "es": "política escrita en {path}",
    },
    "cli.help.config": {
        "en": "Grade with a custom algorithms.json instead of the bundled policy.",
        "es": "Puntúa con un algorithms.json a la carta en vez de la política incluida.",
    },
    "cli.help.show_policy": {
        "en": "Print what the (optionally --config) policy recognises, and exit.",
        "es": "Imprime lo que reconoce la política (con --config opcional) y termina.",
    },
    "cli.help.ca_bundle": {
        "en": "Validate the certificate chain against this CA bundle (PEM) instead of the "
              "system trust store.",
        "es": "Valida la cadena del certificado contra este *bundle* de CAs (PEM) en vez del "
              "almacén de confianza del sistema.",
    },
    "cli.help.no_trust": {
        "en": "Do not evaluate certificate trust against any store (enumerate the crypto only).",
        "es": "No evalúa la confianza del certificado contra ningún almacén (solo enumera la "
              "criptografía).",
    },
    "cli.help.list_profiles": {
        "en": "List the bundled conformance profiles and exit.",
        "es": "Lista los perfiles de conformidad incluidos y termina.",
    },
    "cli.help.list_vulnerabilities": {
        "en": "List the known vulnerabilities the policy checks, and exit.",
        "es": "Lista las vulnerabilidades conocidas que comprueba la política, y termina.",
    },
    "cli.help.profile": {
        "en": "Evaluate each service against a compliance profile (repeatable); "
              "use <id> or <id>@<edition>.",
        "es": "Evalúa cada servicio contra un perfil de conformidad (repetible); "
              "usa <id> o <id>@<edición>.",
    },
    "cli.unknown_profile": {
        "en": "unknown compliance profile",
        "es": "perfil de conformidad desconocido",
    },
    "cli.help.version": {
        "en": "Show the program version and exit.",
        "es": "Muestra la versión del programa y termina.",
    },
    "cli.help.list_plugins": {
        "en": "List the detection plugins that would load and exit.",
        "es": "Lista los plugins de detección que se cargarían y termina.",
    },
    "cli.help.plugin_dir": {
        "en": "Also load detection plugins from DIR (repeatable). The directory must not "
              "be writable by group or others.",
        "es": "Carga además plugins de detección desde DIR (repetible). El directorio no "
              "puede ser escribible por el grupo ni por otros.",
    },
    "cli.no_profiles": {
        "en": "No conformance profiles are bundled yet (see the build roadmap).",
        "es": "Todavía no se incluye ningún perfil de conformidad (ver el roadmap).",
    },
    "cli.no_plugins": {
        "en": "No detection plugins loaded.",
        "es": "No se cargó ningún plugin de detección.",
    },
    "cli.no_targets": {
        "en": "No targets to scan. Give a domain or host, or a file with -f.",
        "es": "No hay objetivos que escanear. Da un dominio o host, o un fichero con -f.",
    },
    "cli.report.cleartext": {
        "en": "cleartext only (no STARTTLS)",
        "es": "solo texto claro (sin STARTTLS)",
    },
    "cli.report.unreachable": {
        "en": "unreachable",
        "es": "inalcanzable",
    },
    "cli.help.wizard": {
        "en": (
            "interactive mode: build the command by answering questions (targets, "
            "profiles, formats, scanning, trust, history...), show it, and run it "
            "(needs a terminal)"
        ),
        "es": (
            "modo interactivo: construye la orden respondiendo preguntas (objetivos, "
            "normativas, formatos, escaneo, confianza, historial...), la muestra y la "
            "ejecuta (necesita terminal)"
        ),
    },
    "cli.wizard_needs_tty": {
        "en": "The wizard needs an interactive terminal (stdin is not a tty).\n",
        "es": "El asistente necesita un terminal interactivo (stdin no es un tty).\n",
    },
    # --- interactive wizard (--wizard) ---
    "ui.yes_no_default_yes": {"en": "Y/n", "es": "S/n"},
    "ui.yes_no_default_no": {"en": "y/N", "es": "s/N"},
    "ui.yes_no_retry": {"en": "Please answer yes or no.", "es": "Responde sí o no."},
    "ui.int_retry": {"en": "Please enter a whole number.", "es": "Introduce un número entero."},
    "ui.multi_hint": {
        "en": "Enter numbers separated by commas, 'a' for all, or blank for none.",
        "es": "Escribe números separados por comas, 'a' para todas, o vacío para ninguna.",
    },
    "ui.multi_prompt": {"en": "Choice [{label}]: ", "es": "Elección [{label}]: "},
    "ui.default_label_all": {"en": "all", "es": "todas"},
    "ui.default_label_none": {"en": "none", "es": "ninguna"},
    "ui.multi_bad_token": {
        "en": "'{token}' is not a number from 1 to {n}.",
        "es": "'{token}' no es un número de 1 a {n}.",
    },
    "wiz.title": {
        "en": "== mailServerChecker wizard ==", "es": "== Asistente de mailServerChecker ==",
    },
    "wiz.intro": {
        "en": "Answer the questions to build a command. Nothing is scanned until you confirm.",
        "es": "Responde para construir una orden. No se escanea nada hasta que confirmes.",
    },
    "wiz.default_hint": {
        "en": "Press Enter to accept the default shown in [brackets].",
        "es": "Pulsa Enter para aceptar el valor por defecto entre [corchetes].",
    },
    "wiz.sec_profiles": {"en": "-- Compliance profiles --", "es": "-- Perfiles de conformidad --"},
    "wiz.profiles_intro": {
        "en": "Each endpoint's TLS is judged against these standards. All by default.",
        "es": "El TLS de cada servicio se juzga contra estas normas. Todas por defecto.",
    },
    "wiz.evaluate_prompt": {"en": "Evaluate which profiles?", "es": "¿Evaluar qué perfiles?"},
    "wiz.fail_insecure_gate": {
        "en": "Exit non-zero if any endpoint is INSECURE (for CI gating)?",
        "es": "¿Salir con error si algún servicio es INSEGURO (para bloquear en CI)?",
    },
    "wiz.trust_gate": {
        "en": "Change how the certificate chain is trusted?",
        "es": "¿Cambiar cómo se confía en la cadena de certificados?",
    },
    "wiz.sec_trust": {"en": "-- Certificate trust --", "es": "-- Confianza de certificados --"},
    "wiz.ca_bundle_prompt": {
        "en": "Path to a custom CA bundle (blank for the system store)",
        "es": "Ruta a un CA bundle propio (vacío para el almacén del sistema)",
    },
    "wiz.no_trust_gate": {
        "en": "Report the chain but never treat it as trusted (--no-trust)?",
        "es": "¿Informar de la cadena pero no darla nunca por confiable (--no-trust)?",
    },
    "wiz.sec_targets": {"en": "-- Targets --", "es": "-- Objetivos --"},
    "wiz.target_prompt": {
        "en": "Domains or hosts to audit (space-separated)",
        "es": "Dominios o hosts a auditar (separados por espacios)",
    },
    "wiz.inventory_prompt": {
        "en": "Or a file with one target per line (path, or blank)",
        "es": "O un fichero con un objetivo por línea (ruta, o vacío)",
    },
    "wiz.cancelled_no_target": {
        "en": "No target given; nothing to do.",
        "es": "No diste ningún objetivo; nada que hacer.",
    },
    "wiz.sni_prompt": {
        "en": "Force a TLS SNI name (for auditing an IP; blank for none)",
        "es": "Fuerza un nombre SNI de TLS (para auditar una IP; vacío para ninguno)",
    },
    "wiz.port_prompt": {
        "en": "Default port(s) for targets without one (e.g. 25,465,587; blank for defaults)",
        "es": "Puerto(s) por defecto para metas sin uno (p. ej. 25,465,587; vacío = por defecto)",
    },
    "wiz.sec_output": {"en": "-- Output --", "es": "-- Salida --"},
    "wiz.format_prompt": {"en": "Report format(s):", "es": "Formato(s) del informe:"},
    "wiz.write_file_gate": {
        "en": "Write the report to a file?", "es": "¿Escribir el informe a un fichero?",
    },
    "wiz.output_path_prompt": {"en": "Output path", "es": "Ruta de salida"},
    "wiz.scanning_gate": {
        "en": "Tune the scan (timeout, concurrency, custom policy)?",
        "es": "¿Ajustar el escaneo (timeout, concurrencia, política a la carta)?",
    },
    "wiz.sec_scanning": {"en": "-- Scanning --", "es": "-- Escaneo --"},
    "wiz.timeout_prompt": {
        "en": "Per-connection timeout (seconds)", "es": "Timeout por conexión (segundos)",
    },
    "wiz.concurrency_prompt": {
        "en": "Targets to scan at once", "es": "Objetivos a escanear a la vez",
    },
    "wiz.config_prompt": {
        "en": "Custom algorithms.json (path, or blank)",
        "es": "algorithms.json a la carta (ruta, o vacío)",
    },
    "wiz.active_warning": {
        "en": "Active probes send crafted, disruptive traffic -- only against servers you may "
              "test.",
        "es": "Las sondas activas envían tráfico manipulado y disruptivo -- solo contra servidores "
              "que puedas probar.",
    },
    "wiz.active_gate": {"en": "Run the active probes?", "es": "¿Lanzar las sondas activas?"},
    "wiz.history_gate": {
        "en": "Track history or compare against a baseline?",
        "es": "¿Llevar histórico o comparar contra una línea base?",
    },
    "wiz.sec_history": {"en": "-- History / compare --", "es": "-- Histórico / comparación --"},
    "wiz.history_prompt": {
        "en": "History file (path, or blank)", "es": "Fichero de histórico (ruta, o vacío)",
    },
    "wiz.compare_prompt": {
        "en": "Baseline report to compare against (path, or blank)",
        "es": "Informe base con el que comparar (ruta, o vacío)",
    },
    "wiz.regression_gate": {
        "en": "Exit non-zero on a regression?", "es": "¿Salir con código ≠ 0 si hay regresión?",
    },
    "wiz.plugins_gate": {
        "en": "Load detection plugins from a directory?",
        "es": "¿Cargar plugins de detección de un directorio?",
    },
    "wiz.plugin_dir_prompt": {
        "en": "Plugin directory (path)", "es": "Directorio de plugins (ruta)",
    },
    "wiz.command_header": {"en": "The command:", "es": "La orden:"},
    "wiz.command_save": {
        "en": "Save it to re-run this scan later without the wizard.",
        "es": "Guárdala para repetir este escaneo más tarde sin el asistente.",
    },
    "wiz.launch_gate": {"en": "Run it now?", "es": "¿Ejecutarla ahora?"},
    "wiz.declined": {"en": "Not run. The command above is ready when you are.",
                     "es": "No se ejecutó. La orden de arriba está lista cuando quieras."},
    # -- report: HTML renderer ----------------------------------------------
    "rep.html.doc_title": {"en": "{tool} report", "es": "Informe de {tool}"},
    "rep.html.audit_title": {"en": "Mail security report", "es": "Informe de seguridad del correo"},
    "rep.html.targets_count": {"en": "{count} domain(s)", "es": "{count} dominio(s)"},
    # summary: stat cards
    "rep.html.stat_domains": {"en": "domains", "es": "dominios"},
    "rep.html.stat_reachable": {"en": "services reachable", "es": "servicios accesibles"},
    "rep.html.stat_secure": {"en": "secure", "es": "seguros"},
    "rep.html.stat_need_action": {"en": "need action", "es": "requieren acción"},
    "rep.html.stat_vulnerable": {"en": "with known CVEs", "es": "con CVE conocidas"},
    "rep.html.stat_avg_score": {"en": "average score", "es": "puntuación media"},
    # summary: widespread vulnerabilities
    "rep.html.widespread_heading": {
        "en": "Most widespread vulnerabilities",
        "es": "Vulnerabilidades más extendidas",
    },
    "rep.html.col_identifier": {"en": "Identifier", "es": "Identificador"},
    "rep.html.col_services": {"en": "Services", "es": "Servicios"},
    "rep.html.count_of": {"en": "{count} of {total}", "es": "{count} de {total}"},
    # summary: conformance by profile
    "rep.html.conformance_heading": {
        "en": "Conformance by profile",
        "es": "Conformidad por perfil",
    },
    "rep.html.conformance_intro": {
        "en": "How the whole run looks to each published standard.",
        "es": "Cómo se ve toda la ejecución para cada estándar publicado.",
    },
    "rep.html.conf_summary": {"en": "{passed}/{total} pass", "es": "{passed}/{total} cumplen"},
    "rep.html.conf_conform": {"en": "Conforming", "es": "Cumplen"},
    "rep.html.conf_fail": {"en": "Failing", "es": "Incumplen"},
    "rep.html.conf_not_assessed": {"en": "Not assessed", "es": "No evaluados"},
    # summary: all-domains table
    "rep.html.all_targets": {"en": "All domains", "es": "Todos los dominios"},
    "rep.html.col_domain": {"en": "Domain", "es": "Dominio"},
    "rep.html.col_verdict": {"en": "Worst verdict", "es": "Peor veredicto"},
    "rep.html.col_findings": {"en": "Findings", "es": "Hallazgos"},
    # details section
    "rep.html.details_heading": {"en": "Domains", "es": "Dominios"},
    "rep.html.expand_all": {"en": "expand all", "es": "expandir todo"},
    "rep.html.collapse_all": {"en": "collapse all", "es": "contraer todo"},
    "rep.html.policies_heading": {"en": "DNS mail policies", "es": "Políticas de correo en DNS"},
    "rep.html.domain_findings": {"en": "Domain findings", "es": "Hallazgos del dominio"},
    # per-service
    "rep.html.implicit_tls": {"en": "implicit TLS", "es": "TLS implícito"},
    "rep.html.starttls": {"en": "STARTTLS", "es": "STARTTLS"},
    "rep.html.findings_section": {"en": "Findings", "es": "Hallazgos"},
    "rep.html.vulnerabilities_section": {"en": "Vulnerabilities", "es": "Vulnerabilidades"},
    "rep.html.conformance_section": {"en": "Standards conformance", "es": "Conformidad normativa"},
    "rep.html.fix_label": {"en": "Fix:", "es": "Solución:"},
    "rep.html.see_label": {"en": "See:", "es": "Véase:"},
    "rep.html.badge_pass": {"en": "pass", "es": "cumple"},
    "rep.html.badge_fail": {"en": "fail", "es": "incumple"},
    "rep.html.badge_not_assessed": {"en": "not assessed", "es": "no evaluado"},
    # legend and footer
    "rep.html.legend_heading": {"en": "Grade legend", "es": "Leyenda de notas"},
    "rep.html.legend_strong": {
        "en": "Strong, no known weakness.",
        "es": "Fuerte, sin debilidad conocida.",
    },
    "rep.html.legend_acceptable": {
        "en": "Safe today, being phased out.",
        "es": "Seguro hoy, en retirada.",
    },
    "rep.html.legend_weak": {
        "en": "Outdated; plan to replace it.",
        "es": "Obsoleto; planifica su reemplazo.",
    },
    "rep.html.legend_broken": {"en": "Broken; fix it now.", "es": "Roto; arréglalo ya."},
    "rep.html.scoring": {
        "en": "The grade weighs every class; the worst offender caps it.",
        "es": "La nota pondera cada clase; el peor caso la limita.",
    },
    "rep.html.footer_generated_by": {
        "en": "Generated by {tool} {version}.",
        "es": "Generado por {tool} {version}.",
    },
    "rep.html.footer_reflects": {
        "en": "It reflects the servers as they answered at scan time.",
        "es": "Refleja los servidores tal y como respondieron al escanear.",
    },
    # -- report: verify / exploit (PoC) labels -------------------------------
    "rep.html.poc_heading": {"en": "How to verify it (PoC)", "es": "Cómo verificarlo (PoC)"},
    "rep.html.secure_config": {"en": "Secure configuration", "es": "Configuración segura"},
    # -- report: per-mechanism probe notes and fixes -------------------------
    "rep.expl.spf_probe": {
        "en": "Shows the SPF record; a ~all/?all/+all qualifier lets forged senders pass, so a "
              "receiver will not hard-reject spoofed mail.",
        "es": "Muestra el registro SPF; un calificador ~all/?all/+all deja pasar remitentes "
              "falsificados, así que el receptor no rechazará el correo suplantado.",
    },
    "rep.expl.spf_fix": {
        "en": "Publish one SPF TXT record listing only your real senders and ending in -all "
              "(hard fail), not ~all/?all/+all.",
        "es": "Publica un único TXT SPF que liste solo tus emisores reales y termine en -all "
              "(rechazo), no ~all/?all/+all.",
    },
    "rep.expl.dmarc_probe": {
        "en": "Shows the DMARC policy; p=none (or no record) means receivers will not reject mail "
              "that fails SPF/DKIM, so spoofing is delivered.",
        "es": "Muestra la política DMARC; p=none (o sin registro) significa que los receptores no "
              "rechazan el correo que falla SPF/DKIM, así que la suplantación se entrega.",
    },
    "rep.expl.dmarc_fix": {
        "en": "Publish _dmarc with p=reject (at least quarantine), sp=reject, adkim=s, aspf=s and "
              "a rua= address for reports.",
        "es": "Publica _dmarc con p=reject (al menos quarantine), sp=reject, adkim=s, aspf=s y una "
              "dirección rua= para informes.",
    },
    "rep.expl.dkim_probe": {
        "en": "Shows the DKIM public key for the selector; a short key (<1024 bits), a revoked or "
              "testing (t=y) selector makes signatures forgeable or ignored.",
        "es": "Muestra la clave pública DKIM del selector; una clave corta (<1024 bits), un "
              "selector revocado o en pruebas (t=y) hace las firmas falsificables o ignoradas.",
    },
    "rep.expl.dkim_fix": {
        "en": "Sign with DKIM using an RSA key of >=2048 bits (or Ed25519) and SHA-256; remove "
              "testing/revoked selectors.",
        "es": "Firma con DKIM usando una clave RSA de >=2048 bits (o Ed25519) y SHA-256; retira "
              "los selectores en pruebas o revocados.",
    },
    "rep.expl.mtasts_dns": {
        "en": "Shows the MTA-STS TXT record that points to the policy.",
        "es": "Muestra el registro TXT de MTA-STS que apunta a la política.",
    },
    "rep.expl.mtasts_policy": {
        "en": "Fetches the policy; if it is missing or mode: testing, an on-path attacker can "
              "strip STARTTLS and read the mail in cleartext.",
        "es": "Descarga la política; si falta o es mode: testing, un atacante en la ruta puede "
              "quitar STARTTLS y leer el correo en claro.",
    },
    "rep.expl.mtasts_fix": {
        "en": "Publish an MTA-STS policy with mode: enforce, your MX hosts and a long max_age "
              "(>=604800), served over HTTPS from mta-sts.<domain>.",
        "es": "Publica una política MTA-STS con mode: enforce, tus MX y un max_age largo "
              "(>=604800), servida por HTTPS desde mta-sts.<dominio>.",
    },
    "rep.expl.tlsrpt_probe": {
        "en": "Shows the TLS-RPT record (reporting only); without it you get no reports of failed "
              "inbound TLS.",
        "es": "Muestra el registro TLS-RPT (solo informes); sin él no recibes avisos de fallos de "
              "TLS entrante.",
    },
    "rep.expl.tlsrpt_fix": {
        "en": "Publish _smtp._tls with v=TLSRPTv1 and a rua= (mailto: or https:) to receive TLS "
              "failure reports.",
        "es": "Publica _smtp._tls con v=TLSRPTv1 y un rua= (mailto: o https:) para recibir "
              "informes de fallos de TLS.",
    },
    "rep.expl.dane_dns": {
        "en": "Shows the TLSA (DANE) records; if there are none, the MX certificate is not pinned.",
        "es": "Muestra los registros TLSA (DANE); si no hay ninguno, el certificado del MX no está "
              "anclado.",
    },
    "rep.expl.dane_cert": {
        "en": "Shows the certificate the MX serves. With no valid TLSA, an on-path attacker can "
              "present their own certificate and the sender accepts it.",
        "es": "Muestra el certificado que sirve el MX. Sin un TLSA válido, un atacante en la ruta "
              "puede presentar su propio certificado y el emisor lo acepta.",
    },
    "rep.expl.dane_fix": {
        "en": "Publish TLSA records for each MX in a DNSSEC-signed zone, matching the certificate "
              "the MX serves (usage 3 1 1 is typical).",
        "es": "Publica registros TLSA para cada MX en una zona firmada con DNSSEC, casando el "
              "certificado que sirve el MX (usage 3 1 1 es lo típico).",
    },
    "rep.expl.caa_probe": {
        "en": "Shows which CAs may issue certificates for the domain.",
        "es": "Muestra qué CAs pueden emitir certificados para el dominio.",
    },
    "rep.expl.caa_fix": {
        "en": "Publish CAA records authorising only your CA(s), and an iodef= contact for "
              "violation reports.",
        "es": "Publica registros CAA que autoricen solo a tus CAs, y un contacto iodef= para "
              "avisos de infracción.",
    },
    "rep.expl.bimi_probe": {
        "en": "Shows the BIMI record (logo/VMC).",
        "es": "Muestra el registro BIMI (logo/VMC).",
    },
    "rep.expl.bimi_fix": {
        "en": "Publish BIMI with an SVG logo over HTTPS and a VMC from a recognised authority; "
              "BIMI needs DMARC at enforce.",
        "es": "Publica BIMI con un logo SVG por HTTPS y un VMC de una autoridad reconocida; BIMI "
              "requiere DMARC en enforce.",
    },
    "rep.expl.cleartext_tls": {
        "en": "Checks whether the service offers TLS (STARTTLS or implicit) before accepting "
              "credentials.",
        "es": "Comprueba si el servicio ofrece TLS (STARTTLS o implícito) antes de aceptar "
              "credenciales.",
    },
    "rep.expl.cleartext_session": {
        "en": "Opens a plain session: if AUTH LOGIN/PLAIN is offered before STARTTLS, credentials "
              "travel in cleartext and can be sniffed.",
        "es": "Abre una sesión en claro: si se ofrece AUTH LOGIN/PLAIN antes de STARTTLS, las "
              "credenciales viajan en claro y se pueden capturar.",
    },
    "rep.expl.cleartext_fix": {
        "en": "Require STARTTLS before AUTH (or use implicit TLS on 465/993/995); never advertise "
              "LOGIN/PLAIN on a cleartext session.",
        "es": "Exige STARTTLS antes de AUTH (o usa TLS implícito en 465/993/995); nunca ofrezcas "
              "LOGIN/PLAIN en una sesión en claro.",
    },
    "rep.expl.tls_probe": {
        "en": "Shows the negotiated TLS version, cipher and extensions, so you can confirm the "
              "weakness.",
        "es": "Muestra la versión TLS, el cifrado y las extensiones negociadas, para que confirmes "
              "la debilidad.",
    },
    "rep.expl.tls_fix": {
        "en": "Offer only TLS 1.2+/1.3 with AEAD ciphers and forward secrecy; disable TLS "
              "compression, insecure renegotiation and SSLv2/3.",
        "es": "Ofrece solo TLS 1.2+/1.3 con cifrados AEAD y secreto hacia adelante; desactiva la "
              "compresión TLS, la renegociación insegura y SSLv2/3.",
    },
}
