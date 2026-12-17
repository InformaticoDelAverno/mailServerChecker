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
    "cli.active_warning": {
        "en": "Warning: --active sends crafted, potentially disruptive traffic. Use it only "
              "against mail servers you are authorised to test.",
        "es": "Aviso: --active envía tráfico manipulado y potencialmente disruptivo. Úsalo solo "
              "contra servidores de correo que estés autorizado a probar.",
    },
    # -- what the CLI says when something is wrong -----------------------------
    # Every diagnostic the CLI prints goes through the catalogue, so a run with --lang es
    # never drops an English sentence into a Spanish console. What travels as an argument
    # is DATA and is never translated: a path, an identifier, a format or profile name,
    # and the text of an exception raised elsewhere (a system error, a parse refusal).
    # "error:"/"warning:" stay as they are in both languages: they are the shape the shell
    # and CI logs grep for, not prose.
    "cli.err.generic": {"en": "error: {exc}", "es": "error: {exc}"},
    "cli.err.ca_bundle": {
        "en": "error: --ca-bundle {path}: no such file, not readable, or no PEM certificate in it",
        "es": "error: --ca-bundle {path}: no existe, no se puede leer o no contiene ningún "
              "certificado PEM",
    },
    "cli.warn.plugin_not_loaded": {
        "en": "warning: plugin not loaded: {problem}",
        "es": "aviso: plugin no cargado: {problem}",
    },
    # A target that is no target: beside valid ones it is still in the report, as not
    # scanned; alone, the run stops after it (cli.err.no_valid_target).
    "cli.warn.invalid_target": {
        "en": "warning: {message}; reported as not scanned",
        "es": "aviso: {message}; se informa como sin analizar",
    },
    "cli.warn.invalid_target_alone": {"en": "warning: {message}", "es": "aviso: {message}"},
    "cli.err.reanalyse_conflict": {
        "en": "error: --reanalyse re-judges stored reports and never scans, so targets (and "
              "--file) have nothing to do: give either the reports to re-judge or the targets "
              "to scan, not both.",
        "es": "error: --reanalyse vuelve a juzgar informes guardados y no escanea nada, así que "
              "los objetivos (y --file) no pintan nada: da o los informes a reanalizar o los "
              "objetivos a escanear, no las dos cosas.",
    },
    # -- what --compare and --history print ------------------------------------
    # These headings and every change line below used to be English literals inside cli.py
    # and compare.py, so a Spanish report ended with an English paragraph. They go through
    # the catalogue like everything else a person reads.
    "cli.err.bad_dns_server": {
        "en": "--dns-server takes an IP address, not a name: {value}",
        "es": "--dns-server lleva una dirección IP, no un nombre: {value}",
    },
    "cli.history.moved": {
        "en": "{improved} improved, {regressed} regressed, {held} unchanged",
        "es": "{improved} han mejorado, {regressed} han empeorado, {held} siguen igual",
    },
    "cli.history.moved_service": {
        "en": "{service}: {before} -> {after} ({direction})",
        "es": "{service}: {before} -> {after} ({direction})",
    },
    "cli.history.improved": {"en": "improved", "es": "ha mejorado"},
    "cli.history.regressed": {"en": "regressed", "es": "ha empeorado"},
    "cli.history.unchanged": {"en": "unchanged", "es": "sigue igual"},
    "cli.history.not_comparable": {
        "en": "not comparable: a partial scan's grade is only a ceiling",
        "es": "no comparable: la nota de un escaneo parcial es solo un techo",
    },
    "cli.history.moved_partial": {
        "en": ", {partial} not comparable (partial scans)",
        "es": ", {partial} no comparables (escaneos parciales)",
    },
    "cmp.grade_improved": {
        "en": "{service}: improved, grade {before} -> {after}",
        "es": "{service}: ha mejorado, nota {before} -> {after}",
    },
    "cmp.grade_regressed": {
        "en": "{service}: regressed, grade {before} -> {after}",
        "es": "{service}: ha empeorado, nota {before} -> {after}",
    },
    "cmp.grade_not_comparable": {
        "en": "{service}: grade {before} -> {after}, not comparable (a partial scan's grade is "
              "only a ceiling)",
        "es": "{service}: nota {before} -> {after}, no comparable (la nota de un escaneo parcial "
              "es solo un techo)",
    },
    "cmp.finding_not_comparable": {
        "en": "{service}: finding «{title}» now, but the baseline scan was partial and did not "
              "measure it: not comparable, not shown new",
        "es": "{service}: el hallazgo «{title}» aparece ahora, pero el escaneo de la línea "
              "base fue parcial y no lo midió: no comparable, no se da por nuevo",
    },
    "cmp.vulnerability_not_comparable": {
        "en": "{service}: vulnerability {name} now, but the baseline scan was partial: not "
              "comparable, not shown new",
        "es": "{service}: la vulnerabilidad {name} aparece ahora, pero el escaneo de la línea base "
              "fue parcial: no comparable, no se da por nueva",
    },
    "cmp.offers_not_comparable": {
        "en": "{service}: offers {kind} {name}, which the partial baseline scan did not "
              "measure: not comparable",
        "es": "{service}: ofrece {kind} {name}, que el escaneo parcial de la línea base no "
              "midió: no comparable",
    },
    "cmp.finding_unseen": {
        "en": "{service}: finding «{title}» not seen, but this scan is partial: not shown resolved",
        "es": "{service}: el hallazgo «{title}» no aparece, pero este escaneo es parcial: no se da "
              "por resuelto",
    },
    "cmp.vulnerability_unseen": {
        "en": "{service}: vulnerability {name} not seen, but this scan is partial: not shown "
              "resolved",
        "es": "{service}: la vulnerabilidad {name} no aparece, pero este escaneo es parcial: no se "
              "da por resuelta",
    },
    "cmp.offers_unseen": {
        "en": "{service}: {kind} {name} not seen, but this scan is partial: not shown as no "
              "longer offered",
        "es": "{service}: {kind} {name} no aparece, pero este escaneo es parcial: no se da por "
              "retirado",
    },
    "cmp.finding_new": {
        "en": "{service}: new finding «{title}»",
        "es": "{service}: hallazgo nuevo «{title}»",
    },
    "cmp.finding_resolved": {
        "en": "{service}: resolved finding «{title}»",
        "es": "{service}: hallazgo resuelto «{title}»",
    },
    "cmp.vulnerability_new": {
        "en": "{service}: new vulnerability {name}",
        "es": "{service}: vulnerabilidad nueva {name}",
    },
    "cmp.vulnerability_resolved": {
        "en": "{service}: resolved vulnerability {name}",
        "es": "{service}: vulnerabilidad resuelta {name}",
    },
    "cmp.offers_now": {
        "en": "{service}: now offers {kind} {name}",
        "es": "{service}: ahora ofrece {kind}: {name}",
    },
    "cmp.offers_no_longer": {
        "en": "{service}: no longer offers {kind} {name}",
        "es": "{service}: ya no ofrece {kind}: {name}",
    },
    "cmp.certificate_changed": {
        "en": "{service}: certificate changed {before} -> {after}",
        "es": "{service}: el certificado ha cambiado {before} -> {after}",
    },
    "cmp.vulnerability_name": {"en": "«{title}» ({id})", "es": "«{title}» ({id})"},
    "cmp.vulnerability_id": {"en": "«{id}»", "es": "«{id}»"},
    "cmp.service_new": {"en": "{service}: new service", "es": "{service}: servicio nuevo"},
    "cmp.service_gone": {
        "en": "{service}: gone from the scan",
        "es": "{service}: ya no aparece en el escaneo",
    },
    "cmp.policy_finding_new": {
        "en": "{domain} (policy): new finding «{title}»",
        "es": "{domain} (política): hallazgo nuevo «{title}»",
    },
    "cmp.policy_finding_unseen": {
        "en": "{domain} (policy): finding «{title}» not seen, but some lookups of this scan got no "
              "answer: not shown resolved",
        "es": "{domain} (política): el hallazgo «{title}» no aparece, pero algunas consultas "
              "de este escaneo no obtuvieron respuesta: no se da por resuelto",
    },
    "cmp.policy_finding_not_comparable": {
        "en": "{domain} (policy): finding «{title}» shows now, but some lookups of the "
              "baseline got no answer: not comparable, not shown new",
        "es": "{domain} (política): el hallazgo «{title}» aparece ahora, pero algunas "
              "consultas de la línea base no obtuvieron respuesta: no comparable, no se da "
              "por nuevo",
    },
    "cmp.policy_finding_resolved": {
        "en": "{domain} (policy): resolved finding «{title}»",
        "es": "{domain} (política): hallazgo resuelto «{title}»",
    },
    # One target and several are two sentences, not one with a parenthesised plural: the
    # caller picks by the count it already has (see ``rep.plan.closes_one``).
    "cli.scan_start_one": {
        "en": "Scanning 1 target...",
        "es": "Escaneando 1 objetivo...",
    },
    "cli.scan_start_many": {
        "en": "Scanning {n} targets...",
        "es": "Escaneando {n} objetivos...",
    },
    "cli.err.unknown_profile": {
        "en": "error: unknown compliance profile: {id} (run --list-profiles to see them)",
        "es": "error: perfil de conformidad desconocido: {id} (ejecuta --list-profiles para "
              "verlos)",
    },
    "cli.no_profiles": {
        "en": "No conformance profiles are bundled yet (see the build roadmap).",
        "es": "Todavía no se incluye ningún perfil de conformidad (ver el roadmap).",
    },
    "cli.no_plugins": {
        "en": "No detection plugins loaded.",
        "es": "No se cargó ningún plugin de detección.",
    },
    # --list-vulnerabilities prints the policy's own words (already translated by the
    # policy overlay); only the label in front of the reference list is ours.
    "cli.vuln.see": {"en": "See: {references}", "es": "Ver: {references}"},
    "cli.interrupted": {"en": "interrupted", "es": "interrumpido"},
    "cli.err.no_valid_target": {
        "en": "error: no valid target to scan",
        "es": "error: no hay ningún objetivo válido que escanear",
    },
    "cli.no_targets": {
        "en": "error: no targets to scan",
        "es": "error: no hay ningún objetivo que escanear",
    },
    "cli.report.cleartext": {
        "en": "cleartext only (no STARTTLS)",
        "es": "solo texto claro (sin STARTTLS)",
    },
    "cli.report.unreachable": {
        "en": "unreachable",
        "es": "inalcanzable",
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
    "ui.choice_prompt": {"en": "Choice [{label}]: ", "es": "Elección [{label}]: "},
    "ui.choice_bad": {
        "en": "Enter a number from 1 to {n}, or blank for the default.",
        "es": "Escribe un número de 1 a {n}, o vacío para el valor por defecto.",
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
    # The first question of all: a run either contacts servers or re-judges reports that
    # were saved earlier, and the answer decides which of the questions below are worth
    # asking. Re-judging opens no connection, so the wizard never offers a target, a
    # port, a timeout or an active probe on that branch -- and the command it builds
    # therefore never pairs --reanalyse with a target, which the CLI refuses outright.
    "wiz.mode_lead": {
        "en": "First, what this run does:",
        "es": "Primero, qué hace esta ejecución:",
    },
    "wiz.mode_prompt": {
        "en": "Scan servers, or re-judge saved reports?",
        "es": "¿Escanear servidores o volver a juzgar informes guardados?",
    },
    "wiz.mode_scan": {"en": "scan servers now", "es": "escanear servidores ahora"},
    "wiz.mode_reanalyse": {
        "en": "re-judge saved reports with today's policy (no network)",
        "es": "volver a juzgar informes guardados con la política de hoy (sin red)",
    },
    "wiz.reanalyse_prompt": {
        "en": "Saved report files (one per line, blank to finish):",
        "es": "Ficheros de informe guardados (uno por línea, vacío para terminar):",
    },
    "wiz.reanalyse_none": {
        "en": "At least one saved report is needed.",
        "es": "Hace falta al menos un informe guardado.",
    },
    "wiz.sec_profiles": {"en": "-- Compliance profiles --", "es": "-- Perfiles de conformidad --"},
    "wiz.evaluate_lead": {
        "en": "First, what is evaluated (shown in the report):",
        "es": "Primero, qué se evalúa (se mostrará en el informe):",
    },
    "wiz.evaluate_prompt": {
        "en": "Which standards to evaluate? (default: all)",
        "es": "¿Contra qué normativas se evalúa? (por defecto, todas)",
    },
    "wiz.require_lead": {
        "en": "Now, what is required (of those evaluated; the only thing that fails the process):",
        "es": "Ahora, qué se exige (de entre las evaluadas; lo único que hace fallar el proceso):",
    },
    "wiz.require_gate": {
        "en": "Require conformance to any standard (exit 1 if a target does not meet it)?",
        "es": "¿Exigir conformidad con alguna normativa (código 1 si algún objetivo no la cumple)?",
    },
    "wiz.require_prompt": {
        "en": "Standards to require (only from those evaluated)",
        "es": "Normativas a exigir (solo de entre las evaluadas)",
    },
    "wiz.fail_insecure_gate": {
        "en": "Exit non-zero if any endpoint is insecure (for CI gating)?",
        "es": "¿Salir con error si algún servicio es inseguro (para bloquear en CI)?",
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
        "en": "Default ports for targets without one (e.g. 25,465,587; blank for defaults)",
        "es": "Puertos por defecto para metas sin uno (p. ej. 25,465,587; vacío = por defecto)",
    },
    "wiz.sec_output": {"en": "-- Output --", "es": "-- Salida --"},
    "wiz.format_prompt": {"en": "Report formats:", "es": "Formatos del informe:"},
    "wiz.write_file_gate": {
        "en": "Write the report to a file?", "es": "¿Escribir el informe a un fichero?",
    },
    "wiz.output_path_prompt": {"en": "Output path", "es": "Ruta de salida"},
    "wiz.fail_on_prompt": {
        "en": "Fail (exit 1) on findings of a given severity?",
        "es": "¿Fallar (código 1) si hay hallazgos de cierta severidad?",
    },
    "wiz.scanning_gate": {
        "en": "Tune the scan (timeout, concurrency, custom policy)?",
        "es": "¿Ajustar el escaneo (tiempo de espera, concurrencia, política a la carta)?",
    },
    "wiz.sec_scanning": {"en": "-- Scanning --", "es": "-- Escaneo --"},
    "wiz.timeout_prompt": {
        "en": "Per-connection timeout (seconds)", "es": "Tiempo de espera por conexión (segundos)",
    },
    "wiz.concurrency_prompt": {
        "en": "Targets to scan at once", "es": "Objetivos a escanear a la vez",
    },
    "wiz.retries_prompt": {"en": "Retries per target", "es": "Reintentos por objetivo"},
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
    "wiz.sec_presentation": {"en": "-- Presentation --", "es": "-- Presentación --"},
    "wiz.presentation_gate": {
        "en": "Adjust the presentation (colour, notes, summary...)?",
        "es": "¿Ajustar la presentación (color, notas, resumen...)?",
    },
    "wiz.presentation_pick": {"en": "Pick options", "es": "Elige opciones"},
    "wiz.pres_summary_only": {
        "en": "summary table only", "es": "solo la tabla resumen",
    },
    "wiz.pres_notes": {
        "en": "include each finding's explanation",
        "es": "incluir la explicación de cada hallazgo",
    },
    "wiz.pres_no_color": {"en": "no colour", "es": "sin color"},
    "wiz.pres_verbose": {
        "en": "report each target as it finishes",
        "es": "informar de cada objetivo al terminar",
    },
    "wiz.pres_quiet": {
        "en": "silence progress messages", "es": "silenciar los mensajes de progreso",
    },
    "wiz.command_header": {"en": "The command:", "es": "La orden:"},
    "wiz.command_save": {
        "en": "Save it to run the same thing again later without the wizard.",
        "es": "Guárdala para repetir lo mismo más tarde sin el asistente.",
    },
    "wiz.launch_gate": {"en": "Run it now?", "es": "¿Ejecutarla ahora?"},
    "wiz.declined": {"en": "Not run. The command above is ready when you are.",
                     "es": "No se ejecutó. La orden de arriba está lista cuando quieras."},
    # -- report: HTML renderer ----------------------------------------------
    "rep.html.doc_title": {"en": "{tool} report", "es": "Informe de {tool}"},
    "rep.html.audit_title": {"en": "Mail security report", "es": "Informe de seguridad del correo"},
    "rep.html.targets_count_one": {"en": "1 target", "es": "1 objetivo"},
    "rep.html.targets_count_many": {"en": "{count} targets", "es": "{count} objetivos"},
    # summary: stat cards
    "rep.html.stat_domains": {"en": "targets", "es": "objetivos"},
    "rep.html.stat_reachable": {"en": "services reachable", "es": "servicios accesibles"},
    "rep.html.stat_secure": {"en": "secure", "es": "seguros"},
    "rep.html.stat_acceptable": {"en": "acceptable", "es": "aceptables"},
    "rep.html.stat_need_action": {"en": "need action", "es": "requieren acción"},
    "rep.html.stat_vulnerable": {
        "en": "with known vulnerabilities", "es": "con vulnerabilidades conocidas",
    },
    "rep.html.stat_avg_score": {"en": "average score", "es": "puntuación media"},
    # summary: widespread vulnerabilities
    "rep.html.widespread_heading": {
        "en": "Most widespread vulnerabilities",
        "es": "Vulnerabilidades más extendidas",
    },
    "rep.html.col_identifier": {"en": "Identifier", "es": "Identificador"},
    "rep.html.col_services": {"en": "Where", "es": "Dónde"},
    "rep.html.count_of": {"en": "{count} of {total}", "es": "{count} de {total}"},
    "rep.noun.service": {"en": "service", "es": "servicio"},
    "rep.noun.services": {"en": "services", "es": "servicios"},
    "rep.noun.domain": {"en": "domain", "es": "dominio"},
    "rep.noun.domains": {"en": "domains", "es": "dominios"},
    "rep.html.count_of_services": {
        "en": "{count} of {total} {noun}", "es": "{count} de {total} {noun}",
    },
    "rep.html.count_of_domains": {
        "en": "{count} of {total} {noun}", "es": "{count} de {total} {noun}",
    },
    # summary: conformance by profile
    "rep.html.conformance_heading": {
        "en": "Conformance by profile",
        "es": "Conformidad por perfil",
    },
    "rep.html.conformance_intro": {
        "en": "How the whole run looks to each published standard.",
        "es": "Cómo se ve toda la ejecución para cada estándar publicado.",
    },
    "rep.html.conf_summary": {"en": "pass: {passed}/{total}", "es": "cumple: {passed}/{total}"},
    # summary: all-domains table
    "rep.html.all_targets": {"en": "All targets", "es": "Todos los objetivos"},
    "rep.html.col_domain": {"en": "Target", "es": "Objetivo"},
    "rep.html.col_verdict": {"en": "Verdict", "es": "Veredicto"},
    "rep.html.col_findings": {"en": "Findings", "es": "Hallazgos"},
    # details section
    "rep.html.details_heading": {"en": "Domains", "es": "Dominios"},
    "rep.html.expand_all": {"en": "Expand all", "es": "Expandir todo"},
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
    "rep.sarif.no_remediation": {"en": "No remediation recorded.",
                                 "es": "No consta ninguna solución."},
    "rep.sarif.fix": {"en": "**Fix:** {remediation}", "es": "**Solución:** {remediation}"},
    "rep.sarif.conformance": {"en": "Conformance with {name}.", "es": "Conformidad con {name}."},
    "rep.html.badge_fail": {"en": "fail", "es": "incumple"},
    "rep.html.badge_not_assessed": {"en": "not assessed", "es": "sin evaluar"},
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
        "en": "Publish CAA records authorising only your CAs, and an iodef= contact for "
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
    # -- CLI / wizard: the suggested-configuration switch ---------------------
    "wiz.pres_no_config": {
        "en": "without the suggested configuration block",
        "es": "sin el bloque de configuración sugerida",
    },
    # -- report: severity, verdict, category, class and value labels ----------
    # -- version-based vulnerabilities the scan could not settle ------------------
    "vuln.undetermined": {
        "en": "Undetermined: the version the greeting announces is in the affected range, but "
              "the scan cannot tell whether this build carries the fix ({needs}). It does not "
              "count against the grade; if it applies, it is {severity}.",
        "es": "Sin determinar: la versión que anuncia el saludo está en el rango afectado, pero "
              "el escaneo no puede saber si esta compilación lleva el arreglo ({needs}). No "
              "cuenta en la nota; si aplica, su gravedad es {severity}.",
    },
    "vuln.affects.client": {
        "en": "It affects the software as a client (when it sends mail), not this service: "
              "listed for awareness, it does not count against the grade.",
        "es": "Afecta al programa como cliente (cuando envía correo), no a este servicio: se "
              "lista para que se sepa y no cuenta en la nota.",
    },
    "vuln.affects.local": {
        "en": "It needs an attacker who already has local access to the host: listed for "
              "awareness, it does not count against this service's grade.",
        "es": "Necesita un atacante que ya tenga acceso local al equipo: se lista para que se "
              "sepa y no cuenta en la nota de este servicio.",
    },
    "vuln.needs.package_revision": {
        "en": "the greeting does not carry the distribution package revision, and distributions "
              "backport fixes without changing the version number",
        "es": "el saludo no lleva la revisión del paquete de la distribución, y las "
              "distribuciones retroportan arreglos sin cambiar el número de versión",
    },
    "vuln.needs.distribution_data": {
        "en": "the tool has no verified fixed version for this distribution release",
        "es": "la herramienta no tiene una versión corregida verificada para esta versión de "
              "la distribución",
    },
    "vuln.needs.server_config": {
        "en": "it depends on the server's configuration or build options, which a network "
              "scan cannot read",
        "es": "depende de la configuración o de las opciones de compilación del servidor, que "
              "un escaneo por red no puede leer",
    },
    "rep.severity.critical": {"en": "critical", "es": "crítica"},
    "rep.severity.high": {"en": "high", "es": "alta"},
    "rep.severity.medium": {"en": "medium", "es": "media"},
    "rep.severity.low": {"en": "low", "es": "baja"},
    "rep.severity.info": {"en": "informational", "es": "informativa"},
    "rep.txt.target_verdict": {
        "en": "Verdict (services and domain findings): {verdict}",
        "es": "Veredicto (servicios y hallazgos del dominio): {verdict}",
    },
    "rep.verdict.secure": {"en": "secure", "es": "seguro"},
    "rep.verdict.acceptable": {"en": "acceptable", "es": "aceptable"},
    "rep.verdict.weak": {"en": "weak", "es": "débil"},
    "rep.verdict.insecure": {"en": "insecure", "es": "inseguro"},
    "rep.verdict.unknown": {"en": "unknown", "es": "desconocido"},
    "rep.verdict.error": {"en": "error", "es": "error"},
    "rep.cat.recommended": {"en": "recommended", "es": "recomendado"},
    "rep.cat.acceptable": {"en": "acceptable", "es": "aceptable"},
    "rep.cat.weak": {"en": "weak", "es": "débil"},
    "rep.cat.insecure": {"en": "insecure", "es": "inseguro"},
    "rep.cat.informational": {"en": "informational", "es": "informativo"},
    "rep.cat.unknown": {"en": "unknown", "es": "desconocido"},
    "rep.cls.protocol": {"en": "protocol versions", "es": "versiones de protocolo"},
    "rep.cls.cipher": {"en": "cipher suites", "es": "suites de cifrado"},
    "rep.cls.group": {"en": "key-exchange groups", "es": "grupos de intercambio de claves"},
    "rep.cls.signature": {"en": "signature algorithms", "es": "algoritmos de firma"},
    "rep.cls.certificate": {"en": "certificate", "es": "certificado"},
    "rep.cls.compression": {"en": "compression", "es": "compresión"},
    "rep.val.yes": {"en": "yes", "es": "sí"},
    "rep.val.no": {"en": "no", "es": "no"},
    "rep.val.unknown": {"en": "not determined", "es": "sin determinar"},
    "rep.val.unchecked": {"en": "not checked", "es": "sin comprobar"},
    "rep.val.none": {"en": "(none)", "es": "(ninguno)"},
    "rep.pq.enforced": {"en": "enforced", "es": "exigido"},
    "rep.pq.ready": {"en": "ready", "es": "preparado"},
    "rep.pq.not-ready": {"en": "not ready", "es": "no preparado"},
    "rep.pq.unknown": {"en": "unknown", "es": "desconocido"},
    "rep.trust.trusted": {"en": "trusted", "es": "confiable"},
    "rep.trust.untrusted": {"en": "does not reach a trusted root", "es": "no llega a una raíz "
                            "de confianza"},
    "rep.trust.self-signed": {"en": "self-signed", "es": "autofirmado"},
    "rep.trust.expired": {"en": "expired", "es": "caducado"},
    "rep.trust.not-yet-valid": {"en": "not yet valid", "es": "aún no válido"},
    "rep.trust.hostname-mismatch": {"en": "name mismatch", "es": "el nombre no coincide"},
    "rep.trust.incomplete": {"en": "incomplete chain", "es": "cadena incompleta"},
    "rep.trust.not-checked": {"en": "not checked", "es": "sin comprobar"},
    "rep.trust.unknown": {"en": "unknown", "es": "desconocido"},
    "rep.dane.match": {"en": "the certificate matches the TLSA record",
                       "es": "el certificado casa con el registro TLSA"},
    "rep.dane.no-match": {"en": "the certificate does not match the TLSA record",
                          "es": "el certificado no casa con el registro TLSA"},
    "rep.dane.unknown": {"en": "not evaluable", "es": "no evaluable"},
    "rep.dnssec.ok": {"en": "authenticated", "es": "autenticado"},
    "rep.dnssec.unsigned": {"en": "unsigned", "es": "sin firmar"},
    "rep.dnssec.unknown": {"en": "unknown", "es": "desconocido"},
    "rep.compression.enabled": {"en": "enabled", "es": "activada"},
    "rep.compression.disabled": {"en": "disabled", "es": "desactivada"},
    "rep.compression.unknown": {"en": "unknown", "es": "desconocida"},
    "rep.mtls.required": {"en": "required", "es": "exigido"},
    "rep.resumption.id": {"en": "session id", "es": "identificador de sesión"},
    "rep.resumption.ticket": {"en": "ticket", "es": "ticket"},
    "rep.mtls.requested": {"en": "requested", "es": "solicitado"},
    # -- report: section titles -----------------------------------------------
    "rep.sec.summary": {"en": "Summary", "es": "Resumen"},
    "rep.sec.findings": {"en": "Findings", "es": "Hallazgos"},
    "rep.sec.vulnerabilities": {"en": "Vulnerabilities", "es": "Vulnerabilidades"},
    "rep.sec.domain_findings": {"en": "Domain findings", "es": "Hallazgos del dominio"},
    "rep.sec.recommendations": {
        "en": "Suggested configuration ({software})",
        "es": "Configuración sugerida ({software})",
    },
    "rep.sec.dns_records": {"en": "Suggested DNS records", "es": "Registros DNS sugeridos"},
    "rep.sec.technical_detail": {"en": "Technical detail", "es": "Detalle técnico"},
    "rep.sec.compliance": {"en": "Standards conformance", "es": "Conformidad normativa"},
    "rep.sec.remediation_plan": {
        "en": "Fleet remediation plan",
        "es": "Plan de remediación del parque",
    },
    "rep.sec.expiring": {
        "en": "Expiry calendar",
        "es": "Calendario de caducidades",
    },
    # -- report: the expiry calendar -------------------------------------------
    # One line per thing that runs out, and the window it was drawn with. The wording
    # names a certificate because a certificate is the only thing this tool measures and
    # dates; the day another kind is dated, it gets its own line rather than borrowing
    # this one and quietly calling itself a certificate.
    #
    # The count governs the wording, so each key carries the plural and a ``_one`` beside
    # it: "quedan 5 días" and "queda 1 día" are two sentences, not one with a "(s)" in it.
    # A window of exactly one day is said in hours, which is how anybody says it.
    "rep.cal.window": {
        "en": "What expires within the next {days} days, nearest date first; anything "
              "already past its date comes first, marked expired.",
        "es": "Lo que caduca en los próximos {days} días, con lo más próximo primero; lo "
              "que ya ha caducado va delante, marcado caducado.",
    },
    "rep.cal.window_one": {
        "en": "What expires within the next 24 hours, nearest date first; anything "
              "already past its date comes first, marked expired.",
        "es": "Lo que caduca en las próximas 24 horas, con lo más próximo primero; lo "
              "que ya ha caducado va delante, marcado caducado.",
    },
    "rep.cal.none": {
        "en": "Nothing expires within the next {days} days.",
        "es": "Nada caduca en los próximos {days} días.",
    },
    "rep.cal.none_one": {
        "en": "Nothing expires within the next 24 hours.",
        "es": "Nada caduca en las próximas 24 horas.",
    },
    "rep.cal.item": {
        "en": "Certificate {what} — {domain} · {service} — expires on {date}: "
              "{days} days left.",
        "es": "Certificado {what} — {domain} · {service} — caduca el {date}: quedan "
              "{days} días.",
    },
    "rep.cal.item_one": {
        "en": "Certificate {what} — {domain} · {service} — expires on {date}: 1 day left.",
        "es": "Certificado {what} — {domain} · {service} — caduca el {date}: queda 1 día.",
    },
    "rep.cal.expired": {
        "en": "Expired · Certificate {what} — {domain} · {service} — expired on {date}: "
              "{days} days ago.",
        "es": "Caducado · Certificado {what} — {domain} · {service} — caducó el {date}: "
              "hace {days} días.",
    },
    "rep.cal.expired_one": {
        "en": "Expired · Certificate {what} — {domain} · {service} — expired on {date}: "
              "1 day ago.",
        "es": "Caducado · Certificado {what} — {domain} · {service} — caducó el {date}: "
              "hace 1 día.",
    },
    # -- report: the fleet remediation plan ------------------------------------
    "rep.plan.intro": {
        "en": "Grouped by the change to apply rather than by server: what closes the most "
              "comes first.",
        "es": "Agrupado por el cambio que hay que aplicar, no por servidor: primero lo que "
              "más cierra.",
    },
    # Where each kind of change is applied. Pasting a DNS record into main.cf is an
    # expensive mistake, so the section says it before the first entry rather than
    # trusting the label on each one to be read.
    "rep.plan.intro_kinds": {
        "en": "A DNS record goes in the domain's zone; a directive, in the mail server's "
              "configuration.",
        "es": "Un registro DNS va en la zona del dominio; una directiva, en la "
              "configuración del servidor de correo.",
    },
    "rep.plan.item": {"en": "{n}. {change}", "es": "{n}. {change}"},
    "rep.plan.change": {"en": "[{kind}] {change}", "es": "[{kind}] {change}"},
    "rep.plan.kind_config": {"en": "server directive", "es": "directiva de servidor"},
    "rep.plan.kind_dns": {"en": "DNS record", "es": "registro DNS"},
    "rep.plan.kind_action": {"en": "action", "es": "acción"},
    "rep.plan.closes_one": {
        "en": "Closes 1 finding ({severity}).",
        "es": "Cierra 1 hallazgo ({severity}).",
    },
    "rep.plan.closes_many": {
        "en": "Closes {n} findings; the worst is {severity}.",
        "es": "Cierra {n} hallazgos; el peor es {severity}.",
    },
    "rep.plan.targets": {"en": "Applies to: {targets}", "es": "Se aplica en: {targets}"},
    "rep.val.and_more": {"en": "and {n} more", "es": "y {n} más"},
    # One entry, one comment: the one the first place it applies to was given. The
    # comment names what stops being accepted, and each server names what IT offers,
    # so applying the line fleet-wide on the strength of that one sentence retires,
    # somewhere down the list, something the sentence never mentioned.
    "rep.plan.caveat_varies": {
        "en": "The caveat above is {target}'s; what this removes differs from server to "
              "server, so read each server's own block before rolling it out.",
        "es": "El aviso de arriba es el de {target}; lo que retira cambia de un servidor a "
              "otro, así que lee el bloque de cada uno antes de desplegarlo.",
    },
    "rep.plan.none": {
        "en": "No pending change closes a finding: there is nothing to plan.",
        "es": "Ningún cambio pendiente cierra hallazgos: no hay nada que planificar.",
    },
    # -- report: the reanalysis banner and what it could not re-judge ----------
    # The banner exists so this report cannot be mistaken for a fresh audit. It names the
    # source and the date the OBSERVATIONS were taken -- not today -- because an audit dated
    # today over six-month-old observations, unmarked, is a lie with a report's formatting.
    "rep.sec.reanalysis": {
        "en": "Reanalysis — judged from stored reports, not from a fresh scan",
        "es": "Reanálisis — juzgado sobre informes guardados, no sobre un escaneo nuevo",
    },
    "rep.re.intro": {
        "en": "The observations below were recorded by an earlier scan and re-judged with "
              "today's policy. Nothing here was measured now; nothing here was on the "
              "network.",
        "es": "Las observaciones de abajo las registró un escaneo anterior y se han vuelto a "
              "juzgar con la política de hoy. Aquí no se ha medido nada ahora; aquí no ha "
              "salido nada a la red.",
    },
    "rep.re.source": {
        "en": "Source: {path} — scan of {scanned_at} (schema {schema})",
        "es": "Origen: {path} — escaneo de {scanned_at} (esquema {schema})",
    },
    "rep.re.scanned_at_unknown": {
        "en": "an unrecorded date",
        "es": "fecha no registrada",
    },
    "rep.re.rejudged_at": {
        "en": "Re-judged: {at}",
        "es": "Reanalizado: {at}",
    },
    "rep.sec.not_reevaluated": {
        "en": "Not re-evaluated",
        "es": "Sin reevaluar",
    },
    # Singular and plural are two strings, not one with a "(s)" in it: a parenthesised
    # plural is a calque of English and reads as machine output, not as prose somebody wrote.
    "rep.re.unjudged_intro_one": {
        "en": "These judgements could not be remade from what the report recorded. They are "
              "not clean: they are unknown.",
        "es": "Estos juicios no se han podido rehacer con lo que registró el informe. No "
              "están limpios: están sin saber.",
    },
    "rep.re.unjudged_intro_many": {
        "en": "These judgements could not be remade from what the reports recorded. They are "
              "not clean: they are unknown.",
        "es": "Estos juicios no se han podido rehacer con lo que registraron los informes. No "
              "están limpios: están sin saber.",
    },
    "rep.re.unjudged_item": {
        "en": "{check}: {reason} ({scopes})",
        "es": "{check}: {reason} ({scopes})",
    },
    "rep.re.unjudged_run": {
        "en": "{check}: {reason}",
        "es": "{check}: {reason}",
    },
    # The name of each check a reanalysis declares, in the reader's language: the id stays
    # in JSON and SARIF; a report in Spanish never says "active-probes".
    "rep.re.check.service-banner": {
        "en": "service banner",
        "es": "saludo del servicio",
    },
    "rep.re.check.service-capabilities": {
        "en": "service capabilities",
        "es": "capacidades del servicio",
    },
    "rep.re.check.scan-completeness": {
        "en": "scan completeness",
        "es": "completitud del escaneo",
    },
    "rep.re.check.reachability": {
        "en": "reachability",
        "es": "accesibilidad",
    },
    "rep.re.check.starttls": {
        "en": "STARTTLS",
        "es": "STARTTLS",
    },
    "rep.re.check.tls-offer": {
        "en": "TLS offer",
        "es": "oferta TLS",
    },
    "rep.re.check.tls-hardening": {
        "en": "TLS hardening features",
        "es": "defensas de TLS",
    },
    "rep.re.check.certificate": {
        "en": "certificate",
        "es": "certificado",
    },
    "rep.re.check.certificate-key-families": {
        "en": "certificate key families",
        "es": "familias de clave de los certificados",
    },
    "rep.re.check.active-probes": {
        "en": "active probes",
        "es": "sondas activas",
    },
    "rep.re.check.active-probes-sources-differ": {
        "en": "active probes (the reports disagree)",
        "es": "sondas activas (los informes discrepan)",
    },
    "rep.re.check.trust-sources-differ": {
        "en": "trust (the reports disagree)",
        "es": "confianza (los informes discrepan)",
    },
    "rep.re.check.signature-sha1-preference": {
        "en": "SHA-1 signature preference",
        "es": "preferencia por firmas SHA-1",
    },
    "rep.re.check.certificate-key-usage": {
        "en": "certificate key usage",
        "es": "uso de clave del certificado",
    },
    "rep.re.check.certificate-ip-names": {
        "en": "certificate IP names",
        "es": "nombres IP del certificado",
    },
    "rep.re.check.certificate-rsa-exponent": {
        "en": "certificate RSA exponent",
        "es": "exponente RSA del certificado",
    },
    "rep.re.check.certification-path": {
        "en": "certification path",
        "es": "ruta de certificación",
    },
    "rep.re.check.dane": {
        "en": "DANE",
        "es": "DANE",
    },
    "rep.re.check.dane-authentication": {
        "en": "DANE authentication",
        "es": "autenticación de DANE",
    },
    "rep.re.check.dane-downgrade": {
        "en": "DANE downgrade",
        "es": "degradación de DANE",
    },
    "rep.re.check.caa": {
        "en": "CAA",
        "es": "CAA",
    },
    "rep.re.check.caa-authentication": {
        "en": "CAA authentication",
        "es": "autenticación de CAA",
    },
    "rep.re.check.sslv2": {
        "en": "SSLv2",
        "es": "SSLv2",
    },
    "rep.re.check.mx-records": {
        "en": "MX records",
        "es": "registros MX",
    },
    "rep.re.check.domain-policy": {
        "en": "domain policy",
        "es": "política del dominio",
    },
    "rep.re.check.spf": {
        "en": "SPF",
        "es": "SPF",
    },
    "rep.re.check.dmarc": {
        "en": "DMARC",
        "es": "DMARC",
    },
    "rep.re.check.dkim": {
        "en": "DKIM",
        "es": "DKIM",
    },
    "rep.re.check.mtasts": {
        "en": "MTA-STS",
        "es": "MTA-STS",
    },
    "rep.re.check.mtasts-policy-certificate": {
        "en": "MTA-STS policy certificate",
        "es": "certificado de la política MTA-STS",
    },
    "rep.re.check.tlsrpt": {
        "en": "TLS-RPT",
        "es": "TLS-RPT",
    },
    "rep.re.check.bimi": {
        "en": "BIMI",
        "es": "BIMI",
    },
    "rep.re.check.dnssec-zone": {
        "en": "zone DNSSEC",
        "es": "DNSSEC de la zona",
    },
    "rep.re.check.dns-live-lookups": {
        "en": "live DNS lookups",
        "es": "consultas DNS en vivo",
    },
    "rep.re.check.client-provisioning": {
        "en": "client provisioning",
        "es": "autoconfiguración de clientes",
    },
    "rep.re.check.plugins": {
        "en": "plugins",
        "es": "plugins",
    },
    # A field with no check of its own is named by the field, which is data.
    "rep.re.check_other": {
        "en": "observation «{field}»",
        "es": "observación «{field}»",
    },
    "rep.re.why.missing_observation_one": {
        "en": "the report carries no observation to judge it from (the probe did not run, or "
              "the schema of the day had no field for it)",
        "es": "el informe no trae observación de la que juzgarlo (la sonda no se ejecutó, o "
              "el esquema de entonces no tenía campo para ello)",
    },
    "rep.re.why.missing_observation_many": {
        "en": "the reports carry no observation to judge it from (the probe did not run, or "
              "the schema of the day had no field for it)",
        "es": "los informes no traen observación de la que juzgarlo (la sonda no se ejecutó, "
              "o el esquema de entonces no tenía campo para ello)",
    },
    # A finding this tool has no words for (a third-party plugin's) is quoted, never
    # silently left in the language of the run that recorded it: the guillemets and the note
    # are what tell a reader "somebody else wrote this", instead of it reading as a leak.
    "rep.re.quoted_title": {
        "en": "«{text}» (quoted from the original scan)",
        "es": "«{text}» (cita del escaneo original)",
    },
    "rep.re.quoted_text": {"en": "«{text}»", "es": "«{text}»"},
    "rep.re.why.dnssec-zone": {
        "en": "whether the zone is signed, and with what, is read live from the delegation, "
              "and no report records it",
        "es": "si la zona está firmada, y con qué, se lee en vivo de la delegación, y ningún "
              "informe lo registra",
    },
    "rep.re.why.dns-live-lookups": {
        "en": "the reverse DNS of each exchanger, its aliasing and the external DMARC report "
              "authorisation are answers from live queries, not stored data",
        "es": "el DNS inverso de cada intercambiador, su aliasing y la autorización de "
              "informes DMARC externos son respuestas de consultas en vivo, no datos "
              "guardados",
    },
    "rep.re.why.client-provisioning": {
        "en": "the client-provisioning endpoints (SRV, autoconfig, autodiscover) have to be "
              "fetched to be judged",
        "es": "los extremos de aprovisionamiento de clientes (SRV, autoconfig, autodiscover) "
              "hay que descargarlos para juzgarlos",
    },
    "rep.re.why.mtasts-policy-certificate": {
        "en": "the certificate serving the MTA-STS policy is not in the report, so its "
              "validity cannot be checked again",
        "es": "el certificado que sirve la política MTA-STS no está en el informe, así que su "
              "validez no se puede volver a comprobar",
    },
    "rep.re.why.active-probes": {
        "en": "the crafted probes (Heartbleed, ROBOT, Logjam, STARTTLS injection, open relay, "
              "revocation) send traffic; what an earlier run confirmed is carried over as it "
              "stands",
        "es": "las sondas construidas a mano (Heartbleed, ROBOT, Logjam, inyección STARTTLS, "
              "relé abierto, revocación) envían tráfico; lo que una ejecución anterior "
              "confirmó se arrastra tal cual",
    },
    "rep.re.why.active-probes-not-run": {
        "en": "the crafted probes (Heartbleed, ROBOT, Logjam, STARTTLS injection, open relay, "
              "revocation) were not run in the scan this report comes from (no --active): "
              "nothing of theirs was checked",
        "es": "las sondas activas (Heartbleed, ROBOT, Logjam, inyección STARTTLS, relé abierto, "
              "revocación) no se lanzaron en el escaneo del que sale este informe (sin "
              "--active): no se comprobó nada de lo suyo",
    },
    "rep.re.why.active-probes-sources-differ": {
        "en": "the reports read do not agree on whether the crafted probes were run, so the "
              "reanalysed report cannot say it for all of them; see each source",
        "es": "los informes leídos no coinciden en si se lanzaron las sondas activas, así que el "
              "informe reanalizado no puede decirlo para todos; mira cada fuente",
    },
    "rep.re.why.trust-sources-differ": {
        "en": "the reports read do not agree on whether the certificate trust was evaluated, so "
              "the reanalysed report cannot say it for all of them; see each source",
        "es": "los informes leídos no coinciden en si se evaluó la confianza del certificado, así "
              "que el informe reanalizado no puede decirlo para todos; mira cada fuente",
    },
    "rep.re.why.certification-path": {
        "en": "the certificate chain itself is not stored, so the path was not rebuilt "
              "against today's trust store; the recorded trust status stands",
        "es": "la cadena de certificados no se guarda, así que la ruta no se ha reconstruido "
              "contra el almacén de confianza de hoy; vale el estado de confianza registrado",
    },
    "rep.re.why.plugins": {
        "en": "plugins are not run offline; whatever they contributed is carried over and "
              "nothing new was looked for",
        "es": "los plugins no se ejecutan sin red; lo que aportaron se arrastra y no se ha "
              "buscado nada nuevo",
    },
    # -- report: summary block ---------------------------------------------------
    "rep.sumhdr.fix_first": {"en": "Fix first", "es": "Arregla primero"},
    "rep.sumhdr.most_frequent": {"en": "Most frequent findings", "es": "Hallazgos más frecuentes"},
    # A finding named for every instance at once ("Most frequent findings", --compare), for
    # the findings whose title holds a value that differs between instances (the days, the
    # selector, the host): the title without it (see ``reporting.common.finding_name``).
    "rep.fname.CERT-EXPIRING-SOON": {
        "en": "Certificate about to expire",
        "es": "Certificado a punto de caducar",
    },
    "rep.fname.CERT-OTHER-EXPIRING-SOON": {
        "en": "Another certificate of the service about to expire",
        "es": "Otro certificado del servicio a punto de caducar",
    },
    "rep.fname.DMARC-PARTIAL": {
        "en": "DMARC applies to only part of the mail",
        "es": "DMARC se aplica solo a parte del correo",
    },
    "rep.fname.DKIM-INVALID": {"en": "Malformed DKIM key", "es": "Clave DKIM malformada"},
    "rep.fname.DKIM-REVOKED": {"en": "DKIM key revoked", "es": "Clave DKIM revocada"},
    "rep.fname.DKIM-WEAK": {"en": "Weak DKIM key", "es": "Clave DKIM débil"},
    "rep.fname.DKIM-TESTING": {
        "en": "DKIM key in testing mode",
        "es": "Clave DKIM en modo de pruebas",
    },
    "rep.fname.DKIM-WEAK-HASH": {
        "en": "DKIM key restricted to a weak hash",
        "es": "Clave DKIM restringida a un resumen débil",
    },
    "rep.fname.MTASTS-NOT-ENFORCE": {
        "en": "MTA-STS mode is not enforce",
        "es": "El modo de MTA-STS no es enforce",
    },
    "rep.fname.MTASTS-SHORT-MAXAGE": {
        "en": "MTA-STS max_age is short",
        "es": "El max_age de MTA-STS es corto",
    },
    "rep.fname.MX-NO-ADDRESS": {
        "en": "Mail exchanger does not resolve",
        "es": "El servidor de correo no resuelve",
    },
    "rep.fname.FCRDNS-NO-PTR": {"en": "No reverse DNS", "es": "Sin DNS inverso"},
    "rep.fname.FCRDNS-MISMATCH": {
        "en": "Reverse DNS not forward-confirmed",
        "es": "DNS inverso sin confirmación directa",
    },
    "rep.fname.MX-PRIVATE-IP": {
        "en": "Mail exchanger resolves to a non-public address",
        "es": "El servidor de correo resuelve a una dirección no pública",
    },
    "rep.txt.targets": {"en": "Targets", "es": "Objetivos"},
    "rep.txt.services": {"en": "Services reachable", "es": "Servicios accesibles"},
    "rep.txt.secure": {"en": "Secure", "es": "Seguros"},
    "rep.txt.acceptable": {"en": "Acceptable", "es": "Aceptables"},
    "rep.txt.need_action": {"en": "Need action", "es": "Requieren acción"},
    "rep.txt.unreachable": {"en": "Unreachable", "es": "Inalcanzables"},
    "rep.txt.vulnerable": {
        "en": "With known vulnerabilities", "es": "Con vulnerabilidades conocidas",
    },
    "rep.txt.avg_score": {"en": "Average score", "es": "Puntuación media"},
    "rep.txt.by_severity": {
        "en": "Findings and vulnerabilities by severity",
        "es": "Hallazgos y vulnerabilidades por gravedad",
    },
    "rep.html.stat_unreachable": {"en": "unreachable", "es": "inalcanzables"},
    "rep.html.col_target": {"en": "Target", "es": "Objetivo"},
    "rep.html.col_finding": {"en": "Finding", "es": "Hallazgo"},
    "rep.html.col_severity": {"en": "Severity", "es": "Gravedad"},
    # -- report: console / text lines ------------------------------------------
    "rep.con.fix": {"en": "Fix: {text}", "es": "Solución: {text}"},
    "rep.con.see": {"en": "See: {refs}", "es": "Véase: {refs}"},
    "rep.con.fix_first_none": {
        "en": "Nothing critical or high: review the medium and low findings.",
        "es": "Nada crítico ni alto: revisa los hallazgos medios y bajos.",
    },
    "rep.con.most_frequent_none": {"en": "No findings.", "es": "Sin hallazgos."},
    "rep.con.grade_driver": {
        "en": "Grade {grade} driven by: {reasons}.",
        "es": "Nota {grade} por: {reasons}.",
    },
    "rep.con.grade_driver_clean": {
        "en": "Grade {grade}: nothing on offer limits it.",
        "es": "Nota {grade}: nada de lo ofrecido la limita.",
    },
    "rep.con.grade_driver_crypto_ok": {
        "en": "The cipher configuration itself is correct.",
        "es": "La configuración de cifrado en sí es correcta.",
    },
    "rep.con.recommendations_intro": {
        "en": "Read the comment above each line before applying it, then reload {software}.",
        "es": "Lee el comentario sobre cada línea antes de aplicarla, y luego recarga {software}.",
    },
    "rep.con.dns_records_intro": {
        "en": "Publish these records in the domain's zone; each comment says what the record "
              "closes.",
        "es": "Publica estos registros en la zona del dominio; cada comentario dice qué cierra "
              "el registro.",
    },
    "rep.html.config_intro": {
        "en": "Read the comment above each line before applying it, then reload {software}.",
        "es": "Lee el comentario sobre cada línea antes de aplicarla, y luego recarga {software}.",
    },
    "rep.html.dns_intro": {
        "en": "Publish these records in the domain's zone; each comment says what the record "
              "closes.",
        "es": "Publica estos registros en la zona del dominio; cada comentario dice qué cierra "
              "el registro.",
    },
    # -- report: what drives the grade (grade caps and class categories) -------
    "rep.cap.any_insecure_offered": {
        "en": "an insecure algorithm is offered",
        "es": "se ofrece un algoritmo inseguro",
    },
    "rep.cap.any_critical_vulnerability": {
        "en": "a critical vulnerability", "es": "una vulnerabilidad crítica",
    },
    "rep.cap.any_high_vulnerability": {
        "en": "a high or critical vulnerability", "es": "una vulnerabilidad alta o crítica",
    },
    "rep.cap.sslv2_supported": {"en": "SSL 2.0 is accepted", "es": "se acepta SSL 2.0"},
    "rep.cap.sslv3_supported": {"en": "SSL 3.0 is accepted", "es": "se acepta SSL 3.0"},
    "rep.cap.no_tls12_or_higher": {"en": "no TLS 1.2 or 1.3", "es": "sin TLS 1.2 ni 1.3"},
    "rep.cap.weak_protocol_supported": {
        "en": "TLS 1.0/1.1 still accepted",
        "es": "todavía se acepta TLS 1.0/1.1",
    },
    "rep.cap.certificate_invalid": {
        "en": "the certificate does not validate (expired, untrusted, revoked or wrong name)",
        "es": "el certificado no valida (caducado, no confiable, revocado o con nombre "
              "incorrecto)",
    },
    "rep.cap.self_signed": {"en": "self-signed certificate", "es": "certificado autofirmado"},
    "rep.cap.no_starttls": {
        "en": "no STARTTLS (mail in the clear)",
        "es": "sin STARTTLS (correo en claro)",
    },
    "rep.cap.starttls_broken": {
        "en": "STARTTLS advertised but refused",
        "es": "STARTTLS anunciado pero rechazado",
    },
    "rep.cap.class_insecure": {
        "en": "{label} in the insecure category: {names}",
        "es": "{label} de categoría insegura: {names}",
    },
    "rep.cap.class_weak": {
        "en": "{label} in the weak category: {names}",
        "es": "{label} de categoría débil: {names}",
    },
    "rep.cap.class_acceptable": {
        "en": "{label} only acceptable, not recommended: {names}",
        "es": "{label} de categoría solo aceptable, no recomendada: {names}",
    },
    # -- report: suggested-configuration comments -------------------------------
    "rep.rec.flavour_unknown": {
        "en": "The server software could not be determined from the greeting; this block is "
              "written for {software}.",
        "es": "No se pudo determinar el software del servidor por el saludo; el bloque está "
              "escrito para {software}.",
    },
    "rep.rec.flavour_other": {
        "en": "The greeting names {detected}; this block is written for {software}: carry each "
              "directive over to its equivalent.",
        "es": "El saludo indica {detected}; el bloque está escrito para {software}: traslada "
              "cada directiva a su equivalente.",
    },
    "rep.rec.safe_now": {
        "en": "Safe to apply now: the server already supports everything this line keeps.",
        "es": "Se puede aplicar ya: el servidor ya admite todo lo que esta línea conserva.",
    },
    "rep.rec.removes": {
        "en": "This removes {names} -- check that no client or sender still depends on them.",
        "es": "Esto retira {names}: comprueba que ningún cliente ni remitente dependa aún de "
              "ello.",
    },
    "rep.rec.none_offered": {
        "en": "The server offers nothing this line would keep, so applied as-is it would make "
              "the service unreachable: upgrade the TLS stack first.",
        "es": "El servidor no ofrece nada que esta línea conserve, así que aplicada tal cual "
              "dejaría el servicio inaccesible: actualiza antes la pila TLS.",
    },
    "rep.rec.not_every_finding": {
        "en": "Configuration does not close every finding on this service: {names} need the "
              "server software upgraded.",
        "es": "La configuración no cierra todos los hallazgos de este servicio: {names} "
              "requieren actualizar el software del servidor.",
    },
    "rep.rec.not_config": {
        "en": "The certificate findings ({names}) are not configuration: they are fixed by "
              "renewing or reissuing the certificate.",
        "es": "Los hallazgos del certificado ({names}) no son configuración: se arreglan "
              "renovando o reemitiendo el certificado.",
    },
    "rep.rec.security_level": {
        "en": "Offer STARTTLS on this service, with the certificate and key directives pointing "
              "at a certificate valid for {host}.",
        "es": "Ofrece STARTTLS en este servicio, con las directivas de certificado y clave "
              "apuntando a un certificado válido para {host}.",
    },
    "rep.rec.security_level_encrypt": {
        "en": "The submission port carries credentials: require TLS rather than merely offering "
              "it. This line is an override of the submission service in master.cf (after "
              "'submission inet n - y - - smtpd'), not a main.cf setting: in main.cf it would "
              "also make the port-25 relay refuse mail without STARTTLS, which RFC 3207 4 "
              "forbids.",
        "es": "El puerto de envío transporta credenciales: exige TLS en vez de solo ofrecerlo. "
              "Esta línea es una opción del servicio submission en master.cf (tras "
              "«submission inet n - y - - smtpd»), no un ajuste de main.cf: en main.cf haría "
              "también que el relé del puerto 25 rechazase el correo sin STARTTLS, lo que el "
              "RFC 3207 §4 prohíbe.",
    },
    "rep.rec.starttls_broken": {
        "en": "STARTTLS is advertised but the upgrade fails, so no directive fixes it: check "
              "that the certificate and key files exist, are readable by the service and match "
              "each other, and read the service log for the TLS error.",
        "es": "STARTTLS se anuncia pero la negociación falla, así que ninguna directiva lo "
              "arregla: comprueba que los ficheros de certificado y clave existen, el servicio "
              "puede leerlos y casan entre sí, y busca el error de TLS en el registro del "
              "servicio.",
    },
    "rep.rec.dovecot_versions": {
        "en": "Dovecot renamed this setting in 2.4 and either version refuses to start on the "
              "other's spelling, so check 'dovecot --version' and use only one: 2.3: {v23}; 2.4: "
              "{v24}.",
        "es": "Dovecot renombró este ajuste en la 2.4 y cada versión se niega a arrancar con "
              "el nombre de la otra, así que mira 'dovecot --version' y usa solo uno: 2.3: "
              "{v23}; 2.4: {v24}.",
    },
    "rep.rec.dovecot_version_unknown": {
        "en": "The Dovecot version cannot be told from the network (its greeting carries "
              "none): the settings that differ between 2.3 and 2.4 are given in both spellings "
              "as comments, not as lines to paste.",
        "es": "La versión de Dovecot no se puede saber desde la red (su saludo no la lleva): "
              "los ajustes que cambian entre la 2.3 y la 2.4 van con los dos nombres como "
              "comentario, no como líneas para pegar.",
    },
    "rep.rec.dovecot24_no_compression": {
        "en": "Dovecot 2.4 has no TLS compression setting: rebuild or update the OpenSSL it "
              "links against (compression is off in OpenSSL 1.1.0 and later).",
        "es": "Dovecot 2.4 no tiene ajuste de compresión TLS: actualiza o recompila el "
              "OpenSSL con el que enlaza (la compresión viene desactivada desde OpenSSL 1.1.0).",
    },
    "rep.rec.protocols": {
        "en": "Accept only TLS 1.2 and 1.3.",
        "es": "Acepta solo TLS 1.2 y 1.3.",
    },
    "rep.rec.ciphers": {
        "en": "Exclude the families the weak or insecure suites belong to.",
        "es": "Excluye las familias a las que pertenecen las suites débiles o inseguras.",
    },
    "rep.rec.ciphers_unmapped": {
        "en": "No family keyword covers {names}: drop those suites by name, in the server's "
              "cipher-string syntax ('openssl ciphers -v' lists the names).",
        "es": "Ninguna familia cubre {names}: retira esas suites por su nombre, en la sintaxis "
              "de lista de cifrado del servidor ('openssl ciphers -v' muestra los nombres).",
    },
    "rep.rec.cipher_preference": {
        "en": "Impose the server's cipher order, so a steered client cannot pull the connection "
              "to the weakest shared suite.",
        "es": "Impón el orden de cifrado del servidor, para que un cliente manipulado no "
              "arrastre la conexión a la suite más débil que ambos compartan.",
    },
    "rep.rec.auth_only": {
        "en": "Advertise AUTH only inside TLS, so credentials never travel in the clear.",
        "es": "Anuncia AUTH solo dentro de TLS, para que las credenciales nunca viajen en claro.",
    },
    "rep.rec.plaintext_auth": {
        "en": "Refuse plaintext authentication until TLS has been negotiated.",
        "es": "Rechaza la autenticación en claro hasta que se haya negociado TLS.",
    },
    "rep.rec.dh_params": {
        "en": "Use a 2048-bit or larger DH group: generate the file with "
              "'openssl dhparam -out {path} 2048', and prefer ECDHE.",
        "es": "Usa un grupo DH de 2048 bits o más: genera el fichero con "
              "'openssl dhparam -out {path} 2048', y prefiere ECDHE.",
    },
    "rep.rec.compression": {
        "en": "Disable TLS compression (the CRIME channel).",
        "es": "Desactiva la compresión TLS (el canal de CRIME).",
    },
    "rep.rec.sasl": {
        "en": "Stop offering {names} in the SASL backend; offer PLAIN over TLS or SCRAM-SHA-256.",
        "es": "Deja de ofrecer {names} en el motor SASL; ofrece PLAIN sobre TLS o SCRAM-SHA-256.",
    },
    "rep.rec.full_chain": {
        "en": "Serve the whole chain (leaf plus intermediates) from the certificate file.",
        "es": "Sirve la cadena completa (hoja más intermedios) desde el fichero del certificado.",
    },
    "rep.rec.dns_spf": {
        "en": "List only your real senders (ip4/ip6/include/mx) and end in -all; keep a single "
              "SPF record.",
        "es": "Lista solo tus emisores reales (ip4/ip6/include/mx) y termina en -all; mantén "
              "un único registro SPF.",
    },
    "rep.rec.dns_spf_new": {
        "en": "No SPF record is published: this one lets the domain's own MX hosts send and "
              "rejects everyone else; add ip4/ip6/include for any other real sender before "
              "publishing it.",
        "es": "No hay registro SPF: este deja enviar a los MX del propio dominio y rechaza al "
              "resto; añade ip4/ip6/include de cualquier otro emisor real antes de publicarlo.",
    },
    "rep.rec.dns_spf_nothing_left": {
        "en": "The record authorises everybody and names no real sender to keep, and a bare "
              "-all would forbid the domain's own mail: this one lets its MX hosts send. Add "
              "ip4/ip6/include for every other real sender before publishing it.",
        "es": "El registro autoriza a cualquiera y no nombra ningún emisor real que conservar, "
              "y un -all a secas prohibiría el correo del propio dominio: este deja enviar a sus "
              "MX. Añade ip4/ip6/include de cada otro emisor real antes de publicarlo.",
    },
    "rep.rec.dns_spf_redirect": {
        "en": "This record hands its verdict to redirect=: adding an all mechanism here would "
              "switch the redirect off (RFC 7208 6.1). Fix the record the redirect points at "
              "instead: end it in -all and list only real senders.",
        "es": "Este registro delega su resultado en redirect=: añadir aquí un mecanismo all "
              "anularía la redirección (RFC 7208 §6.1). Corrige en su lugar el registro al que "
              "apunta: que termine en -all y liste solo emisores reales.",
    },
    "rep.rec.dns_dmarc": {
        "en": "p=reject stops spoofing; roll it out through p=quarantine if you have not yet "
              "checked that every legitimate sender aligns. The rua address receives the "
              "aggregate reports.",
        "es": "p=reject frena la suplantación; despliégalo pasando por p=quarantine si aún no "
              "has comprobado que todos tus emisores legítimos alinean. La dirección rua recibe "
              "los informes agregados.",
    },
    "rep.rec.dns_mtasts": {
        "en": "Publish the TXT record and serve this policy over HTTPS at "
              "https://mta-sts.{domain}/.well-known/mta-sts.txt with a certificate valid for "
              "that name; change id= on every edit:\n{policy}",
        "es": "Publica el registro TXT y sirve esta política por HTTPS en "
              "https://mta-sts.{domain}/.well-known/mta-sts.txt con un certificado válido para "
              "ese nombre; cambia id= en cada modificación:\n{policy}",
    },
    "rep.rec.dns_tlsrpt": {
        "en": "Reports of failed TLS deliveries arrive at the rua address (mailto: or https:).",
        "es": "Los informes de entregas TLS fallidas llegan a la dirección rua (mailto: o "
              "https:).",
    },
    "rep.rec.dns_tlsa": {
        "en": "Publish a TLSA record that matches the certificate this service serves (usage "
              "DANE-EE(3), selector SPKI(1), matching SHA-256(1)); the digest is "
              "'openssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform DER | "
              "openssl dgst -sha256'. Update it before every certificate rotation.",
        "es": "Publica un registro TLSA que case con el certificado que sirve este servicio "
              "(uso DANE-EE(3), selector SPKI(1), correspondencia SHA-256(1)); el resumen es "
              "'openssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform DER | "
              "openssl dgst -sha256'. Actualízalo antes de cada rotación del certificado.",
    },
    "rep.rec.dns_dnssec": {
        "en": "DANE only counts when the zone is DNSSEC-signed: sign it and publish the DS at "
              "the parent, or the TLSA record protects nothing.",
        "es": "DANE solo cuenta si la zona está firmada con DNSSEC: fírmala y publica el DS en "
              "la zona padre, o el registro TLSA no protege nada.",
    },
    # -- report: the readable technical detail of a service ---------------------
    "rep.det.banner": {"en": "Greeting: {text}", "es": "Saludo: {text}"},
    "rep.det.version_coverage": {
        "en": "Version check: {software} is compared only against the advisories in the "
              "tool's own list (--list-vulnerabilities), which is not exhaustive; no match "
              "there does not mean the version has no known vulnerability.",
        "es": "Comprobación por versión: {software} solo se compara con los avisos de la "
              "lista de la herramienta (--list-vulnerabilities), que no es exhaustiva; no "
              "coincidir con ninguno no quiere decir que la versión no tenga vulnerabilidades "
              "conocidas.",
    },
    "rep.det.capabilities": {"en": "Capabilities: {items}", "es": "Capacidades: {items}"},
    "rep.det.auth": {"en": "SASL mechanisms: {items}", "es": "Mecanismos SASL: {items}"},
    "rep.det.tls_auth": {"en": "SASL mechanisms inside TLS: {items}",
                         "es": "Mecanismos SASL dentro de TLS: {items}"},
    "rep.det.tls_auth_unread": {
        "en": "SASL mechanisms inside TLS: not read ({reason}); a weak mechanism announced only "
              "there was not detected",
        "es": "Mecanismos SASL dentro de TLS: sin leer ({reason}); un mecanismo débil que se "
              "anuncie solo ahí no se ha detectado",
    },
    "rep.tls_auth_unread.handshake": {
        "en": "the tool's client could not complete the TLS handshake with what the server "
              "accepts",
        "es": "el cliente de la herramienta no pudo completar el saludo TLS con lo que acepta "
              "el servidor",
    },
    "rep.tls_auth_unread.refused": {
        "en": "the server refused the capability command, or did not answer it properly",
        "es": "el servidor rechazó la orden de capacidades o no la respondió bien",
    },
    "rep.tls_auth_unread.client-certificate": {
        "en": "the server requires a client certificate, which the tool does not have",
        "es": "el servidor exige un certificado de cliente, que la herramienta no tiene",
    },
    "rep.tls_auth_unread.too-long": {
        "en": "the server's answer went on past the size an answer may have, and was cut",
        "es": "la respuesta del servidor siguió más allá del tamaño que puede tener y se cortó",
    },
    "rep.tls_auth_unread.network": {
        "en": "the connection was lost",
        "es": "se perdió la conexión",
    },
    "rep.tls_auth_unread.other": {
        "en": "reason not known to this version",
        "es": "motivo que esta versión no conoce",
    },
    "rep.det.probes_not_tested": {
        "en": "Active probes not tested: {items}; what they look for was not checked",
        "es": "Sondas activas sin comprobar: {items}; lo que buscan no se ha comprobado",
    },
    "rep.probe.heartbleed": {"en": "Heartbleed", "es": "Heartbleed"},
    "rep.probe.ccs-injection": {"en": "CCS injection", "es": "inyección de CCS"},
    "rep.probe.robot": {"en": "ROBOT", "es": "ROBOT"},
    "rep.probe.renegotiation": {"en": "client-initiated renegotiation",
                                "es": "renegociación iniciada por el cliente"},
    "rep.probe.starttls-injection": {"en": "STARTTLS injection", "es": "inyección STARTTLS"},
    "rep.probe_untested.handshake": {
        "en": "the server did not complete the probe's handshake",
        "es": "el servidor no completó el saludo de la sonda",
    },
    "rep.probe_untested.version": {
        "en": "the probe does not speak the only version the service accepts (SSL 3.0)",
        "es": "la sonda no habla la única versión que acepta el servicio (SSL 3.0)",
    },
    "rep.probe_untested.client-certificate": {
        "en": "the server requires a client certificate, which the tool does not have",
        "es": "el servidor exige un certificado de cliente, que la herramienta no tiene",
    },
    "rep.probe_untested.cut": {
        "en": "the measure was lost (the network or the time limit)",
        "es": "se perdió la medida (la red o el tiempo límite)",
    },
    "rep.probe_untested.other": {
        "en": "reason not known to this version",
        "es": "motivo que esta versión no conoce",
    },
    "rep.det.protocols": {"en": "TLS versions: {items}", "es": "Versiones TLS: {items}"},
    "rep.det.ciphers": {"en": "Cipher suites ({count}):", "es": "Suites de cifrado ({count}):"},
    "rep.det.groups": {
        "en": "Key-exchange groups: {items}",
        "es": "Grupos de intercambio de claves: {items}",
    },
    "rep.det.pq": {"en": "Post-quantum: {status}", "es": "Post-cuántico: {status}"},
    "rep.det.signatures": {
        "en": "Signature algorithms: {items}",
        "es": "Algoritmos de firma: {items}",
    },
    "rep.det.certificate": {
        "en": "Certificate: {subject} [{keyinfo}]",
        "es": "Certificado: {subject} [{keyinfo}]",
    },
    "rep.det.cert_host": {
        "en": "Name matches the host: {value}",
        "es": "El nombre coincide con el host: {value}",
    },
    "rep.det.cert_trust": {"en": "Trust: {value}", "es": "Confianza: {value}"},
    "rep.det.cert_expires": {"en": "Expires: {date}", "es": "Caduca: {date}"},
    "rep.det.cert_ocsp": {"en": "Stapled OCSP: {status}", "es": "OCSP grapado: {status}"},
    "rep.det.cert_ct": {
        "en": "Certificate Transparency: {verified}/{count} SCTs verified",
        "es": "Transparencia de certificados: {verified}/{count} SCT verificados",
    },
    "rep.det.cert_serial": {"en": "Serial: {serial}", "es": "Número de serie: {serial}"},
    "rep.det.cert_sans": {"en": "Names (SAN): {items}", "es": "Nombres (SAN): {items}"},
    "rep.det.chain": {"en": "Chain: {items}", "es": "Cadena: {items}"},
    "rep.det.chain_status": {
        "en": "Chain signatures valid: {signatures}; complete: {complete}",
        "es": "Firmas de la cadena válidas: {signatures}; completa: {complete}",
    },
    "rep.det.chain_aia": {
        "en": "Chain completed via AIA (the server sent it incomplete)",
        "es": "Cadena completada por AIA (el servidor la envió incompleta)",
    },
    "rep.det.revocation": {
        "en": "Revocation: OCSP {ocsp}, CRL {crl}",
        "es": "Revocación: OCSP {ocsp}, CRL {crl}",
    },
    "rep.det.revocation_intermediate": {
        "en": "Revocation of {subject}: OCSP {ocsp}, CRL {crl}",
        "es": "Revocación de {subject}: OCSP {ocsp}, CRL {crl}",
    },
    "rep.det.urls_skipped": {
        "en": "{subject} names {named} http:// {kind} URLs: only the first {tried} were tried, "
              "the rest skipped (the certificate chooses them)",
        "es": "{subject} nombra {named} URL http:// de {kind}: solo se probaron las {tried} "
              "primeras y el resto se saltó (las elige el certificado)",
    },
    "rep.det.revocation_no_issuer": {
        "en": "Revocation of {subject}: not checked (its issuer was neither sent nor in the "
              "trust store)",
        "es": "Revocación de {subject}: sin comprobar (su emisor ni se envió ni está en el "
              "almacén de confianza)",
    },
    "rep.det.revocation_unchecked": {
        "en": "Revocation of {subject}: not checked ({error})",
        "es": "Revocación de {subject}: sin comprobar ({error})",
    },
    "rep.det.chain_note": {"en": "Chain note: {text}", "es": "Nota de la cadena: {text}"},
    "rep.det.dane": {
        "en": "DANE: {match}; DNSSEC {dnssec}", "es": "DANE: {match}; DNSSEC {dnssec}",
    },
    "rep.det.caa": {"en": "CAA: {items}", "es": "CAA: {items}"},
    "rep.det.features": {
        "en": "Handshake features:",
        "es": "Características de la negociación:",
    },
    "rep.feat.secure_renegotiation": {
        "en": "secure renegotiation", "es": "renegociación segura",
    },
    "rep.feat.extended_master_secret": {
        "en": "extended master secret", "es": "secreto maestro extendido",
    },
    "rep.feat.encrypt_then_mac": {"en": "Encrypt-then-MAC", "es": "Encrypt-then-MAC"},
    "rep.feat.fallback_scsv": {"en": "TLS_FALLBACK_SCSV", "es": "TLS_FALLBACK_SCSV"},
    "rep.feat.downgrade_sentinel": {"en": "downgrade sentinel", "es": "centinela de degradación"},
    "rep.feat.cipher_preference": {
        "en": "server cipher preference", "es": "preferencia de cifrado del servidor",
    },
    "rep.feat.grease": {"en": "GREASE tolerance", "es": "tolerancia a GREASE"},
    "rep.feat.ocsp_staple": {"en": "OCSP stapling", "es": "grapado OCSP"},
    "rep.feat.early_data": {"en": "0-RTT early data", "es": "datos anticipados 0-RTT"},
    "rep.feat.compression": {"en": "compression", "es": "compresión"},
    "rep.det.mtls": {
        "en": "Client certificate (mTLS): {value}",
        "es": "Certificado de cliente (mTLS): {value}",
    },
    "rep.det.resumption": {
        "en": "Session resumption: {items}",
        "es": "Reanudación de sesión: {items}",
    },
    # -- remediations, by finding id (see remediation.py) -----------------------
    "fnd.protocol-insecure.remediation": {
        "en": "Disable SSL 2.0/3.0 and any other insecure version: accept only TLS 1.2 and 1.3 "
              "(see the suggested configuration).",
        "es": "Desactiva SSL 2.0/3.0 y cualquier otra versión insegura: acepta solo TLS 1.2 y "
              "1.3 (ver la configuración sugerida).",
    },
    "fnd.protocol-weak.remediation": {
        "en": "Stop accepting TLS 1.0 and 1.1: set the minimum protocol to TLS 1.2 (see the "
              "suggested configuration).",
        "es": "Deja de aceptar TLS 1.0 y 1.1: fija el protocolo mínimo en TLS 1.2 (ver la "
              "configuración sugerida).",
    },
    "fnd.cipher-insecure.remediation": {
        "en": "Exclude the insecure suites (NULL, anonymous, export, RC4, DES, MD5) from the "
              "cipher list (see the suggested configuration).",
        "es": "Excluye las suites inseguras (NULL, anónimas, de exportación, RC4, DES, MD5) de "
              "la lista de cifrado (ver la configuración sugerida).",
    },
    "fnd.cipher-weak.remediation": {
        "en": "Exclude the weak suites (3DES, SHA-1 MACs) and prefer AEAD suites with forward "
              "secrecy (see the suggested configuration).",
        "es": "Excluye las suites débiles (3DES, MAC SHA-1) y prefiere suites AEAD con secreto "
              "hacia delante (ver la configuración sugerida).",
    },
    "fnd.group-insecure.remediation": {
        "en": "Remove the insecure key-exchange groups: offer x25519, secp256r1/secp384r1 and "
              "ffdhe2048 or larger.",
        "es": "Retira los grupos de intercambio de claves inseguros: ofrece x25519, "
              "secp256r1/secp384r1 y ffdhe2048 o mayores.",
    },
    "fnd.group-weak.remediation": {
        "en": "Prefer x25519 and the NIST P-256/P-384 curves over the weak groups offered.",
        "es": "Prefiere x25519 y las curvas NIST P-256/P-384 a los grupos débiles ofrecidos.",
    },
    "fnd.signature-insecure.remediation": {
        "en": "Stop signing with the insecure schemes (MD5/SHA-1): use rsa_pss or ecdsa with "
              "SHA-256 or stronger.",
        "es": "Deja de firmar con los esquemas inseguros (MD5/SHA-1): usa rsa_pss o ecdsa con "
              "SHA-256 o superior.",
    },
    "fnd.signature-weak.remediation": {
        "en": "Prefer rsa_pss_rsae_sha256 / ecdsa_secp256r1_sha256 or stronger signature "
              "schemes.",
        "es": "Prefiere rsa_pss_rsae_sha256 / ecdsa_secp256r1_sha256 o esquemas de firma más "
              "fuertes.",
    },
    "fnd.certificate-insecure.remediation": {
        "en": "Replace the certificate now: an expired, revoked or ROCA-affected certificate "
              "authenticates nothing. Issue a new one (new key, 2048-bit RSA or EC) from a "
              "trusted CA.",
        "es": "Sustituye el certificado ya: uno caducado, revocado o afectado por ROCA no "
              "autentica nada. Emite uno nuevo (clave nueva, RSA de 2048 bits o EC) desde una "
              "CA de confianza.",
    },
    "fnd.certificate-weak.remediation": {
        "en": "Reissue the certificate from a trusted CA with a 2048-bit-or-stronger key, a "
              "SHA-256 signature, the host name in its SAN and the serverAuth usage; a "
              "self-signed certificate is not enough.",
        "es": "Reemite el certificado desde una CA de confianza con clave de 2048 bits o más, "
              "firma SHA-256, el nombre del host en su SAN y el uso serverAuth; un certificado "
              "autofirmado no basta.",
    },
    "fnd.OCSP-STAPLE-INVALID.remediation": {
        "en": "Fix the stapling: point the server at the leaf's OCSP responder and refresh the "
              "stapled response before it goes stale (or disable stapling until it works).",
        "es": "Arregla el grapado: apunta el servidor al respondedor OCSP de la hoja y renueva "
              "la respuesta grapada antes de que caduque (o desactiva el grapado hasta que "
              "funcione).",
    },
    "fnd.WEAK-DH.remediation": {
        "en": "Use a 2048-bit or larger DH group (generate it with openssl dhparam) or prefer "
              "ECDHE.",
        "es": "Usa un grupo DH de 2048 bits o más (genéralo con openssl dhparam) o prefiere "
              "ECDHE.",
    },
    "fnd.SPF-MULTIPLE.remediation": {
        "en": "Merge the SPF records into a single v=spf1 TXT record.",
        "es": "Fusiona los registros SPF en un único TXT v=spf1.",
    },
    "fnd.SPF-PASS-ALL.remediation": {
        "en": "Replace +all with -all, drop the terms that match any address (or, for a/mx, "
              "their prefix length) and list only your real senders.",
        "es": "Sustituye +all por -all, quita los términos que casan con cualquier dirección (o, "
              "en a/mx, su prefijo) y lista solo tus emisores reales.",
    },
    "fnd.SPF-NEUTRAL.remediation": {
        "en": "End the record in -all (or at least ~all) so unauthorised senders fail.",
        "es": "Termina el registro en -all (o al menos ~all) para que los remitentes no "
              "autorizados fallen.",
    },
    "fnd.SPF-SOFTFAIL.remediation": {
        "en": "Change ~all to -all once every legitimate sender is listed.",
        "es": "Cambia ~all por -all cuando todos los emisores legítimos estén listados.",
    },
    "fnd.SPF-LOOKUPS.remediation": {
        "en": "Flatten or remove includes so the record needs at most 10 DNS lookups "
              "(RFC 7208 4.6.4).",
        "es": "Aplana o elimina includes para que el registro necesite como mucho 10 búsquedas "
              "DNS (RFC 7208 4.6.4).",
    },
    "fnd.DMARC-MULTIPLE.remediation": {
        "en": "Publish exactly one _dmarc TXT record.",
        "es": "Publica exactamente un registro TXT _dmarc.",
    },
    "fnd.DMARC-NONE.remediation": {
        "en": "Move to p=quarantine and then p=reject once the aggregate reports show every "
              "legitimate sender aligns.",
        "es": "Pasa a p=quarantine y después a p=reject cuando los informes agregados muestren "
              "que todos los emisores legítimos alinean.",
    },
    "fnd.DKIM-NONE.remediation": {
        "en": "Sign outbound mail with DKIM (RSA of 2048 bits or more, or Ed25519) and publish "
              "the key at <selector>._domainkey.",
        "es": "Firma el correo saliente con DKIM (RSA de 2048 bits o más, o Ed25519) y publica "
              "la clave en <selector>._domainkey.",
    },
    "fnd.DKIM-REVOKED.remediation": {
        "en": "Rotate to a new selector with a valid key and stop signing with the revoked one.",
        "es": "Rota a un selector nuevo con una clave válida y deja de firmar con el revocado.",
    },
    "fnd.DKIM-WEAK.remediation": {
        "en": "Rotate the DKIM key to RSA 2048 bits (or Ed25519) under a new selector.",
        "es": "Rota la clave DKIM a RSA de 2048 bits (o Ed25519) bajo un selector nuevo.",
    },
    "fnd.MTASTS-MISSING.remediation": {
        "en": "Publish the _mta-sts TXT record and an HTTPS policy with mode: enforce listing "
              "your MX hosts.",
        "es": "Publica el registro TXT _mta-sts y una política HTTPS con mode: enforce que "
              "liste tus MX.",
    },
    "fnd.MTASTS-MULTIPLE.remediation": {
        "en": "Publish exactly one _mta-sts TXT record.",
        "es": "Publica exactamente un registro TXT _mta-sts.",
    },
    "fnd.MTASTS-UNREACHABLE.remediation": {
        "en": "Serve the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt with a "
              "valid certificate for that host.",
        "es": "Sirve la política en https://mta-sts.<dominio>/.well-known/mta-sts.txt con un "
              "certificado válido para ese host.",
    },
    "fnd.MTASTS-NOT-ENFORCE.remediation": {
        "en": "Set mode: enforce in the policy (and change the id= in the TXT record).",
        "es": "Pon mode: enforce en la política (y cambia el id= del registro TXT).",
    },
    "fnd.TLSRPT-MISSING.remediation": {
        "en": "Publish the _smtp._tls TXT record 'v=TLSRPTv1; rua=mailto:<address>' to receive "
              "TLS failure reports.",
        "es": "Publica el TXT _smtp._tls 'v=TLSRPTv1; rua=mailto:<dirección>' para recibir "
              "informes de fallos TLS.",
    },
    "fnd.TLSRPT-NO-RUA.remediation": {
        "en": "Add rua=mailto:<address> (or an https: URI) to the TLS-RPT record.",
        "es": "Añade rua=mailto:<dirección> (o un URI https:) al registro TLS-RPT.",
    },
    "fnd.BIMI-INEFFECTIVE.remediation": {
        "en": "Enforce DMARC (p=quarantine or p=reject) before publishing BIMI.",
        "es": "Aplica DMARC (p=quarantine o p=reject) antes de publicar BIMI.",
    },
    "fnd.BIMI-NO-VMC.remediation": {
        "en": "Obtain a Verified Mark Certificate and publish it in the a= tag.",
        "es": "Obtén un certificado de marca verificada (VMC) y publícalo en la etiqueta a=.",
    },
    "fnd.MX-NO-ADDRESS.remediation": {
        "en": "Give the MX host an A/AAAA record, or point the MX at a host that resolves.",
        "es": "Da al host MX un registro A/AAAA, o apunta el MX a un host que resuelva.",
    },
    "fnd.FCRDNS-NO-PTR.remediation": {
        "en": "Publish a PTR record for each address of the mail exchanger, naming the host.",
        "es": "Publica un registro PTR para cada dirección del servidor de correo, con el "
              "nombre del host.",
    },
    "fnd.FCRDNS-MISMATCH.remediation": {
        "en": "Make the PTR name resolve back to the same address (forward-confirmed reverse "
              "DNS).",
        "es": "Haz que el nombre del PTR resuelva de vuelta a la misma dirección (DNS inverso "
              "confirmado).",
    },
    "fnd.PLUGIN-UNDETERMINED.remediation": {
        "en": "Re-run the scan with the data the plugin needs ({needs}).",
        "es": "Vuelve a lanzar el escaneo con los datos que necesita el plugin ({needs}).",
    },
    "fnd.PLUGIN-ERROR.remediation": {
        "en": "Fix or remove the plugin; the scan itself is unaffected.",
        "es": "Corrige o retira el plugin; el escaneo en sí no se ve afectado.",
    },
    "fnd.PLUGIN-ERROR.title": {"en": "Plugin {id} failed", "es": "El plugin {id} falló"},
    "fnd.PLUGIN-UNDETERMINED.title": {
        "en": "{name}: not determined", "es": "{name}: sin determinar",
    },
    "fnd.PLUGIN-UNDETERMINED.description": {"en": "Needs {needs}.", "es": "Necesita {needs}."},
    "plg.needs_more_data": {"en": "more data", "es": "más datos"},
    "plg.exited": {"en": "the plugin tried to end the run",
                   "es": "el plugin intentó terminar la ejecución"},
    # -- findings raised by the endpoint assessment: title and description -------
    "fnd.protocol-insecure.title": {
        "en": "Protocol versions: insecure", "es": "Versiones de protocolo inseguras",
    },
    "fnd.protocol-insecure.description": {
        "en": "Protocol versions classified insecure: {names}.",
        "es": "Versiones de protocolo clasificadas como inseguras: {names}.",
    },
    "fnd.protocol-weak.title": {
        "en": "Protocol versions: weak", "es": "Versiones de protocolo débiles",
    },
    "fnd.protocol-weak.description": {
        "en": "Protocol versions classified weak: {names}.",
        "es": "Versiones de protocolo clasificadas como débiles: {names}.",
    },
    "fnd.cipher-insecure.title": {
        "en": "Cipher suites: insecure", "es": "Suites de cifrado inseguras",
    },
    "fnd.cipher-insecure.description": {
        "en": "Cipher suites classified insecure: {names}.",
        "es": "Suites de cifrado clasificadas como inseguras: {names}.",
    },
    "fnd.cipher-weak.title": {"en": "Cipher suites: weak", "es": "Suites de cifrado débiles"},
    "fnd.cipher-weak.description": {
        "en": "Cipher suites classified weak: {names}.",
        "es": "Suites de cifrado clasificadas como débiles: {names}.",
    },
    "fnd.group-insecure.title": {
        "en": "Key-exchange groups: insecure",
        "es": "Grupos de intercambio de claves inseguros",
    },
    "fnd.group-insecure.description": {
        "en": "Key-exchange groups classified insecure: {names}.",
        "es": "Grupos de intercambio de claves clasificados como inseguros: {names}.",
    },
    "fnd.group-weak.title": {
        "en": "Key-exchange groups: weak", "es": "Grupos de intercambio de claves débiles",
    },
    "fnd.group-weak.description": {
        "en": "Key-exchange groups classified weak: {names}.",
        "es": "Grupos de intercambio de claves clasificados como débiles: {names}.",
    },
    "fnd.signature-insecure.title": {
        "en": "Signature algorithms: insecure", "es": "Algoritmos de firma inseguros",
    },
    "fnd.signature-insecure.description": {
        "en": "Signature algorithms classified insecure: {names}.",
        "es": "Algoritmos de firma clasificados como inseguros: {names}.",
    },
    "fnd.signature-weak.title": {
        "en": "Signature algorithms: weak", "es": "Algoritmos de firma débiles",
    },
    "fnd.signature-weak.description": {
        "en": "Signature algorithms classified weak: {names}.",
        "es": "Algoritmos de firma clasificados como débiles: {names}.",
    },
    "fnd.protocol-unknown.title": {
        "en": "Protocol versions: not recognised",
        "es": "Versiones de protocolo no reconocidas",
    },
    "fnd.protocol-unknown.description": {
        "en": "Protocol versions the policy does not recognise: {names}. Something unclassified is"
              " never assumed safe: it weighs as weak in the grade.",
        "es": "Versiones de protocolo que la política no reconoce: {names}. Lo que no está "
              "clasificado nunca se da por seguro: pesa como débil en la nota.",
    },
    "fnd.protocol-unknown.remediation": {
        "en": "Check what these are; if they are legitimate, classify them in the policy "
              "(--config), otherwise stop offering them.",
        "es": "Comprueba qué son; si son legítimos, clasifícalos en la política (--config) y, "
              "si no, deja de ofrecerlos.",
    },
    "fnd.cipher-unknown.title": {
        "en": "Cipher suites: not recognised",
        "es": "Suites de cifrado no reconocidas",
    },
    "fnd.cipher-unknown.description": {
        "en": "Cipher suites the policy does not recognise: {names}. Something unclassified is "
              "never assumed safe: it weighs as weak in the grade.",
        "es": "Suites de cifrado que la política no reconoce: {names}. Lo que no está clasificado "
              "nunca se da por seguro: pesa como débil en la nota.",
    },
    "fnd.cipher-unknown.remediation": {
        "en": "Check what these are; if they are legitimate, classify them in the policy "
              "(--config), otherwise stop offering them.",
        "es": "Comprueba qué son; si son legítimos, clasifícalos en la política (--config) y, "
              "si no, deja de ofrecerlos.",
    },
    "fnd.group-unknown.title": {
        "en": "Key-exchange groups: not recognised",
        "es": "Grupos de intercambio de claves no reconocidos",
    },
    "fnd.group-unknown.description": {
        "en": "Key-exchange groups the policy does not recognise: {names}. Something unclassified "
              "is never assumed safe: it weighs as weak in the grade.",
        "es": "Grupos de intercambio de claves que la política no reconoce: {names}. Lo que no "
              "está clasificado nunca se da por seguro: pesa como débil en la nota.",
    },
    "fnd.group-unknown.remediation": {
        "en": "Check what these are; if they are legitimate, classify them in the policy "
              "(--config), otherwise stop offering them.",
        "es": "Comprueba qué son; si son legítimos, clasifícalos en la política (--config) y, "
              "si no, deja de ofrecerlos.",
    },
    "fnd.signature-unknown.title": {
        "en": "Signature algorithms: not recognised",
        "es": "Algoritmos de firma no reconocidos",
    },
    "fnd.signature-unknown.description": {
        "en": "Signature algorithms the policy does not recognise: {names}. Something unclassified"
              " is never assumed safe: it weighs as weak in the grade.",
        "es": "Algoritmos de firma que la política no reconoce: {names}. Lo que no está "
              "clasificado nunca se da por seguro: pesa como débil en la nota.",
    },
    "fnd.signature-unknown.remediation": {
        "en": "Check what these are; if they are legitimate, classify them in the policy "
              "(--config), otherwise stop offering them.",
        "es": "Comprueba qué son; si son legítimos, clasifícalos en la política (--config) y, "
              "si no, deja de ofrecerlos.",
    },
    "fnd.certificate-insecure.title": {
        "en": "Certificate: insecure", "es": "Certificado inseguro",
    },
    "fnd.certificate-insecure.description": {
        "en": "Certificate classified insecure: {names}.",
        "es": "Certificado clasificado como inseguro: {names}.",
    },
    "fnd.certificate-weak.title": {"en": "Certificate: weak", "es": "Certificado débil"},
    "fnd.certificate-weak.description": {
        "en": "Certificate classified weak: {names}.",
        "es": "Certificado clasificado como débil: {names}.",
    },
    # the certificate class's notes (what is wrong with the served certificate)
    "rep.certnote.rsa_small": {
        "en": "RSA key of {bits} bits, below the 2048 NIST allows",
        "es": "clave RSA de {bits} bits, por debajo de los 2048 que admite NIST",
    },
    "rep.certnote.ec_small": {
        "en": "EC key of {bits} bits (NIST: below 224 disallowed, P-256 or larger recommended)",
        "es": "clave EC de {bits} bits (NIST: por debajo de 224 no se admite; se recomienda "
              "P-256 o mayor)",
    },
    "rep.certnote.dsa": {
        "en": "DSA key ({bits} bits): DSA is no longer approved for signatures (FIPS 186-5)",
        "es": "clave DSA ({bits} bits): DSA ya no está aprobado para firmar (FIPS 186-5)",
    },
    "rep.certnote.unknown_key": {
        "en": "key type or size not recognised ({kind})",
        "es": "tipo o tamaño de clave no reconocido ({kind})",
    },
    "rep.certnote.unknown_signature": {
        "en": "signature algorithm not recognised ({algorithm})",
        "es": "algoritmo de firma no reconocido ({algorithm})",
    },
    "rep.certnote.trust_unverifiable": {
        "en": "the chain uses a signature algorithm this tool cannot verify, so its trust "
              "is unknown",
        "es": "la cadena usa un algoritmo de firma que esta herramienta no puede verificar, "
              "así que no se sabe si es de confianza",
    },
    "rep.certnote.intermediate": {
        "en": "intermediate {subject}: {problem}",
        "es": "intermedio {subject}: {problem}",
    },
    "rep.certnote.weak_signature": {
        "en": "signed with SHA-1/MD5 (or the older MD4/MD2), which NIST disallows for "
              "signatures",
        "es": "firmado con SHA-1/MD5 (o los aún más antiguos MD4/MD2), que NIST no admite "
              "para firmas",
    },
    "rep.certnote.no_serverauth": {
        "en": "no serverAuth extended key usage",
        "es": "sin el uso extendido de clave serverAuth",
    },
    "rep.certnote.key_usage_no_signature": {
        "en": "its KeyUsage lacks digitalSignature, which TLS 1.3 and every ECDHE/DHE suite "
              "need to sign the handshake (RFC 8446 4.4.2.2): a client that checks it refuses "
              "the certificate",
        "es": "su KeyUsage no lleva digitalSignature, que TLS 1.3 y toda suite ECDHE/DHE "
              "necesitan para firmar la negociación (RFC 8446 4.4.2.2): un cliente que lo "
              "comprueba rechaza el certificado",
    },
    "rep.certnote.key_usage_no_encipherment": {
        "en": "its KeyUsage lacks keyEncipherment, which the RSA key-transport suites the "
              "service offers need (RFC 5246 7.4.2): a client that checks it refuses the "
              "certificate",
        "es": "su KeyUsage no lleva keyEncipherment, que necesitan las suites de transporte "
              "de clave RSA que ofrece el servicio (RFC 5246 7.4.2): un cliente que lo "
              "comprueba rechaza el certificado",
    },
    "rep.certnote.rsa_exponent": {
        "en": "RSA public exponent {exponent}: no RSA key (with 1 anyone signs as it; an even "
              "one is not an RSA key)",
        "es": "exponente público RSA {exponent}: no es una clave RSA (con 1 cualquiera firma "
              "por ella; uno par no es una clave RSA)",
    },
    "rep.certnote.roca": {
        "en": "RSA key vulnerable to ROCA (CVE-2017-15361)",
        "es": "clave RSA vulnerable a ROCA (CVE-2017-15361)",
    },
    "rep.certnote.leaf_is_ca": {
        "en": "leaf certificate is marked as a CA",
        "es": "el certificado hoja está marcado como CA",
    },
    "rep.certnote.revoked": {"en": "revoked", "es": "revocado"},
    "rep.certnote.bad_signature": {"en": "a chain signature does not verify",
                                   "es": "una firma de la cadena no verifica"},
    "rep.certnote.hostname_mismatch": {"en": "hostname mismatch", "es": "el nombre no coincide"},
    "rep.certnote.self_signed": {"en": "self-signed", "es": "autofirmado"},
    "rep.certnote.untrusted": {
        "en": "chain does not reach a trusted root",
        "es": "la cadena no llega a una raíz de confianza",
    },
    "rep.certnote.expired": {
        "en": "expired or not yet valid", "es": "caducado o aún no válido",
    },
    "rep.certnote.weak_rsa_key": {"en": "RSA {bits}-bit key", "es": "clave RSA de {bits} bits"},
    "rep.certnote.sha1_signature": {"en": "SHA-1/MD5 signature", "es": "firma SHA-1/MD5"},
    "rep.val.unnamed": {"en": "unnamed", "es": "sin nombre"},
    "rep.val.unknown_reason": {"en": "unknown", "es": "motivo desconocido"},
    "fnd.CAA-NOT-DNSSEC.title": {
        "en": "CAA policy is not DNSSEC-signed", "es": "La política CAA no está firmada con DNSSEC",
    },
    "fnd.CAA-NOT-DNSSEC.description": {
        "en": "The host publishes a CAA policy but it is not authenticated by DNSSEC, so it can "
              "be stripped or forged toward a CA at issuance time and offers no real restriction.",
        "es": "El host publica una política CAA, pero no está autenticada por DNSSEC, así que "
              "se puede suprimir o falsificar ante la CA en el momento de emitir y no impone "
              "ninguna restricción real.",
    },
    "fnd.CAA-NOT-DNSSEC.remediation": {
        "en": "Sign the zone with DNSSEC so the CAA policy cannot be spoofed.",
        "es": "Firma la zona con DNSSEC para que la política CAA no se pueda suplantar.",
    },
    "fnd.CAA-FORBIDS-WILDCARD.title": {
        "en": "Served wildcard certificate violates the CAA policy",
        "es": "El certificado comodín servido incumple la política CAA",
    },
    "fnd.CAA-FORBIDS-WILDCARD.description": {
        "en": "The DNSSEC-authentic CAA policy authorises no CA to issue a wildcard "
              "certificate for this host, yet a wildcard certificate is served: possible "
              "mis-issuance, or a policy tightened after the certificate was issued.",
        "es": "La política CAA autenticada por DNSSEC no autoriza a ninguna CA a emitir un "
              "certificado comodín para este host, y sin embargo se sirve uno: posible emisión "
              "indebida, o una política endurecida después de emitir el certificado.",
    },
    "fnd.CAA-FORBIDS-WILDCARD.remediation": {
        "en": "Reconcile the CAA record with the certificate: authorise the issuing CA, or "
              "replace the certificate with one from an authorised CA.",
        "es": "Concilia el registro CAA con el certificado: autoriza a la CA emisora, o "
              "sustituye el certificado por uno de una CA autorizada.",
    },
    "fnd.CAA-FORBIDS-ISSUANCE.title": {
        "en": "Served certificate violates the CAA policy",
        "es": "El certificado servido incumple la política CAA",
    },
    "fnd.CAA-FORBIDS-ISSUANCE.description": {
        "en": "The DNSSEC-authentic CAA policy authorises no CA to issue a certificate for this "
              "host, yet a certificate is served: possible mis-issuance, or a policy tightened "
              "after the certificate was issued.",
        "es": "La política CAA autenticada por DNSSEC no autoriza a ninguna CA a emitir un "
              "certificado para este host, y sin embargo se sirve uno: posible emisión "
              "indebida, o una política endurecida después de emitir el certificado.",
    },
    "fnd.CAA-FORBIDS-ISSUANCE.remediation": {
        "en": "Reconcile the CAA record with the certificate: authorise the issuing CA, or "
              "replace the certificate with one from an authorised CA.",
        "es": "Concilia el registro CAA con el certificado: autoriza a la CA emisora, o "
              "sustituye el certificado por uno de una CA autorizada.",
    },
    "fnd.OCSP-STAPLE-INVALID.title": {
        "en": "Stapled OCSP response is not valid", "es": "La respuesta OCSP grapada no es válida",
    },
    "fnd.OCSP-STAPLE-INVALID.description": {
        "en": "The server staples an OCSP response, but it is not authentic or is stale, so a "
              "client cannot rely on it to confirm the certificate has not been revoked.",
        "es": "El servidor grapa una respuesta OCSP, pero no es auténtica o está caducada, así "
              "que un cliente no puede fiarse de ella para confirmar que el certificado no está "
              "revocado.",
    },
    "fnd.OCSP-MUST-STAPLE-VIOLATED.title": {
        "en": "Must-staple certificate served without a stapled OCSP response",
        "es": "Certificado que exige grapado OCSP servido sin respuesta OCSP grapada",
    },
    "fnd.OCSP-MUST-STAPLE-VIOLATED.description": {
        "en": "The certificate carries the OCSP must-staple extension, which requires the server "
              "to staple a current OCSP response, yet none was stapled: conformant clients reject "
              "the connection.",
        "es": "El certificado lleva la extensión TLS Feature de grapado OCSP obligatorio "
              "(RFC 7633), que obliga al servidor a grapar una respuesta OCSP vigente, y no "
              "grapó ninguna: los clientes conformes rechazan la conexión.",
    },
    "fnd.OCSP-MUST-STAPLE-VIOLATED.remediation": {
        "en": "Enable OCSP stapling on the service, or reissue the certificate without the "
              "must-staple extension.",
        "es": "Activa el grapado OCSP en el servicio, o reemite el certificado sin la extensión "
              "de grapado obligatorio.",
    },
    "fnd.TLS-INSECURE-RENEGOTIATION.title": {
        "en": "No secure renegotiation (RFC 5746)", "es": "Sin renegociación segura (RFC 5746)",
    },
    "fnd.TLS-INSECURE-RENEGOTIATION.description": {
        "en": "The TLS 1.2 service does not support secure renegotiation, so if it renegotiates "
              "at all it is open to the CVE-2009-3555 plaintext-injection attack.",
        "es": "El servicio TLS 1.2 no admite la renegociación segura, así que, si llega a "
              "renegociar, queda expuesto al ataque de inyección de texto en claro CVE-2009-3555.",
    },
    "fnd.TLS-INSECURE-RENEGOTIATION.remediation": {
        "en": "Enable RFC 5746 renegotiation_info, or disable renegotiation.",
        "es": "Activa renegotiation_info (RFC 5746), o desactiva la renegociación.",
    },
    "fnd.TLS-NO-EXTENDED-MASTER-SECRET.title": {
        "en": "No extended master secret (RFC 7627)",
        "es": "Sin secreto maestro extendido (RFC 7627)",
    },
    "fnd.TLS-NO-EXTENDED-MASTER-SECRET.description": {
        "en": "The TLS 1.2 service does not support the extended master secret, leaving it open "
              "to the Triple Handshake attack.",
        "es": "El servicio TLS 1.2 no admite el secreto maestro extendido, lo que lo deja "
              "expuesto al ataque Triple Handshake.",
    },
    "fnd.TLS-NO-EXTENDED-MASTER-SECRET.remediation": {
        "en": "Enable the extended_master_secret extension.",
        "es": "Activa la extensión extended_master_secret.",
    },
    "fnd.TLS-NO-ENCRYPT-THEN-MAC.title": {
        "en": "CBC suites without Encrypt-then-MAC (RFC 7366)",
        "es": "Suites CBC sin Encrypt-then-MAC (RFC 7366)",
    },
    "fnd.TLS-NO-ENCRYPT-THEN-MAC.description": {
        "en": "The negotiated CBC cipher suite uses MAC-then-encrypt, the construction the "
              "Lucky13 and other padding-oracle attacks target.",
        "es": "La suite CBC negociada usa MAC-then-encrypt, la construcción que atacan Lucky13 "
              "y otros oráculos de relleno.",
    },
    "fnd.TLS-NO-ENCRYPT-THEN-MAC.remediation": {
        "en": "Prefer AEAD suites, or enable Encrypt-then-MAC for CBC.",
        "es": "Prefiere suites AEAD, o activa Encrypt-then-MAC para CBC.",
    },
    "fnd.TLS-NO-FALLBACK-SCSV.title": {
        "en": "No TLS_FALLBACK_SCSV downgrade protection (RFC 7507)",
        "es": "Sin protección contra degradación TLS_FALLBACK_SCSV (RFC 7507)",
    },
    "fnd.TLS-NO-FALLBACK-SCSV.description": {
        "en": "The service does not reject a signalled downgrade, so an attacker can force it to "
              "an older protocol both sides would otherwise avoid.",
        "es": "El servicio no rechaza una degradación señalizada, así que un atacante puede "
              "forzarlo a un protocolo antiguo que ambas partes evitarían.",
    },
    "fnd.TLS-NO-FALLBACK-SCSV.remediation": {
        "en": "Honour TLS_FALLBACK_SCSV.", "es": "Respeta TLS_FALLBACK_SCSV.",
    },
    "fnd.TLS-NO-DOWNGRADE-SENTINEL.title": {
        "en": "No TLS 1.3 downgrade sentinel (RFC 8446)",
        "es": "Sin centinela de degradación de TLS 1.3 (RFC 8446)",
    },
    "fnd.TLS-NO-DOWNGRADE-SENTINEL.description": {
        "en": "The 1.3-capable service does not set the downgrade sentinel when it negotiates "
              "TLS 1.2, so a downgrade to 1.2 is invisible to a 1.3 client.",
        "es": "El servicio, capaz de TLS 1.3, no pone el centinela de degradación cuando "
              "negocia TLS 1.2, así que una degradación a 1.2 es invisible para un cliente 1.3.",
    },
    "fnd.TLS-NO-DOWNGRADE-SENTINEL.remediation": {
        "en": "Update the TLS stack to one that sets the RFC 8446 downgrade sentinel.",
        "es": "Actualiza la pila TLS a una que ponga el centinela de degradación de RFC 8446.",
    },
    "fnd.TLS-NO-CIPHER-PREFERENCE.title": {
        "en": "Server does not impose its cipher order",
        "es": "El servidor no impone su orden de cifrado",
    },
    "fnd.TLS-NO-CIPHER-PREFERENCE.description": {
        "en": "The TLS 1.2 service takes the client's cipher order, so a steered client can pull "
              "the connection to the weakest suite both sides share.",
        "es": "El servicio TLS 1.2 acepta el orden de cifrado del cliente, así que un cliente "
              "manipulado puede arrastrar la conexión a la suite más débil que ambos compartan.",
    },
    "fnd.TLS-NO-CIPHER-PREFERENCE.remediation": {
        "en": "Configure the server to enforce its own cipher preference.",
        "es": "Configura el servidor para que imponga su propia preferencia de cifrado.",
    },
    "fnd.TLS-GREASE-INTOLERANT.title": {
        "en": "Server is not GREASE-tolerant (RFC 8701)",
        "es": "El servidor no tolera GREASE (RFC 8701)",
    },
    "fnd.TLS-GREASE-INTOLERANT.description": {
        "en": "The service rejects a handshake carrying GREASE values it should ignore, a sign "
              "of a brittle stack that may break as TLS evolves.",
        "es": "El servicio rechaza una negociación que lleva valores GREASE que debería "
              "ignorar, señal de una pila frágil que puede romperse a medida que TLS evolucione.",
    },
    "fnd.TLS-GREASE-INTOLERANT.remediation": {
        "en": "Update the TLS stack to one that ignores unknown (GREASE) values.",
        "es": "Actualiza la pila TLS a una que ignore los valores desconocidos (GREASE).",
    },
    "fnd.TLS-COMPRESSION.title": {
        "en": "TLS compression is enabled (CRIME)", "es": "La compresión TLS está activada (CRIME)",
    },
    "fnd.TLS-COMPRESSION.description": {
        "en": "The service agrees to TLS-level compression, the channel the CRIME attack uses to "
              "recover secrets such as authentication tokens.",
        "es": "El servicio acepta la compresión a nivel TLS, el canal que usa el ataque CRIME "
              "para recuperar secretos como los testigos de autenticación.",
    },
    "fnd.TLS-COMPRESSION.remediation": {
        "en": "Disable TLS compression.", "es": "Desactiva la compresión TLS.",
    },
    "fnd.TLS-0RTT-ENABLED.title": {
        "en": "TLS 1.3 0-RTT early data is enabled",
        "es": "Los datos anticipados 0-RTT de TLS 1.3 están activados",
    },
    "fnd.TLS-0RTT-ENABLED.description": {
        "en": "The service offers TLS 1.3 0-RTT early data, which an on-path attacker can capture "
              "and replay, duplicating a non-idempotent request (RFC 8446 8, 2.3).",
        "es": "El servicio ofrece datos anticipados 0-RTT de TLS 1.3, que un atacante en la "
              "ruta puede capturar y reproducir, duplicando una petición no idempotente "
              "(RFC 8446 8, 2.3).",
    },
    "fnd.TLS-0RTT-ENABLED.remediation": {
        "en": "Disable 0-RTT unless every early-data request is idempotent.",
        "es": "Desactiva 0-RTT salvo que toda petición con datos anticipados sea idempotente.",
    },
    "fnd.SMTP-AUTH-CLEARTEXT.title": {
        "en": "SMTP AUTH offered before STARTTLS", "es": "AUTH de SMTP ofrecido antes de STARTTLS",
    },
    "fnd.SMTP-AUTH-CLEARTEXT.description": {
        "en": "The service advertises SMTP AUTH in its cleartext EHLO, before STARTTLS, so a "
              "client can send credentials over an unencrypted connection (RFC 3207, RFC 8314).",
        "es": "El servicio anuncia AUTH en su EHLO en claro, antes de STARTTLS, así que un "
              "cliente puede enviar credenciales por una conexión sin cifrar (RFC 3207, "
              "RFC 8314).",
    },
    "fnd.SMTP-AUTH-CLEARTEXT.remediation": {
        "en": "Advertise AUTH only after STARTTLS has been negotiated.",
        "es": "Anuncia AUTH solo después de negociar STARTTLS.",
    },
    "fnd.IMAP-CLEARTEXT-LOGIN.title": {
        "en": "IMAP LOGIN allowed before STARTTLS",
        "es": "LOGIN de IMAP permitido antes de STARTTLS",
    },
    "fnd.IMAP-CLEARTEXT-LOGIN.description": {
        "en": "The service does not advertise LOGINDISABLED, so it accepts a plaintext LOGIN "
              "before STARTTLS and a client can send credentials in the clear (RFC 2595).",
        "es": "El servicio no anuncia LOGINDISABLED, así que acepta un LOGIN en claro antes de "
              "STARTTLS y un cliente puede enviar las credenciales sin cifrar (RFC 2595).",
    },
    "fnd.IMAP-CLEARTEXT-LOGIN.remediation": {
        "en": "Advertise LOGINDISABLED until STARTTLS has been negotiated.",
        "es": "Anuncia LOGINDISABLED hasta que se haya negociado STARTTLS.",
    },
    "fnd.POP3-CLEARTEXT-LOGIN.title": {
        "en": "POP3 authentication offered before STLS",
        "es": "Autenticación POP3 ofrecida antes de STLS",
    },
    "fnd.POP3-CLEARTEXT-LOGIN.description": {
        "en": "The service offers USER/SASL authentication before STLS, so a client can send "
              "credentials over an unencrypted connection (RFC 2595).",
        "es": "El servicio ofrece autenticación USER/SASL antes de STLS, así que un cliente "
              "puede enviar credenciales por una conexión sin cifrar (RFC 2595).",
    },
    "fnd.POP3-CLEARTEXT-LOGIN.remediation": {
        "en": "Require STLS before offering USER or SASL authentication.",
        "es": "Exige STLS antes de ofrecer autenticación USER o SASL.",
    },
    "fnd.DANE-MISMATCH.title": {
        "en": "Certificate does not match the DANE TLSA record",
        "es": "El certificado no casa con el registro TLSA de DANE",
    },
    "fnd.DANE-MISMATCH.description": {
        "en": "The host publishes a TLSA record, but the certificate the server presents does not "
              "satisfy it, so a sender that enforces DANE refuses to deliver -- a "
              "misconfiguration, or a certificate substituted on the path.",
        "es": "El host publica un registro TLSA, pero el certificado que presenta el servidor no "
              "lo satisface, así que un emisor que exija DANE se niega a entregar: una "
              "configuración errónea, o un certificado sustituido en la ruta.",
    },
    "fnd.DANE-MISMATCH.remediation": {
        "en": "Reconcile the TLSA record with the served certificate.",
        "es": "Concilia el registro TLSA con el certificado servido.",
    },
    "fnd.DANE-NOT-DNSSEC.title": {
        "en": "DANE TLSA record is not DNSSEC-signed",
        "es": "El registro TLSA de DANE no está firmado con DNSSEC",
    },
    "fnd.DANE-NOT-DNSSEC.description": {
        "en": "The TLSA record is not authenticated by DNSSEC, so it can be forged or stripped and "
              "the pin cannot be trusted -- DANE gives no protection.",
        "es": "El registro TLSA no está autenticado por DNSSEC, así que se puede falsificar o "
              "suprimir y el anclaje no es de fiar: DANE no protege nada.",
    },
    "fnd.DANE-NOT-DNSSEC.remediation": {
        "en": "Sign the zone with DNSSEC.", "es": "Firma la zona con DNSSEC.",
    },
    "fnd.DANE-TLSA-PKIX-USAGE.title": {
        "en": "TLSA record uses a PKIX certificate usage not recommended for SMTP",
        "es": "El registro TLSA usa un uso de certificado PKIX no recomendado para SMTP",
    },
    "fnd.DANE-TLSA-PKIX-USAGE.description": {
        "en": "A TLSA record on this exchanger uses certificate usage PKIX-TA(0) or PKIX-EE(1); "
              "RFC 7672 3.1.3 says SMTP DANE should not use them, because a sending MTA "
              "authenticates opportunistically and has no reliable WebPKI trust path to an MX "
              "hostname, so the PKIX constraint adds no assurance and can make delivery fail.",
        "es": "Un registro TLSA de este servidor de correo usa el uso de certificado PKIX-TA(0) "
              "o PKIX-EE(1); RFC 7672 3.1.3 dice que DANE para SMTP no debería usarlos, porque "
              "un MTA emisor autentica de forma oportunista y no tiene una ruta de confianza "
              "WebPKI fiable hasta el nombre del MX, así que la restricción PKIX no añade "
              "garantía y puede hacer fallar la entrega.",
    },
    "fnd.DANE-TLSA-PKIX-USAGE.remediation": {
        "en": "Publish the TLSA record with usage DANE-EE(3) or DANE-TA(2).",
        "es": "Publica el registro TLSA con el uso DANE-EE(3) o DANE-TA(2).",
    },
    "fnd.DANE-TLSA-FULL-MATCH.title": {
        "en": "TLSA record stores the full certificate instead of a digest",
        "es": "El registro TLSA guarda el certificado completo en vez de un resumen",
    },
    "fnd.DANE-TLSA-FULL-MATCH.description": {
        "en": "A TLSA record uses matching type Full(0), embedding the whole certificate or key "
              "rather than a SHA-256 digest; RFC 7671 3.1.2 recommends against it -- it bloats the "
              "DNS response with no security benefit, and the record must be reissued whenever the "
              "certificate is renewed.",
        "es": "Un registro TLSA usa el tipo de correspondencia Full(0), que incrusta el "
              "certificado o la clave enteros en vez de un resumen SHA-256; RFC 7671 3.1.2 lo "
              "desaconseja: engorda la respuesta DNS sin ganar seguridad, y hay que reemitir el "
              "registro cada vez que se renueva el certificado.",
    },
    "fnd.DANE-TLSA-FULL-MATCH.remediation": {
        "en": "Publish the TLSA record with matching type SHA-256(1).",
        "es": "Publica el registro TLSA con el tipo de correspondencia SHA-256(1).",
    },
    "fnd.signature-sha1-on-request.title": {
        "en": "Signs with SHA-1 if the client offers only SHA-1",
        "es": "Firma con SHA-1 si el cliente solo ofrece SHA-1",
    },
    "fnd.signature-sha1-on-request.description": {
        "en": "In TLS 1.2 the service accepts to sign with SHA-1 ({schemes}) if the client "
              "offers only SHA-1; for a usual offer, and for each SHA-2 scheme it accepts "
              "offered ahead of SHA-1, it signs with SHA-2. A modern client never "
              "asks for it, but removing it closes the door to collision attacks on the "
              "handshake transcript (SLOTH, CVE-2015-7575). RFC 5246 7.4.1.4.1 allows it and it "
              "is OpenSSL's default, so it does not lower the grade.",
        "es": "En TLS 1.2 el servicio acepta firmar con SHA-1 ({schemes}) si el cliente solo "
              "ofrece SHA-1; ante una oferta habitual, y ante cada esquema SHA-2 que acepta "
              "ofrecido delante de SHA-1, firma con SHA-2. Un cliente moderno nunca "
              "lo pide, pero quitarlo cierra la puerta a ataques de colisión en la "
              "transcripción (SLOTH, CVE-2015-7575). Lo permite RFC 5246 §7.4.1.4.1 y es lo que "
              "trae OpenSSL por defecto, así que no baja la nota.",
    },
    "fnd.signature-sha1-on-request.remediation": {
        "en": "Leave SHA-1 out of the signature algorithms of the TLS library (OpenSSL: "
              "SignatureAlgorithms without RSA+SHA1 and ECDSA+SHA1).",
        "es": "Deja SHA-1 fuera de los algoritmos de firma de la biblioteca TLS (OpenSSL: "
              "SignatureAlgorithms sin RSA+SHA1 ni ECDSA+SHA1).",
    },
    "rep.signote.sha1_on_request": {
        "en": "SHA-1 only when the client offers nothing else (does not score: "
              "signature-sha1-on-request)",
        "es": "SHA-1 solo si el cliente no ofrece otra cosa (no puntúa: "
              "signature-sha1-on-request)",
    },
    "rep.signote.sha1_preferred": {
        "en": "chosen over {over} when a client offers both, SHA-2 first: the server's "
              "preference, not only for a client that offers nothing else",
        "es": "elegida antes que {over} cuando un cliente ofrece las dos, SHA-2 primero: es la "
              "preferencia del servidor, no solo para un cliente que no ofrece otra cosa",
    },
    "rep.signote.pkcs1_on_request": {
        "en": "PKCS#1 v1.5 only when the client asks for it; a current client gets another "
              "(does not score)",
        "es": "PKCS#1 v1.5 solo si el cliente lo pide; un cliente actual recibe otra (no "
              "puntúa)",
    },
    "rep.rec.sha1_sigalgs": {
        "en": "SHA-1 signatures for a client that offers only SHA-1 come from the TLS library, not "
              "from a directive of the server: in OpenSSL, a SignatureAlgorithms list without "
              "RSA+SHA1 and ECDSA+SHA1 in the configuration the server reads (Postfix 3.9+: "
              "tls_config_file; otherwise the system openssl.cnf).",
        "es": "Las firmas SHA-1 para un cliente que solo ofrece SHA-1 vienen de la biblioteca TLS, "
              "no de una directiva del servidor: en OpenSSL, una lista SignatureAlgorithms sin "
              "RSA+SHA1 ni ECDSA+SHA1 en la configuración que lee el servidor (Postfix 3.9 o "
              "posterior: tls_config_file; si no, el openssl.cnf del sistema).",
    },
    "fnd.CERT-OTHER-CHAINS.title": {
        "en": "The service serves more than one certificate",
        "es": "El servicio sirve más de un certificado",
    },
    "fnd.CERT-OTHER-CHAINS.description": {
        "en": "The service holds a certificate per key family and gives each client the one "
              "its offer allows: asked for another key family, it also served {chains}. Every "
              "chain was judged and the worst one is the one graded, because the clients that "
              "can only use it get it.",
        "es": "El servicio tiene un certificado por familia de clave y da a cada cliente el "
              "que su oferta permite: al pedirle otra familia de clave sirvió además {chains}. "
              "Se juzgaron todas las cadenas y se puntúa la peor, porque los clientes que solo "
              "pueden usar esa la reciben.",
    },
    "fnd.CERT-OTHER-CHAINS.remediation": {
        "en": "Hold every certificate the service serves to the same standard (an RSA key of "
              "at least 2048 bits, a SHA-2 signature, a trusted chain), or remove the weaker "
              "one.",
        "es": "Exige a todos los certificados que sirve el servicio lo mismo (clave RSA de al "
              "menos 2048 bits, firma SHA-2, cadena de confianza), o retira el más débil.",
    },
    "fnd.CERT-INCOMPLETE-CHAIN.title": {
        "en": "Server sent an incomplete certificate chain",
        "es": "El servidor envió una cadena de certificados incompleta",
    },
    "fnd.CERT-INCOMPLETE-CHAIN.description": {
        "en": "The server did not send its intermediate certificates; the chain was completed by "
              "fetching them via the AIA extension. Clients that do not fetch AIA will fail to "
              "validate the certificate.",
        "es": "El servidor no envió sus certificados intermedios; la cadena se completó "
              "descargándolos por la extensión AIA. Los clientes que no consultan AIA no podrán "
              "validar el certificado.",
    },
    "fnd.CERT-INCOMPLETE-CHAIN.remediation": {
        "en": "Configure the server to send the full chain (leaf and intermediates).",
        "es": "Configura el servidor para que envíe la cadena completa (hoja e intermedios).",
    },
    # A day and several days are two sentences: ``make_finding(count=...)`` picks by the
    # number the finding already carries, so the last day before expiry reads as prose.
    "fnd.CERT-RSA-EXPONENT.title": {
        "en": "RSA public exponent outside FIPS 186-5",
        "es": "Exponente público RSA fuera de FIPS 186-5",
    },
    "fnd.CERT-RSA-EXPONENT.description": {
        "en": "An RSA key of the chain has a public exponent outside FIPS 186-5: "
              "{certificates}. FIPS 186-5 A.1.1 asks for an odd exponent with 2^16 < e < 2^256: "
              "a small one (3 is the classic) has turned implementation mistakes into practical "
              "attacks (Bleichenbacher's e=3 signature forgery, Coppersmith's attacks on "
              "unpadded messages).",
        "es": "Una clave RSA de la cadena tiene un exponente público fuera de FIPS 186-5: "
              "{certificates}. FIPS 186-5 A.1.1 pide un exponente impar con 2^16 < e < 2^256: "
              "uno pequeño (el 3 es el clásico) ha convertido fallos de implementación en "
              "ataques prácticos (la falsificación de firmas de Bleichenbacher con e=3, los "
              "ataques de Coppersmith sobre mensajes sin relleno).",
    },
    "fnd.CERT-RSA-EXPONENT.remediation": {
        "en": "Issue a new key with the usual exponent 65537 and renew the certificate.",
        "es": "Genera una clave nueva con el exponente habitual 65537 y renueva el "
              "certificado.",
    },
    "fnd.CERT-EXPIRING-SOON.title_one": {
        "en": "Certificate expires in one day",
        "es": "El certificado caduca en un día",
    },
    "fnd.CERT-EXPIRING-SOON.title_many": {
        "en": "Certificate expires in {days} days",
        "es": "El certificado caduca en {days} días",
    },
    "fnd.CERT-EXPIRING-SOON.description_one": {
        "en": "The served certificate expires in one day. When it lapses, the service "
              "fails closed for any sender that requires valid TLS (DANE or MTA-STS enforce).",
        "es": "El certificado servido caduca en un día. Cuando venza, el servicio dejará "
              "de aceptar a cualquier emisor que exija TLS válido (DANE o MTA-STS en modo "
              "enforce).",
    },
    "fnd.CERT-EXPIRING-SOON.description_many": {
        "en": "The served certificate expires in {days} days. When it lapses, the service "
              "fails closed for any sender that requires valid TLS (DANE or MTA-STS enforce).",
        "es": "El certificado servido caduca en {days} días. Cuando venza, el servicio dejará "
              "de aceptar a cualquier emisor que exija TLS válido (DANE o MTA-STS en modo "
              "enforce).",
    },
    "fnd.CERT-EXPIRING-SOON.remediation": {
        "en": "Renew the certificate before it expires.",
        "es": "Renueva el certificado antes de que caduque.",
    },
    "fnd.CERT-UNREADABLE.title": {
        "en": "The certificate the service presents cannot be read",
        "es": "El certificado que presenta el servicio no se puede leer",
    },
    "fnd.CERT-UNREADABLE.description": {
        "en": "The service presented a certificate chain this tool could not parse ({error}). "
              "No client can authenticate the server with a certificate it cannot read, so it "
              "is judged as an invalid certificate (the certificate class scores 0 and the "
              "invalid-certificate cap applies): never better than a readable bad one.",
        "es": "El servicio presentó una cadena de certificados que la herramienta no pudo "
              "analizar ({error}). Ningún cliente puede autenticar al servidor con un "
              "certificado que no puede leer, así que se juzga como un certificado inválido (la "
              "clase certificado vale 0 y se aplica el tope de certificado inválido): nunca "
              "mejor que uno legible malo.",
    },
    "fnd.CERT-UNREADABLE.remediation": {
        "en": "Serve a well-formed X.509 certificate chain (DER as RFC 5280 defines it).",
        "es": "Sirve una cadena de certificados X.509 bien formada (DER según el RFC 5280).",
    },
    "fnd.CERT-REVOKED.title": {
        "en": "A certificate of the chain is revoked",
        "es": "Un certificado de la cadena está revocado",
    },
    "fnd.CERT-REVOKED.description": {
        "en": "An authenticated OCSP or CRL answer of its issuer says {subject} is revoked. A "
              "revoked intermediate revokes every certificate it issued (RFC 5280 6.3), so the "
              "server's certificate does not authenticate it either: the certificate class "
              "is insecure and the invalid-certificate cap (F) applies.",
        "es": "Una respuesta OCSP o CRL auténtica de su emisor dice que {subject} está "
              "revocado. Un intermedio revocado revoca todo lo que emitió (RFC 5280 6.3), así "
              "que el certificado del servidor tampoco lo autentica: la clase certificado es "
              "insegura y se aplica el tope de certificado inválido (F).",
    },
    "fnd.CERT-REVOKED.remediation": {
        "en": "Get a new certificate from a CA that is not revoked, and serve it with its "
              "current intermediates.",
        "es": "Pide un certificado nuevo a una CA no revocada y sírvelo con sus intermedios "
              "vigentes.",
    },
    "fnd.CERT-BAD-SIGNATURE.title": {
        "en": "A signature of the presented chain does not verify",
        "es": "Una firma de la cadena presentada no verifica",
    },
    "fnd.CERT-BAD-SIGNATURE.description": {
        "en": "A certificate the server presented is not signed by the next one it presented: "
              "its signature does not verify against that issuer's key. No root is needed to "
              "see it (it counts with --no-trust too): a validating client rejects the chain, "
              "so the certificate class is insecure and the invalid-certificate cap (F) "
              "applies.",
        "es": "Un certificado que presentó el servidor no lo firma el siguiente que presentó: "
              "su firma no verifica con la clave de ese emisor. No hace falta ninguna raíz para "
              "verlo (cuenta también con --no-trust): un cliente que valida rechaza la cadena, "
              "así que la clase certificado es insegura y se aplica el tope de certificado "
              "inválido (F).",
    },
    "fnd.CERT-BAD-SIGNATURE.remediation": {
        "en": "Serve the certificate with the intermediates that really issued it, in order.",
        "es": "Sirve el certificado con los intermedios que de verdad lo emitieron, en orden.",
    },
    "fnd.CERT-REVOCATION-UNKNOWN.title": {
        "en": "The revocation of a certificate of the chain could not be established",
        "es": "No se pudo saber si un certificado de la cadena está revocado",
    },
    "fnd.CERT-REVOCATION-UNKNOWN.description": {
        "en": "No OCSP responder or CRL settled whether {subject} is revoked ({reason}): "
              "no answer, an answer with no status (an error such as tryLater, one not "
              "authentic or stale, unknown), CRLs that do not cover it, or its issuer not at "
              "hand. It is neither good nor revoked: revocation is recorded as not measured.",
        "es": "Ningún respondedor OCSP ni ninguna CRL dijo si {subject} está revocado "
              "({reason}): sin respuesta, una respuesta sin estado (un error como tryLater, "
              "una no auténtica o caducada, o con el estado «unknown»), CRL que no lo "
              "cubren o su emisor no estaba a mano. No es ni bueno ni revocado: la "
              "revocación queda sin medir.",
    },
    "fnd.CERT-REVOCATION-UNKNOWN.remediation": {
        "en": "Make sure the OCSP responders and CRLs the certificates name answer, with "
              "current, authentic, complete lists; and staple an OCSP response.",
        "es": "Asegúrate de que los respondedores OCSP y las CRL que nombran los certificados "
              "contestan, con listas vigentes, auténticas y completas; y grapa una respuesta "
              "OCSP.",
    },
    "rep.certnote.unreadable_name": {
        "en": "unreadable certificate",
        "es": "certificado ilegible",
    },
    "rep.certnote.unreadable": {
        "en": "the chain could not be parsed ({error}): judged as invalid",
        "es": "la cadena no se pudo analizar ({error}): se juzga como inválida",
    },
    "fnd.CERT-OTHER-EXPIRING-SOON.title_one": {
        "en": "Another certificate of the service expires in one day",
        "es": "Otro certificado del servicio caduca en un día",
    },
    "fnd.CERT-OTHER-EXPIRING-SOON.title_many": {
        "en": "Another certificate of the service expires in {days} days",
        "es": "Otro certificado del servicio caduca en {days} días",
    },
    "fnd.CERT-OTHER-EXPIRING-SOON.description_one": {
        "en": "The certificate the service serves to clients of another key family ({chain}) "
              "expires in one day. The grade follows the worst chain, so it does not show this: "
              "when it lapses, a sender that negotiates that family and requires valid TLS (DANE "
              "or MTA-STS enforce) fails on it.",
        "es": "El certificado que el servicio sirve a los clientes de otra familia de clave "
              "({chain}) caduca en un día. La nota sigue a la peor cadena, así que no lo refleja: "
              "cuando venza, un emisor que negocie esa familia y exija TLS válido (DANE o MTA-STS "
              "en modo enforce) fallará con él.",
    },
    "fnd.CERT-OTHER-EXPIRING-SOON.description_many": {
        "en": "The certificate the service serves to clients of another key family ({chain}) "
              "expires in {days} days. The grade follows the worst chain, so it does not show "
              "this: when it lapses, a sender that negotiates that family and requires valid TLS "
              "(DANE or MTA-STS enforce) fails on it.",
        "es": "El certificado que el servicio sirve a los clientes de otra familia de clave "
              "({chain}) caduca en {days} días. La nota sigue a la peor cadena, así que no lo "
              "refleja: cuando venza, un emisor que negocie esa familia y exija TLS válido (DANE "
              "o MTA-STS en modo enforce) fallará con él.",
    },
    "fnd.CERT-OTHER-EXPIRING-SOON.remediation": {
        "en": "Renew that certificate too, before it expires.",
        "es": "Renueva también ese certificado antes de que caduque.",
    },
    "fnd.CERT-WEAK-INTERMEDIATE.title": {
        "en": "Weak intermediate certificate in the chain",
        "es": "Certificado intermedio débil en la cadena",
    },
    "fnd.CERT-WEAK-INTERMEDIATE.description": {
        "en": "An intermediate certificate ({subject}) is weak: {weak}. A chain is only as strong "
              "as its weakest link, so this undermines the leaf however strong the leaf itself is.",
        "es": "Un certificado intermedio ({subject}) es débil: {weak}. Una cadena es tan fuerte "
              "como su eslabón más débil, así que esto socava la hoja por fuerte que sea.",
    },
    "fnd.CERT-WEAK-INTERMEDIATE.remediation": {
        "en": "Obtain a certificate whose issuing chain uses 2048-bit-or-stronger RSA (or EC) "
              "keys and SHA-256-or-stronger signatures.",
        "es": "Obtén un certificado cuya cadena emisora use claves RSA de 2048 bits o más (o EC) "
              "y firmas SHA-256 o superiores.",
    },
    "fnd.CERT-INTERMEDIATE-NO-KEYCERTSIGN.title": {
        "en": "Intermediate certificate not allowed to sign certificates",
        "es": "Certificado intermedio sin permiso para firmar certificados",
    },
    "fnd.CERT-INTERMEDIATE-NO-KEYCERTSIGN.description": {
        "en": "The intermediate certificate ({subject}) has a KeyUsage extension that does not "
              "assert keyCertSign, yet it issued the certificate below it; RFC 5280 4.2.1.3 "
              "requires keyCertSign for a certificate-signing CA, so a strict validator rejects "
              "the chain.",
        "es": "El certificado intermedio ({subject}) tiene una extensión KeyUsage que no afirma "
              "keyCertSign, y sin embargo emitió el certificado que cuelga de él; RFC 5280 "
              "4.2.1.3 exige keyCertSign a una CA que firma certificados, así que un validador "
              "estricto rechaza la cadena.",
    },
    "fnd.CERT-INTERMEDIATE-NO-KEYCERTSIGN.remediation": {
        "en": "Serve the correct issuing chain, or reissue the intermediate with keyCertSign in "
              "its KeyUsage.",
        "es": "Sirve la cadena emisora correcta, o reemite el intermedio con keyCertSign en su "
              "KeyUsage.",
    },
    "fnd.CERT-PATH-LENGTH-EXCEEDED.title": {
        "en": "Certificate chain violates a pathLenConstraint",
        "es": "La cadena de certificados incumple un pathLenConstraint",
    },
    "fnd.CERT-PATH-LENGTH-EXCEEDED.description_one": {
        "en": "The intermediate certificate ({subject}) sets pathLenConstraint={limit}, but one "
              "intermediate certificate follows it toward the leaf (RFC 5280 "
              "4.2.1.9), so a strict validator rejects the chain.",
        "es": "El certificado intermedio ({subject}) fija pathLenConstraint={limit}, pero le "
              "sigue un certificado intermedio hacia la hoja (RFC 5280 4.2.1.9), "
              "así que un validador estricto rechaza la cadena.",
    },
    "fnd.CERT-PATH-LENGTH-EXCEEDED.description_many": {
        "en": "The intermediate certificate ({subject}) sets pathLenConstraint={limit}, but "
              "{following} intermediate certificates follow it toward the leaf (RFC 5280 "
              "4.2.1.9), so a strict validator rejects the chain.",
        "es": "El certificado intermedio ({subject}) fija pathLenConstraint={limit}, pero le "
              "siguen {following} certificados intermedios hacia la hoja (RFC 5280 4.2.1.9), "
              "así que un validador estricto rechaza la cadena.",
    },
    "fnd.CERT-PATH-LENGTH-EXCEEDED.remediation": {
        "en": "Fix the chain so no CA is followed by more intermediates than its "
              "pathLenConstraint allows.",
        "es": "Corrige la cadena para que a ninguna CA le sigan más intermedios de los que "
              "permite su pathLenConstraint.",
    },
    "fnd.WEAK-SASL-MECHANISM.title": {
        "en": "Deprecated SASL mechanism advertised", "es": "Mecanismo SASL obsoleto anunciado",
    },
    "fnd.WEAK-SASL-MECHANISM.description": {
        "en": "The service advertises the deprecated SASL mechanisms {names}; they are "
              "MD5-based and require the server to store credentials in a recoverable form, so a "
              "breach of the mailstore exposes them (RFC 8314 recommends PLAIN over TLS instead).",
        "es": "El servicio anuncia los mecanismos SASL obsoletos {names}; se basan en MD5 y "
              "obligan al servidor a guardar las credenciales de forma recuperable, así que una "
              "brecha en el almacén de correo las expone (RFC 8314 recomienda PLAIN sobre TLS).",
    },
    "fnd.WEAK-SASL-MECHANISM.remediation": {
        "en": "Offer SCRAM-SHA-256 (or PLAIN over TLS) and stop offering CRAM-MD5/DIGEST-MD5.",
        "es": "Ofrece SCRAM-SHA-256 (o PLAIN sobre TLS) y deja de ofrecer CRAM-MD5/DIGEST-MD5.",
    },
    "fnd.SSLV2-EXPORT-CIPHERS.title": {
        "en": "SSL 2.0 offers export ciphers", "es": "SSL 2.0 ofrece cifrados de exportación",
    },
    "fnd.SSLV2-EXPORT-CIPHERS.description": {
        "en": "The SSL 2.0 handshake offers 40-bit export ciphers, which makes the DROWN attack "
              "(CVE-2016-0800) practical rather than merely possible.",
        "es": "La negociación SSL 2.0 ofrece cifrados de exportación de 40 bits, lo que hace el "
              "ataque DROWN (CVE-2016-0800) practicable, y no solo posible.",
    },
    "fnd.SSLV2-EXPORT-CIPHERS.remediation": {
        "en": "Disable SSL 2.0 entirely.", "es": "Desactiva SSL 2.0 por completo.",
    },
    "fnd.DANE-TLS-UNAVAILABLE.title": {
        "en": "TLSA record published but no usable TLS",
        "es": "Registro TLSA publicado pero sin TLS utilizable",
    },
    "fnd.DANE-TLS-UNAVAILABLE.description": {
        "en": "{host}:{port} publishes a DNSSEC-authenticated TLSA record, which makes TLS "
              "mandatory (RFC 7672), but the service presented no usable TLS: STARTTLS was "
              "stripped or refused, the handshake failed, or the port is unreachable. A peer that "
              "enforces DANE cannot connect, and a downgrade to cleartext is exactly the attack "
              "DANE exists to stop.",
        "es": "{host}:{port} publica un registro TLSA autenticado por DNSSEC, que hace TLS "
              "obligatorio (RFC 7672), pero el servicio no presentó TLS utilizable: STARTTLS fue "
              "suprimido o rechazado, la negociación falló, o el puerto es inalcanzable. Un par "
              "que exija DANE no puede conectar, y una degradación a texto en claro es "
              "justamente el ataque que DANE existe para impedir.",
    },
    "fnd.DANE-TLS-UNAVAILABLE.remediation": {
        "en": "Offer working TLS on this service, or withdraw the TLSA record if the service is "
              "retired.",
        "es": "Ofrece TLS operativo en este servicio, o retira el registro TLSA si el servicio "
              "se ha dado de baja.",
    },
    "fnd.SCAN-INCOMPLETE.title": {
        "en": "Scan incomplete: part of the service was not measured",
        "es": "Escaneo incompleto: parte del servicio no se midió",
    },
    "fnd.SCAN-INCOMPLETE.description": {
        "en": "Some probes kept failing for a network reason (a timeout, a reset, a server "
              "limiting connections) after their retries, so these were not measured: "
              "{missing}. What was not measured cannot vouch for the service: the verdict is "
              "at best unknown, and the grade only reflects the part that was measured.",
        "es": "Algunas sondas siguieron fallando por un motivo de red (un tiempo agotado, un "
              "corte, un servidor que limita las conexiones) tras sus reintentos, así que no se "
              "midió: {missing}. Lo que no se midió no puede avalar el servicio: el veredicto "
              "es como mucho desconocido, y la nota solo refleja la parte medida.",
    },
    "fnd.SCAN-INCOMPLETE.description_not_network": {
        "en": "These were not measured, for the reason given beside each (not the network: a "
              "rescan with a longer --timeout gives the same): {missing}. What was not "
              "measured cannot vouch for the service: the verdict is at best unknown, and the "
              "grade only reflects the part that was measured.",
        "es": "No se midió, por el motivo que va junto a cada cosa (no la red: volver a "
              "escanear con un --timeout mayor da lo mismo): {missing}. Lo que no se midió no "
              "puede avalar el servicio: el veredicto es como mucho desconocido, y la nota solo "
              "refleja la parte medida.",
    },
    "fnd.SCAN-INCOMPLETE.also_not_network": {
        "en": "Also not measured, for the reason given beside each (not the network): "
              "{missing}.",
        "es": "Tampoco se midió, por el motivo que va junto a cada cosa (no la red): "
              "{missing}.",
    },
    "fnd.SCAN-INCOMPLETE.remediation_not_network": {
        "en": "Nothing to change in how the scan is run: the reason is the server's answer, or "
              "a handshake this tool's own client does not complete. See the reason beside "
              "each item.",
        "es": "No hay nada que cambiar en cómo se escanea: el motivo es la respuesta del "
              "servidor, o un saludo que el cliente propio de la herramienta no completa. Mira "
              "el motivo de cada cosa.",
    },
    "rep.unmeasured_cause.unsupported": {
        "en": "the server took no handshake this tool's own client completes",
        "es": "el servidor no aceptó ningún saludo que complete el cliente propio de la "
              "herramienta",
    },
    "rep.val.not_measured": {"en": "not measured ({reason})", "es": "sin medir ({reason})"},
    "rep.val.partly_measured": {"en": "{measured} -- the rest {missing}",
                                "es": "{measured} -- el resto, {missing}"},
    "rep.val.not_measured_network": {"en": "the network", "es": "la red"},
    "rep.unmeasured_cause.client-certificate": {
        "en": "the server asks for a client certificate, which the tool does not have",
        "es": "el servidor pide un certificado de cliente, que la herramienta no tiene",
    },
    "rep.unmeasured_cause.too-long": {
        "en": "the server's answer went past the size it may have",
        "es": "la respuesta del servidor pasó del tamaño que puede tener",
    },
    "fnd.SCAN-INCOMPLETE.rate_limited": {
        "en": "The server answered the extra connections with 421, the reply of a connection "
              "limiter (Sendmail ConnectionRateThrottle or ClientRate/ClientConn in access, "
              "Postfix smtpd_client_connection_rate_limit, Exim smtp_accept_max_per_host...): "
              "a full scan opens a few hundred connections, more than such a limit lets one "
              "address open. Exempt the scanner's address on that server, or scan from one it "
              "already exempts.",
        "es": "El servidor respondió a las conexiones de más con un 421, la respuesta de un "
              "limitador de conexiones (ConnectionRateThrottle o ClientRate/ClientConn en el "
              "access de Sendmail, smtpd_client_connection_rate_limit de Postfix, "
              "smtp_accept_max_per_host de Exim…): un escaneo completo abre unos cientos de "
              "conexiones, más de las que ese límite deja abrir a una dirección. Exime la "
              "dirección del escáner en ese servidor, o escanea desde una que ya esté exenta.",
    },
    "fnd.SCAN-INCOMPLETE.remediation": {
        "en": "Scan again with a longer --timeout, more --retries or less --concurrency, or "
              "from a host the server does not rate-limit.",
        "es": "Vuelve a escanear con un --timeout mayor, más --retries o menos --concurrency, o "
              "desde un equipo al que el servidor no limite.",
    },
    "rep.unmeasured.unspecified": {"en": "some checks", "es": "algunas comprobaciones"},
    "rep.unmeasured.protocols": {"en": "protocol versions", "es": "versiones de protocolo"},
    "rep.unmeasured.ciphers": {"en": "cipher suites", "es": "suites de cifrado"},
    "rep.unmeasured.groups": {"en": "key-exchange groups", "es": "grupos de intercambio de claves"},
    "rep.unmeasured.signatures": {"en": "signature algorithms", "es": "algoritmos de firma"},
    "rep.unmeasured.certificate": {"en": "the certificate", "es": "el certificado"},
    "rep.unmeasured.features": {"en": "TLS hardening features", "es": "las defensas de TLS"},
    "rep.unmeasured.starttls": {"en": "the STARTTLS dialogue", "es": "el diálogo STARTTLS"},
    "rep.unmeasured.active": {"en": "the active probes", "es": "las sondas activas"},
    "rep.unmeasured.aia": {"en": "the intermediate named by AIA (to complete the chain)",
                           "es": "el intermedio que nombra el AIA (para completar la cadena)"},
    "rep.terr.mx_failed": {
        "en": "the MX lookup failed, so no exchanger was scanned",
        "es": "la consulta MX falló, así que no se escaneó ningún intercambiador",
    },
    "rep.terr.lookups_failed": {"en": "lookups or requests without an answer",
                                "es": "consultas o peticiones sin respuesta"},
    "rsn.dns_rcode": {"en": "DNS query failed: the server answered rcode {rest}",
                      "es": "la consulta DNS falló: el servidor contestó con el rcode {rest}"},
    "rsn.dns_failed": {"en": "DNS query failed: {rest}", "es": "la consulta DNS falló: {rest}"},
    "rsn.dns_mismatch": {"en": "DNS answer does not match the query",
                         "es": "la respuesta DNS no corresponde a la consulta"},
    "rsn.dns_malformed": {"en": "malformed DNS response", "es": "respuesta DNS mal formada"},
    "rsn.no_resolver": {"en": "no DNS resolver configured",
                        "es": "no hay ningún resolutor DNS configurado"},
    "rsn.sys.private": {
        "en": "private or reserved address: this deployment does not contact it",
        "es": "dirección privada o reservada: este despliegue no la contacta"},
    "rsn.sys.refused": {
        "en": "connection refused: nothing listens on that port, or a firewall rejects it",
        "es": "conexión rechazada: nada escucha en ese puerto o un cortafuegos la rechaza"},
    "rsn.sys.timed_out": {
        "en": "no answer in time: the host is down, or a firewall drops the traffic",
        "es": "sin respuesta a tiempo: el equipo está apagado o un cortafuegos descarta el "
              "tráfico"},
    "rsn.sys.no_route": {"en": "no route to the host from this server",
                         "es": "no hay ruta hasta el equipo desde este servidor"},
    "rsn.sys.unresolved": {"en": "the name does not resolve in DNS",
                           "es": "el nombre no se resuelve en el DNS"},
    "rsn.sys.reset": {"en": "the server closed the connection",
                      "es": "el servidor cerró la conexión"},
    "rsn.invalid_name": {"en": "invalid DNS name {rest}", "es": "nombre DNS no válido {rest}"},
    "rsn.sys.other": {"en": "connection error ({detail})", "es": "error de conexión ({detail})"},
    "rsn.connection_failed": {"en": "connection failed: {rest}",
                              "es": "la conexión falló: {rest}"},
    "rsn.lookup_failed": {"en": "lookup failed: {rest}", "es": "la consulta falló: {rest}"},
    "rsn.network_error": {"en": "network error: {rest}", "es": "error de red: {rest}"},
    "rsn.http_malformed": {"en": "malformed HTTP response", "es": "respuesta HTTP mal formada"},
    "rsn.too_large": {"en": "response larger than 16 MiB",
                      "es": "respuesta de más de 16 MiB"},
    "rsn.closed_handshake": {"en": "connection closed during the handshake",
                             "es": "conexión cerrada durante el saludo TLS"},
    "rsn.closed_response": {"en": "connection closed mid-response",
                            "es": "conexión cerrada a media respuesta"},
    "rsn.closed_before_cert": {"en": "server closed the connection before the certificate",
                               "es": "el servidor cerró la conexión antes del certificado"},
    "rsn.endless_handshake": {"en": "the server's handshake does not end",
                              "es": "el saludo del servidor no termina"},
    "rsn.truncated_record": {"en": "truncated TLS record", "es": "registro TLS truncado"},
    "rsn.no_certificate": {"en": "server finished the handshake without a certificate",
                           "es": "el servidor terminó el saludo sin certificado"},
    "rsn.aia_unanswered": {"en": "the intermediate named by AIA did not answer",
                           "es": "el intermedio que nombra AIA no contestó"},
    "rsn.lbl_mtasts_cert": {"en": "MTA-STS policy certificate (",
                            "es": "certificado de la política MTA-STS ("},
    "rsn.lbl_mtasts_policy": {"en": "MTA-STS policy (HTTPS ",
                              "es": "política MTA-STS (HTTPS "},
    "rsn.lbl_spf_include": {"en": "SPF include/redirect (TXT ",
                            "es": "include/redirect de SPF (TXT "},
    "rsn.lbl_dnssec_algorithm": {"en": "DNSSEC algorithm (", "es": "algoritmo DNSSEC ("},
    "rsn.lbl_dmarc_report": {"en": "DMARC report authorization (",
                             "es": "autorización de informes DMARC ("},
    "rsn.timed_out": {"en": "timed out", "es": "plazo agotado"},
    "rsn.unexpected_greeting": {"en": "unexpected greeting from the server: {rest}",
                                "es": "saludo inesperado del servidor: {rest}"},
    "rsn.starttls_refused": {"en": "the server refused STARTTLS: {rest}",
                             "es": "el servidor rechazó STARTTLS: {rest}"},
    "rsn.pipelined": {"en": "the server sent data before TLS (pipelining across STARTTLS)",
                      "es": "el servidor envió datos antes de TLS (respuestas adelantadas a "
                            "STARTTLS)"},
    "rsn.no_handshake": {"en": "STARTTLS was accepted but no TLS handshake completed",
                         "es": "se aceptó STARTTLS, pero no se completó ningún saludo TLS"},
    "rsn.no_certificate_presented": {"en": "the server presented no certificate",
                                     "es": "el servidor no presentó ningún certificado"},
    "rsn.malformed_key": {"en": "malformed {rest} key", "es": "clave {rest} mal formada"},
    "rsn.no_address": {"en": "no A/AAAA records", "es": "sin registros A/AAAA"},
    "rsn.tls.no_server_hello": {"en": "too many TLS records without a ServerHello",
                                "es": "demasiados registros TLS sin un ServerHello"},
    "rsn.tls.no_answer": {"en": "no answer from the server in time",
                          "es": "el servidor no contestó a tiempo"},
    "rsn.tls.closed_silent": {"en": "the server closed the connection without responding",
                              "es": "el servidor cerró la conexión sin responder"},
    "rsn.tls.closed_mid": {"en": "the server closed the connection mid-handshake",
                           "es": "el servidor cerró la conexión a mitad del saludo TLS"},
    "rsn.tls.busy": {"en": "the server is busy: it answered 421 instead of TLS",
                     "es": "el servidor está ocupado: contestó 421 en lugar de TLS"},
    "rsn.tls.malformed_alert": {"en": "malformed alert: {rest}",
                                "es": "alerta mal formada: {rest}"},
    "rsn.tls.warning_alerts": {"en": "too many TLS warning alerts",
                               "es": "demasiadas alertas TLS de aviso"},
    "rsn.tls.record_type": {"en": "unexpected TLS record type {rest}",
                            "es": "tipo de registro TLS inesperado: {rest}"},
    "rsn.tls.hello_too_large": {"en": "ServerHello larger than any server sends",
                                "es": "un ServerHello más grande que el de cualquier servidor"},
    "rsn.tls.handshake_message": {"en": "unexpected handshake message {rest}",
                                  "es": "mensaje inesperado en el saludo TLS: {rest}"},
    "rsn.tls.malformed_hello": {"en": "malformed ServerHello: {rest}",
                                "es": "ServerHello mal formado: {rest}"},
    "rsn.rev.no_http_url": {"en": "the certificate names no http:// URL",
                            "es": "el certificado no nombra ninguna URL http://"},
    "rsn.rev.ocsp_unknown": {"en": "the OCSP responder does not know the certificate",
                             "es": "el respondedor OCSP no conoce el certificado"},
    "rsn.rev.indirect_crl": {"en": "an indirect CRL (cRLIssuer) is not followed",
                             "es": "no se sigue una CRL indirecta (cRLIssuer)"},
    "rsn.rev.reasons_uncovered": {
        "en": "the CRLs reached do not cover every revocation reason",
        "es": "las CRL obtenidas no cubren todos los motivos de revocación"},
    "rsn.rev.no_issuer": {
        "en": "the issuer certificate is not at hand (not sent, nor in the trust store)",
        "es": "no se tiene el certificado del emisor (ni se envió ni está en el almacén de "
              "confianza)"},
    "rsn.rev.no_serial": {"en": "could not read the certificate serial",
                          "es": "no se pudo leer el número de serie del certificado"},
    "rsn.rev.unreadable_certificate": {"en": "could not read the certificate",
                                       "es": "no se pudo leer el certificado"},
    "rsn.rev.crl_not_authentic": {"en": "CRL is not an authentic, current list from the issuer",
                                  "es": "la CRL no es una lista auténtica y vigente del emisor"},
    "rsn.rev.ocsp_error_status": {"en": "OCSP responder returned an error status",
                                  "es": "el respondedor OCSP devolvió un estado de error"},
    "rsn.rev.ocsp_signature": {"en": "OCSP response signature did not verify",
                               "es": "la firma de la respuesta OCSP no verifica"},
    "rsn.rev.ocsp_malformed": {"en": "malformed OCSP response",
                               "es": "respuesta OCSP mal formada"},
    "rsn.rev.ocsp_stale": {"en": "OCSP response does not cover this certificate, or is stale",
                           "es": "la respuesta OCSP no cubre este certificado o está caducada"},
    "rsn.rev.ocsp_request": {"en": "could not build the OCSP request",
                             "es": "no se pudo construir la petición OCSP"},
    "rsn.rev.crl_entry_critical": {
        "en": "a CRL entry carries a critical extension this tool cannot process",
        "es": "una entrada de la CRL lleva una extensión crítica que esta herramienta no "
              "procesa"},
    "rsn.rev.crl_critical": {
        "en": "the CRL carries a critical extension this tool cannot process",
        "es": "la CRL lleva una extensión crítica que esta herramienta no procesa"},
    "rsn.rev.crl_unreadable": {"en": "the CRL could not be read",
                               "es": "no se pudo leer la CRL"},
    "rsn.rev.crl_delta": {"en": "a delta CRL is not a complete list",
                          "es": "una CRL delta no es una lista completa"},
    "rsn.rev.crl_other_point": {"en": "the CRL is for another distribution point",
                                "es": "la CRL es de otro punto de distribución"},
    "rsn.rev.crl_only_ee": {"en": "the CRL covers only end-entity certificates",
                            "es": "la CRL solo cubre certificados de entidad final"},
    "rsn.rev.crl_only_ca": {"en": "the CRL covers only CA certificates",
                            "es": "la CRL solo cubre certificados de CA"},
    "rsn.rev.crl_only_attribute": {"en": "the CRL covers only attribute certificates",
                                   "es": "la CRL solo cubre certificados de atributos"},
    "rsn.url.not_http": {"en": "the URL is not plain HTTP", "es": "la URL no es HTTP simple"},
    "rsn.url.control": {
        "en": "the URL has a control character, a space or a non-ASCII byte",
        "es": "la URL tiene un carácter de control, un espacio o un byte no ASCII"},
    "rsn.url.bad_host": {"en": "the URL has a bad host", "es": "la URL tiene un host no válido"},
    "rsn.url.bad_port": {"en": "the URL has a bad port",
                         "es": "la URL tiene un puerto no válido"},
    "rsn.other": {"en": "{detail}", "es": "error ({detail})"},
    "rep.terr.srv_not_scanned": {"en": "SRV services not scanned",
                                 "es": "servicios SRV sin escanear"},
    "rep.terr.mx_invalid_host": {"en": "an MX record names an invalid host",
                                 "es": "un registro MX nombra un host no válido"},
    "rep.terr.mx_root": {"en": "an MX record names the root without being a null MX (RFC 7505)",
                         "es": "un registro MX nombra la raíz sin ser un MX nulo (RFC 7505)"},
    "rep.terr.mx_unfinished": {"en": "the MX lookup did not finish",
                               "es": "la consulta MX no terminó"},
    "rep.terr.srv_unfinished": {"en": "the SRV discovery did not finish",
                                "es": "el descubrimiento SRV no terminó"},
    "rep.terr.checks_unfinished": {"en": "the domain checks did not finish",
                                   "es": "las comprobaciones del dominio no terminaron"},
    "rep.terr.time_limit": {"en": "the time limit of this check was reached",
                            "es": "se agotó el plazo de esta comprobación"},
    "rep.terr.invalid_target": {"en": "invalid target", "es": "objetivo no válido"},
    "rep.terr.cancelled": {"en": "the scan was cancelled", "es": "se canceló el escaneo"},
    "rep.terr.internal": {"en": "internal error while scanning {target}",
                          "es": "error interno al escanear {target}"},
    "rep.terr.mx_cap": {"en": "only the first {shown} of {total} MX hosts were scanned (not "
                              "scanned: ",
                        "es": "solo se escanearon los {shown} primeros de {total} MX (sin "
                              "escanear: "},
    "rep.pol.unchecked": {"en": "{label}: not checked ({reason})",
                          "es": "{label}: sin comprobar ({reason})"},
    "rep.unmeasured.dane": {"en": "DANE (the TLSA lookup)", "es": "DANE (la consulta TLSA)"},
    "rep.unmeasured.trust": {"en": "certificate trust (no CA store)",
                              "es": "la confianza del certificado (sin almacén de CA)"},
    "rep.unmeasured.inside-tls": {"en": "the protocol's answer inside TLS",
                                   "es": "la respuesta del protocolo dentro de TLS"},
    "rep.unmeasured.caa": {"en": "CAA (the lookup)", "es": "CAA (la consulta)"},
    "rep.unmeasured.revocation": {"en": "revocation (OCSP, CRL)",
                                  "es": "la revocación (OCSP, CRL)"},
    "fnd.MANAGESIEVE-CLEARTEXT-AUTH.title": {
        "en": "ManageSieve offers password authentication before STARTTLS",
        "es": "ManageSieve ofrece autenticación con contraseña antes de STARTTLS",
    },
    "fnd.MANAGESIEVE-CLEARTEXT-AUTH.description": {
        "en": "The ManageSieve service advertises SASL mechanisms that take the mailbox "
              "password before TLS is negotiated, so a client may send it in the clear "
              "(RFC 5804 2.1).",
        "es": "El servicio ManageSieve anuncia mecanismos SASL que reciben la contraseña del "
              "buzón antes de negociar TLS, así que un cliente puede enviarla en claro "
              "(RFC 5804 §2.1).",
    },
    "fnd.MANAGESIEVE-CLEARTEXT-AUTH.remediation": {
        "en": "Offer the SASL mechanisms only after STARTTLS (Dovecot: refuse cleartext "
              "authentication).",
        "es": "Ofrece los mecanismos SASL solo tras STARTTLS (Dovecot: rechaza la "
              "autenticación en claro).",
    },
    "fnd.DNSSEC-UNVERIFIED.title": {
        "en": "DNSSEC could not be verified", "es": "No se pudo verificar DNSSEC",
    },
    "fnd.DNSSEC-UNVERIFIED.description": {
        "en": "Whether the zone is signed and validates could not be established: {reason} "
              "Neither 'signed' nor 'broken' nor 'unsigned' is claimed, and nothing that rests "
              "on DNSSEC (DANE, an authentic CAA) is taken as proven.",
        "es": "No se pudo establecer si la zona está firmada y valida: {reason} No se afirma "
              "ni «firmada» ni «rota» ni «sin firmar», y nada de lo que depende de DNSSEC (DANE, "
              "una CAA auténtica) se da por probado.",
    },
    "fnd.DNSSEC-UNVERIFIED.reason_unanswered": {
        "en": "a query of the chain (DS or DNSKEY) went unanswered, or the root keys did not "
              "match the trust anchor this run uses (a zone under a private anchor).",
        "es": "una consulta de la cadena (DS o DNSKEY) quedó sin respuesta, o las claves de "
              "la raíz no casan con el ancla que usa esta ejecución (una zona bajo un ancla "
              "privada).",
    },
    "fnd.DNSSEC-UNVERIFIED.reason_unsupported": {
        "en": "the zone signs only with an algorithm or a DS digest this validator does not "
              "implement (Ed448, for instance), which RFC 4035 5.2 treats as insecure for it, "
              "not as broken.",
        "es": "la zona firma solo con un algoritmo o un resumen DS que este validador no "
              "implementa (Ed448, por ejemplo), lo que el RFC 4035 §5.2 trata como inseguro "
              "para él, no como roto.",
    },
    "fnd.DNSSEC-UNVERIFIED.remediation": {
        "en": "Scan again through a resolver that answers DS and DNSKEY over TCP, or with the "
              "zone's own trust anchor; check the zone with a validating resolver.",
        "es": "Vuelve a escanear a través de un resolutor que responda DS y DNSKEY por TCP, o "
              "con el ancla propia de la zona; comprueba la zona con un "
              "resolutor que valide.",
    },
    "fnd.DANE-LOOKUP-FAILED.title": {
        "en": "TLSA lookup without an answer: DANE not checked",
        "es": "Consulta TLSA sin respuesta: DANE sin comprobar",
    },
    "fnd.DANE-LOOKUP-FAILED.description": {
        "en": "The lookup of this service's TLSA record got no answer ({error}). That is not "
              "\"no DANE\": whether a DANE pin protects the service was not established, so it "
              "is neither counted as protection nor reported as missing, and the service reads "
              "as measured only in part.",
        "es": "La consulta del registro TLSA de este servicio no obtuvo respuesta ({error}). Eso "
              "no es «sin DANE»: no se ha establecido si lo protege un pin DANE, así que ni cuenta "
              "como protección ni se da por ausente, y el servicio queda medido solo en parte.",
    },
    "fnd.DANE-LOOKUP-FAILED.remediation": {
        "en": "Scan again; if it persists, check the zone's authoritative servers and its "
              "DNSSEC (a validating resolver answers SERVFAIL for a broken chain).",
        "es": "Vuelve a escanear; si se repite, revisa los servidores autoritativos de la zona y "
              "su DNSSEC (un resolutor validador contesta SERVFAIL si la cadena está rota).",
    },
    "fnd.CAA-LOOKUP-FAILED.title": {
        "en": "CAA lookup without an answer: CAA not checked",
        "es": "Consulta CAA sin respuesta: CAA sin comprobar",
    },
    "fnd.CAA-LOOKUP-FAILED.description": {
        "en": "The lookup of the CAA records that govern this host got no answer ({error}). That "
              "is not \"no CAA\": whether a policy restricts who may issue its certificate was "
              "not established, and the service reads as measured only in part.",
        "es": "La consulta de los registros CAA que rigen este host no obtuvo respuesta ({error}). "
              "Eso no es «sin CAA»: no se ha establecido si una política limita quién puede emitir "
              "su certificado, y el servicio queda medido solo en parte.",
    },
    "fnd.CAA-LOOKUP-FAILED.remediation": {
        "en": "Scan again; if it persists, check the zone's authoritative servers.",
        "es": "Vuelve a escanear; si se repite, revisa los servidores autoritativos de la zona.",
    },
    "fnd.PROVISIONING-LOOKUP-FAILED.title": {
        "en": "Client provisioning not checked: lookups or requests without an answer",
        "es": "Aprovisionamiento de clientes sin comprobar: consultas o peticiones sin respuesta",
    },
    "fnd.PROVISIONING-LOOKUP-FAILED.description": {
        "en": "Whether the domain hands mail clients their configuration in the clear (Mozilla "
              "autoconfig over HTTP, a plain socket in it, Outlook's HTTP Autodiscover redirect, "
              "an Autodiscover SRV on port 80) could not be established for the places below: "
              "the lookup got no answer, or the server accepted and never answered. That is not "
              "\"no exposure\", and the domain reads as not completely scanned.",
        "es": "No se pudo establecer si el dominio entrega a los clientes de correo su "
              "configuración en claro (autoconfig de Mozilla por HTTP, un socket en claro en "
              "ella, la redirección HTTP de Autodiscover de Outlook, un SRV de Autodiscover al "
              "puerto 80) en los sitios de abajo: la consulta no obtuvo respuesta, o el servidor "
              "aceptó y nunca contestó. Eso no es «sin exposición», y el dominio queda como "
              "escaneado solo en parte.",
    },
    "fnd.PROVISIONING-LOOKUP-FAILED.remediation": {
        "en": "Scan again; if it persists, check those names and the web servers behind them.",
        "es": "Vuelve a escanear; si se repite, revisa esos nombres y los servidores web que hay "
              "detrás.",
    },
    "fnd.DOMAIN-LOOKUP-FAILED.title": {
        "en": "Domain checks not done: lookups or requests without an answer",
        "es": "Comprobaciones del dominio sin hacer: consultas o peticiones sin respuesta",
    },
    "fnd.DOMAIN-LOOKUP-FAILED.description": {
        "en": "The lookups and requests below, each behind one of the domain's checks (an MX "
              "that is an alias, a cleartext SRV, an external DMARC report destination, the "
              "DNSSEC algorithm, the certificate of the MTA-STS policy host), got no answer. "
              "That is not \"nothing found\": those checks were not done, and the domain reads "
              "as not completely scanned.",
        "es": "Las consultas y peticiones de abajo, cada una detrás de una comprobación del "
              "dominio (un MX que es un alias, un SRV en claro, un destino externo de informes "
              "DMARC, el algoritmo de DNSSEC, el certificado del host de la política MTA-STS), "
              "no obtuvieron respuesta. Eso no es «no se encontró nada»: esas "
              "comprobaciones no se hicieron, y el dominio queda como escaneado solo en parte.",
    },
    "fnd.DOMAIN-LOOKUP-FAILED.remediation": {
        "en": "Scan again; if it persists, check the zone's authoritative servers.",
        "es": "Vuelve a escanear; si se repite, revisa los servidores autoritativos de la zona.",
    },
    "fnd.DANE-UNVERIFIED.title": {
        "en": "TLSA record whose DNSSEC could not be verified",
        "es": "Registro TLSA cuyo DNSSEC no se pudo verificar",
    },
    "fnd.DANE-UNVERIFIED.description": {
        "en": "A TLSA record is published, but its DNSSEC chain could not be built or uses an "
              "algorithm this validator lacks: the pin is neither authenticated nor shown to "
              "be forged, so it is not counted as DANE protection.",
        "es": "Hay un registro TLSA, pero su cadena DNSSEC no se pudo construir o usa un "
              "algoritmo que este validador no tiene: el pin no queda ni autenticado ni "
              "probado falso, así que no cuenta como protección DANE.",
    },
    "fnd.DANE-UNVERIFIED.remediation": {
        "en": "Scan again through a resolver that answers DNSKEY and DS.",
        "es": "Vuelve a escanear a través de un resolutor que responda DNSKEY y DS.",
    },
    "fnd.DKIM-SHORT-KEY.title": {
        "en": "DKIM key shorter than 2048 bits", "es": "Clave DKIM de menos de 2048 bits",
    },
    "fnd.DKIM-SHORT-KEY.description": {
        "en": "The DKIM key of selector {selector} is RSA of {bits} bits: RFC 8301 still "
              "accepts it, but NIST SP 800-177r1 (table 4-3) recommends 2048 and SP 800-131A "
              "disallows RSA below 2048 for new signatures.",
        "es": "La clave DKIM del selector {selector} es RSA de {bits} bits: el RFC 8301 aún la "
              "acepta, pero NIST SP 800-177r1 (tabla 4-3) recomienda 2048 y la SP 800-131A no "
              "admite RSA de menos de 2048 para firmas nuevas.",
    },
    "fnd.DKIM-SHORT-KEY.remediation": {
        "en": "Publish a 2048-bit key under a new selector, sign with it, then revoke the old "
              "one (empty p=).",
        "es": "Publica una clave de 2048 bits con un selector nuevo, firma con ella y revoca "
              "después la antigua (p= vacío).",
    },
    "fnd.NO-STARTTLS.title": {"en": "No STARTTLS", "es": "Sin STARTTLS"},
    "fnd.NO-STARTTLS.description": {
        "en": "The service advertises no STARTTLS: mail is carried in the clear.",
        "es": "El servicio no anuncia STARTTLS: el correo viaja en claro.",
    },
    "fnd.NO-STARTTLS.remediation": {
        "en": "Enable STARTTLS on this service.", "es": "Activa STARTTLS en este servicio.",
    },
    "fnd.STARTTLS-BROKEN.title": {
        "en": "STARTTLS advertised but not working",
        "es": "STARTTLS anunciado pero no funciona",
    },
    "fnd.STARTTLS-BROKEN.description": {
        "en": "The service advertises STARTTLS but the upgrade fails -- it rejects the command, "
              "or accepts it and then no TLS handshake completes -- so mail cannot be secured: "
              "an opportunistic sender falls back to carrying it in the clear.",
        "es": "El servicio anuncia STARTTLS pero la subida falla (rechaza la orden, o la acepta "
              "y luego no se completa ninguna negociación TLS), así que el correo no se puede "
              "proteger: un emisor oportunista vuelve a enviarlo en claro.",
    },
    "fnd.STARTTLS-BROKEN.remediation": {
        "en": "Fix the STARTTLS handler on this service.",
        "es": "Arregla el manejador de STARTTLS de este servicio.",
    },
    # -- findings from the active probes (scanner) ------------------------------
    "fnd.HEARTBLEED.title": {"en": "Heartbleed", "es": "Heartbleed"},
    "fnd.HEARTBLEED.description": {
        "en": "The server leaked memory in response to a malformed TLS heartbeat.",
        "es": "El servidor filtró memoria al responder a un latido TLS malformado.",
    },
    "fnd.HEARTBLEED.remediation": {
        "en": "Upgrade OpenSSL to 1.0.1g or later and rotate the key and certificate.",
        "es": "Actualiza OpenSSL a 1.0.1g o posterior y rota la clave y el certificado.",
    },
    "fnd.CCS-INJECTION.title": {
        "en": "ChangeCipherSpec injection", "es": "Inyección de ChangeCipherSpec",
    },
    "fnd.CCS-INJECTION.description": {
        "en": "The server accepted an early ChangeCipherSpec, so an active attacker can force a "
              "handshake keyed from an empty secret.",
        "es": "El servidor aceptó un ChangeCipherSpec prematuro, así que un atacante activo "
              "puede forzar una negociación con claves derivadas de un secreto vacío.",
    },
    "fnd.CCS-INJECTION.remediation": {
        "en": "Patch OpenSSL to 1.0.1h or later (CVE-2014-0224).",
        "es": "Parchea OpenSSL a 1.0.1h o posterior (CVE-2014-0224).",
    },
    "fnd.ROBOT.title": {
        "en": "ROBOT (Bleichenbacher oracle)", "es": "ROBOT (oráculo de Bleichenbacher)",
    },
    "fnd.ROBOT.description": {
        "en": "The server distinguishes valid from invalid PKCS#1 v1.5 padding, an oracle that "
              "lets a captured RSA-key-exchange session be decrypted.",
        "es": "El servidor distingue el relleno PKCS#1 v1.5 válido del inválido, un oráculo que "
              "permite descifrar una sesión capturada con intercambio de claves RSA.",
    },
    "fnd.ROBOT.remediation": {
        "en": "Disable RSA key exchange (offer only ECDHE/DHE), or patch the stack.",
        "es": "Desactiva el intercambio de claves RSA (ofrece solo ECDHE/DHE), o parchea la pila.",
    },
    "fnd.INSECURE-RENEGOTIATION.title": {
        "en": "Insecure renegotiation", "es": "Renegociación insegura",
    },
    "fnd.INSECURE-RENEGOTIATION.description": {
        "en": "The server renegotiates on demand without RFC 5746, allowing a man in the middle "
              "to inject a plaintext prefix.",
        "es": "El servidor renegocia a petición sin RFC 5746, lo que permite a un intermediario "
              "inyectar un prefijo en claro.",
    },
    "fnd.INSECURE-RENEGOTIATION.remediation": {
        "en": "Enable RFC 5746 secure renegotiation, or disable renegotiation.",
        "es": "Activa la renegociación segura de RFC 5746, o desactiva la renegociación.",
    },
    "fnd.CLIENT-RENEGOTIATION.title": {
        "en": "Client-initiated renegotiation", "es": "Renegociación iniciada por el cliente",
    },
    "fnd.CLIENT-RENEGOTIATION.description": {
        "en": "The server permits client-initiated renegotiation, a denial-of-service amplifier "
              "(one cheap client message forces an expensive handshake).",
        "es": "El servidor permite la renegociación iniciada por el cliente, un amplificador de "
              "denegación de servicio (un mensaje barato del cliente fuerza una negociación "
              "costosa).",
    },
    "fnd.CLIENT-RENEGOTIATION.remediation": {
        "en": "Disable client-initiated renegotiation.",
        "es": "Desactiva la renegociación iniciada por el cliente.",
    },
    "fnd.LOGJAM.title": {
        "en": "Logjam (weak DH parameters)", "es": "Logjam (parámetros DH débiles)",
    },
    "fnd.LOGJAM.description": {
        "en": "The server negotiates a {bits}-bit finite-field DH group, small enough for a "
              "precomputation attack to recover the session key.",
        "es": "El servidor negocia un grupo DH de cuerpo finito de {bits} bits, tan pequeño que "
              "un ataque por precálculo puede recuperar la clave de sesión.",
    },
    "fnd.LOGJAM.remediation": {
        "en": "Use a 2048-bit or larger DH group, or prefer ECDHE.",
        "es": "Usa un grupo DH de 2048 bits o más, o prefiere ECDHE.",
    },
    "fnd.LOGJAM.evidence": {"en": "{bits}-bit DH prime", "es": "primo DH de {bits} bits"},
    "fnd.WEAK-DH.title": {"en": "Weak DH parameters", "es": "Parámetros DH débiles"},
    "fnd.WEAK-DH.description": {
        "en": "The server's finite-field DH group is {bits} bits; use 2048 or more.",
        "es": "El grupo DH de cuerpo finito del servidor es de {bits} bits; usa 2048 o más.",
    },
    "fnd.STARTTLS-INJECTION.title": {
        "en": "STARTTLS command injection", "es": "Inyección de órdenes en STARTTLS",
    },
    "fnd.STARTTLS-INJECTION.description": {
        "en": "The server did not discard data buffered before the TLS handshake, so an on-path "
              "attacker can inject commands that run inside the encrypted, authenticated session "
              "(the STARTTLS plaintext-injection flaw).",
        "es": "El servidor no descartó los datos almacenados antes de la negociación TLS, así "
              "que un atacante en la ruta puede inyectar órdenes que se ejecutan dentro de la "
              "sesión cifrada y autenticada (el fallo de inyección de texto en claro de "
              "STARTTLS).",
    },
    "fnd.STARTTLS-INJECTION.remediation": {
        "en": "Upgrade the mail server; a patched one discards any input received between the "
              "STARTTLS command and the TLS handshake.",
        "es": "Actualiza el servidor de correo; uno parcheado descarta toda entrada recibida "
              "entre la orden STARTTLS y la negociación TLS.",
    },
    "fnd.OPEN-RELAY.title": {"en": "Open mail relay", "es": "Relé de correo abierto"},
    "fnd.OPEN-RELAY.description": {
        "en": "The server accepted mail from an external sender to an external recipient, so it "
              "can be abused to send spam in the domain's name.",
        "es": "El servidor aceptó correo de un remitente externo a un destinatario externo, así "
              "que se puede abusar de él para enviar correo basura en nombre del dominio.",
    },
    "fnd.OPEN-RELAY.remediation": {
        "en": "Restrict relaying to authenticated clients and the server's own domains; reject "
              "an external-to-external RCPT.",
        "es": "Restringe la retransmisión a los clientes autenticados y a los dominios propios "
              "del servidor; rechaza un RCPT de externo a externo.",
    },
    "fnd.SMTP-VRFY-ENABLED.title": {
        "en": "SMTP VRFY user enumeration", "es": "Enumeración de usuarios por VRFY de SMTP",
    },
    "fnd.SMTP-VRFY-ENABLED.description": {
        "en": "The server confirms recipients with VRFY, so an attacker can enumerate valid "
              "addresses for spear-phishing or spam.",
        "es": "El servidor confirma destinatarios con VRFY, así que un atacante puede enumerar "
              "direcciones válidas para suplantación dirigida o correo basura.",
    },
    "fnd.SMTP-VRFY-ENABLED.remediation": {
        "en": "Disable VRFY (return 252 or 502).", "es": "Desactiva VRFY (responde 252 o 502).",
    },
    "fnd.SMTP-EXPN-ENABLED.title": {
        "en": "SMTP EXPN user enumeration", "es": "Enumeración de usuarios por EXPN de SMTP",
    },
    "fnd.SMTP-EXPN-ENABLED.description": {
        "en": "The server expands mailing lists with EXPN, leaking their members.",
        "es": "El servidor expande listas de correo con EXPN, revelando a sus miembros.",
    },
    "fnd.SMTP-EXPN-ENABLED.remediation": {
        "en": "Disable EXPN (return 252 or 502).", "es": "Desactiva EXPN (responde 252 o 502).",
    },
    "fnd.MTASTS-POLICY-CERT-INVALID.title": {
        "en": "MTA-STS policy certificate is not valid",
        "es": "El certificado de la política MTA-STS no es válido",
    },
    "fnd.MTASTS-POLICY-CERT-INVALID.description": {
        "en": "The MTA-STS policy at https://{host}/ is served with a certificate that does not "
              "validate for that host (untrusted, self-signed, expired, or a name mismatch). "
              "RFC 8461 requires a trusted certificate valid for the policy host; a sender "
              "discards a policy it cannot authenticate, so MTA-STS silently protects nothing.",
        "es": "La política MTA-STS de https://{host}/ se sirve con un certificado que no valida "
              "para ese host (no confiable, autofirmado, caducado o con el nombre equivocado). "
              "RFC 8461 exige un certificado de confianza válido para el host de la política; un "
              "emisor descarta una política que no puede autenticar, así que MTA-STS no protege "
              "nada sin avisar.",
    },
    "fnd.MTASTS-POLICY-CERT-INVALID.remediation": {
        "en": "Serve {host} with a CA-issued certificate valid for that exact name.",
        "es": "Sirve {host} con un certificado emitido por una CA y válido para ese nombre "
              "exacto.",
    },
    # -- findings from the published mail policy (policy_findings) -------------
    "fnd.SPF-MISSING.title": {"en": "No SPF record", "es": "Sin registro SPF"},
    "fnd.SPF-MISSING.description": {
        "en": "The domain publishes no SPF record: any host can send mail as it.",
        "es": "El dominio no publica registro SPF: cualquier host puede enviar correo en su "
              "nombre.",
    },
    "fnd.SPF-MISSING.remediation": {
        "en": "Publish an SPF record ending in -all.",
        "es": "Publica un registro SPF que termine en -all.",
    },
    "fnd.SPF-MULTIPLE.title": {"en": "Multiple SPF records", "es": "Varios registros SPF"},
    "fnd.SPF-MULTIPLE.description": {
        "en": "More than one SPF record is a permerror; senders cannot tell which applies.",
        "es": "Más de un registro SPF es un permerror; los emisores no saben cuál aplica.",
    },
    "fnd.SPF-PASS-ALL.title": {"en": "SPF authorises everything", "es": "SPF autoriza todo"},
    "fnd.SPF-PASS-ALL.description": {
        "en": "The record passes every sender, so forged mail authenticates: it ends in +all, "
              "or a passing term below matches any address (an ip4/ip6 range wider than /8 or "
              "/16, an a or mx with such a prefix length such as a/0, or an include of a record "
              "that passes everyone).",
        "es": "El registro da por bueno a cualquier remitente, así que el correo falsificado "
              "autentica: termina en +all, o un término de los de abajo casa con cualquier "
              "dirección (un rango ip4/ip6 más ancho que /8 o /16, un a o mx con un prefijo así, "
              "como a/0, o un include de un registro que lo permite todo).",
    },
    "fnd.SPF-NEUTRAL.title": {"en": "SPF is neutral", "es": "SPF es neutral"},
    "fnd.SPF-NEUTRAL.description": {
        "en": "No all mechanism (or an explicit ?all) defaults to Neutral: the record neither "
              "authorises nor rejects any sender, so it gives no protection.",
        "es": "Sin mecanismo all (o con un ?all explícito) el resultado es Neutral: el registro "
              "ni autoriza ni rechaza a ningún remitente, así que no protege nada.",
    },
    "fnd.SPF-SOFTFAIL.title": {
        "en": "SPF only soft-fails (~all)", "es": "SPF solo falla suavemente (~all)",
    },
    "fnd.SPF-SOFTFAIL.description": {
        "en": "~all soft-fails unauthorised senders; -all rejects them.",
        "es": "~all solo marca a los remitentes no autorizados; -all los rechaza.",
    },
    "fnd.SPF-LOOKUPS.title": {
        "en": "SPF exceeds the DNS-lookup limit", "es": "SPF supera el límite de consultas DNS",
    },
    "fnd.SPF-LOOKUPS.description": {
        "en": "Evaluating the record and every include/redirect it pulls in needs more than the "
              "RFC 7208 limit of 10 DNS lookups, so SPF returns permerror and is ignored by "
              "receivers.",
        "es": "Evaluar el registro y cada include/redirect que arrastra necesita más de las 10 "
              "consultas DNS que permite RFC 7208, así que SPF devuelve permerror y los "
              "receptores lo ignoran.",
    },
    "fnd.SPF-PTR.title": {
        "en": "SPF uses the deprecated ptr mechanism", "es": "SPF usa el mecanismo obsoleto ptr",
    },
    "fnd.SPF-PTR.description": {
        "en": "The ptr mechanism is slow, unreliable and deprecated (RFC 7208 4.6.4/5.5); "
              "receivers may skip it, and it costs a scarce DNS lookup.",
        "es": "El mecanismo ptr es lento, poco fiable y está obsoleto (RFC 7208 4.6.4/5.5); los "
              "receptores pueden saltárselo, y consume una consulta DNS de las pocas permitidas.",
    },
    "fnd.SPF-PTR.remediation": {
        "en": "Replace ptr with ip4/ip6 or a/mx mechanisms.",
        "es": "Sustituye ptr por mecanismos ip4/ip6 o a/mx.",
    },
    "fnd.SPF-INCLUDE-BROKEN.title": {
        "en": "SPF include/redirect target has no SPF record",
        "es": "El destino del include/redirect de SPF no tiene registro SPF",
    },
    "fnd.SPF-INCLUDE-BROKEN.description": {
        "en": "The include/redirect targets {names} resolve but publish no SPF record, so "
              "evaluating the record returns permerror (RFC 7208 5.2/6.1) and receivers ignore "
              "SPF -- often a typo or a provider that dropped its record.",
        "es": "Los destinos del include/redirect {names} resuelven pero no publican registro "
              "SPF, así que evaluar el registro devuelve permerror (RFC 7208 5.2/6.1) y los "
              "receptores ignoran SPF: suele ser una errata o un proveedor que retiró su "
              "registro.",
    },
    "fnd.SPF-INCLUDE-BROKEN.remediation": {
        "en": "Fix or remove the include/redirect, or point it at a name that publishes an SPF "
              "record.",
        "es": "Corrige o retira el include/redirect, o apúntalo a un nombre que publique un "
              "registro SPF.",
    },
    "fnd.DNS-LOOKUP-FAILED.title": {
        "en": "Lookups or requests without an answer: those policies were not checked",
        "es": "Consultas o peticiones sin respuesta: esas políticas no se comprobaron",
    },
    "fnd.DNS-LOOKUP-FAILED.description": {
        "en": "The lookups below (and the MTA-STS policy fetch, when listed) got no answer (a "
              "server failure such as SERVFAIL or REFUSED, a timeout, a server that accepted "
              "and said nothing). That is not \"the record does not exist\": whether the domain "
              "publishes it was not established, so no finding about it is raised, no record is "
              "suggested for it (publishing a second SPF record would break the first), and the "
              "domain reads as not completely scanned.",
        "es": "Las consultas de abajo (y la descarga de la política MTA-STS, si sale) no "
              "obtuvieron respuesta (un fallo del servidor, como SERVFAIL o REFUSED, un plazo "
              "agotado, un servidor que aceptó y no dijo nada). Eso no es «el registro no "
              "existe»: no se ha establecido si el dominio lo publica, así que no se da ningún "
              "hallazgo sobre él, no se sugiere ningún registro (publicar un segundo SPF "
              "rompería el primero) y el dominio queda como escaneado solo en parte.",
    },
    "fnd.DNS-LOOKUP-FAILED.remediation": {
        "en": "Scan again; if it persists, check the domain's authoritative servers (and its "
              "DNSSEC, which a validating resolver turns into SERVFAIL when broken).",
        "es": "Vuelve a escanear; si se repite, revisa los servidores autoritativos del dominio "
              "(y su DNSSEC, que un resolutor validador convierte en SERVFAIL si está roto).",
    },
    "fnd.FCRDNS-LOOKUP-FAILED.title": {
        "en": "Reverse DNS not checked: lookups without an answer",
        "es": "DNS inverso sin comprobar: consultas sin respuesta",
    },
    "fnd.FCRDNS-LOOKUP-FAILED.description": {
        "en": "The address or reverse-DNS lookups of these exchangers got no answer (SERVFAIL, "
              "REFUSED or a timeout), so whether each address has a PTR that points back was not "
              "established: they are not reported as without a PTR or mismatched.",
        "es": "Las consultas de dirección o de DNS inverso de estos intercambiadores no "
              "obtuvieron respuesta (SERVFAIL, REFUSED o un plazo agotado), así que no se ha "
              "establecido si cada dirección tiene un PTR que apunte de vuelta: no se dan como "
              "sin PTR ni como discordantes.",
    },
    "fnd.FCRDNS-LOOKUP-FAILED.remediation": {
        "en": "Scan again; if it persists, check the reverse zone's servers.",
        "es": "Vuelve a escanear; si se repite, revisa los servidores de la zona inversa.",
    },
    "fnd.SPF-PERMERROR.title": {
        "en": "SPF record with a syntax error",
        "es": "Registro SPF con un error de sintaxis",
    },
    "fnd.SPF-PERMERROR.description": {
        "en": "The SPF record, or one it includes or redirects to, has terms that are syntax "
              "errors (below): an unknown mechanism, an include or exists with no domain, an "
              "ip4/ip6 network that is not one or a prefix length out of range, or redirect= "
              "or exp= written twice. With any of them, anywhere in the record, evaluating it "
              "returns permerror at once (RFC 7208 4.6) and receivers ignore SPF: DMARC is left "
              "with DKIM alone.",
        "es": "El registro SPF, o uno que incluye o al que redirige, tiene términos que son "
              "errores de sintaxis (abajo): un mecanismo desconocido, un include o exists sin "
              "dominio, una red ip4/ip6 que no lo es o un prefijo fuera de rango, o redirect= o "
              "exp= escritos dos veces. Con cualquiera de ellos, en cualquier parte del "
              "registro, evaluarlo devuelve permerror de inmediato (RFC 7208 §4.6) y los "
              "receptores ignoran SPF: DMARC se queda solo con DKIM.",
    },
    "fnd.SPF-PERMERROR.remediation": {
        "en": "Correct or remove those terms (the syntax is RFC 7208 section 12) and check the "
              "record with an SPF validator before publishing it.",
        "es": "Corrige o quita esos términos (la sintaxis es la del RFC 7208 §12) y comprueba el "
              "registro con un validador de SPF antes de publicarlo.",
    },
    "fnd.DMARC-MULTIPLE.title": {"en": "Multiple DMARC records", "es": "Varios registros DMARC"},
    "fnd.DMARC-MULTIPLE.description": {
        "en": "More than one DMARC record is a permerror; receivers then apply no DMARC at all "
              "(RFC 7489 6.6.3), so the policy has no effect.",
        "es": "Más de un registro DMARC es un permerror; los receptores no aplican entonces "
              "ningún DMARC (RFC 7489 6.6.3), así que la política no tiene efecto.",
    },
    "fnd.DMARC-INVALID.title": {
        "en": "DMARC record has no valid policy (p=)",
        "es": "El registro DMARC no tiene una política válida (p=)",
    },
    "fnd.DMARC-INVALID.description": {
        "en": "A DMARC record must carry a p= tag set to none, quarantine or reject; '{policy}' "
              "is not a valid policy, so the record is invalid and receivers discard it "
              "(RFC 7489 6.6.3): the domain gets no DMARC protection even though it publishes a "
              "record.",
        "es": "Un registro DMARC debe llevar la etiqueta p=none, p=quarantine o p=reject; "
              "«{policy}» no es una política válida, así que el registro es inválido y los "
              "receptores lo descartan (RFC 7489 6.6.3): el dominio no tiene protección DMARC "
              "aunque publique un registro.",
    },
    "fnd.DMARC-INVALID.description_no_p": {
        "en": "A DMARC record must carry a p= tag; without it so the record is invalid and "
              "receivers discard it (RFC 7489 6.6.3): the domain gets no DMARC protection even "
              "though it publishes a record.",
        "es": "Un registro DMARC debe llevar una etiqueta p=; sin ella el registro es inválido "
              "y los receptores lo descartan (RFC 7489 6.6.3): el dominio no tiene protección "
              "DMARC aunque publique un registro.",
    },
    "fnd.DMARC-INVALID.remediation": {
        "en": "Set p=reject (or p=quarantine; p=none only monitors).",
        "es": "Pon p=reject (o p=quarantine; p=none solo supervisa).",
    },
    "fnd.DMARC-NONE.title": {"en": "DMARC policy is none", "es": "La política DMARC es p=none"},
    "fnd.DMARC-NONE.description": {
        "en": "p=none only monitors; it does not stop spoofed mail.",
        "es": "p=none solo supervisa; no frena el correo suplantado.",
    },
    "fnd.DMARC-PARTIAL.title": {
        "en": "DMARC applies to only {pct}% of mail",
        "es": "DMARC se aplica solo al {pct}% del correo",
    },
    "fnd.DMARC-PARTIAL.description": {
        "en": "pct={pct} subjects only that share of failing mail to the policy, so a spoofed "
              "message has roughly a {rest}% chance of slipping through.",
        "es": "pct={pct} somete a la política solo esa parte del correo que falla, así que un "
              "mensaje suplantado tiene aproximadamente un {rest}% de probabilidades de colarse.",
    },
    "fnd.DMARC-PARTIAL.remediation": {
        "en": "Remove pct, or set pct=100.", "es": "Quita pct, o pon pct=100.",
    },
    "fnd.DMARC-SUBDOMAIN-UNPROTECTED.title": {
        "en": "DMARC leaves subdomains unprotected (sp=none)",
        "es": "DMARC deja los subdominios sin proteger (sp=none)",
    },
    "fnd.DMARC-SUBDOMAIN-UNPROTECTED.description": {
        "en": "The domain enforces p={policy} but sp=none, so subdomains are not covered and an "
              "attacker can spoof mail from any name under the domain.",
        "es": "El dominio aplica p={policy} pero sp=none, así que los subdominios no están "
              "cubiertos y un atacante puede suplantar correo de cualquier nombre bajo el "
              "dominio.",
    },
    "fnd.DMARC-SUBDOMAIN-UNPROTECTED.remediation": {
        "en": "Set sp=quarantine or sp=reject.", "es": "Pon sp=quarantine o sp=reject.",
    },
    "fnd.DMARC-NO-RUA.title": {
        "en": "DMARC has no aggregate-report address",
        "es": "DMARC no tiene dirección para informes agregados",
    },
    "fnd.DMARC-NO-RUA.description": {
        "en": "Without an rua address the domain receives no DMARC aggregate reports, so it has "
              "no visibility into who sends -- or spoofs -- as the domain, and cannot safely "
              "tighten the policy toward enforcement.",
        "es": "Sin una dirección rua el dominio no recibe informes agregados DMARC, así que no "
              "ve quién envía —o suplanta— en su nombre, y no puede endurecer la política con "
              "seguridad.",
    },
    "fnd.DMARC-NO-RUA.remediation": {
        "en": "Add rua=mailto:<address> to the DMARC record.",
        "es": "Añade rua=mailto:<dirección> al registro DMARC.",
    },
    "fnd.DMARC-RUA-INVALID.title": {
        "en": "DMARC report address has an invalid scheme",
        "es": "La dirección de informes DMARC tiene un esquema inválido",
    },
    "fnd.DMARC-RUA-INVALID.description": {
        "en": "The rua destinations {uris} are neither mailto: nor https:, so reports cannot "
              "be delivered (an http: URI would also be sent in the clear); the reporting the "
              "policy relies on silently fails.",
        "es": "Los destinos rua {uris} no son ni mailto: ni https:, así que los informes no se "
              "pueden entregar (un URI http: además los enviaría en claro); los informes de los "
              "que depende la política fallan sin avisar.",
    },
    "fnd.DMARC-RUA-INVALID.remediation": {
        "en": "Use a mailto: or https: URI for each rua destination.",
        "es": "Usa un URI mailto: o https: en cada destino rua.",
    },
    "fnd.DMARC-MISSING.title": {"en": "No DMARC record", "es": "Sin registro DMARC"},
    "fnd.DMARC-MISSING.description": {
        "en": "Without DMARC, SPF/DKIM failures are not acted on.",
        "es": "Sin DMARC, los fallos de SPF/DKIM no tienen consecuencias.",
    },
    "fnd.DMARC-MISSING.remediation": {
        "en": "Publish a _dmarc record with p=quarantine or p=reject.",
        "es": "Publica un registro _dmarc con p=quarantine o p=reject.",
    },
    "fnd.DKIM-NONE.title": {"en": "No DKIM key found", "es": "No se encontró clave DKIM"},
    "fnd.DKIM-NONE.description": {
        "en": "No DKIM key was found under the common selectors (discovery is best-effort).",
        "es": "No se encontró ninguna clave DKIM bajo los selectores habituales (la búsqueda es "
              "aproximada).",
    },
    "fnd.DKIM-INVALID.title": {
        "en": "Malformed DKIM key ({selector})", "es": "Clave DKIM malformada ({selector})",
    },
    "fnd.DKIM-INVALID.description": {
        "en": "The DKIM key published at this selector is unusable ({error}), so a signature "
              "made with it cannot verify and mail is effectively unsigned.",
        "es": "La clave DKIM publicada en este selector es inutilizable ({error}), así que una "
              "firma hecha con ella no verifica y el correo queda, en la práctica, sin firmar.",
    },
    "fnd.DKIM-INVALID.remediation": {
        "en": "Republish a valid DKIM key record for this selector.",
        "es": "Vuelve a publicar un registro de clave DKIM válido para este selector.",
    },
    "fnd.DKIM-REVOKED.title": {
        "en": "DKIM key revoked ({selector})", "es": "Clave DKIM revocada ({selector})",
    },
    "fnd.DKIM-REVOKED.description": {
        "en": "An empty p= revokes the key.", "es": "Un p= vacío revoca la clave.",
    },
    "fnd.DKIM-WEAK.title": {
        "en": "Weak DKIM key ({selector})", "es": "Clave DKIM débil ({selector})",
    },
    "fnd.DKIM-WEAK.description": {
        "en": "The RSA key is {bits} bits, below the RFC 8301 floor of 1024.",
        "es": "La clave RSA es de {bits} bits, por debajo del mínimo de 1024 de RFC 8301.",
    },
    "fnd.DKIM-TESTING.title": {
        "en": "DKIM key in testing mode ({selector})",
        "es": "Clave DKIM en modo de pruebas ({selector})",
    },
    "fnd.DKIM-TESTING.description": {
        "en": "t=y tells receivers to treat a DKIM failure as if unsigned, so the signature is "
              "not actually enforced.",
        "es": "t=y indica a los receptores que traten un fallo DKIM como si no hubiera firma, "
              "así que la firma no se exige de verdad.",
    },
    "fnd.DKIM-TESTING.remediation": {
        "en": "Remove t=y once the selector is in production.",
        "es": "Quita t=y cuando el selector esté en producción.",
    },
    "fnd.DKIM-WEAK-HASH.title": {
        "en": "DKIM key restricted to a weak hash ({selector})",
        "es": "Clave DKIM restringida a un resumen débil ({selector})",
    },
    "fnd.DKIM-WEAK-HASH.description": {
        "en": "The h= tag offers only {hashes}; RFC 8301 forbids rsa-sha1, so a signature under "
              "this key uses a hash a conforming receiver must reject, leaving the mail "
              "effectively unsigned.",
        "es": "La etiqueta h= ofrece solo {hashes}; RFC 8301 prohíbe rsa-sha1, así que una firma "
              "con esta clave usa un resumen que un receptor conforme debe rechazar, y el correo "
              "queda, en la práctica, sin firmar.",
    },
    "fnd.DKIM-WEAK-HASH.remediation": {
        "en": "Allow sha256 in the h= tag, or drop h= to accept all hashes.",
        "es": "Permite sha256 en la etiqueta h=, o quita h= para aceptar todos los resúmenes.",
    },
    "fnd.MTASTS-MISSING.title": {"en": "No MTA-STS", "es": "Sin MTA-STS"},
    "fnd.MTASTS-MISSING.description": {
        "en": "The domain does not publish MTA-STS, so a sender cannot require TLS.",
        "es": "El dominio no publica MTA-STS, así que un emisor no puede exigir TLS.",
    },
    "fnd.MTASTS-MULTIPLE.title": {
        "en": "Multiple MTA-STS records", "es": "Varios registros MTA-STS",
    },
    "fnd.MTASTS-MULTIPLE.description": {
        "en": "More than one v=STSv1 TXT record makes senders assume no MTA-STS policy at all "
              "(RFC 8461 3.1), so the policy has no effect.",
        "es": "Más de un registro TXT v=STSv1 hace que los emisores asuman que no hay política "
              "MTA-STS (RFC 8461 3.1), así que la política no tiene efecto.",
    },
    "fnd.MTASTS-UNREACHABLE.title": {
        "en": "MTA-STS policy not retrievable", "es": "La política MTA-STS no se puede descargar",
    },
    "fnd.MTASTS-UNREACHABLE.description": {
        "en": "The _mta-sts TXT exists but its HTTPS policy failed: {reason}.",
        "es": "El TXT _mta-sts existe, pero su política HTTPS falló: {reason}.",
    },
    "fnd.MTASTS-INVALID.title": {
        "en": "MTA-STS policy is malformed", "es": "La política MTA-STS está malformada",
    },
    "fnd.MTASTS-INVALID.description": {
        "en": "The HTTPS policy is missing a required field (version: STSv1, a valid mode, a "
              "positive max_age, or an mx when the mode applies TLS), or the _mta-sts TXT record "
              "has no valid id (1 to 32 letters and digits), so a conforming sender discards it "
              "(RFC 8461 3.1, 3.2) and the domain gets no MTA-STS protection despite publishing "
              "a policy.",
        "es": "A la política HTTPS le falta un campo obligatorio (version: STSv1, un mode "
              "válido, un max_age positivo, o un mx cuando el modo aplica TLS), o el TXT "
              "_mta-sts no tiene un id válido (de 1 a 32 letras y dígitos), así que un emisor "
              "conforme la descarta (RFC 8461 3.1, 3.2) y el dominio no tiene protección MTA-STS "
              "pese a publicar una política.",
    },
    "fnd.MTASTS-INVALID.remediation": {
        "en": "Publish a policy with version, mode, mx and max_age, and an id in the TXT record.",
        "es": "Publica una política con las líneas version:, mode:, mx: y max_age:, y un id "
              "en el TXT.",
    },
    "fnd.MTASTS-NOT-ENFORCE.title": {
        "en": "MTA-STS mode is {mode}", "es": "El modo de MTA-STS es {mode}",
    },
    "fnd.MTASTS-NOT-ENFORCE.description": {
        "en": "Only mode: enforce actually requires authenticated TLS.",
        "es": "Solo mode: enforce exige de verdad TLS autenticado.",
    },
    "fnd.MTASTS-SHORT-MAXAGE.title": {
        "en": "MTA-STS max_age is short ({max_age}s)",
        "es": "El max_age de MTA-STS es corto ({max_age} s)",
    },
    "fnd.MTASTS-SHORT-MAXAGE.description": {
        "en": "A short max_age means senders cache the policy only briefly, widening the window "
              "in which an attacker can strip it (RFC 8461 recommends at least two weeks).",
        "es": "Un max_age corto hace que los emisores guarden la política poco tiempo, lo que "
              "amplía la ventana en la que un atacante puede suprimirla (RFC 8461 recomienda al "
              "menos dos semanas).",
    },
    "fnd.MTASTS-SHORT-MAXAGE.remediation": {
        "en": "Set max_age to 1209600 (two weeks) or more.",
        "es": "Pon max_age en 1209600 (dos semanas) o más.",
    },
    "fnd.TLSRPT-MISSING.title": {"en": "No TLS-RPT", "es": "Sin TLS-RPT"},
    "fnd.TLSRPT-MISSING.description": {
        "en": "Without TLS-RPT the domain gets no reports of TLS delivery failures.",
        "es": "Sin TLS-RPT el dominio no recibe informes de los fallos de entrega por TLS.",
    },
    "fnd.TLSRPT-MULTIPLE.title": {
        "en": "Multiple TLS-RPT records", "es": "Varios registros TLS-RPT",
    },
    "fnd.TLSRPT-MULTIPLE.description": {
        "en": "More than one v=TLSRPTv1 record makes senders assume the domain has no TLS-RPT at "
              "all (RFC 8460 3), so no TLS-failure reports are sent.",
        "es": "Más de un registro v=TLSRPTv1 hace que los emisores asuman que el dominio no "
              "tiene TLS-RPT (RFC 8460 3), así que no se envía ningún informe de fallos TLS.",
    },
    "fnd.TLSRPT-MULTIPLE.remediation": {
        "en": "Publish exactly one _smtp._tls TXT record.",
        "es": "Publica exactamente un registro TXT _smtp._tls.",
    },
    "fnd.TLSRPT-NO-RUA.title": {
        "en": "TLS-RPT has no report address", "es": "TLS-RPT no tiene dirección de informes",
    },
    "fnd.TLSRPT-NO-RUA.description": {
        "en": "The TLS-RPT record names no rua destination, so no TLS-failure reports are sent "
              "anywhere and the record has no effect.",
        "es": "El registro TLS-RPT no indica ningún destino rua, así que los informes de fallos "
              "TLS no se envían a ninguna parte y el registro no tiene efecto.",
    },
    "fnd.TLSRPT-RUA-INVALID.title": {
        "en": "TLS-RPT report address is invalid",
        "es": "La dirección de informes TLS-RPT es inválida",
    },
    "fnd.TLSRPT-RUA-INVALID.description": {
        "en": "The rua destinations {uris} are neither mailto: nor https:, so TLS-failure "
              "reports cannot be delivered -- and an http: URI would carry them in the clear "
              "(RFC 8460 3 requires mailto/https).",
        "es": "Los destinos rua {uris} no son ni mailto: ni https:, así que los informes de "
              "fallos TLS no se pueden entregar, y un URI http: los llevaría en claro (RFC 8460 3 "
              "exige mailto/https).",
    },
    "fnd.TLSRPT-RUA-INVALID.remediation": {
        "en": "Use a mailto: or https: URI for each rua destination.",
        "es": "Usa un URI mailto: o https: en cada destino rua.",
    },
    "fnd.BIMI-INEFFECTIVE.title": {
        "en": "BIMI without enforced DMARC", "es": "BIMI sin DMARC en vigor",
    },
    "fnd.BIMI-INEFFECTIVE.description": {
        "en": "A BIMI record is published, but BIMI only takes effect on top of a DMARC policy "
              "of quarantine or reject, so no logo will be shown.",
        "es": "Hay un registro BIMI publicado, pero BIMI solo surte efecto sobre una política "
              "DMARC de quarantine o reject, así que no se mostrará ningún logotipo.",
    },
    "fnd.BIMI-NO-VMC.title": {"en": "BIMI has no VMC", "es": "BIMI no tiene VMC"},
    "fnd.BIMI-NO-VMC.description": {
        "en": "The BIMI record has a logo but no Verified Mark Certificate (a=), so mailbox "
              "providers that require a VMC (such as Gmail) will not show it.",
        "es": "El registro BIMI tiene logotipo pero no certificado de marca verificada (a=), así "
              "que los proveedores de buzón que exigen un VMC (como Gmail) no lo mostrarán.",
    },
    "fnd.BIMI-INSECURE-URL.title": {
        "en": "BIMI URL is not HTTPS", "es": "La URL de BIMI no es HTTPS",
    },
    "fnd.BIMI-INSECURE-URL.description": {
        "en": "The BIMI record points to {urls} over a non-HTTPS URL; the BIMI specification "
              "requires the logo (l=) and VMC (a=) URLs to use https, and a cleartext fetch lets "
              "an on-path attacker swap the logo or the mark certificate.",
        "es": "El registro BIMI apunta a {urls} por una URL que no es HTTPS; la especificación "
              "BIMI exige que las URL del logotipo (l=) y del VMC (a=) usen https, y una descarga "
              "en claro permite a un atacante en la ruta cambiar el logotipo o el certificado de "
              "marca.",
    },
    "fnd.BIMI-INSECURE-URL.remediation": {
        "en": "Use https URLs for the BIMI l= and a= tags.",
        "es": "Usa URL https en las etiquetas l= y a= de BIMI.",
    },
    # -- findings from the DNS-side domain checks (domain_findings) ------------
    "fnd.MX-NO-ADDRESS.title": {
        "en": "Mail exchanger {host} does not resolve",
        "es": "El servidor de correo {host} no resuelve",
    },
    "fnd.MX-NO-ADDRESS.description": {
        "en": "The MX host {host} has no A or AAAA record, so mail cannot be delivered to it.",
        "es": "El host MX {host} no tiene registro A ni AAAA, así que no se le puede entregar "
              "correo.",
    },
    "fnd.FCRDNS-NO-PTR.title": {
        "en": "No reverse DNS for {host}", "es": "Sin DNS inverso para {host}",
    },
    "fnd.FCRDNS-NO-PTR.description": {
        "en": "The addresses {addresses} of mail exchanger {host} have no PTR record. Many "
              "receivers reject or greylist mail from a host without reverse DNS.",
        "es": "Las direcciones {addresses} del servidor de correo {host} no tienen registro PTR. "
              "Muchos receptores rechazan o retrasan el correo de un host sin DNS inverso.",
    },
    "fnd.FCRDNS-MISMATCH.title": {
        "en": "Reverse DNS not forward-confirmed for {host}",
        "es": "DNS inverso sin confirmación directa para {host}",
    },
    "fnd.FCRDNS-MISMATCH.description": {
        "en": "The reverse DNS of {pairs} does not resolve back to the address, so it is not "
              "forward-confirmed (FCrDNS); receivers that require it treat the host as "
              "unverified.",
        "es": "El DNS inverso de {pairs} no resuelve de vuelta a la dirección, así que no está "
              "confirmado en sentido directo (FCrDNS); los receptores que lo exigen tratan al "
              "host como no verificado.",
    },
    "fnd.MX-PRIVATE-IP.title": {
        "en": "Mail exchanger {host} resolves to a non-public address",
        "es": "El servidor de correo {host} resuelve a una dirección no pública",
    },
    "fnd.MX-PRIVATE-IP.description": {
        "en": "The addresses {addresses} of mail exchanger {host} are private, loopback, "
              "link-local or otherwise not routable on the public internet, so external senders "
              "cannot deliver to it -- unless this is an internal-only domain.",
        "es": "Las direcciones {addresses} del servidor de correo {host} son privadas, de bucle "
              "local, de enlace local o no encaminables en la Internet pública, así que los "
              "emisores externos no pueden entregarle correo, salvo que sea un dominio solo "
              "interno.",
    },
    "fnd.MX-PRIVATE-IP.remediation": {
        "en": "Point the MX at a publicly routable address, or remove it if the domain receives "
              "no external mail.",
        "es": "Apunta el MX a una dirección encaminable públicamente, o retíralo si el dominio "
              "no recibe correo externo.",
    },
    "fnd.DNSSEC-BROKEN.title": {
        "en": "DNSSEC is broken (bogus chain)", "es": "DNSSEC está roto (cadena inválida)",
    },
    "fnd.DNSSEC-BROKEN.description": {
        "en": "The parent zone publishes a DS record for the domain, but its DNSSEC chain does "
              "not validate (a missing or mismatched DNSKEY, or an expired signature). Every "
              "DNSSEC-validating resolver answers SERVFAIL, so the domain does not resolve for "
              "them at all and mail cannot be delivered.",
        "es": "La zona padre publica un registro DS para el dominio, pero su cadena DNSSEC no "
              "valida (una DNSKEY ausente o que no casa, o una firma caducada). Todo resolutor "
              "que valide DNSSEC responde SERVFAIL, así que para ellos el dominio no resuelve y "
              "el correo no se puede entregar.",
    },
    "fnd.DNSSEC-BROKEN.remediation": {
        "en": "Fix the DNSSEC chain (re-sign the zone and reconcile the DS with the current "
              "DNSKEY), or remove the DS from the parent to go insecure cleanly.",
        "es": "Arregla la cadena DNSSEC (vuelve a firmar la zona y concilia el DS con la DNSKEY "
              "actual), o retira el DS de la zona padre para quedar sin firmar limpiamente.",
    },
    "fnd.DNSSEC-UNSIGNED.title": {
        "en": "Domain is not DNSSEC-signed", "es": "El dominio no está firmado con DNSSEC",
    },
    "fnd.DNSSEC-UNSIGNED.description": {
        "en": "The domain's zone is not DNSSEC-signed, so its SPF, DKIM, DMARC and MTA-STS "
              "records can be forged by an on-path attacker, and DANE cannot be used to require "
              "authenticated TLS to the mail exchangers.",
        "es": "La zona del dominio no está firmada con DNSSEC, así que un atacante en la ruta "
              "puede falsificar sus registros SPF, DKIM, DMARC y MTA-STS, y no se puede usar DANE "
              "para exigir TLS autenticado hacia los servidores de correo.",
    },
    "fnd.DNSSEC-UNSIGNED.remediation": {
        "en": "Sign the zone with DNSSEC.", "es": "Firma la zona con DNSSEC.",
    },
    "fnd.DNSSEC-WEAK-ALGORITHM.title": {
        "en": "DNSSEC signs with weak crypto", "es": "DNSSEC firma con criptografía débil",
    },
    "fnd.DNSSEC-WEAK-ALGORITHM.description": {
        "en": "The zone is DNSSEC-signed but with weak crypto -- a deprecated algorithm "
              "(RSASHA1, RSAMD5 or DSA; RFC 8624) or an RSA key shorter than 2048 bits -- so its "
              "DNSSEC, and the DANE it underpins, is only as strong as SHA-1/MD5/DSA or a "
              "factorable key.",
        "es": "La zona está firmada con DNSSEC, pero con criptografía débil (un algoritmo "
              "obsoleto —RSASHA1, RSAMD5 o DSA; RFC 8624— o una clave RSA de menos de 2048 bits), "
              "así que su DNSSEC, y el DANE que sostiene, solo es tan fuerte como SHA-1/MD5/DSA o "
              "una clave factorizable.",
    },
    "fnd.DNSSEC-WEAK-ALGORITHM.remediation": {
        "en": "Re-sign the zone with a modern algorithm (RSASHA256/512 or ECDSA/EdDSA) and a "
              "2048-bit-or-stronger RSA key.",
        "es": "Vuelve a firmar la zona con un algoritmo moderno (RSASHA256/512 o ECDSA/EdDSA) y "
              "una clave RSA de 2048 bits o más.",
    },
    "fnd.DNSSEC-WEAK-DS-DIGEST.title": {
        "en": "DS record uses only a SHA-1 digest",
        "es": "El registro DS usa solo un resumen SHA-1",
    },
    "fnd.DNSSEC-WEAK-DS-DIGEST.description": {
        "en": "The parent's DS record for the domain uses only the SHA-1 digest (type 1) and no "
              "SHA-256 (type 2); RFC 8624 deprecates SHA-1 for DS, so a validator that drops "
              "SHA-1 could no longer authenticate the delegation.",
        "es": "El registro DS del dominio en la zona padre usa solo el resumen SHA-1 (tipo 1) y "
              "ningún SHA-256 (tipo 2); RFC 8624 desaconseja SHA-1 para DS, así que un validador "
              "que abandone SHA-1 ya no podría autenticar la delegación.",
    },
    "fnd.DNSSEC-WEAK-DS-DIGEST.remediation": {
        "en": "Publish a SHA-256 DS record (digest type 2) in the parent zone.",
        "es": "Publica un registro DS SHA-256 (tipo de resumen 2) en la zona padre.",
    },
    "fnd.SRV-CLEARTEXT-ADVERTISED.title": {
        "en": "Cleartext-service SRV records advertised",
        "es": "Registros SRV de servicios en claro anunciados",
    },
    "fnd.SRV-CLEARTEXT-ADVERTISED.description": {
        "en": "The domain advertises the cleartext-service SRV records {names}; RFC 8314 "
              "recommends advertising the implicit-TLS services (_submissions, _imaps, _pop3s) "
              "instead and setting the cleartext ones to '.'.",
        "es": "El dominio anuncia los registros SRV de servicios en claro {names}; RFC 8314 "
              "recomienda anunciar en su lugar los servicios con TLS implícito (_submissions, "
              "_imaps, _pop3s) y poner los de texto en claro a «.».",
    },
    "fnd.SRV-CLEARTEXT-ADVERTISED.remediation": {
        "en": "Advertise the implicit-TLS SRV services and point the cleartext ones at '.'.",
        "es": "Anuncia los servicios SRV con TLS implícito y apunta los de texto en claro a «.».",
    },
    "fnd.AUTOCONFIG-CLEARTEXT.title": {
        "en": "Client autoconfig served over plain HTTP",
        "es": "Autoconfiguración de clientes servida por HTTP en claro",
    },
    "fnd.AUTOCONFIG-CLEARTEXT.description": {
        "en": "autoconfig.{domain} serves a Mozilla autoconfig document over unauthenticated "
              "HTTP; an on-path attacker can substitute a configuration that points mail clients "
              "at attacker-controlled servers or downgrades them to cleartext authentication, "
              "harvesting credentials before the user notices.",
        "es": "autoconfig.{domain} sirve un documento de autoconfiguración de Mozilla por HTTP "
              "sin autenticar; un atacante en la ruta puede sustituirlo por una configuración "
              "que apunte los clientes de correo a servidores suyos o los degrade a "
              "autenticación en claro, cosechando credenciales antes de que el usuario se dé "
              "cuenta.",
    },
    "fnd.AUTOCONFIG-CLEARTEXT.remediation": {
        "en": "Serve autoconfig only over HTTPS with a valid certificate and stop answering the "
              "config path over plain HTTP.",
        "es": "Sirve la autoconfiguración solo por HTTPS con un certificado válido y deja de "
              "responder a la ruta de configuración por HTTP en claro.",
    },
    "fnd.AUTOCONFIG-PLAIN-SOCKET.title": {
        "en": "Autoconfig provisions a cleartext connection",
        "es": "La autoconfiguración establece una conexión en claro",
    },
    "fnd.AUTOCONFIG-PLAIN-SOCKET.description": {
        "en": "The Mozilla autoconfig for {domain} advertises a 'plain' socketType, provisioning "
              "mail clients to connect with no encryption at all; credentials and mail travel in "
              "the clear on every connection, regardless of how the config document was "
              "delivered.",
        "es": "La autoconfiguración de Mozilla de {domain} anuncia un socketType «plain», que "
              "configura los clientes de correo para conectar sin ningún cifrado; credenciales "
              "y correo viajan en claro en cada conexión, se haya entregado como se haya "
              "entregado el documento.",
    },
    "fnd.AUTOCONFIG-PLAIN-SOCKET.remediation": {
        "en": "Advertise only SSL (implicit TLS) or STARTTLS socket types in the autoconfig "
              "document; never 'plain'.",
        "es": "Anuncia solo los tipos de conexión SSL (TLS implícito) o STARTTLS en el "
              "documento de autoconfiguración; nunca «plain».",
    },
    "fnd.AUTODISCOVER-HTTP-REDIRECT.title": {
        "en": "Autodiscover reachable over plain HTTP",
        "es": "Autodiscover accesible por HTTP en claro",
    },
    "fnd.AUTODISCOVER-HTTP-REDIRECT.description": {
        "en": "autodiscover.{domain} answers the plain-HTTP Autodiscover leg with a redirect; "
              "Outlook follows it, so an on-path attacker can forge the redirect to an "
              "attacker-controlled server and harvest the credentials the client then sends. "
              "The redirect method is a standard Microsoft mechanism, hence informational, but "
              "it is forgeable.",
        "es": "autodiscover.{domain} responde al paso de Autodiscover por HTTP en claro con una "
              "redirección; Outlook la sigue, así que un atacante en la ruta puede falsificarla "
              "hacia un servidor suyo y cosechar las credenciales que el cliente envía después. "
              "El método de redirección es un mecanismo estándar de Microsoft, de ahí que sea "
              "informativo, pero es falsificable.",
    },
    "fnd.AUTODISCOVER-HTTP-REDIRECT.remediation": {
        "en": "Prefer the HTTPS Autodiscover endpoint or the _autodiscover._tcp SRV method and "
              "avoid relying on the plain-HTTP redirect.",
        "es": "Prefiere el punto de Autodiscover por HTTPS o el método SRV _autodiscover._tcp y "
              "evita depender de la redirección por HTTP en claro.",
    },
    "fnd.AUTODISCOVER-SRV-CLEARTEXT.title": {
        "en": "Autodiscover SRV points to a cleartext port",
        "es": "El SRV de Autodiscover apunta a un puerto en claro",
    },
    "fnd.AUTODISCOVER-SRV-CLEARTEXT.description": {
        "en": "The _autodiscover._tcp SRV record steers Outlook to {hosts} on port 80 (cleartext "
              "HTTP); an on-path attacker can substitute the autodiscover response and harvest "
              "the credentials the client then sends. Microsoft requires the SRV to name an HTTPS "
              "host on port 443.",
        "es": "El registro SRV _autodiscover._tcp dirige a Outlook a {hosts} por el puerto 80 "
              "(HTTP en claro); un atacante en la ruta puede sustituir la respuesta de "
              "autodiscover y cosechar las credenciales que el cliente envía después. Microsoft "
              "exige que el SRV nombre un host HTTPS en el puerto 443.",
    },
    "fnd.AUTODISCOVER-SRV-CLEARTEXT.remediation": {
        "en": "Point the _autodiscover._tcp SRV at an HTTPS host on port 443.",
        "es": "Apunta el SRV _autodiscover._tcp a un host HTTPS en el puerto 443.",
    },
    "fnd.MX-NULL.title": {
        "en": "Domain publishes a null MX (accepts no mail)",
        "es": "El dominio publica un MX nulo (no acepta correo)",
    },
    "fnd.MX-NULL.description": {
        "en": "The domain publishes a single null MX (MX 0 .), which under RFC 7505 declares that "
              "it accepts no mail, so no mail exchanger was probed. A non-receiving domain should "
              "still lock its name against spoofing with SPF -all and DMARC p=reject.",
        "es": "El dominio publica un único MX nulo (MX 0 .), que según RFC 7505 declara que no "
              "acepta correo, así que no se sondeó ningún servidor de correo. Un dominio que no "
              "recibe correo debería igualmente blindar su nombre contra la suplantación con "
              "SPF -all y DMARC p=reject.",
    },
    "fnd.MX-NULL.remediation": {
        "en": "If the domain should receive mail, publish real MX records; otherwise keep the "
              "null MX and make sure SPF is -all and DMARC is p=reject.",
        "es": "Si el dominio debe recibir correo, publica registros MX reales; si no, conserva "
              "el MX nulo y asegúrate de que SPF sea -all y DMARC p=reject.",
    },
    "fnd.MX-IP-LITERAL.title": {
        "en": "MX record points to an IP address",
        "es": "El registro MX apunta a una dirección IP",
    },
    "fnd.MX-IP-LITERAL.description": {
        "en": "The MX records {names} name an IP address, but an MX must name a host (RFC 5321 "
              "5.1); some senders reject an IP-literal MX.",
        "es": "Los registros MX {names} nombran una dirección IP, pero un MX debe nombrar un "
              "host (RFC 5321 5.1); algunos emisores rechazan un MX con IP literal.",
    },
    "fnd.MX-IP-LITERAL.remediation": {
        "en": "Point each MX record at a hostname, not an IP address.",
        "es": "Apunta cada registro MX a un nombre de host, no a una dirección IP.",
    },
    "fnd.MX-POINTS-TO-CNAME.title": {
        "en": "MX record points to a CNAME alias", "es": "El registro MX apunta a un alias CNAME",
    },
    "fnd.MX-POINTS-TO-CNAME.description": {
        "en": "The MX records {names} resolve through a CNAME, but RFC 2181 10.3 says an MX "
              "must name a canonical host, not an alias; some senders mishandle it, and it breaks "
              "DANE, whose TLSA record is anchored on the exchanger's own name.",
        "es": "Los registros MX {names} resuelven a través de un CNAME, pero RFC 2181 10.3 dice "
              "que un MX debe nombrar un host canónico, no un alias; algunos emisores lo manejan "
              "mal, y rompe DANE, cuyo registro TLSA se ancla en el nombre propio del servidor.",
    },
    "fnd.MX-POINTS-TO-CNAME.remediation": {
        "en": "Point each MX record directly at the mail host's own name, not at a CNAME.",
        "es": "Apunta cada registro MX directamente al nombre propio del host de correo, no a "
              "un CNAME.",
    },
    "fnd.MTASTS-MX-MISMATCH.title": {
        "en": "MX host not covered by the MTA-STS policy",
        "es": "Host MX no cubierto por la política MTA-STS",
    },
    "fnd.MTASTS-MX-MISMATCH.description": {
        "en": "The MX hosts {hosts} are not in the enforced MTA-STS policy's mx set, so a "
              "sender that enforces MTA-STS refuses to deliver to them.",
        "es": "Los hosts MX {hosts} no están en la lista mx de la política MTA-STS en vigor, así "
              "que un emisor que aplique MTA-STS se niega a entregarles correo.",
    },
    "fnd.MTASTS-MX-MISMATCH.remediation": {
        "en": "List every MX host in the MTA-STS policy's mx set.",
        "es": "Incluye todos los hosts MX en la lista mx de la política MTA-STS.",
    },
    "fnd.DMARC-EXTERNAL-RUA-UNAUTHORIZED.title": {
        "en": "DMARC report destination has not authorized reports",
        "es": "El destino de informes DMARC no ha autorizado los informes",
    },
    "fnd.DMARC-EXTERNAL-RUA-UNAUTHORIZED.description": {
        "en": "The DMARC rua destinations {dests} are on another domain that has not published "
              "the RFC 7489 authorization record ({domain}._report._dmarc.<dest>), so a compliant "
              "reporter will not send aggregate reports there and the domain silently gets none.",
        "es": "Los destinos rua de DMARC {dests} están en otro dominio que no ha publicado el "
              "registro de autorización de RFC 7489 ({domain}._report._dmarc.<dest>), así que un "
              "emisor de informes conforme no enviará informes agregados allí y el dominio se "
              "queda sin ellos sin avisar.",
    },
    "fnd.DMARC-EXTERNAL-RUA-UNAUTHORIZED.remediation": {
        "en": "Have each external report domain publish '{domain}._report._dmarc.<dest>' as a "
              "TXT record containing 'v=DMARC1'.",
        "es": "Haz que cada dominio externo de informes publique «{domain}._report._dmarc.<dest>» "
              "como registro TXT con «v=DMARC1».",
    },
    # -- builtin plugins: the translation overlay (plugins/runner.py) -----------
    "plg.STARTTLS-STRIPPABLE.name": {
        "en": "STARTTLS can be stripped to cleartext (no MTA-STS enforce, no DANE)",
        "es": "STARTTLS se puede suprimir hasta texto en claro (sin MTA-STS enforce ni DANE)",
    },
    "plg.STARTTLS-STRIPPABLE.description": {
        "en": "This SMTP exchanger offers STARTTLS but the domain commits to it through neither "
              "MTA-STS 'enforce' nor a DNSSEC-validated DANE/TLSA record, so an active attacker "
              "on the mail path can strip the upgrade and force the message to be delivered in "
              "the clear.",
        "es": "Este servidor SMTP ofrece STARTTLS, pero el dominio no se compromete con él ni "
              "mediante MTA-STS «enforce» ni mediante un registro DANE/TLSA validado por DNSSEC, "
              "así que un atacante activo en la ruta del correo puede suprimir el cifrado y "
              "forzar que el mensaje se entregue en claro.",
    },
    "plg.STARTTLS-STRIPPABLE.remediation": {
        "en": "Publish an MTA-STS policy in 'enforce' mode (RFC 8461) and/or a DNSSEC-signed "
              "DANE/TLSA record for the exchanger (RFC 7672), so a sending MTA refuses to fall "
              "back to cleartext.",
        "es": "Publica una política MTA-STS en modo «enforce» (RFC 8461) o un registro DANE/TLSA "
              "firmado con DNSSEC para el servidor (RFC 7672), o ambos, para que un MTA emisor se "
              "niegue a caer a texto en claro.",
    },
    "plg.STARTTLS-STRIPPABLE.ev_no_mtasts": {
        "en": "no MTA-STS enforce", "es": "sin MTA-STS en modo enforce",
    },
    "plg.STARTTLS-STRIPPABLE.ev_no_dane": {"en": "no DANE/TLSA", "es": "sin DANE/TLSA"},
    "plg.CLIENT-SIMULATION.name": {
        "en": "Mail-client compatibility (simulated)",
        "es": "Compatibilidad con clientes de correo (simulada)",
    },
    "plg.CLIENT-SIMULATION.description": {
        "en": "Well-known mail clients (sending MTAs and mail user agents) that could not "
              "complete a handshake with this service, from an approximate model of each "
              "client's protocol and cipher-family support. Turning away an obsolete client is "
              "often intended; this only makes the trade-off visible.",
        "es": "Clientes de correo conocidos (MTA emisores y programas de correo) que no podrían "
              "completar una negociación con este servicio, según un modelo aproximado de las "
              "versiones de protocolo y familias de cifrado que admite cada uno. Rechazar a un "
              "cliente obsoleto suele ser intencionado; esto solo hace visible el compromiso.",
    },
    "plg.CLIENT-SIMULATION.remediation": {
        "en": "If a client that must be supported cannot connect, offer a protocol version and "
              "cipher family it accepts; if it is obsolete, no action is needed.",
        "es": "Si un cliente que debe seguir funcionando no puede conectar, ofrece una versión "
              "de protocolo y una familia de cifrado que acepte; si es obsoleto, no hay nada que "
              "hacer.",
    },
    "plg.CLIENT-SIMULATION.ev_no_protocol": {
        "en": "{client}: no shared protocol version",
        "es": "{client}: ninguna versión de protocolo en común",
    },
    "plg.CLIENT-SIMULATION.ev_no_cipher": {
        "en": "{client}: no shared cipher (needs another key type/suite)",
        "es": "{client}: ningún cifrado en común (necesita otro tipo de clave o suite)",
    },
    # the simulated clients by name; the plugin says each in English and the runner puts it in
    # the reader's language (a product's own name, such as Microsoft 365, stays as it is)
    "plg.CLIENT-SIMULATION.client.modern": {
        "en": "Modern MTA / MUA (OpenSSL 1.1.1+/3, Postfix 3.6+, Thunderbird)",
        "es": "MTA/MUA moderno (OpenSSL 1.1.1+/3, Postfix 3.6+, Thunderbird)",
    },
    "plg.CLIENT-SIMULATION.client.openssl102": {
        "en": "MTA on OpenSSL 1.0.2 (Postfix 2.x / older Exim)",
        "es": "MTA con OpenSSL 1.0.2 (Postfix 2.x / Exim antiguo)",
    },
    "plg.CLIENT-SIMULATION.client.legacy_desktop": {
        "en": "Legacy desktop MUA (old Outlook)",
        "es": "MUA de escritorio heredado (Outlook antiguo)",
    },
    "plg.CLIENT-SIMULATION.client.ancient": {
        "en": "Ancient MTA / MUA (TLS 1.0, RSA/3DES)",
        "es": "MTA/MUA antiguo (TLS 1.0, RSA/3DES)",
    },
    "plg.CERT-EXCESSIVE-LIFETIME.name": {
        "en": "Certificate valid for longer than 398 days",
        "es": "Certificado válido durante más de 398 días",
    },
    "plg.CERT-EXCESSIVE-LIFETIME.description": {
        "en": "The certificate's validity window is longer than the CA/Browser Forum maximum.",
        "es": "El periodo de validez del certificado supera el máximo del CA/Browser Forum.",
    },
    "plg.CERT-EXCESSIVE-LIFETIME.remediation": {
        "en": "Reissue with a validity period of at most 398 days and automate renewal.",
        "es": "Reemítelo con una validez de como mucho 398 días y automatiza la renovación.",
    },
    "plg.CERT-EXCESSIVE-LIFETIME.ev_valid_for": {
        "en": "valid for {days} days", "es": "válido durante {days} días",
    },
    "plg.CAA-ISSUER-NOT-AUTHORISED.name": {
        "en": "Certificate issuer may not be authorised by CAA",
        "es": "Puede que CAA no autorice al emisor del certificado",
    },
    "plg.CAA-ISSUER-NOT-AUTHORISED.description": {
        "en": "The host's CAA policy authorises specific CAs, but the certificate was issued by "
              "a well-known CA whose identifiers are not among them -- a possible stale policy "
              "or a mis-issuance. Heuristic (matched by issuer name), reported as an observation "
              "only.",
        "es": "La política CAA del host autoriza a CA concretas, pero el certificado lo emitió "
              "una CA conocida cuyos identificadores no están entre ellas: una política "
              "desactualizada o una emisión indebida. Heurístico (casa por el nombre del "
              "emisor), se informa solo como observación.",
    },
    "plg.CAA-ISSUER-NOT-AUTHORISED.remediation": {
        "en": "Confirm the issuing CA is intended; if so, add its CAA identifier to the "
              "issue/issuewild records, otherwise investigate how the certificate was issued.",
        "es": "Confirma que la CA emisora es la prevista; si lo es, añade su identificador CAA "
              "a los registros issue/issuewild; si no, investiga cómo se emitió el certificado.",
    },
    "plg.CAA-ISSUER-NOT-AUTHORISED.ev_issuer": {
        "en": "issuer {issuer}", "es": "emisor {issuer}",
    },
    "plg.CAA-ISSUER-NOT-AUTHORISED.ev_authorises": {
        "en": "CAA authorises: {allowed}", "es": "CAA autoriza: {allowed}",
    },
    "plg.shared-certificate.name": {
        "en": "This certificate is shared with another scanned service",
        "es": "Este certificado se comparte con otro servicio escaneado",
    },
    "plg.shared-certificate.description": {
        "en": "The same certificate (same SHA-256 fingerprint) is presented by more than one "
              "mail service in this scan. It is often deliberate -- one certificate across a "
              "domain's MX hosts -- but it means the private key is shared: whoever extracts it "
              "from any one of those services can impersonate all of them.",
        "es": "El mismo certificado (misma huella SHA-256) lo presenta más de un servicio de "
              "correo en este escaneo. Suele ser deliberado —un certificado para todos los MX "
              "del dominio—, pero implica que la clave privada se comparte: quien la extraiga de "
              "cualquiera de esos servicios puede suplantarlos a todos.",
    },
    "plg.shared-certificate.remediation": {
        "en": "If the sharing is intentional (one certificate across the MX fleet, or one "
              "service at several addresses), nothing need change. If it is not, issue a "
              "separate certificate and key per service, so that compromising one does not "
              "compromise the rest.",
        "es": "Si compartirlo es intencionado (un certificado para todos los MX, o un servicio "
              "en varias direcciones), no hay que cambiar nada. Si no, emite un certificado y "
              "una clave por servicio, para que comprometer uno no comprometa el resto.",
    },
    "plg.shared-certificate.ev_also_presented_by": {
        "en": "also presented by: {peers}", "es": "también lo presenta: {peers}",
    },
    # -- the chain-signature notes (pki.certificates) and OCSP/CRL statuses -----
    "rep.chainnote.unparsable": {
        "en": "a certificate could not be parsed to verify its signature",
        "es": "no se pudo analizar un certificado para verificar su firma",
    },
    "rep.chainnote.no_link": {
        "en": "the presented chain offers no link to verify without its root",
        "es": "la cadena presentada no ofrece ningún eslabón verificable sin su raíz",
    },
    "rep.chainnote.invalid": {
        "en": "a certificate signature did not verify against its issuer",
        "es": "la firma de un certificado no verificó contra su emisor",
    },
    "rep.chainnote.unverified_algorithm": {
        "en": "a chain signature uses an algorithm not verified here",
        "es": "una firma de la cadena usa un algoritmo que aquí no se verifica",
    },
    "rep.chainnote.no_rsa_key": {
        "en": "an issuer's RSA public exponent (1 or even) makes it no RSA key",
        "es": "el exponente público RSA de un emisor (1 o par) hace que no sea una clave RSA",
    },
    "rep.chainnote.verifies": {
        "en": "every presented certificate signature verifies",
        "es": "todas las firmas de los certificados presentados verifican",
    },
    "rep.ocsp.good": {"en": "good", "es": "correcto"},
    "rep.ocsp.revoked": {"en": "revoked", "es": "revocado"},
    "rep.ocsp.unknown": {"en": "unknown", "es": "desconocido"},
    "rep.ocsp.invalid": {"en": "invalid", "es": "inválido"},
    "rep.ocsp.stapled": {"en": "stapled", "es": "grapado"},
    "rep.caa.critical": {"en": "critical", "es": "crítico"},
    "rep.val.null_mx": {"en": "(null MX)", "es": "(MX nulo)"},
    # -- the domain's policy one-liners -------------------------------------------
    "rep.pol.spf": {
        "en": "SPF: {qualifier}all, {count} lookups{marks}",
        "es": "SPF: {qualifier}all, {count} consultas{marks}",
    },
    "rep.pol.spf_no_all": {
        "en": "SPF: no all (neutral), {count} lookups{marks}",
        "es": "SPF: sin all (neutral), {count} consultas{marks}",
    },
    "rep.pol.spf_unevaluated": {
        "en": "SPF: not evaluated (include/redirect without an answer: {reasons})",
        "es": "SPF: sin evaluar (include/redirect sin respuesta: {reasons})",
    },
    "rep.pol.spf_multiple": {"en": " [multiple records]", "es": " [varios registros]"},
    "rep.pol.spf_lookups": {"en": " [>10 lookups]", "es": " [>10 consultas]"},
    "rep.pol.tlsrpt_present": {"en": "TLS-RPT: present", "es": "TLS-RPT: presente"},
    "rep.pol.mtasts_not_fetched": {
        "en": "MTA-STS: TXT present, policy not fetched ({reason})",
        "es": "MTA-STS: TXT presente, política no descargada ({reason})",
    },
    "rep.pol.dkim_none": {
        "en": "DKIM: (none found among common selectors)",
        "es": "DKIM: (ninguna entre los selectores habituales)",
    },
    "rep.pol.dkim_revoked": {"en": "revoked", "es": "revocada"},
    "rep.pol.dkim_testing": {"en": " [testing]", "es": " [en pruebas]"},
    "rep.pol.bimi_no_vmc": {"en": " (no VMC)", "es": " (sin VMC)"},
    "rep.pol.bimi_no_logo": {"en": "(no logo)", "es": "(sin logotipo)"},
    # -- the strength line and the conformance lines ----------------------------
    "rep.con.strength": {
        "en": "Strength: {bits} bits — {level}; limited by: {items}.",
        "es": "Fuerza: {bits} bits — {level}; limitada por: {items}.",
    },
    "rep.con.strength_unlimited": {
        "en": "Strength: {bits} bits — {level}.",
        "es": "Fuerza: {bits} bits — {level}.",
    },
    "rep.con.conformance_not_evaluated": {
        "en": "Standards conformance: not assessed. Use --profile <id> (--list-profiles shows "
              "the ids) or --profile all.",
        "es": "Conformidad con normativas: sin evaluar. Usa --profile <id> (--list-profiles "
              "muestra los ids) o --profile all.",
    },
    "rep.html.conformance_not_evaluated": {
        "en": "Standards conformance: not assessed. Use --profile <id> (--list-profiles shows "
              "the ids) or --profile all.",
        "es": "Conformidad con normativas: sin evaluar. Usa --profile <id> (--list-profiles "
              "muestra los ids) o --profile all.",
    },
    "rep.con.compliance_fail": {
        "en": "Fail: {name} ({id}):", "es": "Incumple: {name} ({id}):",
    },
    "rep.con.compliance_violation": {
        "en": "- {subject}: “{reason}”", "es": "- {subject}: «{reason}»",
    },
    "rep.con.compliance_pass": {"en": "Pass: {ids}", "es": "Cumple: {ids}"},
    "rep.con.compliance_unverified": {
        "en": "- not verified: {reason}", "es": "- sin comprobar: {reason}",
    },
    "rep.detail.unverified": {"en": "not verified: {text}", "es": "sin comprobar: {text}"},
    "rep.con.compliance_not_assessed": {
        "en": "Not assessed: {name} ({id}):", "es": "Sin evaluar: {name} ({id}):",
    },
    "rep.html.conformance_rows": {
        "en": "fail: {failed}, pass: {passed}, not assessed: {not_assessed}",
        "es": "incumple: {failed}, cumple: {passed}, sin evaluar: {not_assessed}",
    },
    # -- the refusals the engines raise ----------------------------------------
    # The target parser and the policy loader used to COMPOSE their message, in
    # English, where they raised it, and the command line printed that sentence as
    # an argument inside a translated line -- so a Spanish console answered half in
    # Spanish and half in English. They now raise a key and its arguments (see
    # errors.py) and these are the words. What travels as an argument stays as it
    # is: a specification, a path, a port, a section of the policy file, the words
    # of an operating-system or JSON error.
    "err.target.no_ports": {
        "en": "no port numbers in '{text}'",
        "es": "no hay ningún número de puerto en '{text}'",
    },
    "err.target.bad_port_list": {
        "en": "invalid port list '{text}': {reason}",
        "es": "lista de puertos no válida '{text}': {reason}",
    },
    # A refused target, in the shape every tool of the family shares: the specification
    # (quoted, cut at 40 characters, its control characters escaped), then why.
    "err.target.invalid": {
        "en": "'{spec}' is not a valid target ({reason})",
        "es": "'{spec}' no es un objetivo válido ({reason})",
    },
    "err.target.not_an_ip": {
        "en": "not a valid IP address", "es": "no es una dirección IP válida",
    },
    "err.target.empty": {"en": "empty target", "es": "objetivo vacío"},
    "err.target.missing_host": {"en": "missing host name", "es": "falta el nombre de host"},
    "err.target.unbalanced_bracket": {
        "en": "unbalanced '['", "es": "falta cerrar el corchete '['",
    },
    "err.target.text_after_bracket": {
        "en": "unexpected text after ']'", "es": "sobra texto tras ']'",
    },
    "err.target.too_many_colons": {
        "en": "too many ':' for a host:port", "es": "demasiados ':' para un host:puerto",
    },
    "err.target.missing_port": {
        "en": "missing port number after ':'", "es": "falta el número de puerto tras ':'",
    },
    "err.target.invalid_port": {"en": "invalid port", "es": "puerto no válido"},
    "err.target.port_out_of_range": {"en": "port out of range", "es": "puerto fuera de rango"},
    "err.target.bad_name": {"en": "invalid host name", "es": "nombre de host no válido"},
    "err.policy.schema": {
        "en": "unsupported schema_version {declared}",
        "es": "schema_version {declared} no admitida",
    },
    "err.target.cannot_read_file": {
        "en": "cannot read the targets file {path}: {exc}",
        "es": "no se puede leer el fichero de objetivos {path}: {exc}",
    },
    "err.policy.detection_node": {
        "en": "vulnerability {id}: each detection node needs exactly one of {keys}",
        "es": "vulnerabilidad {id}: cada nodo de detección necesita exactamente uno de {keys}",
    },
    "err.policy.version_rule": {
        "en": "vulnerability {id}: a 'version' node needs a 'product', a non-empty 'affected' "
              "list of windows (each with 'introduced' and/or 'fixed') and, optionally, "
              "'distributions' mapping a release to its fixed package version or null",
        "es": "vulnerabilidad {id}: un nodo «version» necesita un «product», una lista "
              "«affected» no vacía de intervalos (cada uno con «introduced» o «fixed») y, si "
              "se quiere, «distributions», que asocia cada versión de la distribución con su "
              "paquete corregido o null",
    },
    "err.policy.bad_affects": {
        "en": "vulnerability {id}: 'affects' is '{value}'; it must be one of {allowed}",
        "es": "vulnerabilidad {id}: «affects» vale «{value}»; tiene que ser uno de {allowed}",
    },
    "err.policy.bad_category": {
        "en": "{section}, entry '{name}': '{value}' is not a valid category",
        "es": "{section}, entrada «{name}»: «{value}» no es una categoría válida",
    },
    "err.policy.no_grades": {
        "en": "the policy has no grade scale",
        "es": "la política no trae escala de notas",
    },
    "err.policy.bad_severity": {
        "en": "vulnerability {id}: '{value}' is not a valid severity",
        "es": "vulnerabilidad {id}: «{value}» no es una gravedad válida",
    },
    "err.policy.cannot_read": {
        "en": "cannot read the policy {location}: {exc}",
        "es": "no se puede leer la política {location}: {exc}",
    },
    "err.policy.not_json": {
        "en": "cannot read the policy {location}: {exc}",
        "es": "no se puede leer la política {location}: {exc}",
    },

    # -- --explain: the teaching material, asked for by identifier -------------
    #
    # Four sections and nothing else: what it is, how it is judged and why, who says so,
    # and the words of whoever says it. The names are fixed, so the same question always
    # gets the same shape of answer, whichever identifier it is asked about.
    "exp.sec.what": {"en": "What it is", "es": "Qué es"},
    "exp.sec.judged": {"en": "How it is judged, and why", "es": "Cómo se juzga y por qué"},
    "exp.sec.who_says": {"en": "Who says so", "es": "Quién lo dice"},
    "exp.sec.quote": {"en": "The quotation", "es": "La cita"},
    "exp.unknown": {
        "en": "error: '{id}' is not an identifier this tool knows (--list-profiles, "
              "--list-vulnerabilities and --show-policy list the ones it does)",
        "es": "error: «{id}» no es un identificador que esta herramienta conozca "
              "(--list-profiles, --list-vulnerabilities y --show-policy listan los que sí)",
    },
    "exp.none_say": {
        "en": "No bundled conformance profile rules on this.",
        "es": "Ningún perfil de conformidad incluido se pronuncia sobre esto.",
    },
    "exp.heading": {"en": "{id} -- {name}  [{kind}]", "es": "{id} — {name}  [{kind}]"},
    "exp.heading_plain": {"en": "{id}  [{kind}]", "es": "{id}  [{kind}]"},

    "exp.kind.protocol": {
        "en": "TLS/SSL protocol version", "es": "versión del protocolo TLS/SSL"},
    "exp.kind.cipher_tag": {
        "en": "cipher-suite shape tag", "es": "etiqueta de forma de suite de cifrado"},
    "exp.kind.cipher_suite": {"en": "TLS cipher suite", "es": "suite de cifrado TLS"},
    "exp.kind.group": {
        "en": "key-exchange group", "es": "grupo de intercambio de claves"},
    "exp.kind.signature": {"en": "signature algorithm", "es": "algoritmo de firma"},
    "exp.kind.finding": {"en": "finding", "es": "hallazgo"},
    "exp.kind.vulnerability": {"en": "vulnerability", "es": "vulnerabilidad"},
    "exp.kind.profile": {"en": "conformance profile", "es": "perfil de conformidad"},

    "exp.what.protocol": {
        "en": "{id} is a version of the TLS/SSL protocol: the rules a service and its "
              "client follow to agree on encryption before a single message travels. The "
              "tool probes every service for it and grades what it finds.",
        "es": "{id} es una versión del protocolo TLS/SSL: las reglas con las que un "
              "servicio y su cliente acuerdan el cifrado antes de que viaje ningún mensaje. "
              "La herramienta la sondea en cada servicio y puntúa lo que encuentra.",
    },
    "exp.what.cipher_tag": {
        "en": "{id} is a shape tag: the tool reads it off a cipher suite's standardised "
              "name, and judges the suite by the worst tag the name carries. A rule written "
              "about a shape keeps working for a suite nobody has catalogued yet.",
        "es": "{id} es una etiqueta de forma: la herramienta la deduce del nombre "
              "normalizado de una suite de cifrado y juzga la suite por la peor etiqueta "
              "que lleve. Una regla escrita sobre una forma sigue valiendo para una suite "
              "que nadie ha catalogado todavía.",
    },
    "exp.what.cipher_suite": {
        "en": "{id} is a TLS cipher suite: the exact set of algorithms a service and its "
              "client settle on for one connection -- key exchange, authentication, "
              "encryption and integrity, all named in one line.",
        "es": "{id} es una suite de cifrado TLS: el conjunto exacto de algoritmos que un "
              "servicio y su cliente fijan para una conexión —intercambio de claves, "
              "autenticación, cifrado e integridad, todo nombrado en una línea.",
    },
    "exp.what.suite_tags": {
        "en": "Its shape tags: {tags}.", "es": "Sus etiquetas de forma: {tags}."},
    "exp.what.group": {
        "en": "{id} is a key-exchange group: the mathematics with which a service and its "
              "client agree a shared secret that nobody listening in can work out.",
        "es": "{id} es un grupo de intercambio de claves: la matemática con la que un "
              "servicio y su cliente acuerdan un secreto compartido que nadie a la escucha "
              "puede deducir.",
    },
    "exp.what.group_bits": {
        "en": "Its security strength is around {bits} bits.",
        "es": "Su fortaleza de seguridad ronda los {bits} bits.",
    },
    "exp.what.signature": {
        "en": "{id} is a signature algorithm: how a service proves that the certificate it "
              "presents is really its own, and how a certificate authority signs it.",
        "es": "{id} es un algoritmo de firma: con él un servicio demuestra que el "
              "certificado que presenta es suyo de verdad, y con él lo firma una autoridad "
              "de certificación.",
    },
    "exp.what.builtin_plugin": {
        "en": "It is raised by a plugin that ships with the tool (plugins/builtin), after the "
              "grade, so it does not move it.",
        "es": "Lo levanta un plugin que viene con la herramienta (plugins/builtin), después de "
              "la nota, así que no la mueve.",
    },
    "exp.what.finding": {
        "en": "{id} is a finding: the tool raises it against a domain or a service the "
              "moment it sees the problem, and the report then says what follows here.",
        "es": "{id} es un hallazgo: la herramienta lo levanta contra un dominio o un "
              "servicio en cuanto ve el problema, y el informe dice entonces lo que sigue.",
    },
    "exp.what.vulnerability": {
        "en": "{id} is a known vulnerability the tool matches against what a service was "
              "seen to offer, or confirms with a probe of its own.",
        "es": "{id} es una vulnerabilidad conocida que la herramienta contrasta con lo que "
              "ofrece un servicio, o confirma con una sonda propia.",
    },
    "exp.what.detected_by": {
        "en": "It is detected from what the service offers: {evidence}.",
        "es": "Se detecta por lo que ofrece el servicio: {evidence}.",
    },
    "exp.what.profile": {
        "en": "{id} is a conformance profile: {name}. It is a document somebody else "
              "maintains, encoded as data and evaluated, never compiled in.",
        "es": "{id} es un perfil de conformidad: {name}. Es un documento que mantiene otra "
              "gente, codificado como datos y evaluado, nunca metido en el código.",
    },
    "exp.what.profile_reference": {
        "en": "Document: {reference}", "es": "Documento: {reference}"},
    "exp.what.profile_url": {"en": "Published at {url}", "es": "Publicado en {url}"},

    "exp.judged.category": {
        "en": "The policy classifies it as {category}, which scores {score} out of 100.",
        "es": "La política lo clasifica como {category}, que puntúa {score} sobre 100.",
    },
    "exp.judged.category_unscored": {
        "en": "The policy classifies it as {category}, which does not score.",
        "es": "La política lo clasifica como {category}, que no puntúa.",
    },
    "exp.judged.note": {"en": "Note: {note}", "es": "Nota: {note}"},
    "exp.judged.severity": {"en": "Severity: {severity}.", "es": "Gravedad: {severity}."},
    "exp.judged.fix": {"en": "Fix: {fix}", "es": "Solución: {fix}"},
    "exp.judged.references": {
        "en": "References: {references}", "es": "Referencias: {references}"},
    "exp.judged.profile_kind.algorithm-strength": {
        "en": "It is measured against what each service offers: the protocol versions, "
              "cipher suites, groups, signature algorithms and certificate the document "
              "permits or forbids.",
        "es": "Se mide contra lo que ofrece cada servicio: las versiones del protocolo, "
              "suites de cifrado, grupos, algoritmos de firma y certificado que el "
              "documento permite o prohíbe.",
    },
    "exp.judged.profile_kind.policy-conformance": {
        "en": "It names no algorithm of its own: it is measured against this tool's policy "
              "categories, so anything the policy calls weak or insecure fails it.",
        "es": "No nombra ningún algoritmo propio: se mide contra las categorías de la "
              "política de esta herramienta, así que falla con todo lo que la política "
              "llame débil o inseguro.",
    },
    "exp.judged.profile_kind.mail-conformance": {
        "en": "It is measured once per domain, against what the domain publishes: SPF, "
              "DKIM, DMARC, DANE, MTA-STS, TLS-RPT, STARTTLS and DNSSEC.",
        "es": "Se mide una vez por dominio, contra lo que el dominio publica: SPF, DKIM, "
              "DMARC, DANE, MTA-STS, TLS-RPT, STARTTLS y DNSSEC.",
    },

    "exp.profile.labelled": {"en": "{name} ({detail})", "es": "{name} ({detail})"},
    "exp.says.line": {"en": "- {profile}: {relation}", "es": "- {profile}: {relation}"},
    "exp.says.rule": {"en": "- {rule}: {value}", "es": "- {rule}: {value}"},
    "exp.rel.permits": {"en": "permits it", "es": "lo permite"},
    "exp.rel.not_permitted": {
        "en": "does not list it among what it permits",
        "es": "no lo incluye entre lo que permite",
    },
    "exp.rel.forbids": {"en": "forbids it", "es": "lo prohíbe"},
    "exp.rel.below_bits": {
        "en": "forbids it: below the {bits} bits it requires of a key exchange",
        "es": "lo prohíbe: por debajo de los {bits} bits que exige al intercambio de claves",
    },
    "exp.rel.forbids_tags": {
        "en": "forbids it for its shape: {tags}",
        "es": "lo prohíbe por su forma: {tags}",
    },
    "exp.rel.is_the_standard": {
        "en": "is the standard itself, and what follows is what it demands",
        "es": "es la propia normativa, y lo anterior es lo que exige",
    },
    "exp.rel.requires": {
        "en": "requires what this is about ({rules})",
        "es": "exige aquello de lo que esto trata ({rules})",
    },
    "exp.quote.attribution": {
        "en": "- {profile} -- {location} [{rule}]",
        "es": "- {profile} — {location} [{rule}]",
    },
    "exp.quote.text": {"en": "“{text}”", "es": "«{text}»"},
    # The citation map's rule and location cells that are prose: --explain says them in the
    # reader's language (the encoded field names and the document's own section names stay).
    "exp.cite.01": {"en": "(Legacy rows dropped)", "es": "(filas de la categoría L descartadas)"},
    "exp.cite.02": {
        "en": "128-bit reported not enforced",
        "es": "128 bits: se informa, no se exige",
    },
    "exp.cite.03": {
        "en": "ChaCha20 authorised (kept in allowlist)",
        "es": "ChaCha20 autorizado (se queda en la lista de permitidos)",
    },
    "exp.cite.04": {"en": "cbc / sha1 NOT disallowed", "es": "cbc / sha1 no prohibidos"},
    "exp.cite.05": {
        "en": "cbc, no-forward-secrecy, ChaCha20 NOT disallowed",
        "es": "cbc, sin secreto perfecto hacia adelante y ChaCha20: no prohibidos",
    },
    "exp.cite.06": {
        "en": "certificate.allow_signatures = the four listed",
        "es": "certificate.allow_signatures = las cuatro de la lista",
    },
    "exp.cite.07": {
        "en": "certificate.min_rsa_bits 2048 / min_ec_bits 224, strength 112",
        "es": "certificate.min_rsa_bits 2048 / min_ec_bits 224, fuerza 112",
    },
    "exp.cite.08": {
        "en": "cipher_suites.allow = 12 AEAD/PFS suites",
        "es": "cipher_suites.allow = 12 suites AEAD/PFS",
    },
    "exp.cite.09": {
        "en": "cipher_suites.allow = 28 non-anon AES suites",
        "es": "cipher_suites.allow = 28 suites AES no anónimas",
    },
    "exp.cite.10": {
        "en": "cipher_suites.allow = 3 TLS 1.3 suites",
        "es": "cipher_suites.allow = 3 suites de TLS 1.3",
    },
    "exp.cite.11": {
        "en": "cipher_suites.allow = 8 R suites (Tabla 4-1) + 5 (Tabla 4-2)",
        "es": "cipher_suites.allow = 8 suites R (Tabla 4-1) + 5 (Tabla 4-2)",
    },
    "exp.cite.12": {
        "en": "cipher_suites.allow = AES-256-GCM-SHA384 suites",
        "es": "cipher_suites.allow = suites AES-256-GCM-SHA384",
    },
    "exp.cite.13": {
        "en": "cipher_suites.allow = Tables 3+4+13",
        "es": "cipher_suites.allow = tablas 3+4+13",
    },
    "exp.cite.14": {
        "en": "groups.allow NIST P-curves + ffdhe*",
        "es": "groups.allow curvas P de NIST + ffdhe*",
    },
    "exp.cite.15": {
        "en": "kind = policy-conformance; forbid weak/insecure",
        "es": "kind = policy-conformance; prohíbe lo débil y lo inseguro",
    },
    "exp.cite.16": {
        "en": "names no algorithms (measure vs local policy)",
        "es": "no nombra algoritmos (se mide contra la política local)",
    },
    "exp.cite.17": {
        "en": "null/anon/unauthorised forbidden",
        "es": "suites null/anon/no autorizadas prohibidas",
    },
    "exp.cite.18": {
        "en": "signature_algorithms.disallow sha1/md5 sigs",
        "es": "signature_algorithms.disallow firmas sha1/md5",
    },
    "exp.cite.19": {"en": "(112-bit FIPS floor)", "es": "(suelo FIPS de 112 bits)"},
    "exp.cite.20": {
        "en": "(no encryption / no authentication)",
        "es": "(sin cifrado / sin autenticación)",
    },
    "exp.cite.21": {"en": "Appendix G (112-bit floor)", "es": "apéndice G (suelo de 112 bits)"},
    "exp.cite.22": {
        "en": "Appendix G (= 112-bit strength)",
        "es": "apéndice G (= fuerza de 112 bits)",
    },
    "exp.cite.23": {"en": "§3 (112-bit floor)", "es": "§3 (suelo de 112 bits)"},
    "exp.cite.24": {"en": "§3 (R category strength)", "es": "§3 (fuerza de la categoría R)"},
    "exp.cite.25": {"en": "§3.2.1 profile table", "es": "§3.2.1, tabla del perfil"},
    "exp.cite.26": {"en": "§3.4.1 note", "es": "§3.4.1, nota"},
    "exp.cite.27": {
        "en": "¶65 Tabla 4-1 (rows marked R), ¶67 Tabla 4-2",
        "es": "¶65 Tabla 4-1 (filas marcadas R), ¶67 Tabla 4-2",
    },
    "exp.cite.28": {"en": "Tabla 3-2 (R row)", "es": "Tabla 3-2 (fila R)"},
    "exp.cite.29": {"en": "Tabla 3-4 (R curves)", "es": "Tabla 3-4 (curvas R)"},
    "exp.cite.30": {
        "en": "§3.3.1 (T3 PFS), §3.3.1.2 (T4 non-PFS), §3.4.4 (T13)",
        "es": "§3.3.1 (T3 con PFS), §3.3.1.2 (T4 sin PFS), §3.4.4 (T13)",
    },
    "exp.cite.31": {
        "en": "§3.3.1 / p.19 (via SP 800-131A)",
        "es": "§3.3.1 / p. 19 (por SP 800-131A)",
    },
    "exp.cite.32": {"en": "§3.3.1.1.1/.2, footnote 21", "es": "§3.3.1.1.1/.2, nota al pie 21"},
    "exp.cite.33": {"en": "Req 4.2.1 guidance", "es": "requisito 4.2.1, orientaciones"},
    "exp.cite.34": {"en": "§8.24 guidance b) / f)", "es": "§8.24, orientaciones b) / f)"},
    "exp.cite.35": {"en": "§5 (p. 5) and §6 (p. 5)", "es": "§5 (p. 5) y §6 (p. 5)"},
    "exp.cite.36": {"en": "§8.24 Control", "es": "§8.24, control"},
    "exp.cite.37": {
        "en": "Appendix G \"Strong Cryptography\"",
        "es": "apéndice G, «Strong Cryptography»",
    },
    # The words the tool writes to name a place in a document or an edition (rule 55): the
    # rest of the cell -- numbers, section signs, the document's own names -- stays as it is.
    "exp.place.table": {"en": "Table", "es": "tabla"},
    "exp.place.tables": {"en": "Tables", "es": "tablas"},
    "exp.place.appendix": {"en": "Appendix", "es": "apéndice"},
    "exp.place.annex": {"en": "Annex", "es": "anexo"},
    "exp.place.requirement": {"en": "Req", "es": "requisito"},
    "exp.place.recommendation": {"en": "Rec.", "es": "recomendación"},
    "exp.place.control": {"en": "Control", "es": "control"},
    "exp.place.and": {"en": "&", "es": "y"},
    # The citation map's quoted-source cells that mix the document's words with the encoder's
    # own reading: --explain shows the reading in the reader's language, outside the quotation
    # marks, and only the document's words quoted (rule 54). A cell not listed here is the
    # document's words alone and is quoted whole.
    "exp.reading.01": {
        "en": "\"Une primitive de chiffrement par bloc doit opérer sur des blocs d'au moins 128 "
              "bits.\" (3DES block = 64 bits → non-conformant)",
        "es": "«Une primitive de chiffrement par bloc doit opérer sur des blocs d'au moins 128 "
              "bits.» (el bloque de 3DES es de 64 bits → no conforme)",
    },
    "exp.reading.02": {
        "en": "\">=128 bits\" minima; RC4/DES/export fail",
        "es": "Mínimos de «>=128 bits»: RC4, DES y las suites de exportación no cumplen",
    },
    "exp.reading.03": {
        "en": "Not conformant mechanisms",
        "es": "Mecanismos no conformes",
    },
    "exp.reading.04": {
        "en": "Same — SHA-1 non-conformant",
        "es": "Igual que la anterior: SHA-1 no es conforme",
    },
    "exp.reading.05": {
        "en": "\"La taille minimale du module est de 2048 bits, pour une utilisation ne devant "
              "pas dépasser la fin de l'année 2030.\" (3072 from 2031)",
        "es": "«La taille minimale du module est de 2048 bits, pour une utilisation ne devant "
              "pas dépasser la fin de l'année 2030.» (3072 a partir de 2031)",
    },
    "exp.reading.06": {
        "en": "SHA-1 non-conformant",
        "es": "SHA-1 no es conforme",
    },
    "exp.reading.07": {
        "en": "\"La taille minimale de modules premiers est de 2048 bits pour une utilisation ne "
              "devant pas dépasser la fin de l'année 2030.\" (3072 from 2031, "
              "RègleLogDiscretGFp.2)",
        "es": "«La taille minimale de modules premiers est de 2048 bits pour une utilisation ne "
              "devant pas dépasser la fin de l'année 2030.» (3072 a partir de 2031, "
              "RègleLogDiscretGFp.2)",
    },
    "exp.reading.08": {
        "en": "CBC+AES is a conformant example; ChaCha20 \"est conforme aux règles\"; PFS is a "
              "*recommandation*, not a *règle*",
        "es": "CBC+AES es un ejemplo conforme; ChaCha20 «est conforme aux règles»; PFS es una "
              "«recommandation», no una «règle»",
    },
    "exp.reading.09": {
        "en": "\"TLS 1.0 and TLS 1.1 are not recommended\"; \"SSL v2 […] and SSL v3 […] are not "
              "recommended\"",
        "es": "«TLS 1.0 and TLS 1.1 are not recommended»; «SSL v2 […] and SSL v3 […] are not "
              "recommended»",
    },
    "exp.reading.10": {
        "en": "Table 3 \"Recommended cipher suites for TLS 1.2 with Perfect Forward Secrecy\" "
              "(AES CBC/GCM/CCM); Table 4 (non-PFS (EC)DH); Table 13 (TLS 1.3: "
              "TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_AES_128_CCM_SHA256). No "
              "ChaCha20 in any table.",
        "es": "Tabla 3, «Recommended cipher suites for TLS 1.2 with Perfect Forward Secrecy» "
              "(AES CBC/GCM/CCM); tabla 4 ((EC)DH sin PFS); tabla 13 (TLS 1.3: "
              "TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_AES_128_CCM_SHA256). Ninguna "
              "tabla incluye ChaCha20.",
    },
    "exp.reading.11": {
        "en": "Table 6/10 list secp256r1/384r1/521r1, brainpoolP256r1/384r1/512r1 (+ RFC 8734 "
              "tls13 code points), ffdhe3072/4096. x25519/x448 absent.",
        "es": "Las tablas 6 y 10 recogen secp256r1/384r1/521r1, brainpoolP256r1/384r1/512r1 (más "
              "sus puntos de código tls13 del RFC 8734) y ffdhe3072/4096. No figuran x25519 ni "
              "x448.",
    },
    "exp.reading.12": {
        "en": "Table 11 lists rsa_pss_rsae/pss_sha256/384/512 and ecdsa_secp256r1/384r1/521r1. "
              "rsa_pkcs1_* excluded: Table 12 note \"recommended only up to 2025 […] PKCS #1 "
              "v1.5\".",
        "es": "La tabla 11 recoge rsa_pss_rsae/pss_sha256/384/512 y ecdsa_secp256r1/384r1/521r1. "
              "Quedan fuera rsa_pkcs1_*, por la nota de la tabla 12: «recommended only up to "
              "2025 […] PKCS #1 v1.5».",
    },
    "exp.reading.13": {
        "en": "No SHA-1 anywhere",
        "es": "SHA-1 no figura en ninguna tabla",
    },
    "exp.reading.14": {
        "en": "AES: \"Use 256-bit keys for all classification levels.\"; SHA: \"Use SHA-384 for "
              "all classification levels.\"",
        "es": "AES: «Use 256-bit keys for all classification levels.»; SHA: «Use SHA-384 for all "
              "classification levels.»",
    },
    "exp.reading.15": {
        "en": "ECDH: \"Use Curve P-384 for all classification levels.\"; DH: \"Minimum 3072-bit "
              "modulus for all classification levels\"",
        "es": "ECDH: «Use Curve P-384 for all classification levels.»; DH: «Minimum 3072-bit "
              "modulus for all classification levels»",
    },
    "exp.reading.16": {
        "en": "ECDSA: \"Use Curve P-384\"; RSA: \"Minimum 3072-bit modulus\"; SHA: \"Use "
              "SHA-384\"",
        "es": "ECDSA: «Use Curve P-384»; RSA: «Minimum 3072-bit modulus»; SHA: «Use SHA-384»",
    },
    "exp.reading.17": {
        "en": "The CNSA 1.0 primitives are all 192-bit strength",
        "es": "Todas las primitivas de CNSA 1.0 tienen una fuerza de 192 bits",
    },
    "exp.reading.18": {
        "en": "\"Any connection negotiated to TLS version 1.2 or lower cannot be CNSA "
              "compliant.\"; \"CNSA TLS clients and CNSA TLS servers MUST NOT negotiate TLS "
              "versions prior to TLS 1.3 in a CNSA-compliant mode.\"",
        "es": "«Any connection negotiated to TLS version 1.2 or lower cannot be CNSA "
              "compliant.»; «CNSA TLS clients and CNSA TLS servers MUST NOT negotiate TLS "
              "versions prior to TLS 1.3 in a CNSA-compliant mode.»",
    },
    "exp.reading.19": {
        "en": "\"A CNSA TLS client or server MUST NOT include the \"early_data\" extension.\"",
        "es": "«A CNSA TLS client or server MUST NOT include the “early_data” extension.»",
    },
    "exp.reading.20": {
        "en": "\"CNSA requires the use of SHA-384 [SHS] for the HMAC-based Key Derivation "
              "Function (HKDF) in TLS 1.3.\"; Table IV: AES \"Use 256-bit keys for all "
              "classification levels.\", CRYSTALS-Kyber and CRYSTALS-Dilithium \"Use Level V "
              "parameters for all classification levels.\"",
        "es": "«CNSA requires the use of SHA-384 [SHS] for the HMAC-based Key Derivation "
              "Function (HKDF) in TLS 1.3.»; tabla IV: AES, «Use 256-bit keys for all "
              "classification levels.»; CRYSTALS-Kyber y CRYSTALS-Dilithium, «Use Level V "
              "parameters for all classification levels.»",
    },
    "exp.reading.21": {
        "en": "Tabla 4-1 R rows: the eight ECDHE AEAD suites (GCM/CCM/ChaCha20); Tabla 4-2: all "
              "five TLS 1.3 suites (all R). ¶67: \"Las cinco (5) cipher suites actuales para TLS "
              "1.3 están autorizadas para uso recomendado.\"",
        "es": "Filas R de la tabla 4-1: las ocho suites ECDHE AEAD (GCM/CCM/ChaCha20); tabla "
              "4-2: las cinco suites de TLS 1.3 (todas R). ¶67: «Las cinco (5) cipher suites "
              "actuales para TLS 1.3 están autorizadas para uso recomendado.»",
    },
    "exp.reading.22": {
        "en": "L category: \"para estos mecanismos se define el periodo de validez hasta 2025 "
              "(31 de [diciembre])\" — window closed",
        "es": "Categoría L: «para estos mecanismos se define el periodo de validez hasta 2025 "
              "(31 de [diciembre])»; ese plazo ya ha vencido",
    },
    "exp.reading.23": {
        "en": "R = \"una fortaleza […] de 128 bits o más\"",
        "es": "Categoría R: «una fortaleza […] de 128 bits o más»",
    },
    "exp.reading.24": {
        "en": "R curves: BrainpoolP256r1, NIST P-256/secp256r1 and up",
        "es": "Curvas R: BrainpoolP256r1, NIST P-256/secp256r1 y superiores",
    },
    "exp.reading.25": {
        "en": "800-38D: \"GCM is a mode of operation of the AES algorithm\" (approved AEAD); "
              "AES-CBC/CCM are approved AES modes; HMAC-SHA-1 approved for MAC. ChaCha20 has no "
              "NIST approval → excluded.",
        "es": "800-38D: «GCM is a mode of operation of the AES algorithm» (AEAD aprobado); "
              "AES-CBC y AES-CCM son modos de AES aprobados; HMAC-SHA-1 está aprobado para MAC. "
              "ChaCha20 no tiene la aprobación del NIST → excluido.",
    },
    "exp.reading.26": {
        "en": "Table 24 approves P-224/256/384/521; Table 26 approves ffdhe2048\u20138192 "
              "(RFC 7919). x25519/x448 (RFC 7748) not in 800-56A → excluded.",
        "es": "La tabla 24 aprueba P-224/256/384/521; la tabla 26 aprueba ffdhe2048-8192 (RFC "
              "7919). x25519 y x448 (RFC 7748) no figuran en 800-56A → excluidos.",
    },
    "exp.reading.27": {
        "en": "\"Three techniques are approved. (1) […] RSA […] (2) […] ECDSA […] (3) […] "
              "EdDSA\". DSA: \"no longer approved […] for digital signature generation.\" "
              "SHA-1/MD5 sigs not approved.",
        "es": "«Three techniques are approved. (1) […] RSA […] (2) […] ECDSA […] (3) […] EdDSA». "
              "DSA: «no longer approved […] for digital signature generation.» Las firmas con "
              "SHA-1 o MD5 no están aprobadas.",
    },
    "exp.reading.28": {
        "en": "Consistent with 800-131A ≥112-bit",
        "es": "Coherente con el mínimo de 112 bits de 800-131A",
    },
    "exp.reading.29": {
        "en": "Item b): \"establishing the type, strength and quality of the cryptographic "
              "algorithms required\"; item f): \"cryptographic algorithms, cipher strength […] "
              "approved or required for use in the organization\"",
        "es": "Apartado b): «establishing the type, strength and quality of the cryptographic "
              "algorithms required»; apartado f): «cryptographic algorithms, cipher strength […] "
              "approved or required for use in the organization»",
    },
    "exp.reading.30": {
        "en": "3 TLS 1.3 suites + ECDHE/DHE AES_128/256_GCM and CHACHA20_POLY1305 (the full "
              "ciphers.iana list)",
        "es": "Las 3 suites de TLS 1.3 más ECDHE/DHE AES_128/256_GCM y CHACHA20_POLY1305 (la "
              "lista ciphers.iana completa)",
    },
    "exp.reading.31": {
        "en": "[\"sha256WithRSAEncryption\",\"ecdsa-with-SHA256\",\"ecdsa-with-SHA384\","
              "\"ecdsa-with-SHA512\"] (no SHA-1)",
        "es": "«[\"sha256WithRSAEncryption\",\"ecdsa-with-SHA256\",\"ecdsa-with-SHA384\","
              "\"ecdsa-with-SHA512\"]» (sin SHA-1)",
    },
    "exp.reading.32": {
        "en": "[\"TLS_AES_128_GCM_SHA256\",\"TLS_AES_256_GCM_SHA384\","
              "\"TLS_CHACHA20_POLY1305_SHA256\"] (and ciphers.openssl/ciphers.iana are [])",
        "es": "«[\"TLS_AES_128_GCM_SHA256\",\"TLS_AES_256_GCM_SHA384\","
              "\"TLS_CHACHA20_POLY1305_SHA256\"]» (y ciphers.openssl y ciphers.iana son [])",
    },
    "exp.reading.33": {
        "en": "[\"ecdsa-with-SHA256\",\"ecdsa-with-SHA384\",\"ecdsa-with-SHA512\"] (no SHA-1)",
        "es": "«[\"ecdsa-with-SHA256\",\"ecdsa-with-SHA384\",\"ecdsa-with-SHA512\"]» (sin SHA-1)",
    },
    "exp.reading.34": {
        "en": "\"dh_param_size\": null; tls_curves names no finite-field group",
        "es": "«\"dh_param_size\": null»; tls_curves no nombra ningún grupo de campo finito",
    },
    "exp.reading.35": {
        "en": "Below-112-bit or non-approved algorithms",
        "es": "Algoritmos de menos de 112 bits o no aprobados",
    },
    "exp.reading.36": {
        "en": "SHA-1 disallowed only for signature *generation*; HMAC-SHA-1 (the sha1 MAC tag) "
              "remains acceptable",
        "es": "SHA-1 solo está prohibido para *generar* firmas; HMAC-SHA-1 (la etiqueta MAC "
              "sha1) sigue siendo aceptable",
    },
    "exp.reading.37": {
        "en": "A SHA-1 certificate signature is SHA-1 signature generation",
        "es": "Firmar un certificado con SHA-1 es generar una firma SHA-1",
    },
    "exp.reading.38": {
        "en": "\"These servers should not be configured to use TLS 1.1\" (government-only). "
              "FLAG: SHOULD-not, not SHALL-not — the stricter government audience.",
        "es": "«These servers should not be configured to use TLS 1.1» (solo para la "
              "Administración). Salvedad: es un «should not», no un «shall not»; se aplica el "
              "público más exigente, el de la Administración.",
    },
    "exp.reading.39": {
        "en": "\"The server shall be configured to only use cipher suites that are composed "
              "entirely of NIST-approved algorithms\" and \"Cipher suites that do not appear in "
              "this section […] shall not be used.\" (§3.3.1.1 lists AES-GCM/CCM/CBC only — no "
              "RC4/3DES/DES/export/NULL/anon/MD5.)",
        "es": "«The server shall be configured to only use cipher suites that are composed "
              "entirely of NIST-approved algorithms» y «Cipher suites that do not appear in this "
              "section […] shall not be used.» (§3.3.1.1 solo recoge AES-GCM/CCM/CBC: ni RC4, "
              "3DES, DES, exportación, NULL, anónimas ni MD5.)",
    },
    "exp.reading.40": {
        "en": "AES-CBC suites are listed as acceptable; fn 21 permits SHA-1 MAC for TLS 1.0/1.1",
        "es": "Las suites AES-CBC figuran como aceptables; la nota 21 permite MAC con SHA-1 en "
              "TLS 1.0/1.1",
    },
    "exp.reading.41": {
        "en": "Certificate signatures must \"offer at least 112 bits of security\"; SHA-1 "
              "signature generation is disallowed (the narrow TLS CertificateVerify exception "
              "aside, fn 21)",
        "es": "Las firmas de los certificados deben «offer at least 112 bits of security»; "
              "generar firmas SHA-1 está prohibido (salvo la estrecha excepción de "
              "CertificateVerify de TLS, nota 21)",
    },
    "exp.reading.42": {
        "en": "\"The server shall support the use of the following TLS extensions. 1. "
              "Renegotiation Indication […] 3. Extended Master Secret\"; \"The server shall "
              "support the use of this extension.\"",
        "es": "«The server shall support the use of the following TLS extensions. 1. "
              "Renegotiation Indication […] 3. Extended Master Secret»; «The server shall "
              "support the use of this extension.»",
    },
    "exp.reading.43": {
        "en": "\"Servers should not process early data received in the ClientHello message.\" "
              "FLAG: SHOULD, like tls1_1.",
        "es": "«Servers should not process early data received in the ClientHello message.» "
              "Salvedad: es un «should», como tls1_1.",
    },
    "exp.reading.44": {
        "en": "Same \"112-bits of effective key strength\" (RSA-2048 and P-224 are the 112-bit "
              "sizes)",
        "es": "La misma cláusula: «112-bits of effective key strength» (RSA-2048 y P-224 "
              "son los tamaños de 112 bits)",
    },
    "exp.reading.45": {
        "en": "\"SSL and early TLS must not be used as a security control to meet these "
              "requirements\" (early TLS = TLS 1.0)",
        "es": "«SSL and early TLS must not be used as a security control to meet these "
              "requirements» («early TLS» = TLS 1.0)",
    },
    "exp.reading.46": {
        "en": "\"The protocol in use supports only secure versions or configurations and does "
              "not support fallback to, or use of insecure versions\". FLAG: PCI names only "
              "\"SSL and early TLS\" (=TLS 1.0); TLS 1.1 is derived from the \"insecure "
              "versions\" clause + RFC 8996, not explicitly named.",
        "es": "«The protocol in use supports only secure versions or configurations and does not "
              "support fallback to, or use of insecure versions». Salvedad: PCI solo nombra «SSL "
              "and early TLS» (= TLS 1.0); TLS 1.1 se deduce de la cláusula «insecure versions» "
              "y del RFC 8996, no se nombra expresamente.",
    },
    "exp.reading.47": {
        "en": "Below-112-bit or non-approved algorithms are not \"strong cryptography\"; "
              "three-key TDEA lost NIST approval after 2023",
        "es": "Los algoritmos de menos de 112 bits o no aprobados no son «strong cryptography»; "
              "el TDEA de tres claves perdió la aprobación del NIST después de 2023",
    },
    "exp.reading.48": {
        "en": "\"Some protocol implementations (such as SSL, SSH v1.0, and early TLS) have known "
              "vulnerabilities\"; SHA-1 signatures are no longer industry-accepted",
        "es": "«Some protocol implementations (such as SSL, SSH v1.0, and early TLS) have known "
              "vulnerabilities»; las firmas SHA-1 ya no están aceptadas por el sector",
    },
    "exp.html.doc_title": {
        "en": "{tool} -- what this is", "es": "{tool} — qué es esto"},
    "exp.html.title": {
        "en": "What this is, and who says so", "es": "Qué es esto, y quién lo dice"},
    # -- the command line: description, groups, metavars, help, epilogue -------------------
    # The same shape as the sibling checkers: lower-case phrases without a closing full stop,
    # the options in groups, every metavar in the reader's language, and an epilogue with
    # examples, the target format and the exit codes. argparse formats these with %, so a
    # literal per cent sign is written %%.
    "cli.desc": {
        "en": (
            "Audit the security of mail servers: TLS/STARTTLS on SMTP, IMAP and POP3,\n"
            "the certificate, and the email security layer (SPF, DKIM, DMARC, DANE,\n"
            "MTA-STS, TLS-RPT).\n\n"
            "Reports an effective security strength in bits (NIST SP 800-57) and, with\n"
            "--profile, conformance against published standards: NIST, FIPS 140-3, CNSA,\n"
            "BSI, ENS, PCI DSS, ANSSI, ISO/IEC 27002 and Mozilla. See --list-profiles.\n\n"
            "Each service is classified against an editable policy file, so the lists can\n"
            "be kept current without touching the code. No mail is ever sent and no\n"
            "credentials are used; --active adds crafted probes that only belong on\n"
            "servers you are allowed to test.\n"
        ),
        "es": (
            "Audita la seguridad de servidores de correo: TLS/STARTTLS en SMTP, IMAP y\n"
            "POP3, el certificado y la capa de seguridad del correo (SPF, DKIM, DMARC,\n"
            "DANE, MTA-STS, TLS-RPT).\n\n"
            "Informa de una fuerza de seguridad efectiva en bits (NIST SP 800-57) y, con\n"
            "--profile, de la conformidad con normas publicadas: NIST, FIPS 140-3, CNSA,\n"
            "BSI, ENS, PCI DSS, ANSSI, ISO/IEC 27002 y Mozilla. Ver --list-profiles.\n\n"
            "Cada servicio se clasifica según un fichero de política editable, de modo que\n"
            "las listas se mantienen al día sin tocar el código. Nunca se envía correo ni\n"
            "se usan credenciales; --active añade sondas manipuladas que solo deben\n"
            "lanzarse contra servidores que tengas permiso para probar.\n"
        ),
    },
    "cli.epilog": {
        "en": (
            "examples:\n"
            "  %(prog)s example.com\n"
            "      Audit a mail domain: its MX hosts on port 25, plus SPF, DKIM, DMARC,\n"
            "      DANE, MTA-STS and TLS-RPT.\n\n"
            "  %(prog)s mx1.example.com:25 imap.example.com:993 [2001:db8::1]:587\n"
            "      Audit single services by host and port. IPv6 addresses need brackets\n"
            "      when a port is given.\n\n"
            "  %(prog)s example.com -p 25,465,587,993\n"
            "      Probe several ports on every MX host of the domain.\n\n"
            "  %(prog)s -f domains.txt --format json --format html -o reports/audit\n"
            "      Write reports/audit.json and reports/audit.html in the same run.\n\n"
            "  %(prog)s -f domains.txt --format json -o out.json --fail-on high -q\n"
            "      Typical CI usage: silent, machine readable, non-zero exit on a serious\n"
            "      finding.\n\n"
            "  %(prog)s --reanalyse out.json --format html -o today.html\n"
            "      Judge a stored report again with today's policy, without touching the\n"
            "      network.\n\n"
            "  %(prog)s --list-profiles\n"
            "      Show the standards a server can be measured against.\n\n"
            "  %(prog)s example.com --require-profile bsi-tr-02102-2 --fail-on high\n"
            "      Fail the run unless every service conforms to BSI TR-02102-2.\n\n"
            "target format:\n"
            "  A name without a port is a mail domain: its MX hosts are discovered and\n"
            "  scanned on the -p ports, and its policy (SPF, DMARC...) is read. host:port,\n"
            "  [IPv6]:port and a bare address are one service, probed directly. An email\n"
            "  address stands for its domain. In a file (-f), one target per line; '#'\n"
            "  starts a comment and anything after the target becomes its label:\n\n"
            "      # production\n"
            "      example.com              main domain\n"
            "      mx2.example.com:25       backup MX\n\n"
            "exit codes:\n"
            "  0  success            1  a gate was crossed (--fail-on, --require-profile,\n"
            "                           --fail-on-regression, --fail-on-insecure)\n"
            "  2  usage error        3  a target or service could not be scanned, or only\n"
            "                           in part (an incomplete scan)\n"
            "  130  interrupted (Ctrl+C)\n"
        ),
        "es": (
            "ejemplos:\n"
            "  %(prog)s example.com\n"
            "      Auditar un dominio de correo: sus MX en el puerto 25, además de SPF,\n"
            "      DKIM, DMARC, DANE, MTA-STS y TLS-RPT.\n\n"
            "  %(prog)s mx1.example.com:25 imap.example.com:993 [2001:db8::1]:587\n"
            "      Auditar servicios sueltos por host y puerto. Las IPv6 necesitan\n"
            "      corchetes si llevan puerto.\n\n"
            "  %(prog)s example.com -p 25,465,587,993\n"
            "      Sondear varios puertos en cada MX del dominio.\n\n"
            "  %(prog)s -f dominios.txt --format json --format html -o informes/auditoria\n"
            "      Escribir informes/auditoria.json e informes/auditoria.html en la misma\n"
            "      pasada.\n\n"
            "  %(prog)s -f dominios.txt --format json -o salida.json --fail-on high -q\n"
            "      Uso típico en CI: silencioso, legible por máquina, código distinto de\n"
            "      cero ante un hallazgo grave.\n\n"
            "  %(prog)s --reanalyse salida.json --format html -o hoy.html\n"
            "      Volver a juzgar un informe guardado con la política de hoy, sin tocar\n"
            "      la red.\n\n"
            "  %(prog)s --list-profiles\n"
            "      Mostrar las normas contra las que se puede medir un servidor.\n\n"
            "  %(prog)s example.com --require-profile bsi-tr-02102-2 --fail-on high\n"
            "      Hacer fallar la pasada salvo que cada servicio cumpla BSI TR-02102-2.\n\n"
            "formato de los objetivos:\n"
            "  Un nombre sin puerto es un dominio de correo: se descubren sus MX, se\n"
            "  escanean en los puertos de -p y se lee su política (SPF, DMARC...).\n"
            "  host:puerto, [IPv6]:puerto y una dirección suelta son un servicio, que se\n"
            "  sondea directamente. Una dirección de correo vale por su dominio. En un\n"
            "  fichero (-f), un objetivo por línea; '#' inicia un comentario y lo que va\n"
            "  después del objetivo es su etiqueta:\n\n"
            "      # producción\n"
            "      example.com              dominio principal\n"
            "      mx2.example.com:25       MX de respaldo\n\n"
            "códigos de salida:\n"
            "  0  éxito               1  se cruzó una puerta (--fail-on, --require-profile,\n"
            "                            --fail-on-regression, --fail-on-insecure)\n"
            "  2  error de uso        3  no se pudo escanear un objetivo o un servicio, o\n"
            "                            solo en parte (escaneo incompleto)\n"
            "  130  interrumpido (Ctrl+C)\n"
        ),
    },
    "cli.grp.sources": {"en": "target sources", "es": "orígenes de objetivos"},
    "cli.ap.usage": {"en": "usage: ", "es": "uso: "},
    "cli.ap.positionals": {"en": "positional arguments", "es": "argumentos posicionales"},
    "cli.ap.options": {"en": "options", "es": "opciones"},
    "cli.h.help": {"en": "show this help and exit", "es": "muestra esta ayuda y termina"},
    "cli.ap.error": {"en": "{prog}: error: {message}", "es": "{prog}: error: {message}"},
    "cli.ap.unrecognized": {
        "en": "unrecognized arguments: {a}", "es": "argumentos no reconocidos: {a}",
    },
    "cli.ap.required": {
        "en": "the following arguments are required: {a}",
        "es": "faltan estos argumentos obligatorios: {a}",
    },
    "cli.ap.one_value": {
        "en": "argument {a}: expected a value", "es": "argumento {a}: falta su valor",
    },
    "cli.ap.invalid_value": {
        "en": "argument {a}: invalid value: {b}", "es": "argumento {a}: valor no válido: {b}",
    },
    "cli.ap.invalid_choice": {
        "en": "argument {a}: invalid choice: {b} (choose from {c})",
        "es": "argumento {a}: opción no válida: {b} (elige entre {c})",
    },
    "cli.ap.no_value": {
        "en": "argument {a}: takes no value, got {b}",
        "es": "argumento {a}: no lleva valor, y se dio {b}",
    },
    "cli.ap.argument": {"en": "argument {a}: {b}", "es": "argumento {a}: {b}"},
    "cli.ap.ambiguous": {
        "en": "ambiguous option: {a} could be {b}", "es": "opción ambigua: {a} puede ser {b}",
    },
    "cli.grp.scanning": {"en": "scanning", "es": "escaneo"},
    "cli.grp.policy": {"en": "policy and catalogues", "es": "política y catálogos"},
    "cli.grp.output": {"en": "output", "es": "salida"},
    "cli.grp.behaviour": {"en": "exit behaviour", "es": "comportamiento de salida"},
    "cli.mv.target": {"en": "TARGET", "es": "OBJETIVO"},
    "cli.mv.lang": {"en": "LANG", "es": "IDIOMA"},
    "cli.mv.file": {"en": "FILE", "es": "FICHERO"},
    "cli.mv.ports": {"en": "PORTS", "es": "PUERTOS"},
    "cli.mv.seconds": {"en": "SECONDS", "es": "SEGUNDOS"},
    "cli.mv.n": {"en": "N", "es": "N"},
    "cli.mv.name": {"en": "NAME", "es": "NOMBRE"},
    "cli.mv.addr": {"en": "ADDR", "es": "DIRECCIÓN"},
    "cli.mv.dir": {"en": "DIR", "es": "DIR"},
    "cli.mv.id": {"en": "ID", "es": "ID"},
    "cli.mv.fmt": {"en": "FMT", "es": "FMT"},
    "cli.mv.path": {"en": "PATH", "es": "RUTA"},
    "cli.mv.days": {"en": "DAYS", "es": "DÍAS"},
    "cli.h.targets": {
        "en": "mail domains, email addresses or host[:port] services to audit (see the target "
              "format below)",
        "es": "dominios de correo, direcciones de correo o servicios host[:puerto] que auditar "
              "(ver el formato de los objetivos más abajo)",
    },
    "cli.h.wizard": {
        "en": "interactive mode: build the command by answering questions (targets, profiles, "
              "formats, scanning, trust, history...), show it, and run it (needs a terminal)",
        "es": "modo interactivo: construir la orden respondiendo preguntas (objetivos, "
              "normativas, formatos, escaneo, confianza, historial...), mostrarla y ejecutarla "
              "(necesita terminal)",
    },
    "cli.h.lang": {
        "en": "language of the interface and the reports: 'en' (default) or 'es'; a locale "
              "such as es_ES is accepted. Without it, the system language (LANG/LC_ALL) is "
              "used if it is Spanish, otherwise English",
        "es": "idioma de la interfaz y los informes: 'en' (por defecto) o 'es'; se acepta una "
              "variante como es_ES. Sin él se usa el idioma del sistema (LANG/LC_ALL) si es "
              "español, y si no, inglés",
    },
    "cli.h.version": {
        "en": "show the program version and exit",
        "es": "mostrar la versión del programa y terminar",
    },
    "cli.h.file": {
        "en": "read targets from FILE, one per line ('-' for standard input); repeatable",
        "es": "leer objetivos de FICHERO, uno por línea ('-' para la entrada estándar); "
              "repetible",
    },
    "cli.h.port": {
        "en": "ports to probe on each host, comma-separated, e.g. 25,465,587,993 "
              "(default: 25)",
        "es": "puertos que sondear en cada host, separados por comas, p. ej. 25,465,587,993 "
              "(por defecto: 25)",
    },
    "cli.h.timeout": {
        "en": "per-connection timeout in seconds (default: %(default)s)",
        "es": "tiempo de espera por conexión, en segundos (por defecto: %(default)s)",
    },
    "cli.h.concurrency": {
        "en": "scan up to N targets at once (default: %(default)s)",
        "es": "escanear hasta N objetivos a la vez (por defecto: %(default)s)",
    },
    "cli.h.retries": {
        "en": "attempts a service gets before it is reported as unreachable (default: "
              "%(default)s, i.e. no retry)",
        "es": "intentos que tiene un servicio antes de darlo por inalcanzable (por defecto: "
              "%(default)s, es decir, sin reintento)",
    },
    "cli.h.active": {
        "en": "send active, potentially disruptive probes (Heartbleed, CCS, ROBOT, "
              "renegotiation, Logjam, STARTTLS injection, open relay, VRFY/EXPN); only "
              "against servers you are allowed to test",
        "es": "enviar sondas activas y potencialmente disruptivas (Heartbleed, CCS, ROBOT, "
              "renegociación, Logjam, inyección STARTTLS, relé abierto, VRFY/EXPN); solo contra "
              "servidores que tengas permiso para probar",
    },
    "cli.h.sni": {
        "en": "send NAME in the TLS SNI extension, to audit an address by IP with the name "
              "the server expects",
        "es": "enviar NOMBRE en la extensión SNI de TLS, para auditar una dirección por IP con "
              "el nombre que el servidor espera",
    },
    "cli.h.ca_bundle": {
        "en": "validate the certificate chain against this CA bundle (PEM) instead of the "
              "system trust store",
        "es": "validar la cadena del certificado contra este bundle de CA (PEM) en vez del "
              "almacén de confianza del sistema",
    },
    "cli.h.no_trust": {
        "en": "do not evaluate certificate trust against any store (enumerate the "
              "cryptography only)",
        "es": "no evaluar la confianza del certificado contra ningún almacén (solo enumerar la "
              "criptografía)",
    },
    "cli.h.dns_server": {
        "en": "resolver for every lookup of the scan (MX, SPF, DKIM, DMARC, TLSA, DNSSEC and "
              "the addresses connected to) instead of the system one, and instead of the "
              "walk from the root servers for DNSSEC; repeatable",
        "es": "resolutor para todas las consultas del escaneo (MX, SPF, DKIM, DMARC, TLSA, "
              "DNSSEC y las direcciones a las que se conecta) en vez del del sistema, y en "
              "vez del recorrido desde los servidores raíz para DNSSEC; repetible",
    },
    "cli.h.config": {
        "en": "policy file with the classification and the scoring (default: ${env_var}, "
              "{paths}, then the bundled copy)",
        "es": "fichero de política con la clasificación y la puntuación (por defecto: "
              "${env_var}, {paths}, y luego la copia incorporada)",
    },
    "cli.h.export_policy": {
        "en": "write the effective policy to FILE and exit, so the lists can be edited: the "
              "--config one; without it, the one ${env_var} names; failing that, the first of "
              "{paths} that exists, or else the bundled one",
        "es": "escribir la política efectiva en FICHERO y terminar, para poder editar las "
              "listas: la de --config; sin él, la que indica ${env_var}; si tampoco, la "
              "primera de {paths} que exista o, si no, la incorporada",
    },
    "cli.h.show_policy": {
        "en": "print what the policy in use recognises, where it was read from and the "
              "search order, and exit",
        "es": "mostrar lo que reconoce la política en uso, de dónde se ha leído y el orden de "
              "búsqueda, y terminar",
    },
    "cli.h.plugin_dir": {
        "en": "also load detection plugins from DIR; repeatable. The directory must not be "
              "writable by group or others",
        "es": "cargar además plugins de detección desde DIR; repetible. El directorio no "
              "puede ser escribible por el grupo ni por otros",
    },
    "cli.h.list_plugins": {
        "en": "list the detection plugins that would load, and exit",
        "es": "listar los plugins de detección que se cargarían, y terminar",
    },
    "cli.h.list_vulnerabilities": {
        "en": "list the known vulnerabilities the tool reports -- the policy's and the ones "
              "the --active probes confirm -- and exit",
        "es": "listar las vulnerabilidades conocidas de las que informa la herramienta —las de "
              "la política y las que confirman las sondas de --active— y terminar",
    },
    "cli.h.list_profiles": {
        "en": "list the bundled conformance profiles with their editions, and exit",
        "es": "listar los perfiles de conformidad incluidos con sus ediciones, y terminar",
    },
    "cli.h.explain": {
        "en": "explain an identifier the tool knows -- an algorithm, a cipher suite, a "
              "finding, a vulnerability or a conformance profile -- and exit; repeatable. "
              "Needs no target and opens no connection",
        "es": "explicar un identificador que la herramienta conoce —un algoritmo, una suite "
              "de cifrado, un hallazgo, una vulnerabilidad o un perfil de conformidad— y "
              "terminar; repetible. No necesita objetivos ni abre ninguna conexión",
    },
    "cli.h.format": {
        "en": "output format: {formats}. 'txt' is accepted for text. Repeat or comma-separate "
              "for several, which then need -o (default: console)",
        "es": "formato de salida: {formats}. Se acepta 'txt' por text. Repite o separa por "
              "comas para varios, que entonces necesitan -o (por defecto: console)",
    },
    "cli.fmt.console": {"en": "the terminal report", "es": "el informe en la terminal"},
    "cli.fmt.text": {
        "en": "the same report as a plain file, with the suggested configuration",
        "es": "el mismo informe como fichero de texto, con la configuración sugerida",
    },
    "cli.fmt.html": {"en": "a shareable page", "es": "una página para compartir"},
    "cli.fmt.json": {
        "en": "everything, for programs and for --reanalyse/--compare",
        "es": "todo, para programas y para --reanalyse/--compare",
    },
    "cli.fmt.csv": {"en": "one row per service", "es": "una fila por servicio"},
    "cli.fmt.sarif": {
        "en": "findings for code-scanning tools", "es": "hallazgos para herramientas de "
        "análisis de código",
    },
    "cli.fmt.inventory": {
        "en": "a PCI DSS 12.3.3 cryptographic inventory",
        "es": "un inventario criptográfico PCI DSS 12.3.3",
    },
    "cli.fmt.openmetrics": {
        "en": "Prometheus exposition, for node_exporter's textfile collector",
        "es": "exposición Prometheus, para el colector de ficheros de texto de node_exporter",
    },
    "cli.h.output": {
        "en": "write the report to PATH instead of standard output ('-' is standard output). "
              "Each format appends its extension unless PATH already ends with it, so "
              "'-o report --format html' writes 'report.html'; with several formats PATH is "
              "the shared base name. console always stays on the screen",
        "es": "escribir el informe en RUTA en vez de en la salida estándar ('-' es la salida "
              "estándar). Cada formato añade su extensión salvo que RUTA ya termine en ella, "
              "así que '-o informe --format html' escribe 'informe.html'; con varios formatos "
              "RUTA es el nombre base compartido. console va siempre a la pantalla",
    },
    "cli.h.color": {
        "en": "colourise terminal output (default: %(default)s)",
        "es": "colorear la salida de la terminal (por defecto: %(default)s)",
    },
    "cli.h.no_color": {
        "en": "same as --color never",
        "es": "lo mismo que --color never",
    },
    "cli.h.summary_only": {
        "en": "print only the one-line summary per service, without the detail",
        "es": "mostrar solo el resumen de una línea por servicio, sin el detalle",
    },
    "cli.h.notes": {
        "en": "add the policy's per-algorithm explanations to the text report",
        "es": "añadir al informe de texto las explicaciones por algoritmo de la política",
    },
    "cli.h.no_config_suggestions": {
        "en": "leave out the suggested configuration, the DNS records and the remediation "
              "plan",
        "es": "omitir la configuración sugerida, los registros DNS y el plan de remediación",
    },
    "cli.h.expiry_window": {
        "en": "how many days ahead the expiry calendar looks (default: %(default)s). The "
              "section is always drawn: a window nothing falls inside says so",
        "es": "cuántos días mira hacia delante el calendario de caducidades (por defecto: "
              "%(default)s). La sección se dibuja siempre: una ventana en la que no cae nada "
              "lo dice",
    },
    "cli.h.quiet": {
        "en": "suppress progress messages and the 'Wrote' lines on standard error",
        "es": "silenciar los mensajes de progreso y las líneas «Escrito» en la salida de "
              "error estándar",
    },
    "cli.h.verbose": {
        "en": "print a line per service on standard error, with its grade, once the scan "
              "finishes",
        "es": "mostrar una línea por servicio en la salida de error estándar, con su nota, "
              "cuando termina el escaneo",
    },
    "cli.h.history": {
        "en": "append this scan to a history file, one line per service (JSON Lines); "
              "--history-report prints how the grades moved",
        "es": "añadir este escaneo a un fichero de histórico, una línea por servicio (JSON "
              "Lines); --history-report muestra cómo se movieron las notas",
    },
    "cli.h.history_report": {
        "en": "with --history, print each service's grade trend and how the estate moved "
              "across the recorded scans",
        "es": "con --history, mostrar la tendencia de nota de cada servicio y cómo se movió "
              "el parque en los escaneos registrados",
    },
    "cli.h.compare": {
        "en": "compare this scan against an earlier JSON report and show what changed: new "
              "and resolved findings and vulnerabilities, grade movement, algorithm and "
              "certificate changes",
        "es": "comparar este escaneo con un informe JSON anterior y mostrar qué cambió: "
              "hallazgos y vulnerabilidades nuevos y resueltos, movimiento de nota y cambios "
              "de algoritmos y de certificado",
    },
    "cli.h.reanalyse": {
        "en": "judge a stored JSON report again with today's policy, without scanning or "
              "touching the network; repeatable. Not combinable with targets, --file or "
              "--history",
        "es": "volver a juzgar un informe JSON guardado con la política de hoy, sin escanear "
              "ni tocar la red; repetible. No se combina con objetivos, --file ni --history",
    },
    "cli.h.fail_on_regression": {
        "en": "with --compare, exit 1 if any service or domain got worse; a new service "
              "with an insecure grade counts",
        "es": "con --compare, terminar con 1 si algún servicio o dominio empeoró; un "
              "servicio nuevo con nota insegura cuenta",
    },
    "cli.h.fail_on_insecure": {
        "en": "exit 1 if any scanned service graded insecure",
        "es": "terminar con 1 si algún servicio escaneado resultó inseguro",
    },
    "cli.h.profile": {
        "en": "evaluate each service against a conformance profile; repeatable or "
              "comma-separated. ID, ID@edition or 'all' for every bundled profile. Without "
              "it no profile is evaluated",
        "es": "evaluar cada servicio contra un perfil de conformidad; repetible o separado "
              "por comas. ID, ID@edición o «all» para todos los perfiles incluidos. Sin la "
              "opción no se evalúa ningún perfil",
    },
    "cli.h.require_profile": {
        "en": "require every service to conform to this profile and exit 1 if one does not; "
              "repeatable or comma-separated. Implies evaluating it, as --profile does",
        "es": "exigir que cada servicio cumpla este perfil y terminar con 1 si alguno no lo "
              "cumple; repetible o separado por comas. Implica evaluarlo, como --profile",
    },
    "cli.h.fail_on": {
        "en": "exit 1 if any finding or vulnerability at or above this severity is reported, "
              "the --active ones included (default: %(default)s)",
        "es": "terminar con 1 si se informa de algún hallazgo o vulnerabilidad de esta "
              "gravedad o superior, incluidas las de --active (por defecto: %(default)s)",
    },
    # -- what the CLI says when something is wrong (convergence additions) ---------------
    "cli.err.unknown_format": {
        "en": "error: unknown format '{name}'; choose from {valid}",
        "es": "error: formato desconocido «{name}»; elige entre {valid}",
    },
    "cli.err.output_required": {
        "en": "error: -o/--output is required when more than one --format is requested",
        "es": "error: -o/--output es obligatorio cuando se piden varios --format",
    },
    "cli.err.could_not_write": {
        "en": "error: could not write {destination}: {exc}",
        "es": "error: no se pudo escribir {destination}: {exc}",
    },
    "cli.err.bad_sni": {
        "en": "error: --sni is not a host name: longer than 253 characters, or with a label "
              "longer than 63",
        "es": "error: --sni no es un nombre de host: pasa de 253 caracteres, o una de sus "
              "partes de 63",
    },
    "cli.err.timeout": {
        "en": "-t must be a finite number greater than 0",
        "es": "-t debe ser un número finito mayor que 0",
    },
    "cli.err.timeout_max": {
        "en": "-t cannot exceed {max} seconds",
        "es": "-t no puede pasar de {max} segundos",
    },
    "cli.err.concurrency": {
        "en": "-c must be a whole number from 1 to 1000",
        "es": "-c tiene que ser un número entero de 1 a 1000",
    },
    "cli.err.retries": {
        "en": "-r must be a whole number from 0 to 10",
        "es": "-r tiene que ser un número entero de 0 a 10",
    },
    "cli.err.expiry_window": {
        "en": "--expiry-window must be a whole number from 0 to 36500",
        "es": "--expiry-window tiene que ser un número entero de 0 a 36500",
    },
    # -- why a file the user named could not be read or written (rule 59) -----
    "err.file.not_found": {"en": "does not exist", "es": "no existe"},
    "err.file.is_a_directory": {"en": "is a directory", "es": "es un directorio"},
    "err.file.not_a_directory": {"en": "part of the path is not a directory",
                                 "es": "una parte de la ruta no es un directorio"},
    "err.file.denied": {"en": "permission denied", "es": "permiso denegado"},
    "err.file.no_space": {"en": "no space left on the device",
                          "es": "no queda espacio en el dispositivo"},
    "err.file.read_only": {"en": "the file system is read-only",
                           "es": "el sistema de ficheros es de solo lectura"},
    "err.file.name_too_long": {"en": "the name is too long", "es": "el nombre es demasiado largo"},
    "err.file.loop": {"en": "too many levels of symbolic links",
                      "es": "demasiados niveles de enlaces simbólicos"},
    "err.file.not_json": {"en": "is not valid JSON (line {line}, column {column})",
                          "es": "no es JSON válido (línea {line}, columna {column})"},
    "err.file.not_text": {"en": "is not UTF-8 text", "es": "no es texto UTF-8"},
    "err.file.too_deep": {"en": "nests too many levels", "es": "anida demasiados niveles"},
    "err.file.not_object": {"en": "is not a JSON object", "es": "no es un objeto JSON"},
    "err.file.not_report": {"en": "does not look like a report of this tool",
                            "es": "no parece un informe de esta herramienta"},
    "err.file.expected": {"en": "the field '{field}' holds a value of a type that is not expected",
                          "es": "el campo '{field}' tiene un valor de un tipo que no se espera"},
    "err.file.number_too_long": {"en": "the number is too long",
                                 "es": "el número es demasiado largo"},
    "err.file.port": {"en": "{where}: port out of range", "es": "{where}: puerto fuera de rango"},
    "err.file.required": {"en": "{where}: required field is absent",
                          "es": "{where}: falta un campo obligatorio"},
    "err.file.other": {"en": "system error ({detail})", "es": "error del sistema ({detail})"},
    "err.file.unknown": {"en": "a system error that gives no reason",
                         "es": "un error del sistema que no da el motivo"},
    # -- why a plugin was not loaded (rule 59): the same words in the whole family ----------
    "plg.err.cannot_check": {
        "en": "cannot check whether {path} is safe: {reason}",
        "es": "no se puede comprobar si {path} es seguro: {reason}",
    },
    "plg.err.other_owner": {
        "en": "{path} is not safe: {entry} belongs to another user (uid {uid}), who could "
              "replace the code that runs as whoever runs the scan",
        "es": "{path} no es seguro: {entry} pertenece a otro usuario (uid {uid}), que podría "
              "cambiar el código que se ejecuta como quien lanza el escaneo",
    },
    "plg.err.writable": {
        "en": "{path} is not safe: {entry} is writable by group or others, so anyone in that "
              "group could run code as whoever runs the scan; fix it with 'chmod go-w {entry}'",
        "es": "{path} no es seguro: {entry} es escribible por el grupo u otros, así que "
              "cualquiera de ese grupo podría ejecutar código como quien lanza el escaneo; "
              "corrígelo con 'chmod go-w {entry}'",
    },
    "plg.err.not_a_file": {
        "en": "{path}: is not a file, so it is not a plugin",
        "es": "{path}: no es un fichero, así que no es un plugin",
    },
    "plg.err.import": {
        "en": "{path}: cannot be imported ({detail})",
        "es": "{path}: no se puede importar ({detail})",
    },
    "plg.err.missing_one": {"en": "{path}: missing {fields}", "es": "{path}: falta {fields}"},
    "plg.err.missing_many": {"en": "{path}: missing {fields}", "es": "{path}: faltan {fields}"},
    "plg.err.no_check": {
        "en": "{path}: has no {function} function",
        "es": "{path}: no tiene la función {function}",
    },
    "plg.err.severity": {
        "en": "{path}: {field} {value} is not one of {valid}",
        "es": "{path}: {field} {value} no es uno de {valid}",
    },
    "plg.err.kind": {
        "en": "{path}: {field} must be one of {valid}, not {value}",
        "es": "{path}: {field} debe ser uno de {valid}, no {value}",
    },
    "plg.err.duplicate_id": {
        "en": "{path}: id '{id}' is already defined by {previous}, so it was not loaded; two "
              "detections with one identifier cannot both be reported",
        "es": "{path}: el id '{id}' ya lo define {previous}, así que no se ha cargado; dos "
              "detecciones con un mismo identificador no pueden informarse a la vez",
    },
    # -- --compare: a baseline that cannot be read back ------------------------
    "cmp.err.unreadable": {"en": "cannot read the reference report {path}: {reason}",
                           "es": "no se puede leer el informe de referencia {path}: {reason}"},
    # -- --reanalyse: a stored report that cannot be read back ----------------
    "rean.err.unreadable": {
        "en": "cannot read the report to reanalyse {path}: {reason}",
        "es": "no se puede leer el informe a reanalizar {path}: {reason}",
    },
    "rean.err.timestamp": {
        "en": "{value} is not a valid date", "es": "{value} no es una fecha válida",
    },
    "rean.err.no_schema": {"en": "has no schema_version", "es": "no lleva schema_version"},
    "rean.err.schema": {
        "en": "unsupported schema_version {declared}",
        "es": "schema_version {declared} no admitida",
    },
    "rean.err.required": {
        "en": "required field is absent", "es": "falta un campo obligatorio",
    },
    "rean.err.not_enum": {
        "en": "{value} is not one of the values this field takes",
        "es": "{value} no es uno de los valores que admite este campo",
    },
    "rean.err.not_hex": {"en": "not hexadecimal", "es": "no es hexadecimal"},
    "cli.err.reanalyse_history": {
        "en": "error: --reanalyse observes nothing new, so it is not added to a --history: "
              "the series would show today a change nobody measured. Drop --history, or scan "
              "again to add to it.",
        "es": "error: --reanalyse no observa nada nuevo, así que no se añade a un --history: "
              "la serie mostraría hoy un cambio que nadie ha medido. Quita --history, o vuelve "
              "a escanear para añadir a la serie.",
    },
    "cli.err.export_exists": {
        "en": "error: {path} already exists; not overwriting it",
        "es": "error: {path} ya existe; no se sobrescribe",
    },
    "cli.warn.unknown_lang": {
        "en": "warning: unknown language '{lang}'; using English (available: {valid})",
        "es": "aviso: idioma desconocido «{lang}»; se usa el inglés (disponibles: {valid})",
    },
    "cli.warn.history_report_alone": {
        "en": "warning: --history-report needs --history; nothing to report",
        "es": "aviso: --history-report necesita --history; no hay nada que mostrar",
    },
    "cli.warn.output_console": {
        "en": "warning: -o has no effect on console, which always goes to the screen; add "
              "--format text (or another file format) to write a file",
        "es": "aviso: -o no afecta a console, que siempre va a la pantalla; añade --format "
              "text (u otro formato de fichero) para escribir un fichero",
    },
    "cli.wrote": {"en": "Wrote {path}", "es": "Escrito {path}"},
    "cli.export_wrote": {
        "en": "Wrote the policy to {path}",
        "es": "Política escrita en {path}",
    },
    "cli.export_hint": {
        "en": "Edit it, then use it with --config {path}, or set {var}={path} to make it the "
              "default.",
        "es": "Edítala y úsala con --config {path}, o define {var}={path} para que sea la de "
              "por defecto.",
    },
    "cli.compare.changes": {
        "en": "Changes since the baseline:",
        "es": "Cambios desde la línea base:",
    },
    "cli.compare.none": {
        "en": "No changes since the baseline.",
        "es": "Sin cambios desde la línea base.",
    },
    "cli.history.trend": {"en": "Grade history:", "es": "Histórico de notas:"},
    "cli.history.movement": {"en": "Estate movement:", "es": "Movimiento del parque:"},
    "err.history.cannot_write": {
        "en": "cannot write the history file {path}: {exc}",
        "es": "no se puede escribir el fichero de histórico {path}: {exc}",
    },
    "err.history.cannot_read": {
        "en": "cannot read the history file {path}: {exc}",
        "es": "no se puede leer el fichero de histórico {path}: {exc}",
    },
    # -- --list-profiles, --list-plugins, --list-vulnerabilities: cards, as ssh has ------
    "cli.lp.header": {
        "en": "{profiles} conformance profiles, {editions} editions in total. A bare name is "
              "the edition in force; name@edition asks for a particular one.",
        "es": "{profiles} perfiles de conformidad, {editions} ediciones en total. El nombre "
              "a secas es la edición en vigor; nombre@edición pide una concreta.",
    },
    "cli.lp.header_one": {
        "en": "1 conformance profile, {editions} editions in total. A bare name is the edition "
              "in force; name@edition asks for a particular one.",
        "es": "1 perfil de conformidad, {editions} ediciones en total. El nombre a secas es "
              "la edición en vigor; nombre@edición pide una concreta.",
    },
    "cli.lp.header_one_one": {
        "en": "1 conformance profile, 1 edition. A bare name is the edition in force; "
              "name@edition asks for a particular one.",
        "es": "1 perfil de conformidad, 1 edición. El nombre a secas es la edición en vigor; "
              "nombre@edición pide una concreta.",
    },
    "cli.lp.lbl_authority": {"en": "Authority", "es": "Autoridad"},
    "cli.lp.lbl_kind": {"en": "Kind", "es": "Tipo"},
    "cli.lp.lbl_edition": {"en": "Edition", "es": "Edición"},
    "cli.lp.lbl_reference": {"en": "Reference", "es": "Referencia"},
    "cli.lp.lbl_url": {"en": "URL", "es": "URL"},
    "cli.lp.lbl_editions": {"en": "Editions", "es": "Ediciones"},
    "cli.lp.lbl_minimum": {"en": "Minimum", "es": "Mínimo"},
    "cli.lp.lbl_summary": {"en": "Summary", "es": "Resumen"},
    "cli.lp.kind.algorithm-strength": {
        "en": "the algorithms each service offers",
        "es": "los algoritmos que ofrece cada servicio",
    },
    "cli.lp.kind.policy-conformance": {
        "en": "this tool's policy categories (the standard names no algorithms)",
        "es": "las categorías de la política de esta herramienta (la norma no nombra "
              "algoritmos)",
    },
    "cli.lp.kind.mail-conformance": {
        "en": "the domain's mail security (SPF, DKIM, DMARC, DANE, MTA-STS)",
        "es": "la seguridad del correo del dominio (SPF, DKIM, DMARC, DANE, MTA-STS)",
    },
    "cli.lp.in_force": {"en": "{selector} (in force)", "es": "{selector} (en vigor)"},
    "cli.lp.minimum_value": {
        "en": "{bits}-bit security strength", "es": "{bits} bits de fuerza de seguridad",
    },
    "cli.lp.footer": {
        "en": "Use --profile ID to evaluate some of them, and --require-profile ID to make a "
              "scan fail when a service does not conform.",
        "es": "Usa --profile ID para evaluar algunos, y --require-profile ID para que el "
              "escaneo falle cuando un servicio no cumpla.",
    },
    "cli.pl.loaded_one": {"en": "1 detection plugin loaded", "es": "1 plugin de detección cargado"},
    "cli.pl.loaded_many": {
        "en": "{n} detection plugins loaded", "es": "{n} plugins de detección cargados",
    },
    "cli.pl.lbl_from": {"en": "From", "es": "Desde"},
    "cli.pl.lbl_references": {"en": "References", "es": "Referencias"},
    "cli.pl.kind.vulnerability": {"en": "vulnerability", "es": "vulnerabilidad"},
    "cli.pl.kind.check": {"en": "check", "es": "comprobación"},
    "cli.pl.kind.fleet": {"en": "fleet check", "es": "comprobación de parque"},
    "cli.lv.header_one": {
        "en": "1 known vulnerability check in {source}",
        "es": "1 comprobación de vulnerabilidades conocidas en {source}",
    },
    "cli.lv.header_many": {
        "en": "{n} known vulnerability checks in {source}",
        "es": "{n} comprobaciones de vulnerabilidades conocidas en {source}",
    },
    "cli.lv.version_coverage": {
        "en": "The version-based checks ({products}) cover only the entries listed here, each "
              "checked against the advisory it cites; the list is not exhaustive, so a version "
              "that matches none of them is not thereby known to be safe.",
        "es": "Las comprobaciones por versión ({products}) cubren solo las entradas que se "
              "listan aquí, cada una comprobada con el aviso que cita; la lista no es "
              "exhaustiva, así que una versión que no coincide con ninguna no por eso se sabe "
              "segura.",
    },
    "cli.lv.active_header": {
        "en": "And {n} that only the crafted --active probes can confirm:",
        "es": "Y {n} que solo pueden confirmar las sondas manipuladas de --active:",
    },
    "cli.lv.plugin_header": {
        "en": "And {n} that the built-in plugins raise, by correlating what a service offers "
              "with its domain's policy:",
        "es": "Y {n} que levantan los plugins incluidos, cruzando lo que ofrece un servicio "
              "con la política de su dominio:",
    },
    "cli.lv.footer": {
        "en": "Adding a passive check is editing the 'vulnerabilities' list in the policy "
              "file; no code change is needed. Run --export-policy to get an editable copy.",
        "es": "Añadir una comprobación pasiva es editar la lista de vulnerabilidades del "
              "fichero de política; no hace falta tocar el código. Ejecuta --export-policy para "
              "obtener una copia editable.",
    },
    # -- --show-policy -------------------------------------------------------------------
    "pol.desc.name": {"en": "Policy: {name}", "es": "Política: {name}"},
    # after the bundled policy's name wherever it is shown, never in a file (R23-mail-12)
    "pol.default_label": {"en": "(default)", "es": "(por defecto)"},
    "pol.desc.source": {"en": "Source: {source}", "es": "Fuente: {source}"},
    "pol.desc.categories": {"en": "Categories: {items}", "es": "Categorías: {items}"},
    "pol.desc.weights": {"en": "Class weights: {items}", "es": "Pesos por clase: {items}"},
    "pol.desc.grades": {"en": "Grades: {ladder}", "es": "Notas: {ladder}"},
    "pol.desc.protocols": {
        "en": "Protocol versions ({n}): {items}", "es": "Versiones de protocolo ({n}): {items}",
    },
    "pol.desc.groups": {
        "en": "Key-exchange groups ({n}): {items}",
        "es": "Grupos de intercambio de claves ({n}): {items}",
    },
    "pol.desc.signatures": {
        "en": "Signature algorithms ({n}): {items}",
        "es": "Algoritmos de firma ({n}): {items}",
    },
    "pol.desc.cipher_tags": {
        "en": "Cipher-suite tags ({n}): {items}",
        "es": "Etiquetas de suites de cifrado ({n}): {items}",
    },
    "pol.desc.caps": {"en": "Grade caps ({n}): {items}", "es": "Topes de nota ({n}): {items}"},
    "pol.desc.vulnerabilities": {
        "en": "Vulnerabilities ({n}): {items}", "es": "Vulnerabilidades ({n}): {items}",
    },
    "pol.desc.search_order": {"en": "Search order:", "es": "Orden de búsqueda:"},
    "pol.desc.missing": {"en": "  (missing)", "es": "  (no existe)"},
    # -- active-probe evidence ------------------------------------------------------------
    # The probe modules write their evidence in English and know no translator; these say
    # the same sentence in every language, and the English text is EXACTLY what the probe
    # writes, so a recorded line is recognised (and said again) on a reanalysis too.
    "fnd.HEARTBLEED.evidence": {
        "en": "the server leaked {count} bytes", "es": "el servidor filtró {count} bytes",
    },
    "fnd.CCS-INJECTION.evidence": {
        "en": "an early ChangeCipherSpec held open",
        "es": "un ChangeCipherSpec prematuro mantuvo abierta la conexión",
    },
    "fnd.CCS-INJECTION.evidence_tolerated": {
        "en": "the server tolerated an early ChangeCipherSpec",
        "es": "el servidor toleró un ChangeCipherSpec prematuro",
    },
    "fnd.ROBOT.evidence": {
        "en": "the server tells valid from invalid PKCS#1 padding apart (a Bleichenbacher "
              "oracle)",
        "es": "el servidor distingue el relleno PKCS#1 válido del inválido (un oráculo de "
              "Bleichenbacher)",
    },
    "fnd.INSECURE-RENEGOTIATION.evidence": {
        "en": "the server began a new handshake (renegotiation accepted)",
        "es": "el servidor empezó una nueva negociación (renegociación aceptada)",
    },
    "fnd.STARTTLS-INJECTION.evidence": {
        "en": "the server executed a command injected before the TLS handshake, inside the "
              "TLS session",
        "es": "el servidor ejecutó, dentro de la sesión TLS, una orden inyectada antes de la "
              "negociación TLS",
    },
    "fnd.OPEN-RELAY.evidence": {
        "en": "accepted external->external relay (RCPT {code})",
        "es": "aceptó retransmitir de externo a externo (RCPT {code})",
    },
    # -- --format inventory: the PCI DSS 12.3.3 cryptographic inventory ------------------
    "inv.title": {
        "en": "Cryptographic inventory: mail", "es": "Inventario criptográfico: correo",
    },
    "inv.intro": {
        "en": "Evidence for PCI DSS v4.0.1 requirement 12.3.3 (inventory of the cryptographic "
              "cipher suites and protocols in use, reviewed at least every 12 months).",
        "es": "Evidencia para el requisito 12.3.3 de PCI DSS v4.0.1 (inventario de las suites "
              "de cifrado y los protocolos criptográficos en uso, revisado al menos cada 12 "
              "meses).",
    },
    "inv.h.field": {"en": "Field", "es": "Campo"},
    "inv.h.value": {"en": "Value", "es": "Valor"},
    "inv.f.scope": {"en": "Scope", "es": "Alcance"},
    "inv.v.scope": {
        "en": "Mail services (SMTP, IMAP, POP3, ManageSieve) reachable from the scanning host",
        "es": "Servicios de correo (SMTP, IMAP, POP3, ManageSieve) accesibles desde el equipo "
              "que escanea",
    },
    "inv.f.inventoried": {"en": "Services inventoried", "es": "Servicios inventariados"},
    "inv.f.target_errors": {"en": "Targets not scanned whole",
                            "es": "Objetivos sin escanear del todo"},
    "inv.target_errors": {"en": "Targets not scanned whole",
                          "es": "Objetivos sin escanear del todo"},
    "inv.target_errors_intro": {
        "en": "These targets could not be scanned whole: what the error left out (exchangers, "
              "services, domain checks) is absent from every list below, and an absence there is "
              "not \"not offered\".",
        "es": "Estos objetivos no se pudieron escanear del todo: lo que el error dejó fuera "
              "(intercambiadores, servicios, comprobaciones del dominio) falta en todas las "
              "listas de abajo, y que falte ahí no es «no lo ofrece».",
    },
    "inv.h.target": {"en": "Target", "es": "Objetivo"},
    "inv.f.incomplete": {
        "en": "Services scanned only in part", "es": "Servicios incompletos",
    },
    "inv.f.unreachable": {"en": "Services unreachable", "es": "Servicios inaccesibles"},
    "inv.partial": {"en": "Services scanned only in part", "es": "Servicios medidos en parte"},
    "inv.partial_intro": {
        "en": "These services answered, but part of what they offer could not be measured "
              "(SCAN-INCOMPLETE; the reason is given beside each item). They are "
              "not counted as inventoried: what was not measured is absent from this "
              "inventory, and needs a complete scan before this evidence covers them.",
        "es": "Estos servicios respondieron, pero parte de lo que ofrecen no se pudo medir "
              "(SCAN-INCOMPLETE; el motivo va junto a cada cosa). No "
              "cuentan como inventariados: lo que no se midió no consta en este inventario, y "
              "hace falta un escaneo completo para que esta evidencia los cubra.",
    },
    "inv.h.unmeasured": {"en": "Not measured", "es": "Sin medir"},
    "inv.partial_note": {
        "en": "Scan incomplete on {services}: what was not measured there does not appear "
              "below, so an algorithm missing from this section is not proven absent.",
        "es": "Escaneo incompleto en {services}: lo que no se midió ahí no consta abajo, así "
              "que un algoritmo que falte en esta sección no está probado que no se ofrezca.",
    },
    "inv.f.compiled": {"en": "Compiled", "es": "Elaborado"},
    "inv.f.method": {"en": "Method", "es": "Método"},
    "inv.v.method": {
        "en": "Automated TLS/STARTTLS negotiation; no credentials used and no mail sent",
        "es": "Negociación TLS/STARTTLS automatizada; sin credenciales y sin enviar correo",
    },
    "inv.f.tool": {"en": "Tool", "es": "Herramienta"},
    "inv.f.policy": {"en": "Policy", "es": "Política"},
    "inv.f.review": {"en": "Next review due", "es": "Próxima revisión"},
    "inv.v.review": {
        "en": "Within 12 months of the date above",
        "es": "Antes de 12 meses desde la fecha de arriba",
    },
    "inv.exclusions": {"en": "Scope exclusions", "es": "Exclusiones del alcance"},
    "inv.exclusions_intro": {
        "en": "These services were in scope and could not be inventoried. Each one is a gap "
              "in this evidence and needs either a successful scan or a documented reason for "
              "being out of scope.",
        "es": "Estos servicios estaban en el alcance y no se pudieron inventariar. Cada uno es "
              "un hueco en esta evidencia y necesita un escaneo correcto o un motivo "
              "documentado para quedar fuera del alcance.",
    },
    "inv.no_answer": {"en": "nothing answered", "es": "no respondió nada"},
    "inv.h.service": {"en": "Service", "es": "Servicio"},
    "inv.h.protocol": {"en": "Protocol", "es": "Protocolo"},
    "inv.h.why": {
        "en": "Why it could not be inventoried", "es": "Por qué no se pudo inventariar",
    },
    "inv.s1": {"en": "Systems in scope", "es": "Sistemas en el alcance"},
    "inv.s1_intro": {
        "en": "The services this inventory covers, and the implementation each one announced. "
              "The implementation matters as much as the algorithm list: it determines what "
              "can be offered at all, and it is what has to be upgraded when an algorithm "
              "loses its standing.",
        "es": "Los servicios que cubre este inventario y la implementación que anunció cada "
              "uno. La implementación importa tanto como la lista de algoritmos: determina qué "
              "se puede ofrecer, y es lo que hay que actualizar cuando un algoritmo pierde su "
              "consideración.",
    },
    "inv.h.implementation": {"en": "Implementation", "es": "Implementación"},
    "inv.h.grade": {"en": "Grade", "es": "Nota"},
    "inv.h.pq": {"en": "Post-quantum", "es": "Poscuántico"},
    "inv.unknown": {"en": "Not announced", "es": "No anunciada"},
    "inv.yes": {"en": "Yes", "es": "Sí"},
    "inv.no": {"en": "No", "es": "No"},
    "inv.s2": {
        "en": "Cipher suites and protocols in use",
        "es": "Suites de cifrado y protocolos en uso",
    },
    "inv.s2_intro": {
        "en": "Everything each service offers, its purpose, and its standing under the policy "
              "above. An algorithm appears once, with the services that offer it.",
        "es": "Todo lo que ofrece cada servicio, para qué sirve y cómo lo considera la "
              "política de arriba. Cada algoritmo aparece una vez, con los servicios que lo "
              "ofrecen.",
    },
    "inv.nothing": {
        "en": "No service could be inventoried; there is nothing to report.",
        "es": "No se pudo inventariar ningún servicio; no hay nada de lo que informar.",
    },
    "inv.nothing_measured": {
        "en": "No cryptographic algorithm was measured on the services in scope.",
        "es": "No se midió ningún algoritmo criptográfico en los servicios del alcance.",
    },
    "inv.purpose.protocol": {
        "en": "Transport security: the TLS versions a client can negotiate.",
        "es": "Seguridad del transporte: las versiones de TLS que puede negociar un cliente.",
    },
    "inv.purpose.cipher": {
        "en": "Confidentiality and integrity: encrypt and authenticate the session traffic.",
        "es": "Confidencialidad e integridad: cifran y autentican el tráfico de la sesión.",
    },
    "inv.purpose.group": {
        "en": "Key establishment: agree the session keys.",
        "es": "Establecimiento de claves: acuerdan las claves de la sesión.",
    },
    "inv.purpose.signature": {
        "en": "Server authentication: sign the handshake with the certificate's key.",
        "es": "Autenticación del servidor: firman la negociación con la clave del certificado.",
    },
    "inv.purpose.certificate": {
        "en": "The key and signature that identify each service, and when they expire.",
        "es": "La clave y la firma que identifican a cada servicio, y cuándo caducan.",
    },
    "inv.h.algorithm": {"en": "Algorithm", "es": "Algoritmo"},
    "inv.h.standing": {"en": "Standing", "es": "Consideración"},
    "inv.h.where": {"en": "Where used", "es": "Dónde se usa"},
    "inv.h.key": {"en": "Key", "es": "Clave"},
    "inv.h.signature": {"en": "Signature", "es": "Firma"},
    "inv.h.expires": {"en": "Expires", "es": "Caduca"},
    "inv.h.class": {"en": "Class", "es": "Clase"},
    "inv.h.reason": {"en": "Reason", "es": "Motivo"},
    "inv.where_only": {"en": "The only service", "es": "El único servicio"},
    "inv.where_all": {"en": "All {n} services", "es": "Los {n} servicios"},
    "inv.standing.recommended": {"en": "Approved", "es": "Aprobado"},
    "inv.standing.acceptable": {
        "en": "Permitted, migration recommended", "es": "Permitido, se recomienda migrar",
    },
    "inv.standing.weak": {"en": "Deprecated, replace", "es": "Obsoleto, sustituir"},
    "inv.standing.insecure": {"en": "Prohibited, remove", "es": "Prohibido, retirar"},
    "inv.standing.informational": {
        "en": "No security claim", "es": "Sin valor de seguridad",
    },
    "inv.standing.unknown": {
        "en": "Not in the policy, review by hand",
        "es": "No está en la política, revisar a mano",
    },
    "inv.post_quantum_mark": {"en": " (post-quantum)", "es": " (poscuántico)"},
    "inv.s3": {"en": "Algorithms requiring action", "es": "Algoritmos que requieren acción"},
    "inv.no_action": {
        "en": "No algorithm in use is deprecated or prohibited under this policy.",
        "es": "Ningún algoritmo en uso es obsoleto ni está prohibido según esta política.",
    },
    "inv.no_action_measured": {
        "en": "No algorithm measured is deprecated or prohibited under this policy; what was "
              "not measured is not covered by this statement.",
        "es": "Ningún algoritmo medido es obsoleto ni está prohibido según esta política; lo "
              "que no se midió no lo cubre esta afirmación.",
    },
    "inv.s4": {"en": "Post-quantum readiness", "es": "Preparación poscuántica"},
    "inv.s4_intro": {
        "en": "Store-now-decrypt-later means mail intercepted today can be read once a "
              "cryptographically relevant quantum computer exists. A service counts as ready "
              "when it offers a hybrid post-quantum key exchange in TLS 1.3.",
        "es": "«Guardar ahora, descifrar después»: el correo interceptado hoy podrá leerse "
              "cuando exista un ordenador cuántico criptográficamente relevante. Un servicio "
              "cuenta como preparado cuando ofrece un intercambio de claves híbrido "
              "poscuántico en TLS 1.3.",
    },
    "inv.pq_ready": {
        "en": "Ready: {n} of {total} {noun}", "es": "Preparados: {n} de {total} {noun}",
    },
    "inv.pq_not_ready": {
        "en": "Not ready: {n} of {total} {noun}",
        "es": "Sin preparar: {n} de {total} {noun}",
    },
    "inv.pq_unmeasured": {
        "en": "Not measured (scan incomplete): {n} of {total} {noun}",
        "es": "Sin medir (escaneo incompleto): {n} de {total} {noun}",
    },
    "inv.pq_ready_list": {"en": "Ready: {services}", "es": "Preparados: {services}"},
    "inv.s5": {"en": "Response strategy", "es": "Estrategia de respuesta"},
    "inv.s5_intro": {
        "en": "The documented plan for responding to changes in the standing of an algorithm.",
        "es": "El plan documentado para responder a los cambios en la consideración de un "
              "algoritmo.",
    },
    "inv.s5_steps": {
        "en": "1. The algorithm lists live in a single policy file, versioned with this tool. "
              "Changing an algorithm's standing is a change to that file, reviewed like any "
              "other change.\n"
              "2. Scans run automatically and fail the pipeline when a service offers "
              "something the policy prohibits, so a regression is caught when it is "
              "introduced rather than at the next annual review.\n"
              "3. Reports are compared against the previous scan, so an algorithm appearing or "
              "disappearing after a package upgrade is visible without reading the whole "
              "report.\n"
              "4. Hybrid post-quantum key exchange is deployed where the software supports "
              "it; the services that are not ready are counted above.",
        "es": "1. Las listas de algoritmos están en un único fichero de política, versionado "
              "junto a esta herramienta. Cambiar la consideración de un algoritmo es cambiar "
              "ese fichero, revisado como cualquier otro cambio.\n"
              "2. Los escaneos se ejecutan automáticamente y hacen fallar la canalización "
              "cuando un servicio ofrece algo que la política prohíbe, así que una regresión "
              "se detecta cuando se introduce y no en la siguiente revisión anual.\n"
              "3. Los informes se comparan con el escaneo anterior, así que un algoritmo que "
              "aparece o desaparece tras actualizar un paquete se ve sin leer todo el "
              "informe.\n"
              "4. El intercambio de claves híbrido poscuántico se despliega donde el software "
              "lo admite; los servicios sin preparar se cuentan arriba.",
    },
    "inv.outstanding": {
        "en": "Outstanding actions from this scan",
        "es": "Acciones pendientes de este escaneo",
    },
    "inv.h.action": {"en": "Action", "es": "Acción"},
    "inv.h.services": {"en": "Services", "es": "Servicios"},
    "inv.conformance": {"en": "Conformance by profile", "es": "Conformidad por normativa"},
    "inv.h.profile": {"en": "Profile", "es": "Normativa"},
    "inv.h.authority": {"en": "Authority", "es": "Autoridad"},
    "inv.h.conform": {"en": "pass", "es": "cumple"},
    "inv.h.fail": {"en": "fail", "es": "incumple"},
    "inv.h.not_assessed": {"en": "not assessed", "es": "sin evaluar"},
    "inv.not_met_by": {
        "en": "**{profile}**, fail: {services}",
        "es": "**{profile}**, incumple: {services}",
    },
    "inv.footer": {
        "en": "Generated by {tool}. This inventory records what the services offer, which is "
              "what a client can negotiate. It is not a statement about what any particular "
              "session used.",
        "es": "Generado por {tool}. Este inventario recoge lo que ofrecen los servicios, que "
              "es lo que un cliente puede negociar. No dice nada de lo que usó una sesión "
              "concreta.",
    },
    # -- conformance outcomes: why a profile failed, and what could not be judged --------
    # Built by compliance.py in the reader's language. The subject a violation names (a
    # suite, a group, a protocol id) is data and travels untranslated; these are the words
    # around it.
    "cmp.v.not_permitted": {"en": "not in the permitted set", "es": "no está entre los permitidos"},
    "cmp.v.disallowed": {"en": "explicitly disallowed", "es": "prohibido expresamente"},
    "cmp.v.disallowed_tags": {"en": "disallowed: {tags}", "es": "prohibido: {tags}"},
    "cmp.v.not_authorised": {
        "en": "not in the authorised set", "es": "no está entre los autorizados",
    },
    "cmp.v.not_a_group": {
        "en": "DHE parameters that are no Diffie-Hellman group (the shared secret is one of one or "
              "two values): below every size the profile requires",
        "es": "parámetros DHE que no forman un grupo de Diffie-Hellman (el secreto compartido es "
              "uno de uno o dos valores): por debajo de cualquier tamaño que exija el perfil",
    },
    "cmp.v.below_bits": {
        "en": "below the required {bits} bits", "es": "por debajo de los {bits} bits exigidos",
    },
    "cmp.v.sha1": {"en": "SHA-1 signature", "es": "firma SHA-1"},
    "cmp.v.cert_key": {"en": "certificate key not permitted (only {allowed})",
                       "es": "clave del certificado no permitida (solo {allowed})"},
    "cmp.v.cert_signature": {"en": "certificate signature not permitted (only {allowed})",
                             "es": "firma del certificado no permitida (solo {allowed})"},
    "cmp.v.revocation": {
        "en": "the certificate names neither a CRL distribution point nor an OCSP responder",
        "es": "el certificado no nombra ni un punto de distribución de CRL ni un respondedor "
              "OCSP",
    },
    "cmp.v.post_quantum": {
        "en": "no post-quantum key establishment: every group offered is classical, or there "
              "is no TLS 1.3",
        "es": "sin establecimiento de claves post-cuántico: todos los grupos ofrecidos son "
              "clásicos, o no hay TLS 1.3",
    },
    "cmp.v.early_data": {"en": "0-RTT early data offered", "es": "ofrece datos tempranos 0-RTT"},
    "cmp.v.client_renegotiation": {
        "en": "the server accepted a renegotiation the client initiated",
        "es": "el servidor aceptó una renegociación iniciada por el cliente",
    },
    "cmp.v.feature": {
        "en": "a mandatory TLS extension the server does not support",
        "es": "una extensión TLS obligatoria que el servidor no admite",
    },
    "cmp.v.ocsp": {
        "en": "the server did not staple an OCSP response",
        "es": "el servidor no grapó una respuesta OCSP",
    },
    "cmp.unv.nothing_scanned": {
        "en": "no target it applies to could be scanned",
        "es": "no se pudo escanear ningún objetivo al que se aplique",
    },
    "cmp.country.france": {"en": "France", "es": "Francia"},
    "cmp.country.germany": {"en": "Germany", "es": "Alemania"},
    "cmp.country.spain": {"en": "Spain", "es": "España"},
    "cmp.v.local_category": {
        "en": "classified {category} by the local policy",
        "es": "clasificado como {category} por la política local",
    },
    "cmp.v.spf": {
        "en": "an SPF record must be published", "es": "hay que publicar un registro SPF",
    },
    "cmp.v.spf_reject": {
        "en": "SPF must end in -all (hard fail)",
        "es": "SPF debe terminar en -all (rechazo estricto)",
    },
    "cmp.v.dkim": {
        "en": "a DKIM key must be published", "es": "hay que publicar una clave DKIM",
    },
    "cmp.v.dmarc": {
        "en": "a valid DMARC record (p=none/quarantine/reject) must be published",
        "es": "hay que publicar un registro DMARC válido (p=none/quarantine/reject)",
    },
    "cmp.v.dmarc_min": {
        "en": "DMARC policy must be at least {policy}",
        "es": "la política DMARC debe ser al menos {policy}",
    },
    "cmp.v.mta_sts": {
        "en": "an MTA-STS policy in enforce mode must be published",
        "es": "hay que publicar una política MTA-STS en modo enforce",
    },
    "cmp.v.tls_rpt": {
        "en": "a TLS-RPT record must be published", "es": "hay que publicar un registro TLS-RPT",
    },
    "cmp.v.dane": {
        "en": "a mail exchanger must publish an authenticated TLSA record",
        "es": "un intercambiador de correo debe publicar un registro TLSA autenticado",
    },
    "cmp.v.starttls": {
        "en": "every mail exchanger must offer STARTTLS or implicit TLS",
        "es": "todo intercambiador de correo debe ofrecer STARTTLS o TLS implícito",
    },
    "cmp.unv.unmeasured": {
        "en": "the scan could not measure {items}, which this profile's rules may depend on: "
              "not assessed, whatever the measured part shows",
        "es": "el escaneo no pudo medir {items}, de lo que pueden depender las reglas de este "
              "perfil: sin evaluar, muestre lo que muestre la parte medida",
    },
    "cmp.unv.lookup_failed": {
        "en": "{record}: the DNS lookup got no answer (a server failure or a timeout), so whether "
              "the record is published was not checked",
        "es": "{record}: la consulta DNS no obtuvo respuesta (un fallo del servidor o un plazo "
              "agotado), así que no se comprobó si el registro está publicado",
    },
    "cmp.unv.spf_include_failed": {
        "en": "SPF: the lookup of an include or redirect target got no answer (a temperror, RFC "
              "7208 5.2), so what the record decides was not checked",
        "es": "SPF: la consulta de un destino de include o redirect no obtuvo respuesta (un "
              "temperror, RFC 7208 §5.2), así que no se comprobó lo que decide el registro",
    },
    "cmp.unv.mx_lookup_failed": {
        "en": "MX: the lookup got no answer, so the exchangers are not known and what depends "
              "on them (STARTTLS, DANE, MTA-STS, TLS signalling, DNSSEC of the MX set) was not "
              "checked",
        "es": "MX: la consulta no obtuvo respuesta, así que no se conocen los intercambiadores y "
              "no se comprobó lo que depende de ellos (STARTTLS, DANE, MTA-STS, la señalización "
              "TLS, el DNSSEC del conjunto MX)",
    },
    "cmp.unv.starttls_unmeasured": {
        "en": "STARTTLS: these MX were not reached on port 25, so whether they offer it was "
              "not checked: {hosts}",
        "es": "STARTTLS: no se llegó a estos MX en el puerto 25, así que no se comprobó si lo "
              "ofrecen: {hosts}",
    },
    "cmp.v.tls_signaling": {
        "en": "DANE or enforced MTA-STS must be published",
        "es": "hay que publicar DANE o MTA-STS en modo enforce",
    },
    "cmp.v.dnssec": {
        "en": "the domain's zone must be DNSSEC-signed",
        "es": "la zona del dominio debe estar firmada con DNSSEC",
    },
    "cmp.s.key": {"en": "{kind} {bits}-bit", "es": "{kind} de {bits} bits"},
    "cmp.s.strength": {
        "en": "{bits}-bit effective security strength",
        "es": "fuerza de seguridad efectiva de {bits} bits",
    },
    "cmp.s.ocsp": {"en": "OCSP stapling", "es": "grapado OCSP"},
    "cmp.s.client_renegotiation": {
        "en": "client-initiated renegotiation", "es": "renegociación iniciada por el cliente"},
    "cmp.s.feature.encrypt_then_mac": {
        "en": "Encrypt-then-MAC (RFC 7366)", "es": "Encrypt-then-MAC (RFC 7366)"},
    "cmp.s.feature.secure_renegotiation": {
        "en": "secure renegotiation (RFC 5746)", "es": "la renegociación segura (RFC 5746)"},
    "cmp.s.feature.extended_master_secret": {
        "en": "the extended master secret (RFC 7627)",
        "es": "el secreto maestro extendido (RFC 7627)"},
    "cmp.s.revocation": {"en": "revocation status", "es": "estado de revocación"},
    "cmp.s.post_quantum": {"en": "post-quantum key establishment",
                           "es": "establecimiento de claves post-cuántico"},
    "cmp.s.early_data": {"en": "0-RTT early data", "es": "datos tempranos 0-RTT"},
    "cmp.s.permerror": {"en": "permerror", "es": "permerror"},
    "cmp.s.passes_all": {"en": "authorises every sender", "es": "autoriza a cualquier remitente"},
    "cmp.s.no_record": {"en": "no record", "es": "sin registro"},
    "cmp.s.no_all": {"en": "(none)all", "es": "(ninguno)all"},
    "cmp.s.dkim_unapproved": {
        "en": "no key that is not revoked and is RSA of at least {bits} bits",
        "es": "ninguna clave sin revocar y RSA de al menos {bits} bits",
    },
    "cmp.unv.dnssec": {
        "en": "DNSSEC could not be verified (DNSSEC-UNVERIFIED), so the DNSSEC requirement is "
              "not assessed",
        "es": "DNSSEC no se pudo verificar (DNSSEC-UNVERIFIED), así que el requisito de DNSSEC "
              "queda sin evaluar",
    },
    "cmp.s.none_found": {"en": "none found", "es": "no se encontró ninguna"},
    "cmp.s.no_valid_record": {"en": "no valid record", "es": "sin registro válido"},
    "cmp.s.not_enforced": {"en": "not enforced", "es": "sin aplicar"},
    "cmp.s.none": {"en": "none", "es": "ninguno"},
    "cmp.s.missing": {"en": "missing", "es": "ausente"},
    "cmp.s.unsigned": {"en": "unsigned", "es": "sin firmar"},
    "cmp.unv.mtasts_cert": {
        "en": "MTA-STS: the policy's HTTPS certificate was not checked (no trust store), and "
              "a sender discards a policy it cannot authenticate (RFC 8461 3.3), so it is not "
              "known whether it protects these MX: {hosts}",
        "es": "MTA-STS: no se comprobó el certificado HTTPS de la política (sin almacén de "
              "confianza), y un emisor descarta una política que no puede autenticar (RFC 8461 "
              "3.3), así que no se sabe si protege a estos MX: {hosts}",
    },
    "cmp.unv.mtasts_cert_unanswered": {
        "en": "MTA-STS: the policy's HTTPS certificate could not be checked (its retrieval, or "
              "that of an intermediate it needs, got no answer), and a sender discards a policy "
              "it cannot authenticate (RFC 8461 3.3), so it is not known whether it protects "
              "these MX: {hosts}",
        "es": "MTA-STS: no se pudo comprobar el certificado HTTPS de la política (su descarga, o "
              "la de un intermedio que necesita, no obtuvo respuesta), y un emisor descarta una "
              "política que no puede autenticar (RFC 8461 3.3), así que no se sabe si protege a "
              "estos MX: {hosts}",
    },
    "cmp.unv.dane_unmeasured": {
        "en": "DANE: these MX were not reached on port 25 and whether a DNSSEC-authenticated "
              "TLSA record protects them could not be established, so they were not checked: "
              "{hosts}",
        "es": "DANE: no se llegó a estos MX en el puerto 25 y no se pudo establecer si los "
              "protege un registro TLSA autenticado con DNSSEC, así que no se comprobaron: "
              "{hosts}",
    },
    "cmp.unv.tls_signaling_unmeasured": {
        "en": "TLS signalling: these MX were not reached on port 25, no authenticated "
              "MTA-STS policy covers them, and whether a DNSSEC-authenticated TLSA record does "
              "could not be established, so they were not checked: {hosts}",
        "es": "señalización TLS: no se llegó a estos MX en el puerto 25, ninguna política "
              "MTA-STS autenticada los cubre y no se pudo establecer si los protege un registro "
              "TLSA autenticado con DNSSEC, así que no se comprobaron: {hosts}",
    },
    "cmp.unv.dane_undetermined": {
        "en": "DANE: these MX answered, but their TLSA lookup got no answer or the DNSSEC of their "
              "TLSA records could not be validated, so whether DANE protects them was not "
              "checked: {hosts}",
        "es": "DANE: estos MX contestaron, pero su consulta TLSA no obtuvo respuesta o no se pudo "
              "validar el DNSSEC de sus registros TLSA, así que no se comprobó si DANE los "
              "protege: {hosts}",
    },
    "cmp.unv.tls_signaling_undetermined": {
        "en": "TLS signalling: these MX answered, but whether DANE or the domain's MTA-STS "
              "protects them could not be established (a TLSA or _mta-sts lookup without an "
              "answer, or TLSA records whose DNSSEC could not be validated), so they were not "
              "checked: {hosts}",
        "es": "señalización TLS: estos MX contestaron, pero no se pudo establecer si los protege "
              "DANE o la política MTA-STS del dominio (una consulta TLSA o _mta-sts sin "
              "respuesta, o registros TLSA cuyo DNSSEC no se pudo validar), así que no se "
              "comprobaron: {hosts}",
    },
    "cmp.unv.cert_signature": {
        "en": "the certificate's signature algorithm could not be read",
        "es": "no se pudo leer el algoritmo de firma del certificado",
    },
    "cmp.unv.post_quantum": {
        "en": "post-quantum key establishment (the groups could not be enumerated)",
        "es": "establecimiento de claves post-cuántico (no se pudieron enumerar los grupos)",
    },
    "cmp.unv.early_data": {
        "en": "0-RTT early data (not measured)",
        "es": "datos tempranos 0-RTT (sin medir)",
    },
    "cmp.unv.no_protocols": {
        "en": "no protocol versions were negotiated",
        "es": "no se negoció ninguna versión de protocolo",
    },
    "cmp.unv.cipher_suites": {
        "en": "requires specific cipher suites and none were observed",
        "es": "exige suites de cifrado concretas y no se observó ninguna",
    },
    "cmp.unv.groups": {
        "en": "requires specific key-exchange groups and none were observed",
        "es": "exige grupos de intercambio de claves concretos y no se observó ninguno",
    },
    "cmp.unv.signatures": {
        "en": "requires specific signature algorithms and none were observed",
        "es": "exige algoritmos de firma concretos y no se observó ninguno",
    },
    "cmp.unv.certificate": {
        "en": "requires certificate properties and no leaf certificate was captured",
        "es": "exige propiedades del certificado y no se capturó el certificado final",
    },
    "cmp.unv.rsa_size": {
        "en": "requires an RSA certificate key of at least {bits} bits and its size could not "
              "be established",
        "es": "exige una clave RSA en el certificado de al menos {bits} bits y no se pudo "
              "establecer su tamaño",
    },
    "cmp.unv.ec_size": {
        "en": "requires an EC certificate key of at least {bits} bits and its size could not "
              "be established",
        "es": "exige una clave EC en el certificado de al menos {bits} bits y no se pudo "
              "establecer su tamaño",
    },
    "cmp.unv.sha1": {
        "en": "forbids SHA-1 certificate signatures and the signature algorithm could not be "
              "established",
        "es": "prohíbe las firmas SHA-1 en el certificado y no se pudo establecer el algoritmo "
              "de firma",
    },
    "cmp.unv.strength": {
        "en": "requires at least {bits}-bit security strength and it could not be established",
        "es": "exige una fuerza de seguridad de al menos {bits} bits y no se pudo establecer",
    },
    "cmp.unv.ocsp": {
        "en": "requires OCSP stapling and it could not be determined",
        "es": "exige grapado OCSP y no se pudo determinar",
    },
    "cmp.unv.feature": {
        "en": "requires {feature} and whether the server supports it could not be determined",
        "es": "exige {feature} y no se pudo determinar si el servidor lo admite",
    },
    "cmp.unv.active_renegotiation": {
        "en": "requires the server to refuse a client-initiated renegotiation, which only the "
              "active probes (--active) ask, and they did not run",
        "es": "exige que el servidor rechace una renegociación iniciada por el cliente, que solo "
              "preguntan las sondas activas (--active), y no se lanzaron",
    },
    "cmp.unv.renegotiation_untested": {
        "en": "requires the server to refuse a client-initiated renegotiation, and the active "
              "probe that asks it could not complete a handshake with the server",
        "es": "exige que el servidor rechace la renegociación iniciada por el cliente, y la "
              "sonda activa que lo pregunta no pudo completar un saludo con el servidor",
    },
    "cmp.unv.active_revocation": {
        "en": "judges the certificate, whose revocation is only checked by the active probes "
              "(--active), which did not run",
        "es": "juzga el certificado, cuya revocación solo la comprueban las sondas activas "
              "(--active), que no se lanzaron",
    },
    "cmp.unv.local_policy": {
        "en": "measures against the local policy and nothing was assessed",
        "es": "mide contra la política local y no se evaluó nada",
    },
    "cmp.unv.not_a_domain": {
        "en": "not a domain scan: there is no mail policy layer to assess",
        "es": "no es un escaneo de dominio: no hay capa de política de correo que evaluar",
    },
    # -- the HTML report, served by the web front end ------------------------
    "rep.grade.at_most": {"en": "≤{grade}", "es": "≤{grade}"},
    "rep.notice.no_store": {
        "en": "Certificate trust: not evaluated. No CA store was found (no system bundle), so "
              "no chain was validated: a certificate that does not reach a trusted root -- "
              "which caps a grade at F -- could not be detected. The services are not fully "
              "measured: give a CA store with --ca-bundle.",
        "es": "Confianza de los certificados: sin evaluar. No se encontró ningún almacén de CA "
              "(no hay uno del sistema), así que ninguna cadena se validó: no se puede detectar "
              "un certificado que no llegue a una raíz de confianza —lo que deja la nota en "
              "F—. Los servicios no quedan medidos del todo: da un almacén con --ca-bundle.",
    },
    "rep.notice.no_trust": {
        "en": "Certificate trust: not evaluated. With --no-trust no chain was validated "
              "against a trust store, so a certificate that does not reach a trusted root -- "
              "which caps a grade at F -- was not detected: the grades do not include it.",
        "es": "Confianza de los certificados: sin evaluar. Con --no-trust ninguna cadena se "
              "validó contra un almacén de confianza, así que no se detecta un certificado que "
              "no llegue a una raíz de confianza —lo que deja la nota en F—: las notas no lo "
              "incluyen.",
    },
    "rep.notice.incomplete_one": {
        "en": "Incomplete scan: 1 service could not be measured in full (SCAN-INCOMPLETE); its "
              "verdict is at best unknown, its grade a ceiling (≤) and it is left out of the "
              "average score.",
        "es": "Escaneo incompleto: 1 servicio no se pudo medir entero (SCAN-INCOMPLETE); su "
              "veredicto es como mucho desconocido, su nota un techo (≤) y no entra en la "
              "puntuación media.",
    },
    "rep.notice.incomplete_many": {
        "en": "Incomplete scan: {n} services could not be measured in full (SCAN-INCOMPLETE); "
              "their verdict is at best unknown, their grade a ceiling (≤) and they are left "
              "out of the average score.",
        "es": "Escaneo incompleto: {n} servicios no se pudieron medir enteros "
              "(SCAN-INCOMPLETE); su veredicto es como mucho desconocido, su nota un techo (≤) "
              "y no entran en la puntuación media.",
    },
    "rep.notice.dnssec_unverified": {
        "en": "DNSSEC: could not be validated for {items} (DNSSEC-UNVERIFIED, DANE-UNVERIFIED); "
              "there it is called neither broken nor unsigned, and what rests on it (DANE, an "
              "authentic CAA) is not taken as proven.",
        "es": "DNSSEC: no se pudo validar en {items} (DNSSEC-UNVERIFIED, DANE-UNVERIFIED); ahí "
              "no se afirma ni «roto» ni «sin firmar», y lo que depende de él (DANE, una CAA "
              "auténtica) no se da por probado.",
    },
    "rep.notice.target_not_scanned": {
        "en": "Could not be scanned: {items}. Nothing of it was checked.",
        "es": "No se pudo escanear: {items}. No se ha comprobado nada de ello.",
    },
    "rep.notice.profiles_unassessed": {
        "en": "Standards not assessed on any target: {items} -- no target they apply to could "
              "be scanned.",
        "es": "Normativas sin evaluar en ningún objetivo: {items}; no se pudo escanear ningún "
              "objetivo al que se apliquen.",
    },
    "rep.notice.target_error": {
        "en": "Not scanned whole: {items}. What that left out (exchangers, services, domain "
              "checks) was not checked.",
        "es": "Sin escanear del todo: {items}. Lo que eso dejó fuera (intercambiadores, "
              "servicios, comprobaciones del dominio) no se ha comprobado.",
    },
    "rep.notice.probes_not_tested": {
        "en": "Active probes not tested -- {items}: they asked nothing, so what they look for "
              "was not checked and no profile rule that reads them is passed.",
        "es": "Sondas activas sin comprobar -- {items}: no preguntaron nada, así que lo que "
              "buscan no se ha comprobado y ninguna regla de perfil que las lea se da por "
              "cumplida.",
    },
    "rep.notice.tls_auth_unread": {
        "en": "SASL mechanisms inside TLS: not read on {items}; a weak mechanism announced "
              "only there (WEAK-SASL-MECHANISM) was not checked. The service detail says why.",
        "es": "Mecanismos SASL dentro de TLS: sin leer en {items}; un mecanismo débil que se "
              "anuncie solo ahí (WEAK-SASL-MECHANISM) no se ha comprobado. El detalle del "
              "servicio dice por qué.",
    },
    "rep.html.active_off_title": {
        "en": "Active probes: not run.",
        "es": "Sondas activas: no lanzadas.",
    },
    "rep.html.active_off_cli": {
        "en": (
            "Heartbleed, CCS injection, ROBOT, renegotiation, Logjam, STARTTLS "
            "injection, open relay, VRFY/EXPN and revocation were not checked: they are "
            "not assessed, which is not the same as passed. Scan again with --active, "
            "only against servers you may test, to check them."
        ),
        "es": (
            "Heartbleed, la inyección de CCS, ROBOT, la renegociación, Logjam, la "
            "inyección en STARTTLS, el relé abierto, VRFY/EXPN y la revocación no se "
            "han comprobado: quedan sin evaluar, que no es lo mismo que superadas. "
            "Vuelve a escanear con --active, solo contra servidores que puedas probar, "
            "para comprobarlas."
        ),
    },
    "rep.html.active_off_web": {
        "en": (
            "Heartbleed, CCS injection, ROBOT, renegotiation, Logjam, STARTTLS "
            "injection, open relay, VRFY/EXPN and revocation were not checked: they are "
            "not assessed, which is not the same as passed. On this web front end, tick "
            "«Run the active probes» in the advanced options, where whoever runs it "
            "allows them."
        ),
        "es": (
            "Heartbleed, la inyección de CCS, ROBOT, la renegociación, Logjam, la "
            "inyección en STARTTLS, el relé abierto, VRFY/EXPN y la revocación no se "
            "han comprobado: quedan sin evaluar, que no es lo mismo que superadas. En "
            "esta web, marca «Lanzar las sondas activas» en las opciones avanzadas, "
            "donde quien la administra lo permite."
        ),
    },
    "rep.html.conformance_not_evaluated_web": {
        "en": (
            "Standards conformance: not assessed. Pick one or more standards in the "
            "form (or «All standards») and scan again."
        ),
        "es": (
            "Conformidad con normativas: sin evaluar. Elige una o varias normativas en "
            "el formulario (o «Todas las normativas») y vuelve a escanear."
        ),
    },
    # -- the web front end: why a target could not be scanned (web.unreach.<reason>) --
    # -- the web front end: its refusals (web.err.<code>, the code is the API's) ----
    "web.err.body_not_object": {
        "en": "The request body must be a JSON object",
        "es": "El cuerpo de la petición tiene que ser un objeto JSON",
    },
    "web.err.bad_json": {
        "en": "The request body cannot be read: {detail}",
        "es": "No se puede leer el cuerpo de la petición: {detail}",
    },
    "web.err.not_a_list": {
        "en": "'{name}' must be a list of strings",
        "es": "'{name}' tiene que ser una lista de textos",
    },
    "web.err.list_too_long": {
        "en": "'{name}' has {n} entries; at most {cap} allowed",
        "es": "'{name}' tiene {n} elementos; se admiten {cap} como mucho",
    },
    "web.err.inventory_not_text": {
        "en": "'inventory' must be text",
        "es": "'inventory' tiene que ser texto",
    },
    "web.err.inventory_lines": {
        "en": "The inventory has more than {cap} lines",
        "es": "El inventario tiene más de {cap} líneas",
    },
    "web.err.nothing_to_scan": {
        "en": "Nothing to scan: give at least one target or an inventory",
        "es": "No hay nada que escanear: indica al menos un objetivo o un inventario",
    },
    "web.err.not_a_number": {
        "en": "'{name}' must be a number",
        "es": "'{name}' tiene que ser un número",
    },
    "web.err.out_of_range": {
        "en": "'{name}' must be between {low} and {high}",
        "es": "'{name}' tiene que estar entre {low} y {high}",
    },
    "web.err.not_whole": {
        "en": "'{name}' must be a whole number, or absent",
        "es": "'{name}' tiene que ser un número entero, o no venir",
    },
    "web.err.not_text": {
        "en": "'{name}' must be text",
        "es": "'{name}' tiene que ser texto",
    },
    "web.err.bad_ports": {
        "en": "'port' must be a port or a comma-separated list of ports: {detail}",
        "es": "'port' tiene que ser un puerto o una lista de puertos separados por comas: {detail}",
    },
    "web.err.bad_sni": {
        "en": "'sni' must be a host name (letters, digits, dots and hyphens, at most 253)",
        "es": "'sni' tiene que ser un nombre de host (letras, dígitos, puntos y guiones, "
              "253 como mucho)",
    },
    "web.err.bad_dns_server": {
        "en": "DNS server '{value}' is not an IPv4 address (the resolver queries port 53 "
              "of an address)",
        "es": "El servidor DNS '{value}' no es una dirección IPv4 (el resolvedor consulta el "
              "puerto 53 de una dirección)",
    },
    "web.err.active_not_allowed": {
        "en": "This deployment does not allow the active probes",
        "es": "Este despliegue no permite las sondas activas",
    },
    "web.err.bad_length": {
        "en": "Invalid Content-Length",
        "es": "Content-Length no válido",
    },
    "web.err.body_too_large": {
        "en": "Request body over {cap} bytes",
        "es": "El cuerpo de la petición pasa de {cap} bytes",
    },
    "web.err.private_target": {
        "en": "Target '{host}' resolves to a private or reserved address, which this "
              "deployment refuses to scan",
        "es": "El objetivo '{host}' resuelve a una dirección privada o reservada, y este "
              "despliegue no las escanea",
    },
    "web.err.private_dns": {
        "en": "DNS server '{host}' is a private or reserved address, which this deployment "
              "refuses to query",
        "es": "El servidor DNS '{host}' es una dirección privada o reservada, y este "
              "despliegue no las consulta",
    },
    "web.err.profiles": {
        "en": "The conformance profiles could not be loaded: {detail}",
        "es": "No se pudieron cargar las normativas: {detail}",
    },
    "cli.err.profiles": {
        "en": "Error: the conformance profiles could not be loaded: {exc}",
        "es": "Error: no se pudieron cargar las normativas: {exc}",
    },
    "web.err.unknown_profile": {
        "en": "Unknown profile '{id}'",
        "es": "Normativa desconocida: '{id}'",
    },
    "web.err.policy": {
        "en": "The policy could not be loaded: {detail}",
        "es": "No se pudo cargar la política: {detail}",
    },
    "web.err.inventory_stage": {
        "en": "Could not stage the inventory",
        "es": "No se pudo preparar el inventario",
    },
    "web.err.bad_targets": {
        "en": "Invalid targets: {detail}",
        "es": "Objetivos no válidos: {detail}",
    },
    "web.err.no_valid_target": {
        "en": "Nothing to scan: no valid target survived parsing",
        "es": "No hay nada que escanear: ningún objetivo es válido",
    },
    "web.err.too_many_targets": {
        "en": "More than {cap} targets in total",
        "es": "Más de {cap} objetivos en total",
    },
    "web.err.too_many_services": {
        "en": "The request asks for {n} services (targets by ports); at most {cap} allowed",
        "es": "La petición pide {n} servicios (objetivos por puertos); se admiten {cap} como mucho",
    },
    "web.err.busy": {
        "en": "{n} scans already running; try again shortly",
        "es": "Ya hay {n} escaneos en marcha; prueba de nuevo en un momento",
    },
    "web.err.no_capacity": {
        "en": "Could not start the scan; the server is out of capacity",
        "es": "No se pudo empezar el escaneo; el servidor no tiene capacidad",
    },
    "web.err.unknown_format": {
        "en": "Unknown format '{name}'; valid: {valid}",
        "es": "Formato desconocido: '{name}'; los válidos son: {valid}",
    },
    "web.err.not_found": {
        "en": "Not found",
        "es": "No existe",
    },
    "web.err.no_such_scan": {
        "en": "No such scan (the server keeps only the last {n})",
        "es": "Ese escaneo no existe (el servidor guarda solo los últimos {n})",
    },
    "web.err.not_ready": {
        "en": "Scan is {status}; no report yet",
        "es": "El escaneo está en estado {status}; aún no hay informe",
    },
    "web.err.unauthorised": {
        "en": "Missing or wrong X-Auth-Token",
        "es": "Falta X-Auth-Token o no es el correcto",
    },
    "web.err.scan_failed": {
        "en": "The scan failed: {detail}",
        "es": "El escaneo falló: {detail}",
    },
    # -- the web front end: the synthetic «all» profile and what each format is ----
    "web.profile.all_name": {
        "en": "every standard this tool ships",
        "es": "todas las normativas que trae la herramienta",
    },
    "web.fmt.console": {
        "en": "The report as the terminal shows it, as plain text.",
        "es": "El informe tal como sale en el terminal, en texto plano.",
    },
    "web.fmt.text": {
        "en": "A plain-text document with the suggested configuration and DNS records: to "
              "work from or archive.",
        "es": "Un documento de texto con la configuración y los registros DNS sugeridos: "
              "para trabajar con él o archivarlo.",
    },
    "web.fmt.html": {
        "en": "The report shown on this page, as a self-contained file.",
        "es": "El informe que ves en esta página, en un fichero autocontenido.",
    },
    "web.fmt.json": {
        "en": "Everything observed and judged, for programs, --reanalyse and --compare.",
        "es": "Todo lo observado y valorado, para programas, --reanalyse y --compare.",
    },
    "web.fmt.csv": {
        "en": "One row per finding of each domain and service, for a spreadsheet.",
        "es": "Una fila por hallazgo de cada dominio y servicio, para una hoja de cálculo.",
    },
    "web.fmt.sarif": {
        "en": "SARIF 2.1.0 findings, for code-scanning dashboards and CI.",
        "es": "Hallazgos en SARIF 2.1.0, para paneles de análisis y CI.",
    },
    "web.fmt.inventory": {
        "en": "Inventory of the cryptography in use (PCI DSS 12.3.3), in Markdown.",
        "es": "Inventario de la criptografía en uso (PCI DSS 12.3.3), en Markdown.",
    },
    "web.fmt.openmetrics": {
        "en": "Metrics in OpenMetrics text, for Prometheus.",
        "es": "Métricas en texto OpenMetrics, para Prometheus.",
    },
}
