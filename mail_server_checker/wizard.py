"""Interactive wizard: build a command line by answering questions.

The wizard never scans anything itself. It assembles the exact ``argv`` a normal
invocation would take, prints it back as a copy-pasteable command, and hands it to
:func:`mail_server_checker.cli.main` to run -- so what it shows and what it runs are
the same thing by construction, and the printed command can be saved and re-run
later without the wizard.

``ask`` and ``emit`` are injected so the whole flow is testable without a terminal:
``ask(prompt)`` returns a line of input, ``emit(line)`` writes a line of output.
``t`` is a :class:`mail_server_checker.i18n.Translator`, so every string comes out
in the chosen language.
"""

from __future__ import annotations

import shlex
from typing import Callable, List, Optional, Sequence

from .i18n import Translator

Ask = Callable[[str], str]
Emit = Callable[[str], None]

#: Accepted inputs, language-independent so either language's user is understood.
_YES = frozenset({"s", "si", "sí", "y", "yes"})
_NO = frozenset({"n", "no"})
_ALL = frozenset({"a", "all", "todas", "*"})
_NONE = frozenset({"n", "none", "ninguna"})

_DEFAULT_TIMEOUT = 6
_DEFAULT_CONCURRENCY = 1


def _ask_text(ask: Ask, prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    raw = ask(f"{prompt}{suffix}: ").strip()
    return raw if raw else default


def _ask_yes_no(ask: Ask, emit: Emit, t: Translator, prompt: str, default: bool = False) -> bool:
    hint = t("ui.yes_no_default_yes") if default else t("ui.yes_no_default_no")
    while True:
        raw = ask(f"{prompt} [{hint}]: ").strip().lower()
        if not raw:
            return default
        if raw in _YES:
            return True
        if raw in _NO:
            return False
        emit(t("ui.yes_no_retry"))


def _ask_int(ask: Ask, emit: Emit, t: Translator, prompt: str, default: int) -> int:
    while True:
        raw = ask(f"{prompt} [{default}]: ").strip()
        if not raw:
            return default
        try:
            return int(raw)
        except ValueError:
            emit(t("ui.int_retry"))


def _ask_multi(
    ask: Ask, emit: Emit, t: Translator, prompt: str, options: Sequence[str],
    *, default_all: bool = False,
) -> List[str]:
    """Multi-select with all/none. Returns the chosen subset (order preserved).

    An empty answer means every option when ``default_all`` (the common "evaluate
    all" case), or none otherwise."""
    emit(prompt)
    for index, option in enumerate(options, 1):
        emit(f"  {index}) {option}")
    default_label = t("ui.default_label_all") if default_all else t("ui.default_label_none")
    emit(t("ui.multi_hint"))
    while True:
        raw = ask(t("ui.multi_prompt", label=default_label)).strip().lower()
        if not raw:
            return list(options) if default_all else []
        if raw in _NONE:
            return []
        if raw in _ALL:
            return list(options)
        picked: List[str] = []
        ok = True
        for token in raw.replace(" ", "").split(","):
            # `isascii()` guards against non-ASCII "digits": a superscript like "²" is isdigit()
            # -true but crashes int(), and an Arabic-Indic digit would silently parse otherwise.
            if token.isascii() and token.isdigit() and 1 <= int(token) <= len(options):
                choice = options[int(token) - 1]
                if choice not in picked:
                    picked.append(choice)
            else:
                emit(t("ui.multi_bad_token", token=token, n=len(options)))
                ok = False
                break
        if ok:
            return picked


def run_wizard(
    profile_ids: Sequence[str],
    formats: Sequence[str],
    *,
    ask: Ask,
    emit: Emit,
    t: Translator,
    profile_labels: Optional[dict] = None,
) -> Optional[List[str]]:
    """Ask the questions and return the argv to run, or None if cancelled/declined.

    ``profile_ids`` are the conformance profile identifiers and ``profile_labels``
    maps an id to a human-readable description so the menu shows what each profile
    is; the id is still what the command uses.
    """
    argv: List[str] = []
    labels = profile_labels or {}

    def _option(pid: str) -> str:
        return f"{pid}   {labels[pid]}" if pid in labels else pid

    emit("")
    emit(t("wiz.title"))
    emit(t("wiz.intro"))
    emit(t("wiz.default_hint"))
    emit("")

    # 1. Targets ----------------------------------------------------------------
    emit(t("wiz.sec_targets"))
    hosts = _ask_text(ask, t("wiz.target_prompt"))
    targets = hosts.split() if hosts else []
    argv.extend(targets)
    inventory = _ask_text(ask, t("wiz.inventory_prompt"))
    if inventory:
        argv += ["-f", inventory]
    if not targets and not inventory:
        emit(t("wiz.cancelled_no_target"))
        return None

    sni = _ask_text(ask, t("wiz.sni_prompt"))
    if sni:
        argv += ["--sni", sni]
    ports = _ask_text(ask, t("wiz.port_prompt"))
    if ports:
        argv += ["-p", ports]

    # 2. Profiles ---------------------------------------------------------------
    if profile_ids:
        emit("")
        emit(t("wiz.sec_profiles"))
        emit(t("wiz.profiles_intro"))
        chosen = _ask_multi(
            ask, emit, t, t("wiz.evaluate_prompt"),
            [_option(pid) for pid in profile_ids], default_all=True,
        )
        chosen_profiles = [option.split()[0] for option in chosen]
        # All (or none picked) means "no --profile": the tool then evaluates the ones a
        # posture would anyway; only a real subset needs the flag.
        if chosen_profiles and len(chosen_profiles) != len(profile_ids):
            argv += ["--profile", ",".join(chosen_profiles)]

    # 3. Output -----------------------------------------------------------------
    emit("")
    emit(t("wiz.sec_output"))
    chosen_formats = _ask_multi(ask, emit, t, t("wiz.format_prompt"), list(formats))
    if chosen_formats and chosen_formats != ["console"]:
        argv += ["--format", ",".join(chosen_formats)]
    needs_file = bool(chosen_formats) and chosen_formats != ["console"]
    if needs_file or _ask_yes_no(ask, emit, t, t("wiz.write_file_gate"), default=needs_file):
        path = _ask_text(ask, t("wiz.output_path_prompt"), default="report")
        argv += ["-o", path]
    if _ask_yes_no(ask, emit, t, t("wiz.fail_insecure_gate")):
        argv += ["--fail-on-insecure"]

    # 4. Scanning ---------------------------------------------------------------
    if _ask_yes_no(ask, emit, t, t("wiz.scanning_gate")):
        emit("")
        emit(t("wiz.sec_scanning"))
        timeout = _ask_int(ask, emit, t, t("wiz.timeout_prompt"), _DEFAULT_TIMEOUT)
        if timeout != _DEFAULT_TIMEOUT:
            argv += ["-t", str(timeout)]
        concurrency = _ask_int(ask, emit, t, t("wiz.concurrency_prompt"), _DEFAULT_CONCURRENCY)
        if concurrency != _DEFAULT_CONCURRENCY:
            argv += ["--concurrency", str(concurrency)]
        config = _ask_text(ask, t("wiz.config_prompt"))
        if config:
            argv += ["--config", config]

    # 5. Certificate trust ------------------------------------------------------
    if _ask_yes_no(ask, emit, t, t("wiz.trust_gate")):
        emit("")
        emit(t("wiz.sec_trust"))
        ca_bundle = _ask_text(ask, t("wiz.ca_bundle_prompt"))
        if ca_bundle:
            argv += ["--ca-bundle", ca_bundle]
        if _ask_yes_no(ask, emit, t, t("wiz.no_trust_gate")):
            argv += ["--no-trust"]

    # 6. Active probes ----------------------------------------------------------
    emit("")
    emit(t("wiz.active_warning"))
    if _ask_yes_no(ask, emit, t, t("wiz.active_gate")):
        argv += ["--active"]

    # 7. History / compare ------------------------------------------------------
    if _ask_yes_no(ask, emit, t, t("wiz.history_gate")):
        emit("")
        emit(t("wiz.sec_history"))
        history_path = _ask_text(ask, t("wiz.history_prompt"))
        if history_path:
            argv += ["--history", history_path]
        compare_path = _ask_text(ask, t("wiz.compare_prompt"))
        if compare_path:
            argv += ["--compare", compare_path]
            if _ask_yes_no(ask, emit, t, t("wiz.regression_gate")):
                argv += ["--fail-on-regression"]

    # 8. Plugins ----------------------------------------------------------------
    if _ask_yes_no(ask, emit, t, t("wiz.plugins_gate")):
        plugin_dir = _ask_text(ask, t("wiz.plugin_dir_prompt"))
        if plugin_dir:
            argv += ["--plugin-dir", plugin_dir]

    # 9. Show and offer to run --------------------------------------------------
    # The wizard's language travels into the command it builds, so a command
    # assembled with --lang es keeps producing Spanish reports wherever it is re-run.
    argv += ["--lang", t.language]
    command = "mail-server-checker " + " ".join(shlex.quote(token) for token in argv)
    emit("")
    emit(t("wiz.command_header"))
    emit(f"  {command}")
    emit("")
    emit(t("wiz.command_save"))

    if _ask_yes_no(ask, emit, t, t("wiz.launch_gate"), default=True):
        return argv
    emit(t("wiz.declined"))
    return None
