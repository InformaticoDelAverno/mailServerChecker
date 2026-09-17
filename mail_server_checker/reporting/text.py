"""The human-readable report: a compact line per service with its grade.

The same summary the CLI has always printed, now produced as a string so it can
go to a file or be one of several formats. Machine formats (json...) keep their
own module; this one is for a person reading a terminal.
"""

from __future__ import annotations

import time
from typing import List, Optional, Tuple

from ..i18n import Translator
from ..models import (
    DomainPolicies,
    EndpointResult,
    MailScanReport,
    Severity,
    TlsFeatures,
    Verdict,
)

#: ANSI colours for a service's verdict and a finding's severity, when ``--color`` is on.
_VERDICT_COLOUR = {
    Verdict.SECURE: "32", Verdict.ACCEPTABLE: "32", Verdict.WEAK: "33",
    Verdict.INSECURE: "31", Verdict.UNKNOWN: "33", Verdict.ERROR: "31",
}
_SEVERITY_COLOUR = {
    Severity.CRITICAL: "31", Severity.HIGH: "31", Severity.MEDIUM: "33",
    Severity.LOW: "36", Severity.INFO: "36",
}


class _Ansi:
    """Wraps text in an ANSI colour when enabled, and returns it untouched when not."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.enabled else text


def _strip_control(text: str) -> str:
    """Replace C0 control characters (except newline) and DEL with a visible ``\\xHH`` escape.

    Server-controlled fields (a banner, a certificate subject, CAA values...) are rendered into
    this report; left raw they could inject ANSI/terminal escapes that clear the screen, rewrite
    the window title, or overwrite a ``FAIL`` line with ``\\r`` to read ``PASS``. Printable text
    and non-ASCII (UTF-8) are kept; only C0/DEL are neutralised.
    """
    return "".join(
        ch if ch == "\n" or (ch >= " " and ch != "\x7f") else f"\\x{ord(ch):02x}"
        for ch in text
    )


def _flag(value: object) -> str:
    """A tri-state feature value: ``yes`` / ``no`` / ``?`` for True / False / None."""
    return {True: "yes", False: "no", None: "?"}[value]  # type: ignore[index]


def _features_line(features: TlsFeatures) -> str:
    """Every handshake feature the tool determined, and its state -- nothing summarised away."""
    items = (
        ("secure-reneg", features.secure_renegotiation),
        ("EMS", features.extended_master_secret),
        ("EtM", features.encrypt_then_mac),
        ("fallback-SCSV", features.fallback_scsv),
        ("downgrade-sentinel", features.downgrade_sentinel),
        ("cipher-preference", features.enforces_cipher_preference),
        ("GREASE-tolerant", features.grease_tolerant),
        ("OCSP-staple", features.ocsp_stapling),
        ("0-RTT", features.early_data),
    )
    flags = ", ".join(f"{name}={_flag(value)}" for name, value in items)
    return f"{flags}, compression={features.compression.value}"


def _policy_lines(policies: DomainPolicies) -> List[str]:
    lines: List[str] = []
    spf = policies.spf
    if spf is not None:
        if not spf.present:
            lines.append("  SPF: (none)")
        else:
            marks = " [MULTIPLE RECORDS]" if spf.multiple_records else ""
            if spf.exceeds_lookup_limit:
                marks += " [>10 LOOKUPS]"
            lines.append(f"  SPF: {spf.all_qualifier}all, {spf.lookup_count} lookups{marks}")
    dmarc = policies.dmarc
    if dmarc is not None:
        if not dmarc.present:
            lines.append("  DMARC: (none)")
        else:
            sp = f" sp={dmarc.subdomain_policy}" if dmarc.subdomain_policy else ""
            # aspf/adkim default to relaxed (r) when absent; show the effective alignment
            alignment = f" aspf={dmarc.aspf or 'r'} adkim={dmarc.adkim or 'r'}"
            lines.append(f"  DMARC: p={dmarc.policy or '?'}{sp}{alignment}")
    tlsrpt = policies.tlsrpt
    if tlsrpt is not None:
        lines.append("  TLS-RPT: present" if tlsrpt.present else "  TLS-RPT: (none)")
    mtasts = policies.mtasts
    if mtasts is not None:
        if not mtasts.present:
            lines.append("  MTA-STS: (none)")
        elif not mtasts.policy_fetched:
            reason = mtasts.error or "unknown"
            lines.append(f"  MTA-STS: TXT present, policy not fetched ({reason})")
        else:
            age = f", max_age={mtasts.max_age}" if mtasts.max_age is not None else ""
            lines.append(f"  MTA-STS: mode={mtasts.mode or '?'}{age}")
    if not policies.dkim:
        lines.append("  DKIM: (none found among common selectors)")
    else:
        for key in policies.dkim:
            if key.revoked:
                state = "revoked"
            elif key.error:
                state = key.error
            else:
                testing = " [testing]" if key.testing else ""
                state = f"{key.key_type} {key.key_bits or '?'}{testing}"
            lines.append(f"  DKIM({key.selector}): {state}")
    bimi = policies.bimi
    if bimi is not None:
        if not bimi.present:
            lines.append("  BIMI: (none)")
        else:
            mark = f", VMC {bimi.authority}" if bimi.authority else " (no VMC)"
            lines.append(f"  BIMI: {bimi.location or '(no logo)'}{mark}")
    return lines


def _endpoint_data_lines(
    endpoint: EndpointResult, t: Translator, *, notes: bool = False
) -> List[str]:
    """Every measured fact about one service, one per line -- shared by text and HTML so the
    two never diverge. The findings, vulnerabilities and compliance are added by the caller.

    ``notes`` adds the policy's per-algorithm explanation under each class line (``--notes``);
    HTML never passes it, so its own layout is unchanged."""
    tag = f"[{endpoint.grade or '-'}/{endpoint.verdict.value}]"
    head = f"  {tag} {endpoint.host}:{endpoint.port} {endpoint.protocol}"
    if not endpoint.reachable:
        detail = f" ({endpoint.error})" if endpoint.error else ""
        return [f"{head}  {t('cli.report.unreachable')}{detail}"]
    if endpoint.implicit_tls is False and endpoint.starttls_advertised is False:
        return [f"{head}  {t('cli.report.cleartext')}"]
    versions = ",".join(p.name for p in endpoint.protocols if p.supported) or "-"
    line = f"{head}  TLS: {versions}  suites: {len(endpoint.cipher_suites)}"
    if endpoint.groups:
        line += f"  groups: {len(endpoint.groups)}"
    if endpoint.post_quantum.value != "unknown":
        line += f"  PQ: {endpoint.post_quantum.value}"
    if endpoint.signature_algorithms:
        line += f"  sigs: {len(endpoint.signature_algorithms)}"
    strength = endpoint.strength
    if strength is not None and strength.effective_bits is not None:
        line += f"  strength: {strength.effective_bits}b {strength.level_label}"
        if strength.limiting:
            line += f" (limited by {', '.join(strength.limiting)})"
    chain = endpoint.certificate
    if chain is not None and chain.leaf is not None:
        match = {True: "ok", False: "MISMATCH", None: "unchecked"}[chain.hostname_matches]
        key_desc = f"{chain.leaf.key_type} {chain.leaf.key_bits or ''}".strip()
        if chain.leaf.curve:
            key_desc += f" {chain.leaf.curve}"
        line += f"  cert: {chain.leaf.subject} [{key_desc}] host:{match}"
        line += f" trust:{chain.trust.value}"
        if chain.leaf.not_after is not None:
            line += f" expires:{time.strftime('%Y-%m-%d', time.gmtime(chain.leaf.not_after))}"
        if chain.stapled_ocsp:
            line += f" ocsp:{chain.stapled_ocsp}"
        if chain.leaf.sct_count:
            line += f" ct:{chain.leaf.verified_scts}/{chain.leaf.sct_count}"
    if endpoint.dane is not None and endpoint.dane.records:
        dnssec = {True: "ok", False: "unsigned", None: "unknown"}[endpoint.dane.dnssec_validated]
        dane_match = {True: "match", False: "no-match", None: "unknown"}[endpoint.dane.matches]
        line += f"  DANE: {dane_match} dnssec:{dnssec}"
    features = endpoint.features
    if features is not None:
        if features.client_cert_requested:
            line += f"  mTLS: {'required' if features.client_cert_required else 'requested'}"
        modes = [name for name, on in (("id", features.session_resumption_id),
                                       ("ticket", features.session_resumption_ticket)) if on]
        if modes:
            line += f"  resumption: {','.join(modes)}"
    lines = [line]
    if endpoint.banner:
        lines.append(f"      banner: {endpoint.banner}")
    if endpoint.capabilities:
        lines.append(f"      capabilities: {', '.join(endpoint.capabilities)}")
    if endpoint.auth_mechanisms:
        lines.append(f"      auth: {', '.join(endpoint.auth_mechanisms)}")
    if chain is not None and chain.leaf is not None:
        cert_parts = []
        if chain.leaf.serial:
            cert_parts.append(f"serial {chain.leaf.serial}")
        if chain.leaf.sans:
            cert_parts.append(f"SAN {', '.join(chain.leaf.sans)}")
        if cert_parts:
            lines.append(f"      cert-detail: {'  '.join(cert_parts)}")
    caa = endpoint.caa
    if caa is not None and caa.records:
        records = [f"{r.tag}={r.value}{' critical' if r.flags & 0x80 else ''}" for r in caa.records]
        lines.append(f"      CAA: {', '.join(records)}")
    for class_assessment in endpoint.classes:
        algos = ", ".join(f"{a.name}={a.category.value}" for a in class_assessment.algorithms)
        lines.append(f"      {class_assessment.key}: {algos or '(none)'}")
        if notes:
            for algorithm in class_assessment.algorithms:
                if algorithm.notes:
                    lines.append(f"        {algorithm.name}: {algorithm.notes}")
    if endpoint.features is not None:
        lines.append(f"      features: {_features_line(endpoint.features)}")
    if chain is not None and len(chain.certificates) > 1:
        lines.append(f"      chain: {' -> '.join(c.subject for c in chain.certificates[1:])}")
    if chain is not None:
        status = [f"signatures={_flag(chain.signatures_valid)}",
                  f"complete={_flag(chain.complete)}"]
        if chain.aia_completed:
            status.append("AIA-completed")
        revocation = chain.revocation
        if revocation is not None and revocation.checked:
            status.append(f"revocation: ocsp={revocation.ocsp or '-'} crl={revocation.crl or '-'}")
        lines.append(f"      chain-status: {'  '.join(status)}")
        if chain.signature_note:
            lines.append(f"      chain-note: {chain.signature_note}")
    return lines


#: A report line and the ANSI colour code to paint it with (``None`` = leave uncoloured).
_Line = Tuple[str, Optional[str]]


def _endpoint_lines(
    endpoint: EndpointResult, t: Translator, *, summary_only: bool, notes: bool
) -> List[_Line]:
    data = _endpoint_data_lines(endpoint, t, notes=notes)
    if summary_only:
        data = data[:1]  # only the grade/verdict head line, none of the per-service detail
    lines: List[_Line] = [
        # the head line carries the verdict colour; the detail lines stay plain
        (line, _VERDICT_COLOUR[endpoint.verdict] if index == 0 else None)
        for index, line in enumerate(data)
    ]
    for finding in endpoint.findings:
        lines.append((f"      - [{finding.severity.value}] {finding.title}",
                      _SEVERITY_COLOUR[finding.severity]))
    for vuln in endpoint.vulnerabilities:
        lines.append((f"      ! [{vuln.severity.value}] {vuln.id}: {vuln.name}",
                      _SEVERITY_COLOUR[vuln.severity]))
    for outcome in endpoint.compliance:
        lines.append((f"      compliance {outcome.profile_id}: {outcome.status.value}", None))
        for violation in outcome.violations:
            lines.append((f"        - {violation.subject} ({violation.reason})", None))
    return lines


def render(
    report: MailScanReport, translator: Translator,
    *, color: bool = False, summary_only: bool = False, notes: bool = False,
) -> str:
    """The whole report as one human-readable string.

    ``color`` paints the per-service verdict and the findings by severity with ANSI codes;
    ``summary_only`` collapses each service to its one-line grade and drops the DNS-policy
    detail; ``notes`` adds the policy's per-algorithm explanations.
    """
    ansi = _Ansi(color)
    lines: List[_Line] = []
    for result in report.results:
        lines.append((f"# {result.target.raw}", None))
        if result.error:
            lines.append((f"  ! {result.error}", None))
        if result.mx_records:
            listed = ", ".join(
                f"{record.preference} {record.exchange or '(null MX)'}"
                for record in result.mx_records
            )
            lines.append((f"  MX: {listed}", None))
        if result.policies is not None and not summary_only:
            lines.extend((line, None) for line in _policy_lines(result.policies))
        for finding in result.findings:
            lines.append((f"  - [{finding.severity.value}] {finding.title}",
                          _SEVERITY_COLOUR[finding.severity]))
        for outcome in result.compliance:
            lines.append((f"  compliance {outcome.profile_id}: {outcome.status.value}", None))
        for endpoint in result.endpoints:
            lines.extend(_endpoint_lines(
                endpoint, translator, summary_only=summary_only, notes=notes))
        lines.append(("", None))
    # Strip server-controlled control characters first (a banner cannot smuggle in an escape
    # sequence), then paint our own colour on top -- so the neutralised text is what gets coloured.
    rendered = [
        ansi.paint(_strip_control(text), code) if code is not None else _strip_control(text)
        for text, code in lines
    ]
    return "\n".join(rendered).rstrip() + "\n"
