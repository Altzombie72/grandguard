"""Command line: `grandguard check`, `grandguard routine` and `grandguard demo`."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .detector import Verdict, analyze
from .routine import analyze_routine, load_csv

DEMO_MESSAGES = [
    ("whatsapp", "Hola mamá, se me ha roto el móvil y este es mi número nuevo. ¿Me puedes hacer un Bizum "
                 "de 450 euros? Es urgente, mañana te lo devuelvo. No se lo digas a papá."),
    ("sms", "Correos: su paquete está retenido en aduana por una tasa pendiente de 1,99 €. "
            "Pague aquí: https://correos-envios.xyz/pago"),
    ("sms", "BBVA: Hemos detectado un acceso no autorizado. Su cuenta ha sido bloqueada. "
            "Verifique sus datos en bbva-seguridad.com en las próximas 24 horas."),
    ("call", "This is the IRS. You owe back taxes and a warrant will be issued for your arrest unless you pay "
             "immediately with Google Play gift cards. Do not tell anyone about this call."),
    ("whatsapp", "Hola abuela, ¿quedamos el domingo para comer? Te quiero mucho."),
]


def _ask_ai(text: str, verdict: Verdict, channel: str) -> dict:
    from .ai import AIError, ai_review

    try:
        return ai_review(text, channel=channel, lang=verdict.lang,
                         rule_flags=[f"{f.id}: {f.evidence}" for f in verdict.findings])
    except AIError as exc:
        return {"error": str(exc)}


def _render_ai(result: dict, lang: str) -> str:
    es = lang == "es"
    if "error" in result:
        return f"\n({'Claude no disponible' if es else 'Claude unavailable'}: {result['error']})"
    if es:
        head = "ESTAFA" if result["is_scam"] else "probablemente legítimo"
        risk = {"high": "alto", "medium": "medio", "low": "bajo"}.get(result["risk"], result["risk"])
        lines = [f"\nSegunda opinión de Claude: {head} (riesgo {risk}, tipo: {result['scam_type']})"]
    else:
        head = "SCAM" if result["is_scam"] else "probably legitimate"
        lines = [f"\nClaude's second opinion: {head} (risk {result['risk']}, type: {result['scam_type']})"]
    lines += [f"  - {flag}" for flag in result["red_flags"]]
    lines.append(f"  > {result['advice']}")
    return "\n".join(lines)


def _read_text(args: argparse.Namespace) -> str:
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            return fh.read()
    if args.text in (None, "-"):
        return sys.stdin.read()
    return args.text


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grandguard",
        description="Scam shield and routine-change early warning for older adults (Spanish & English).",
    )
    parser.add_argument("--version", action="version", version=f"grandguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="check a message or call transcript for scam signs")
    check.add_argument("text", nargs="?", help="message text ('-' or nothing: read from stdin)")
    check.add_argument("-f", "--file", help="read the message from a file")
    check.add_argument("-c", "--channel", choices=["sms", "whatsapp", "email", "call"], default="sms")
    check.add_argument("-l", "--lang", choices=["es", "en"], help="answer language (default: same as the message)")
    check.add_argument("--ai", action="store_true", help="also ask Claude (sends the text to the Anthropic API)")
    check.add_argument("--json", action="store_true", help="machine-readable output")

    routine = sub.add_parser("routine", help="look for changes in a daily routine CSV")
    routine.add_argument("csv", help="CSV: date, screen_minutes, steps, night_minutes, unknown_calls, outgoing_calls")
    routine.add_argument("--window", type=int, default=14, help="normal days to compare with (default 14)")
    routine.add_argument("--threshold", type=float, default=2.0, help="standard deviations that count as a change")
    routine.add_argument("-l", "--lang", choices=["es", "en"], default="es")
    routine.add_argument("--json", action="store_true", help="machine-readable output")

    demo = sub.add_parser("demo", help="run the scam check on sample messages")
    demo.add_argument("-l", "--lang", choices=["es", "en"], help="answer language (default: same as each message)")
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    parser = _parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        text = _read_text(args).strip()
        if not text:
            parser.error("no message given")
        verdict = analyze(text, channel=args.channel, lang=args.lang)
        ai_result = _ask_ai(text, verdict, args.channel) if args.ai else None
        if args.json:
            data = verdict.to_dict()
            if ai_result is not None:
                data["ai"] = ai_result
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            print(verdict.render())
            if ai_result is not None:
                print(_render_ai(ai_result, verdict.lang))
        # Exit code tells scripts the risk: 0 low, 1 medium, 2 high.
        return {"low": 0, "medium": 1, "high": 2}[verdict.level]

    if args.command == "routine":
        report = analyze_routine(load_csv(args.csv), window=args.window, threshold=args.threshold)
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2) if args.json else report.render(args.lang))
        return 0

    for channel, message in DEMO_MESSAGES:
        print(f"=== [{channel}] {message}")
        print(analyze(message, channel=channel, lang=args.lang).render())
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
