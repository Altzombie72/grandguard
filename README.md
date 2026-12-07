# GrandGuard

**Offline-first scam shield and routine-change early warning for older adults. Spanish & English.**

[![tests](https://github.com/Altzombie72/grandguard/actions/workflows/tests.yml/badge.svg)](https://github.com/Altzombie72/grandguard/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

GrandGuard does two things:

1. **Scam check** – scores an SMS, WhatsApp message, email or phone-call transcript for scam signs and tells the person, in plain words, what to do. Runs fully offline; can optionally ask Claude for a second opinion.
2. **Routine monitor** – learns a person's normal daily pattern (screen time, steps, phone use at night, unknown callers, calls made) and warns the family when it changes.

## Why

Scammers target older adults, and they are good at it: a "son" with a new number who needs a Bizum today, a bank "security alert", a parcel held for a €1.99 fee, a surprise tax refund, a call from the "police".

There is a second, quieter signal. Older people rarely say they feel unwell, but their routines change first: they move less and spend more time on the phone, often at night. And more time on the phone means more chances for a scammer to get through.

This project is personal. Both of my grandfathers lived with long illnesses, and looking back, the warning signs showed up in their routines before they ever showed up in their words. My grandmothers now live alone. GrandGuard is my attempt to help them, and other people's grandparents, stay safe and independent, while giving families an early warning.

**The gap it fills:** most scam protection is English-first, closed-source, cloud-only, or tied to one carrier or phone brand. Very few tools are open, work offline (private messages never leave the device), understand Spanish scam scripts, or are designed around the family members who look after an older person. I haven't found any that also watch for changes in daily routine.

## Quick start

Python 3.10+, no dependencies.

```bash
git clone https://github.com/Altzombie72/grandguard
cd grandguard
pip install -e .        # or skip this and use: python -m grandguard ...

grandguard demo                                  # try it on sample scams
grandguard check "Hola mamá, se me ha roto el móvil, ¿me haces un Bizum?"
grandguard check --channel call --file transcript.txt
grandguard routine examples/routine_sample.csv   # routine-change report
```

`grandguard check` exits with 0 / 1 / 2 for low / medium / high risk, and `--json` gives machine-readable output, so it is easy to wire into other tools.

### Example

```text
$ grandguard check -c whatsapp "Hola mamá, se me ha roto el móvil y este es mi número nuevo. ¿Me puedes hacer un Bizum de 450 euros? Es urgente, mañana te lo devuelvo. No se lo digas a papá."
[##########] Riesgo: ALTO (100/100)
Señales:
  - Alguien dice ser un familiar, con número nuevo o una emergencia. ("se me ha roto")
  - Te pide enviar dinero, pagar una tasa o comprar tarjetas regalo. ("bizum")
  - Estafa típica del 'hijo en apuros': un familiar con número nuevo que pide dinero. ("family_emergency + payment")
  - Te mete prisa para que actúes sin pensar. ("urgente")
  - Te pide que no se lo cuentes a nadie ni a tu familia. ("no se lo digas")
  - Empieza como un mensaje de un familiar ('Hola mamá', 'Hola abuela'). ("hola mama")
Qué hacer:
  * Esto parece una ESTAFA. No respondas, no pulses enlaces y no des ningún código ni dato.
  * Si dice ser tu banco o un familiar, cuelga y llama tú al número de siempre.
  * Cuéntaselo a alguien de confianza antes de hacer nada.
```

```text
$ grandguard routine examples/routine_sample.csv --lang en
Days analysed: 28
FAMILY ALERT: since 2026-11-22, 7 days in a row with more screen time and fewer steps. They may be feeling worse or going out less: call or visit.
Changes found:
  - 2026-11-22: screen time (min) = 160 (higher than usual; usual ~108.5)
  - 2026-11-22: steps = 3100 (lower than usual; usual ~4985.7)
  - 2026-11-22: phone use at night (min) = 20 (higher than usual; usual ~4.6)
  ...
```

## How it works

### Scam check

Each message is normalised (lower case, accents removed) and matched against bilingual signal patterns in [`grandguard/patterns.py`](grandguard/patterns.py). Each signal adds to the score:

| Signal | Points | Example |
|---|---:|---|
| Asks for a code, PIN, password or card details | 35 | "dime el código que te ha llegado" |
| Relative with a new number or an emergency | 30 | "se me ha roto el móvil" |
| Remote-access apps | 30 | "instale AnyDesk" |
| Money request: Bizum, transfer, gift cards, fees | 25 | "hazme un Bizum" |
| Web address imitating a brand | 25 | `correos-envios.xyz` |
| Account blocked / suspicious activity | 20 | "su cuenta ha sido bloqueada" |
| Threat of arrest, fines or legal action | 20 | "a warrant will be issued" |
| Unexpected prize, refund or inheritance | 20 | "devolución pendiente" |
| Urgency, secrecy, parcel held, shortened links, odd domains | 10–15 | "urgente", "no se lo digas a papá" |

The score is capped at 100: **60+ is high risk**, **30–59 is suspicious**, below 30 is low. Some combinations add a bonus, such as "Hola mamá" plus a money request.

With `--ai`, the message and the signals found go to Claude (`claude-opus-5-5`, structured JSON output) for a second opinion, which helps with new scam scripts the rules don't know yet. The message is passed as untrusted data, so a scam text can't give the model instructions.

### Routine monitor

Input is a daily CSV ([example](examples/routine_sample.csv)): `date, screen_minutes, steps, night_minutes, unknown_calls, outgoing_calls`. Every column but `date` is optional; the numbers can come from Android Digital Wellbeing, Google Fit, Apple Health or any activity tracker.

For each metric GrandGuard compares the day with the person's last 14 normal days and flags it when it moves 2+ standard deviations in the worrying direction (more screen time, fewer steps, more phone use at night, more unknown callers, fewer calls made). Flagged days stay out of the baseline, so a slow decline never becomes "the new normal". When screen time goes up **and** steps go down for 3+ days in a row, it raises a family alert.

## Optional: Claude second opinion

```bash
pip install -e ".[ai]"
ant auth login                 # or set ANTHROPIC_API_KEY
grandguard check --ai "Su cuenta ha sido bloqueada, llame al 900 000 000"
```

## Privacy

- Offline by default: the scam check and the routine monitor run locally and send nothing anywhere.
- `--ai` is opt-in and sends only the text being checked to the Anthropic API.
- Never commit real messages or personal data to this repo: anonymise examples first.

## Roadmap

- [ ] Android app: screen incoming SMS and WhatsApp automatically, with a big-font "Is this a scam?" button
- [ ] Caregiver alerts by Telegram, WhatsApp or email
- [ ] Automatic import from Digital Wellbeing, Google Fit and Apple Health
- [ ] Live call helper: warn during a call when it follows a known scam script
- [ ] Community-maintained scam pattern database, Spain and Latin America first
- [ ] More languages: Portuguese, Catalan, Galician, Basque, French

## Contributing

New scams appear every week. The most useful contribution is a new pattern in `grandguard/patterns.py`, with an anonymised example message and a test in `tests/test_detector.py`. Run the tests with:

```bash
python -m unittest discover -s tests -v
```

## Disclaimer

GrandGuard is an aid, not a guarantee, and it is not a medical device. When in doubt: hang up, and call the person or the bank back on the number you know.

## License

[MIT](LICENSE)
