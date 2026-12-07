"""Bilingual (Spanish / English) scam indicators.

Patterns run against a normalised copy of the message (lower case, accents
removed), so write them without accents: "codigo", not "código".
To add one, open a pull request with an anonymised example and a test.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass


def normalize(text: str) -> str:
    """Lower-case and strip accents, so 'ÚLTIMO Aviso' matches 'ultimo aviso'."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


@dataclass(frozen=True)
class Signal:
    """A scam sign: an id, how much it weighs (0-100) and how to explain it."""

    id: str
    weight: int
    en: str
    es: str
    regex: re.Pattern | None = None

    def label(self, lang: str) -> str:
        return self.es if lang == "es" else self.en


def _signal(id_: str, weight: int, en: str, es: str, *patterns: str) -> Signal:
    return Signal(id_, weight, en, es, re.compile("|".join(f"(?:{p})" for p in patterns)))


INDICATORS: list[Signal] = [
    _signal(
        "credentials", 35,
        "Asks for a code, PIN, password or card details. Your bank never asks for these.",
        "Pide un código, PIN, contraseña o datos de tarjeta. Tu banco nunca los pide.",
        r"\b(pin|cvv|cvc|otp)\b",
        r"password|passcode|verification code|security code|one[- ]time (code|password)|card (number|details)",
        r"contrasena|\bclave\b|codigo (de )?(verificacion|seguridad|sms|confirmacion)",
        r"codigo que (te|le) (ha|hemos|va a|acaba de)|(numero|datos) de (la |su |tu )?tarjeta",
    ),
    _signal(
        "family_emergency", 30,
        "Someone says they are family, with a new number or an emergency.",
        "Alguien dice ser un familiar, con número nuevo o una emergencia.",
        r"new (phone )?number|changed my number|my phone (broke|is broken|fell)|lost my phone",
        r"i'?m in (the )?hospital|(had|been in) an accident|\bbail\b|in jail",
        r"(nuevo|otro) numero|numero nuevo|cambiado de numero|se me ha (roto|caido|estropeado)",
        r"he perdido el (movil|telefono)|estoy en (el )?hospital|me han ingresado|(he|ha) tenido un accidente|fianza|detenid",
    ),
    _signal(
        "remote_access", 30,
        "Asks you to install an app or give remote access to your device.",
        "Te pide instalar una aplicación o dar acceso remoto a tu dispositivo.",
        r"anydesk|teamviewer|quick ?support|remote (access|desktop|control)|(install|download) (this|the|an) app",
        r"acceso remoto|(instal|descarg)(a|e|ar) (esta |la |una )?(aplicacion|app)",
    ),
    _signal(
        "payment", 25,
        "Asks you to send money, pay a fee or buy gift cards.",
        "Te pide enviar dinero, pagar una tasa o comprar tarjetas regalo.",
        r"gift ?cards?|wire transfer|western union|moneygram|bitcoin|crypto|send (me )?(the )?money",
        r"pay (a |the )?(small )?(fee|fine|charge)",
        r"bizum|transferencia|tarjetas? regalo|envia(me)? (el )?dinero",
        r"\b(pague|paga|pagar|abone|abonar|ingrese|ingresar)\b",
    ),
    _signal(
        "account_threat", 20,
        "Says your account or card is blocked, suspended or at risk.",
        "Dice que tu cuenta o tarjeta está bloqueada, suspendida o en peligro.",
        r"account (has been |was |is |will be )?(suspended|blocked|locked|closed|compromised|restricted)",
        r"unusual (activity|sign[- ]?in|login)|suspicious (activity|transaction|login)|unauthori[sz]ed",
        r"(cuenta|tarjeta) (ha sido |esta |sera |fue |va a ser )?(bloquead|suspendid|cancelad|desactivad|restringid)",
        r"actividad (sospechosa|inusual)|acceso no autorizado|movimiento sospechoso|cargo no reconocido",
    ),
    _signal(
        "legal_threat", 20,
        "Threatens you with arrest, fines or legal action.",
        "Te amenaza con detención, multas o acciones legales.",
        r"warrant|\barrest|lawsuit|legal action|\bcourt\b|police will",
        r"orden de (detencion|busca)|denuncia|demanda|embargo|sancion|multa",
    ),
    _signal(
        "prize", 20,
        "Promises a prize, refund or inheritance you weren't expecting.",
        "Promete un premio, devolución o herencia que no esperabas.",
        r"you('ve| have)? won|congratulations|\bwinner\b|lottery|\bprize\b|inheritance|claim your",
        r"refund (is )?(pending|available|due)",
        r"ha(s)? (sido )?(ganado|premiad|agraciad)|enhorabuena|felicidades|loteria|\bpremio\b|sorteo|herencia",
        r"reembolso|devolucion pendiente|reclam(a|e) (su|tu)",
    ),
    _signal(
        "urgency", 15,
        "Rushes you so you act without thinking.",
        "Te mete prisa para que actúes sin pensar.",
        r"\burgent(ly)?\b|immediately|right now|act now|within \d+ ?(hours?|h)\b|final (notice|warning)|last chance",
        r"expires? (today|soon)",
        r"urgente|inmediat|ahora mismo|hoy mismo|en (las proximas )?\d+ ?(horas|h)\b|ultimo aviso|ultima oportunidad|caduca",
    ),
    _signal(
        "secrecy", 15,
        "Asks you to keep it secret or not to tell your family.",
        "Te pide que no se lo cuentes a nadie ni a tu familia.",
        r"(don'?t|do not) tell (anyone|anybody|your)|keep (this|it) (secret|confidential|between us)",
        r"no (se lo |le )?(digas|cuentes|diga|cuente)|no llames a|es confidencial|entre tu y yo",
    ),
    _signal(
        "delivery", 15,
        "Says a parcel is held until you pay or confirm your details.",
        "Dice que un paquete está retenido hasta que pagues o confirmes datos.",
        r"(package|parcel|delivery|shipment).{0,40}(held|pending|on hold|failed|customs|fee|unpaid|reschedule)",
        r"(paquete|envio|entrega|pedido).{0,40}(retenid|pendiente|aduana|tasa|fallid|no se ha podido|reprogramar)",
    ),
    _signal(
        "impersonation", 10,
        "Mentions a bank, government agency or big company: check it in their official app or phone number.",
        "Menciona un banco, organismo público o gran empresa: compruébalo en su app o teléfono oficial.",
        r"\b(irs|hmrc|social security|medicare|fedex|dhl|ups|usps|royal mail|amazon|paypal|netflix|microsoft|apple|police)\b",
        r"\b(agencia tributaria|hacienda|seguridad social|dgt|correos|seur|mrw|policia|guardia civil|bbva|santander)\b",
        r"\b(caixabank|la caixa|sabadell|unicaja|bankinter|abanca|kutxabank|ibercaja|openbank|ing direct)\b",
    ),
    _signal(
        "family_greeting", 5,
        "Starts like a message from a relative ('Hi mum', 'Hola abuela').",
        "Empieza como un mensaje de un familiar ('Hola mamá', 'Hola abuela').",
        r"\b(hi|hello|hey) (mum|mom|dad|grandma|granny|grandpa|nan|nana)\b",
        r"\b(hola|oye) (mama|papa|abuela|abuelo|yaya|yayo|tia|tio)\b",
    ),
]

LINK_SIGNALS: dict[str, Signal] = {
    s.id: s
    for s in [
        Signal("link", 10, "Contains a link. Don't open links in messages you didn't expect.",
               "Contiene un enlace. No abras enlaces de mensajes que no esperabas."),
        Signal("shortener", 15, "Uses a shortened link that hides the real address.",
               "Usa un enlace acortado que oculta la dirección real."),
        Signal("ip_link", 20, "The link is a bare number address, not a real website name.",
               "El enlace es una dirección numérica, no el nombre de una web real."),
        Signal("suspicious_tld", 10, "The web address ends in an extension often used by scammers.",
               "La dirección web termina en una extensión muy usada por estafadores."),
        Signal("lookalike", 25, "The web address imitates a known brand but is not its official site.",
               "La dirección web imita a una marca conocida pero no es su web oficial."),
    ]
}

_FAMILY_MONEY_EN = "Classic 'son/daughter in trouble' scam: a relative with a new number asking for money."
_FAMILY_MONEY_ES = "Estafa típica del 'hijo en apuros': un familiar con número nuevo que pide dinero."

# Combinations that are much worse together than apart: (required signal ids, bonus signal).
COMBOS: list[tuple[frozenset[str], Signal]] = [
    (frozenset({"family_emergency", "payment"}), Signal("family_money", 20, _FAMILY_MONEY_EN, _FAMILY_MONEY_ES)),
    (frozenset({"family_greeting", "payment"}), Signal("family_money", 15, _FAMILY_MONEY_EN, _FAMILY_MONEY_ES)),
    (frozenset({"credentials", "account_threat"}),
     Signal("bank_phishing", 10, "Classic bank phishing: 'your account is blocked, give us your code'.",
            "Phishing bancario típico: 'su cuenta está bloqueada, denos su código'.")),
]

# Brand keyword -> official domains. A web address that uses the keyword
# anywhere else (e.g. correos-envios.xyz) is flagged as a lookalike.
OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "correos": ("correos.es", "correos.com"),
    "bbva": ("bbva.es", "bbva.com"),
    "santander": ("bancosantander.es", "santander.com", "santander.es"),
    "caixabank": ("caixabank.es", "caixabank.com"),
    "agenciatributaria": ("agenciatributaria.gob.es", "agenciatributaria.es"),
    "hacienda": ("hacienda.gob.es",),
    "seg-social": ("seg-social.es", "seg-social.gob.es"),
    "dgt": ("dgt.es", "dgt.gob.es"),
    "amazon": ("amazon.com", "amazon.es", "amazon.co.uk"),
    "paypal": ("paypal.com", "paypal.es"),
    "netflix": ("netflix.com",),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com"),
    "dhl": ("dhl.com", "dhl.es"),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "irs": ("irs.gov",),
}

SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "goo.gl", "ow.ly",
    "shorturl.at", "rb.gy", "t.ly", "s.id", "acortar.link",
})

SUSPICIOUS_TLDS = frozenset({
    "xyz", "top", "click", "link", "shop", "online", "site", "live", "info", "icu", "buzz", "cc", "ru", "cn",
})
