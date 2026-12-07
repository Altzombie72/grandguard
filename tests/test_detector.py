import unittest

from grandguard import analyze
from grandguard.detector import detect_language
from grandguard.patterns import normalize


class ScamCheckTests(unittest.TestCase):
    def assertLevel(self, text, level, **kwargs):
        verdict = analyze(text, **kwargs)
        self.assertEqual(verdict.level, level, msg=f"score={verdict.score} {[f.id for f in verdict.findings]}")
        return verdict

    def ids(self, verdict):
        return {f.id for f in verdict.findings}

    def test_son_in_trouble_whatsapp(self):
        v = self.assertLevel(
            "Hola mamá, se me ha roto el móvil y este es mi número nuevo. ¿Me puedes hacer un Bizum de 450 euros? "
            "Es urgente, mañana te lo devuelvo. No se lo digas a papá.",
            "high",
            channel="whatsapp",
        )
        self.assertTrue({"family_emergency", "payment", "secrecy", "family_money"} <= self.ids(v))
        self.assertEqual(v.lang, "es")

    def test_fake_parcel_fee_with_lookalike_link(self):
        v = self.assertLevel(
            "Correos: su paquete está retenido en aduana por una tasa pendiente de 1,99 €. "
            "Pague aquí: https://correos-envios.xyz/pago",
            "high",
        )
        self.assertIn("lookalike", self.ids(v))

    def test_fake_bank_alert(self):
        self.assertLevel(
            "BBVA: Hemos detectado un acceso no autorizado. Su cuenta ha sido bloqueada. "
            "Verifique sus datos en bbva-seguridad.com en las próximas 24 horas.",
            "high",
        )

    def test_fake_tax_refund_with_shortened_link(self):
        v = self.assertLevel(
            "Agencia Tributaria: tiene una devolución pendiente de 312,40 €. Para recibirla, "
            "introduzca los datos de su tarjeta en https://bit.ly/3xYz9",
            "high",
        )
        self.assertIn("shortener", self.ids(v))

    def test_irs_gift_card_call(self):
        v = self.assertLevel(
            "This is the IRS. You owe back taxes and a warrant will be issued for your arrest unless you pay "
            "immediately with Google Play gift cards. Do not tell anyone about this call.",
            "high",
            channel="call",
        )
        self.assertEqual(v.lang, "en")

    def test_vague_parcel_notice_is_suspicious(self):
        self.assertLevel("Su paquete está pendiente de entrega. Siga el envío en https://seguimiento-paquetes.info",
                         "medium")

    def test_family_message_is_safe(self):
        self.assertLevel("Hola abuela, ¿quedamos el domingo para comer? Te quiero mucho.", "low")

    def test_appointment_reminder_is_safe(self):
        self.assertLevel("Reminder: your appointment with Dr. Lee is confirmed for Tuesday at 10am. "
                         "Reply C to cancel.", "low")

    def test_official_domain_is_not_a_lookalike(self):
        v = analyze("Puedes seguir tu envío en https://www.correos.es/seguimiento")
        self.assertNotIn("lookalike", self.ids(v))

    def test_score_is_capped_at_100(self):
        v = analyze("Hola mamá, número nuevo. Hazme un Bizum urgente, dime el código que te ha llegado, "
                    "instala AnyDesk y no se lo digas a nadie: https://bit.ly/x")
        self.assertEqual(v.score, 100)

    def test_normalize_and_language(self):
        self.assertEqual(normalize("ÚLTIMO Aviso, contraseña"), "ultimo aviso, contrasena")
        self.assertEqual(detect_language("Your account is locked"), "en")
        self.assertEqual(detect_language("Su cuenta está bloqueada"), "es")


if __name__ == "__main__":
    unittest.main()
