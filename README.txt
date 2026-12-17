ASKLY — versión pública para desplegar en un hosting (Render)

IMPORTANTE: es un prototipo funcional sin auditoría de seguridad. No lo
uses para respuestas sensibles hasta revisarlo. Los datos en SQLite se
pierden si el contenedor se reinicia, salvo que uses un disco persistente.

PASOS EN RENDER (sin cuenta de Zapia para tus visitantes):
1. Crea una cuenta gratuita en render.com
2. New + -> Web Service -> descarga este código y súbelo en un repo, o
   despliega desde Docker con este Dockerfile.
3. Región: la más cercana. Plan: Free.
4. Variables si quieres: HOST=0.0.0.0 (el puerto lo pone Render en PORT).

Nota: Render sirve Python y respeta la variable PORT. El servicio queda
en https://askly-xxxx.onrender.com . Cualquiera puede abrir el enlace
y responder sin cuenta de Zapia: las cuentas de ASKLY son tus visitantes
(Solo se registra quien CREA preguntas).

PARA PROBAR LOCAL:
  python3 server.py   y abre http://localhost:8000

QUÉ HACER PARA PRODUCCIÓN REAL: mueve la base a PostgreSQL, usa HTTPS
cookie Secure, expiración/revocación de sesiones, protección CSRF,
anti-spam más fuerte, backups y revisión de seguridad independiente.
