import smtplib
import os
from email.message import EmailMessage


def send_email(to_email: str, subject: str, text_body: str, html_body: str = None) -> None:
    host = os.environ.get('SMTP_HOST')
    port = int(os.environ.get('SMTP_PORT', '587'))
    username = os.environ.get('SMTP_USERNAME')
    password = os.environ.get('SMTP_PASSWORD')
    sender = os.environ.get('SMTP_FROM') or username

    if not host or not sender:
        raise RuntimeError('Email is not configured. Set SMTP_HOST and SMTP_FROM/SMTP_USERNAME.')

    message = EmailMessage()
    message['Subject'] = subject
    message['From'] = sender
    message['To'] = to_email
    message.set_content(text_body)
    if html_body:
        message.add_alternative(html_body, subtype='html')

    if os.environ.get('SMTP_USE_SSL', '0') == '1':
        server = smtplib.SMTP_SSL(host, port, timeout=20)
    else:
        server = smtplib.SMTP(host, port, timeout=20)
        server.starttls()

    try:
        if username:
            server.login(username, password or '')
        server.send_message(message)
    finally:
        server.quit()
