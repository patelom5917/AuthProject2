# app/email_templates.py
from jinja2 import Template

VERIFY_TEMPLATE = Template("""
<p>Hello,</p>
<p>Please verify your email address by clicking the link below:</p>
<p><a href="{{ link }}">{{ link }}</a></p>
<p>If you didn't request this, ignore this email.</p>
""")

RESET_TEMPLATE = Template("""
<p>Hello,</p>
<p>We received a request to reset your password. Click below to reset it (link expires soon):</p>
<p><a href="{{ link }}">{{ link }}</a></p>
<p>If you didn't request this, ignore this email.</p>
""")
