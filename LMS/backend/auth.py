"""The LMS's sign-in and session rules (see app.security.session)."""
from LMS.backend import access
from app.security.session import Auth

auth = Auth("lms", access)
