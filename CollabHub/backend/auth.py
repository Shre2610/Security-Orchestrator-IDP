"""The Collab Hub's sign-in and session rules (see app.security.session)."""
from CollabHub.backend import access
from app.security.session import Auth

auth = Auth("hub", access)
