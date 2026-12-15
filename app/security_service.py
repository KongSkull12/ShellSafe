import hashlib
import re
import secrets
from datetime import datetime, timedelta
from typing import Optional

from app.firestore_service import get_firestore_service


def utcnow():
    return datetime.utcnow()


def secure_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def generate_temporary_password(length: int = 16) -> str:
    alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%'
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def validate_password(password: str) -> Optional[str]:
    if len(password) < 12:
        return 'Password must be at least 12 characters long.'
    if not re.search(r'[a-z]', password):
        return 'Password must include a lowercase letter.'
    if not re.search(r'[A-Z]', password):
        return 'Password must include an uppercase letter.'
    if not re.search(r'[0-9]', password):
        return 'Password must include a number.'
    return None


def parse_timestamp(value):
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace('Z', '+00:00')).replace(tzinfo=None)
        except (TypeError, ValueError):
            return None
    if hasattr(value, 'timestamp'):
        try:
            dt = value.timestamp()
            return dt.replace(tzinfo=None) if isinstance(dt, datetime) else datetime.fromtimestamp(dt)
        except Exception:
            return None
    return None


def log_activity(action: str, description: str, module: str = 'Account',
                 status: str = 'Success', user=None, record_id: str = None) -> str:
    db = get_firestore_service()
    data = {
        'user_id': getattr(user, 'id', None) or 'system',
        'user_name': getattr(user, 'email', None) or 'System',
        'user_role': getattr(user, 'role', None) or 'system',
        'action': action,
        'description': description,
        'module': module,
        'record_id': record_id,
        'status': status,
        'timestamp': utcnow(),
    }
    ref = db.db.collection('activity_logs').document()
    ref.set(data)
    return ref.id


def is_active(user) -> bool:
    if not getattr(user, 'id', None):
        return True
    db = get_firestore_service()
    doc = db.db.collection('users').document(user.id).get()
    if not doc.exists:
        return False
    return bool(doc.to_dict().get('is_active', True))


def get_security_metadata(user):
    if not getattr(user, 'id', None):
        return {}
    db = get_firestore_service()
    doc = db.db.collection('users').document(user.id).get()
    return doc.to_dict() if doc.exists else {}
