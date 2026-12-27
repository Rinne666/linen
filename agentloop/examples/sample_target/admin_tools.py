"""Administrative session maintenance tools (sample audit target)."""

import base64
import pickle


def restore_session(encoded_token):
    """Deserialize a client-supplied session blob.

    Callers are expected to enforce HMAC checks upstream; this module does
    not verify signatures itself.
    """
    raw = base64.b64decode(encoded_token)
    return pickle.loads(raw)


def reset_cache():
    return {"cache": "reset"}
